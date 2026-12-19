package failover

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"time"

	"nexus-tunnel/pkg/core"
)

const (
	StreamTCP  byte = 0x01 // [0x01][1B targetLen][target] -> [AckCode] -> raw TCP
	StreamUDP  byte = 0x02 // [0x02][1B targetLen][target|clientID] -> [AckCode] -> [2B len][pkt]...
	StreamPing byte = 0x03 // [0x03][4B size][payload] -> [AckOK][4B size][payload]
	StreamSync byte = 0x04 // [0x04][1B payloadLen][8B epoch][proto] -> [AckOK]

	// Explicit ACK status codes distinguish healthy tunnel + refused target
	// from actual tunnel failure (eliminates false failovers & probe storms!).
	AckOK            byte = 0xA5
	AckTargetRefused byte = 0xE1
	AckTargetTimeout byte = 0xE2
	AckServerBusy    byte = 0xE3

	maxPingPayload = 64 * 1024
)

var (
	ErrTargetRefused = errors.New("target refused connection")
	ErrTargetTimeout = errors.New("target dial timed out")
	ErrServerBusy    = errors.New("core server concurrency limit reached")
)

// IsTargetError reports whether err came from the destination service rather
// than a broken tunnel transport.
func IsTargetError(err error) bool {
	return errors.Is(err, ErrTargetRefused) || errors.Is(err, ErrTargetTimeout) || errors.Is(err, ErrServerBusy)
}

func WriteStreamHeader(c net.Conn, kind byte, payload string, timeout time.Duration) error {
	if len(payload) == 0 || len(payload) > 255 {
		return errors.New("invalid stream header length")
	}
	guard := time.AfterFunc(timeout, func() { core.Abort(c) })
	defer guard.Stop()
	hdr := make([]byte, 2+len(payload))
	hdr[0] = kind
	hdr[1] = byte(len(payload))
	copy(hdr[2:], payload)
	_, err := c.Write(hdr)
	return err
}

func ReadStreamHeader(c net.Conn, timeout time.Duration) (kind byte, payload string, err error) {
	guard := time.AfterFunc(timeout, func() { core.Abort(c) })
	defer guard.Stop()
	var k [1]byte
	if _, err := io.ReadFull(c, k[:]); err != nil {
		return 0, "", err
	}
	kind = k[0]
	switch kind {
	case StreamTCP, StreamUDP, StreamSync:
		var lb [1]byte
		if _, err := io.ReadFull(c, lb[:]); err != nil {
			return 0, "", err
		}
		if lb[0] == 0 {
			return 0, "", errors.New("empty stream header")
		}
		buf := make([]byte, int(lb[0]))
		if _, err := io.ReadFull(c, buf); err != nil {
			return 0, "", err
		}
		return kind, string(buf), nil
	case StreamPing:
		return StreamPing, "", nil
	default:
		return 0, "", fmt.Errorf("unknown stream kind 0x%x", kind)
	}
}

func WriteAckCode(c net.Conn, code byte, timeout time.Duration) error {
	guard := time.AfterFunc(timeout, func() { core.Abort(c) })
	defer guard.Stop()
	_, err := c.Write([]byte{code})
	return err
}

func WriteAck(c net.Conn, timeout time.Duration) error {
	return WriteAckCode(c, AckOK, timeout)
}

func ReadAck(c net.Conn, timeout time.Duration) error {
	guard := time.AfterFunc(timeout, func() { core.Abort(c) })
	defer guard.Stop()
	var b [1]byte
	if _, err := io.ReadFull(c, b[:]); err != nil {
		return err
	}
	switch b[0] {
	case AckOK:
		return nil
	case AckTargetRefused:
		return ErrTargetRefused
	case AckTargetTimeout:
		return ErrTargetTimeout
	case AckServerBusy:
		return ErrServerBusy
	default:
		return fmt.Errorf("unexpected stream ack byte 0x%x", b[0])
	}
}

// PingOnStream runs an echo check over an already-opened stream (used by per-lane probing).
func PingOnStream(ctx context.Context, st net.Conn, size int, timeout time.Duration) (time.Duration, error) {
	if size < 1 {
		size = 64
	}
	if size > maxPingPayload {
		size = maxPingPayload
	}
	pCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	stop := context.AfterFunc(pCtx, func() { core.Abort(st) })
	defer stop()

	payload := make([]byte, size)
	_, _ = rand.Read(payload)

	req := make([]byte, 5+size)
	req[0] = StreamPing
	binary.BigEndian.PutUint32(req[1:5], uint32(size))
	copy(req[5:], payload)

	start := time.Now()
	if _, err := st.Write(req); err != nil {
		return 0, fmt.Errorf("write: %w", err)
	}

	var hdr [5]byte
	if _, err := io.ReadFull(st, hdr[:]); err != nil {
		return 0, fmt.Errorf("read hdr: %w", err)
	}
	if hdr[0] != AckOK || int(binary.BigEndian.Uint32(hdr[1:5])) != size {
		return 0, errors.New("ping echo header mismatch")
	}
	echo := make([]byte, size)
	if _, err := io.ReadFull(st, echo); err != nil {
		return 0, fmt.Errorf("read body: %w", err)
	}
	if !bytes.Equal(echo, payload) {
		return 0, errors.New("ping echo payload corrupted")
	}
	return time.Since(start), nil
}

func Ping(ctx context.Context, sess core.Session, size int, timeout time.Duration) (time.Duration, error) {
	pCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	st, err := sess.OpenControlStream(pCtx)
	if err != nil {
		return 0, fmt.Errorf("open: %w", err)
	}
	defer core.Abort(st)
	return PingOnStream(pCtx, st, size, timeout)
}

func ServePing(st net.Conn) error {
	var szb [4]byte
	if _, err := io.ReadFull(st, szb[:]); err != nil {
		return err
	}
	size := int(binary.BigEndian.Uint32(szb[:]))
	if size < 1 || size > maxPingPayload {
		return errors.New("bad ping size")
	}
	out := make([]byte, 5+size)
	out[0] = AckOK
	copy(out[1:5], szb[:])
	if _, err := io.ReadFull(st, out[5:]); err != nil {
		return err
	}
	_, err := st.Write(out)
	return err
}

// SendActiveSync sends Core's authoritative active protocol with a monotonic epoch.
func SendActiveSync(ctx context.Context, sess core.Session, epoch uint64, proto core.ProtocolType, timeout time.Duration) error {
	sCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	st, err := sess.OpenControlStream(sCtx)
	if err != nil {
		return err
	}
	stop := context.AfterFunc(sCtx, func() { core.Abort(st) })
	defer stop()
	defer st.Close()

	body := make([]byte, 8+len(proto))
	binary.BigEndian.PutUint64(body[0:8], epoch)
	copy(body[8:], proto)
	if err := WriteStreamHeader(st, StreamSync, string(body), timeout); err != nil {
		return err
	}
	return ReadAck(st, timeout)
}

func ParseActiveSync(payload string) (uint64, core.ProtocolType, bool) {
	if len(payload) <= 8 {
		return 0, "", false
	}
	epoch := binary.BigEndian.Uint64([]byte(payload[:8]))
	p, ok := core.NormalizeProtocol(payload[8:])
	return epoch, p, ok
}
