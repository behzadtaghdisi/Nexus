package transport

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"time"

	utls "github.com/refraction-networking/utls"

	"nexus-tunnel/pkg/core"
	"nexus-tunnel/pkg/stealth"
)

const (
	LaneRoleDirect  byte = 0x11 // reality-direct pre-warmed 1-to-1 connection
	LaneRoleXHTTP2  byte = 0x22 // xhttp-h2 native HTTP/2 connection

	// Pre-warmed pool control bytes sent by Edge -> Core on idle connections/streams
	poolOpKeepAlive    byte = 0x00
	poolOpClaim        byte = 0x01
	poolOpRetire       byte = 0x02
	poolOpKeepAliveAck byte = 0x00

	// Lightweight AnyTLS-inspired stream frame ops (zero smux, true half-close!)
	streamOpData   byte = 0x01 // [0x01][2B len][data]
	streamOpPadded byte = 0x02 // [0x02][2B dataLen][1B padLen][data][random pad] (first 6 writes!)
	streamOpFIN    byte = 0x03 // [0x03] -> true bidirectional CloseWrite() half-close!

	anyTLSPaddedWrites = 6
	maxStreamChunk     = 32 * 1024
)

var frameWritePool = sync.Pool{
	New: func() any {
		b := make([]byte, maxStreamChunk+256)
		return &b
	},
}

func DefaultBrowserFingerprints() []utls.ClientHelloID {
	return []utls.ClientHelloID{
		utls.HelloChrome_Auto,
		utls.HelloFirefox_Auto,
		utls.HelloSafari_Auto,
		utls.HelloIOS_Auto,
	}
}

func userAgentForFingerprint(fp utls.ClientHelloID) string {
	switch fp {
	case utls.HelloFirefox_Auto:
		return "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:136.0) Gecko/20100101 Firefox/136.0"
	case utls.HelloSafari_Auto:
		return "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.3 Safari/605.1.15"
	case utls.HelloIOS_Auto:
		return "Mozilla/5.0 (iPhone; CPU iPhone OS 18_3 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.3 Mobile/15E148 Safari/604.1"
	default:
		return "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/134.0.0.0 Safari/537.36"
	}
}

func randomAlnum(minLen, maxLen int) string {
	const alphabet = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
	l := randRange(minLen, maxLen)
	raw := make([]byte, l)
	_, _ = rand.Read(raw)
	for i := range raw {
		raw[i] = alphabet[int(raw[i])%len(alphabet)]
	}
	return string(raw)
}

func randomHexID(nBytes int) string {
	b := make([]byte, nBytes)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func randomSessionID() [8]byte {
	var id [8]byte
	_, _ = rand.Read(id[:])
	return id
}

func jitterSleep(ctx context.Context, minMs, maxMs int64) {
	if maxMs <= minMs {
		maxMs = minMs + 1
	}
	n, _ := rand.Int(rand.Reader, big.NewInt(maxMs-minMs+1))
	d := time.Duration(minMs+n.Int64()) * time.Millisecond
	select {
	case <-time.After(d):
	case <-ctx.Done():
	}
}

// ============================================================================
// Mutual EKM Channel Binding Handshake (v5.0.0 — Fixes P0.1 Completely!)
//   Core -> Edge: [1B role][8B sid][16B ClientProof(ekm,role,sid)][1B padLen][pad]
//   Edge verifies ClientProof BEFORE responding or accepting the lane!
//   Edge -> Core: [16B ServerProof(ekm,role,sid)][1B padLen][pad]
//   Core verifies ServerProof!
// ============================================================================

const clientHdrFixed = 1 + 8 + stealth.ProofSize + 1 // 26 bytes + random pad

func WrapServerTLS(rawConn net.Conn, cert tls.Certificate, auth *stealth.Authenticator) (net.Conn, byte, [8]byte, error) {
	var sid [8]byte
	tlsConn := tls.Server(rawConn, &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS13,
		NextProtos:   []string{"h2", "http/1.1"},
	})
	_ = tlsConn.SetDeadline(time.Now().Add(10 * time.Second))
	if err := tlsConn.Handshake(); err != nil {
		return nil, 0, sid, fmt.Errorf("tls handshake: %w", err)
	}

	var hdr [clientHdrFixed]byte
	if _, err := io.ReadFull(tlsConn, hdr[:]); err != nil {
		_ = tlsConn.Close()
		return nil, 0, sid, fmt.Errorf("read client auth header: %w", err)
	}
	role := hdr[0]
	copy(sid[:], hdr[1:9])
	clientProof := hdr[9 : 9+stealth.ProofSize]
	padLen := int(hdr[9+stealth.ProofSize])
	if padLen > 0 {
		discard := make([]byte, padLen)
		if _, err := io.ReadFull(tlsConn, discard); err != nil {
			_ = tlsConn.Close()
			return nil, 0, sid, fmt.Errorf("read client pad: %w", err)
		}
	}

	if auth != nil {
		st := tlsConn.ConnectionState()
		ekm, err := stealth.ExportBinding(&st)
		if err != nil {
			_ = tlsConn.Close()
			return nil, 0, sid, fmt.Errorf("export binding: %w", err)
		}
		if !auth.VerifyClientProof(ekm, role, sid, clientProof) {
			_ = tlsConn.Close()
			return nil, 0, sid, errors.New("client EKM proof mismatch (blocked token-theft impersonation)")
		}
		srvPadLen := randRange(24, 160)
		resp := make([]byte, stealth.ProofSize+1+srvPadLen)
		copy(resp[:stealth.ProofSize], auth.ServerProof(ekm, role, sid))
		resp[stealth.ProofSize] = byte(srvPadLen)
		_, _ = rand.Read(resp[stealth.ProofSize+1:])
		if _, err := tlsConn.Write(resp); err != nil {
			_ = tlsConn.Close()
			return nil, 0, sid, fmt.Errorf("write server proof: %w", err)
		}
	}

	_ = tlsConn.SetDeadline(time.Time{})
	return tlsConn, role, sid, nil
}

func dialUTLSWithBinding(
	ctx context.Context,
	rawConn net.Conn,
	sni string,
	nextProtos []string,
	fp utls.ClientHelloID,
	token []byte,
) (*utls.UConn, error) {
	spec, err := utls.UTLSIdToSpec(fp)
	if err != nil {
		return nil, fmt.Errorf("utls spec: %w", err)
	}
	for i, ext := range spec.Extensions {
		switch e := ext.(type) {
		case *utls.RenegotiationInfoExtension:
			spec.Extensions[i] = &utls.RenegotiationInfoExtension{
				Renegotiation: utls.RenegotiateNever,
			}
		case *utls.ALPNExtension:
			if len(nextProtos) > 0 {
				e.AlpnProtocols = nextProtos
			}
		}
	}

	uConn := utls.UClient(rawConn, &utls.Config{
		ServerName:         sni,
		InsecureSkipVerify: true,
		MinVersion:         utls.VersionTLS13,
		NextProtos:         nextProtos,
		Renegotiation:      utls.RenegotiateNever,
	}, utls.HelloCustom)

	if err := uConn.ApplyPreset(&spec); err != nil {
		return nil, fmt.Errorf("utls apply preset: %w", err)
	}
	if uConn.HandshakeState.Hello == nil {
		if err := uConn.BuildHandshakeState(); err != nil {
			return nil, fmt.Errorf("utls build state: %w", err)
		}
	}
	uConn.HandshakeState.Hello.SessionId = token
	if err := uConn.MarshalClientHello(); err != nil {
		return nil, fmt.Errorf("utls marshal hello: %w", err)
	}
	if err := uConn.HandshakeContext(ctx); err != nil {
		return nil, fmt.Errorf("utls handshake: %w", err)
	}
	return uConn, nil
}

func dialAuthenticatedTLS(
	ctx context.Context,
	addr string,
	sni string,
	nextProtos []string,
	fp utls.ClientHelloID,
	role byte,
	sessionID [8]byte,
	lowat int,
	fragHello bool,
	auth *stealth.Authenticator,
) (net.Conn, error) {
	nd := &net.Dialer{
		Timeout:   8 * time.Second,
		KeepAlive: 15 * time.Second,
		Control:   core.SocketControl(false, 0, lowat),
	}
	rawConn, err := nd.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	var wireConn net.Conn = rawConn
	if fragHello {
		wireConn = NewHelloFragConn(rawConn)
	}

	token, err := auth.GenerateSessionID()
	if err != nil {
		_ = rawConn.Close()
		return nil, err
	}
	uConn, err := dialUTLSWithBinding(ctx, wireConn, sni, nextProtos, fp, token[:])
	if err != nil {
		_ = rawConn.Close()
		return nil, err
	}

	st := uConn.ConnectionState()
	ekm, err := stealth.ExportBinding(&st)
	if err != nil {
		_ = uConn.Close()
		return nil, fmt.Errorf("client export binding: %w", err)
	}

	padLen := randRange(24, 160)
	hdr := make([]byte, clientHdrFixed+padLen)
	hdr[0] = role
	copy(hdr[1:9], sessionID[:])
	copy(hdr[9:9+stealth.ProofSize], auth.ClientProof(ekm, role, sessionID))
	hdr[9+stealth.ProofSize] = byte(padLen)
	_, _ = rand.Read(hdr[clientHdrFixed:])
	if _, err := uConn.Write(hdr); err != nil {
		_ = uConn.Close()
		return nil, err
	}

	_ = uConn.SetReadDeadline(time.Now().Add(8 * time.Second))
	srvHdr := make([]byte, stealth.ProofSize+1)
	if _, err := io.ReadFull(uConn, srvHdr); err != nil {
		_ = uConn.Close()
		return nil, fmt.Errorf("read server proof: %w", err)
	}
	srvPad := int(srvHdr[stealth.ProofSize])
	if srvPad > 0 {
		discard := make([]byte, srvPad)
		if _, err := io.ReadFull(uConn, discard); err != nil {
			_ = uConn.Close()
			return nil, fmt.Errorf("read server pad: %w", err)
		}
	}
	_ = uConn.SetReadDeadline(time.Time{})

	if !auth.VerifyServerProof(ekm, role, sessionID, srvHdr[:stealth.ProofSize]) {
		_ = uConn.Close()
		return nil, errors.New("server EKM proof mismatch (possible MITM or wrong PSK)")
	}
	return uConn, nil
}

// ============================================================================
// stealthStreamConn — AnyTLS-Style First-6-Packet Dynamic Padding + True
// Bidirectional Half-Close (CloseWrite sends streamOpFIN -> instant peer EOF!)
// ============================================================================

type stealthStreamConn struct {
	raw        net.Conn
	br         *bufio.Reader
	rmu        sync.Mutex
	wmu        sync.Mutex
	remaining  int
	padSkip    int
	eof        bool
	writeCount int
	wrClosed   atomic.Bool
	closed     atomic.Bool
	onClose    func()
	closeOnce  sync.Once
}

func newStealthStreamConn(raw net.Conn, onClose func()) *stealthStreamConn {
	return &stealthStreamConn{
		raw:     raw,
		br:      bufio.NewReaderSize(raw, 32*1024),
		onClose: onClose,
	}
}

func (c *stealthStreamConn) Read(p []byte) (int, error) {
	c.rmu.Lock()
	defer c.rmu.Unlock()

	if c.eof {
		return 0, io.EOF
	}
	for c.remaining == 0 {
		if c.padSkip > 0 {
			if _, err := io.CopyN(io.Discard, c.br, int64(c.padSkip)); err != nil {
				return 0, err
			}
			c.padSkip = 0
		}
		op, err := c.br.ReadByte()
		if err != nil {
			return 0, err
		}
		switch op {
		case streamOpFIN:
			c.eof = true
			return 0, io.EOF
		case streamOpData:
			var lb [2]byte
			if _, err := io.ReadFull(c.br, lb[:]); err != nil {
				return 0, err
			}
			c.remaining = int(binary.BigEndian.Uint16(lb[:]))
		case streamOpPadded:
			var hdr [3]byte
			if _, err := io.ReadFull(c.br, hdr[:]); err != nil {
				return 0, err
			}
			c.remaining = int(binary.BigEndian.Uint16(hdr[0:2]))
			c.padSkip = int(hdr[2])
		default:
			return 0, fmt.Errorf("invalid stealth stream op 0x%x", op)
		}
	}

	toRead := len(p)
	if toRead > c.remaining {
		toRead = c.remaining
	}
	n, err := c.br.Read(p[:toRead])
	c.remaining -= n
	if c.remaining == 0 && c.padSkip > 0 && err == nil {
		if _, derr := io.CopyN(io.Discard, c.br, int64(c.padSkip)); derr != nil {
			return n, derr
		}
		c.padSkip = 0
	}
	return n, err
}

func (c *stealthStreamConn) Write(p []byte) (int, error) {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	if c.closed.Load() || c.wrClosed.Load() {
		return 0, net.ErrClosed
	}
	written := 0
	for written < len(p) {
		chunk := p[written:]
		if len(chunk) > maxStreamChunk {
			chunk = chunk[:maxStreamChunk]
		}
		bp := frameWritePool.Get().(*[]byte)
		buf := *bp
		var nFrame int
		if c.writeCount < anyTLSPaddedWrites {
			c.writeCount++
			padLen := randRange(32, 200)
			nFrame = 4 + len(chunk) + padLen
			buf[0] = streamOpPadded
			binary.BigEndian.PutUint16(buf[1:3], uint16(len(chunk)))
			buf[3] = byte(padLen)
			copy(buf[4:], chunk)
			_, _ = rand.Read(buf[4+len(chunk) : nFrame])
		} else {
			nFrame = 3 + len(chunk)
			buf[0] = streamOpData
			binary.BigEndian.PutUint16(buf[1:3], uint16(len(chunk)))
			copy(buf[3:], chunk)
		}
		_, err := c.raw.Write(buf[:nFrame])
		frameWritePool.Put(bp)
		if err != nil {
			return written, err
		}
		written += len(chunk)
	}
	return written, nil
}

// CloseWrite sends a deterministic streamOpFIN frame so the peer sees io.EOF
// immediately while the reverse direction remains fully open (true half-close!).
func (c *stealthStreamConn) CloseWrite() error {
	if c.wrClosed.Swap(true) {
		return nil
	}
	c.wmu.Lock()
	defer c.wmu.Unlock()
	if c.closed.Load() {
		return nil
	}
	_, err := c.raw.Write([]byte{streamOpFIN})
	if cw, ok := c.raw.(core.CloseWriter); ok {
		_ = cw.CloseWrite()
	}
	return err
}

func (c *stealthStreamConn) Close() error {
	var err error
	c.closeOnce.Do(func() {
		c.closed.Store(true)
		c.wrClosed.Store(true)
		err = c.raw.Close()
		if c.onClose != nil {
			c.onClose()
		}
	})
	return err
}

func (c *stealthStreamConn) Abort() {
	c.closeOnce.Do(func() {
		c.closed.Store(true)
		c.wrClosed.Store(true)
		core.Abort(c.raw)
		if c.onClose != nil {
			c.onClose()
		}
	})
}
func (c *stealthStreamConn) LocalAddr() net.Addr             { return c.raw.LocalAddr() }
func (c *stealthStreamConn) RemoteAddr() net.Addr            { return c.raw.RemoteAddr() }
func (c *stealthStreamConn) SetDeadline(t time.Time) error   { return c.raw.SetDeadline(t) }
func (c *stealthStreamConn) SetReadDeadline(t time.Time) error  { return c.raw.SetReadDeadline(t) }
func (c *stealthStreamConn) SetWriteDeadline(t time.Time) error { return c.raw.SetWriteDeadline(t) }

// ============================================================================
// Simplified TLS 1.3 Certificate-Chain Length Mimicry (Matches real destination
// encrypted Certificate flight byte size cleanly without unnecessary complexity)
// ============================================================================

func MimicDestinationCert(ctx context.Context, fallbackAddr string, backup tls.Certificate) tls.Certificate {
	host, port, err := net.SplitHostPort(fallbackAddr)
	if err != nil || host == "" || host == "127.0.0.1" || host == "localhost" {
		return backup
	}
	if port == "" {
		port = "443"
	}

	targetBytes := 3200
	pCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	d := &net.Dialer{Timeout: 4 * time.Second}
	if raw, err := d.DialContext(pCtx, "tcp", net.JoinHostPort(host, port)); err == nil {
		_ = raw.SetDeadline(time.Now().Add(4 * time.Second))
		tc := tls.Client(raw, &tls.Config{
			ServerName:         host,
			InsecureSkipVerify: true,
			MinVersion:         tls.VersionTLS13,
			NextProtos:         []string{"h2", "http/1.1"},
		})
		if err := tc.HandshakeContext(pCtx); err == nil {
			st := tc.ConnectionState()
			total := 0
			for _, cert := range st.PeerCertificates {
				total += len(cert.Raw)
			}
			if total >= 1200 && total <= 8192 {
				targetBytes = total
			}
		}
		_ = tc.Close()
	}

	mimic, err := buildLengthMatchedChain(host, targetBytes)
	if err != nil {
		return backup
	}
	actual := len(mimic.Certificate[0]) + len(mimic.Certificate[1])
	log.Printf("[cert-mimic] 2-cert TLS 1.3 length-matched chain for %s (target=%dB, actual=%dB)", host, targetBytes, actual)
	return mimic
}

func buildLengthMatchedChain(cn string, targetBytes int) (tls.Certificate, error) {
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}

	now := time.Now().UTC()
	caSerial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	leafSerial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))

	caTpl := &x509.Certificate{
		SerialNumber:          caSerial,
		Subject:               pkix.Name{CommonName: "TLS ECDSA CA"},
		NotBefore:             now.Add(-30 * 24 * time.Hour),
		NotAfter:              now.Add(1095 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTpl, caTpl, &caKey.PublicKey, caKey)
	if err != nil {
		return tls.Certificate{}, err
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		return tls.Certificate{}, err
	}

	makeLeaf := func(padLen int) ([]byte, error) {
		tpl := &x509.Certificate{
			SerialNumber: leafSerial,
			Subject:      pkix.Name{CommonName: cn},
			DNSNames:     []string{cn},
			NotBefore:    now.Add(-7 * 24 * time.Hour),
			NotAfter:     now.Add(90 * 24 * time.Hour),
			KeyUsage:     x509.KeyUsageDigitalSignature,
			ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		}
		if padLen > 16 {
			pad := make([]byte, padLen)
			_, _ = rand.Read(pad)
			tpl.ExtraExtensions = []pkix.Extension{{
				Id:    asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 11129, 2, 4, 2},
				Value: pad,
			}}
		}
		return x509.CreateCertificate(rand.Reader, tpl, caCert, &leafKey.PublicKey, caKey)
	}

	leafDER, err := makeLeaf(0)
	if err != nil {
		return tls.Certificate{}, err
	}
	if diff := targetBytes - (len(leafDER) + len(caDER)); diff > 32 && diff < 5000 {
		if padded, perr := makeLeaf(diff - 18); perr == nil {
			leafDER = padded
		}
	}
	return tls.Certificate{Certificate: [][]byte{leafDER, caDER}, PrivateKey: leafKey}, nil
}

// ============================================================================
// Independent Read/Write Deadlines (Fixes shared expired-flag bug from v4!)
// ============================================================================

type rwDeadlines struct {
	mu      sync.Mutex
	timers  [2]*time.Timer
	expired [2]atomic.Bool
	abort   [2]func()
}

func (d *rwDeadlines) set(idx int, t time.Time) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.timers[idx] != nil {
		d.timers[idx].Stop()
		d.timers[idx] = nil
	}
	if t.IsZero() {
		d.expired[idx].Store(false)
		return nil
	}
	dur := time.Until(t)
	fire := func() {
		d.expired[idx].Store(true)
		if fn := d.abort[idx]; fn != nil {
			fn()
		}
	}
	if dur <= 0 {
		fire()
		return nil
	}
	d.timers[idx] = time.AfterFunc(dur, fire)
	return nil
}

func (d *rwDeadlines) stop() {
	d.mu.Lock()
	for i, t := range d.timers {
		if t != nil {
			t.Stop()
			d.timers[i] = nil
		}
	}
	d.mu.Unlock()
}

func (d *rwDeadlines) fix(idx int, err error) error {
	if err != nil && d.expired[idx].Load() {
		return os.ErrDeadlineExceeded
	}
	return err
}
