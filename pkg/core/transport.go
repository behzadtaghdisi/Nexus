package core

import (
	"context"
	"net"
	"sync"
	"time"
)

type ProtocolType string

const (
	ProtoReality ProtocolType = "reality-direct"
	ProtoXHTTP   ProtocolType = "xhttp-h2"
	ProtoQUIC    ProtocolType = "quic-v2"
	ProtoAsymL3  ProtocolType = "asym-l3"
)

// NormalizeProtocol maps v5, v4, v3, and legacy v1/v2 names to canonical v5 ProtocolTypes.
func NormalizeProtocol(s string) (ProtocolType, bool) {
	switch s {
	case "reality-direct", "reality-tls", "tls-mux", "utls-tcp":
		return ProtoReality, true
	case "xhttp-h2", "xhttp-mux", "xhttp", "ws-mux", "ws-tls", "grpc-mux", "grpc-tls":
		return ProtoXHTTP, true
	case "quic-v2", "quic-mux", "quic-h3":
		return ProtoQUIC, true
	case "asym-l3", "l3-stealth", "spoof-l3":
		return ProtoAsymL3, true
	default:
		return "", false
	}
}

// AllProtocols defines the default anti-DPI priority stack (+ optional wartime asym-l3):
//   1. reality-direct: Pre-warmed 1-to-1 uTLS 1.3 + AnyTLS padding (zero mux, zero HoL)
//   2. xhttp-h2:       Native multi-connection HTTP/2 multiplexer (zero smux)
//   3. quic-v2:        AES-128-GCM obfuscated QUIC + native RFC 9221 datagrams (optional)
//   4. asym-l3:        Wartime asymmetric L3/L4 Split-Carrier + Foreign Spoof-TX (optional)
var AllProtocols = []ProtocolType{ProtoReality, ProtoXHTTP, ProtoQUIC, ProtoAsymL3}

// Session represents one authenticated bidirectional reverse-tunnel transport session.
type Session interface {
	ID() [8]byte
	Protocol() ProtocolType

	OpenStream(ctx context.Context) (net.Conn, error)
	OpenControlStream(ctx context.Context) (net.Conn, error)
	AcceptStream(ctx context.Context) (net.Conn, error)

	LiveLanes() int
	Drain(timeout time.Duration) error
	Close() error
	Done() <-chan struct{}
}

// LaneProbeFunc tests a single stream/connection opened on a specific lane.
type LaneProbeFunc func(ctx context.Context, st net.Conn) (time.Duration, error)

// LaneProber is optionally implemented by multi-lane sessions (xhttp-h2, quic-v2,
// reality-direct) to inspect and evict individual dead lanes without killing the
// entire session or letting dead lanes become blackhole attractors.
type LaneProber interface {
	ProbeLanes(ctx context.Context, probe LaneProbeFunc) (alive, total int, avgRTT time.Duration, err error)
}

type Transport interface {
	Name() ProtocolType
	Dial(ctx context.Context, addr string) (Session, error)
}

type Listener interface {
	Accept(ctx context.Context) (Session, error)
	Close() error
}

// Aborter is implemented by stream connections supporting immediate hard reset.
type Aborter interface {
	Abort()
}

// CloseWriter is implemented by streams supporting true bidirectional half-close.
type CloseWriter interface {
	CloseWrite() error
}

func Abort(c net.Conn) {
	if c == nil {
		return
	}
	if a, ok := c.(Aborter); ok {
		a.Abort()
		return
	}
	_ = c.Close()
}

var copyBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, 32*1024)
		return &b
	},
}

var udpPktPool = sync.Pool{
	New: func() any {
		b := make([]byte, 2048)
		return &b
	},
}

func GetCopyBuffer() *[]byte  { return copyBufPool.Get().(*[]byte) }
func PutCopyBuffer(b *[]byte) { copyBufPool.Put(b) }

func GetUDPBuffer() *[]byte { return udpPktPool.Get().(*[]byte) }
func PutUDPBuffer(b *[]byte) {
	if b != nil && cap(*b) >= 2048 && cap(*b) <= 8192 {
		*b = (*b)[:cap(*b)]
		udpPktPool.Put(b)
	}
}
