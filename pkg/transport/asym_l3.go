package transport

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/quic-go/quic-go"

	"nexus-tunnel/pkg/config"
	"nexus-tunnel/pkg/core"
)

const asymALPN = "nx-l3"

// AsymL3Transport implements core.Transport (used on Foreign Core to dial Iran Edge).
type AsymL3Transport struct {
	psk string
	cfg config.AsymL3Config
}

func NewAsymL3Transport(psk string, cfg config.AsymL3Config) *AsymL3Transport {
	return &AsymL3Transport{psk: psk, cfg: cfg}
}

func (t *AsymL3Transport) Name() core.ProtocolType {
	return core.ProtoAsymL3
}

func (t *AsymL3Transport) Dial(ctx context.Context, addr string) (core.Session, error) {
	cfg := t.cfg
	if cfg.PeerIP == "" && addr != "" {
		if h, _, err := net.SplitHostPort(addr); err == nil {
			cfg.PeerIP = h
		} else {
			cfg.PeerIP = addr
		}
	}
	pc, err := NewAsymPacketConn(t.psk, cfg, true)
	if err != nil {
		return nil, err
	}
	tr := &quic.Transport{Conn: pc}
	tlsConf := &tls.Config{
		InsecureSkipVerify: true, // Outer AsymPacketConn enforces PSK AES-256-GCM auth
		NextProtos:         []string{asymALPN},
		MinVersion:         tls.VersionTLS13,
	}
	qConn, err := tr.Dial(ctx, pc.logicalPeer, tlsConf, asymQUICConfig())
	if err != nil {
		_ = pc.Close()
		_ = tr.Close()
		return nil, err
	}
	return newAsymL3Session(qConn, tr, pc), nil
}

// AsymL3Listener implements core.Listener (used on Iran Edge to accept Foreign Core).
type AsymL3Listener struct {
	pc *AsymPacketConn
	tr *quic.Transport
	ln *quic.Listener
}

func ListenAsymL3(psk string, cfg config.AsymL3Config) (*AsymL3Listener, error) {
	pc, err := NewAsymPacketConn(psk, cfg, false)
	if err != nil {
		return nil, err
	}
	cert, err := generateAsymEphemeralCert()
	if err != nil {
		_ = pc.Close()
		return nil, err
	}
	tr := &quic.Transport{Conn: pc}
	tlsConf := &tls.Config{
		Certificates: []tls.Certificate{cert},
		NextProtos:   []string{asymALPN},
		MinVersion:   tls.VersionTLS13,
	}
	ln, err := tr.Listen(tlsConf, asymQUICConfig())
	if err != nil {
		_ = pc.Close()
		_ = tr.Close()
		return nil, err
	}
	return &AsymL3Listener{pc: pc, tr: tr, ln: ln}, nil
}

func (l *AsymL3Listener) PacketConn() *AsymPacketConn { return l.pc }

func (l *AsymL3Listener) Accept(ctx context.Context) (core.Session, error) {
	qConn, err := l.ln.Accept(ctx)
	if err != nil {
		return nil, err
	}
	return newAsymL3Session(qConn, nil, nil), nil
}

func (l *AsymL3Listener) Close() error {
	_ = l.ln.Close()
	err := l.pc.Close()
	_ = l.tr.Close()
	return err
}

type asymL3Session struct {
	id       [8]byte
	qConn    *quic.Conn
	tr       *quic.Transport
	pc       *AsymPacketConn
	done     chan struct{}
	closeOne sync.Once
}

func newAsymL3Session(qConn *quic.Conn, tr *quic.Transport, pc *AsymPacketConn) *asymL3Session {
	s := &asymL3Session{
		id:    randomSessionID(),
		qConn: qConn,
		tr:    tr,
		pc:    pc,
		done:  make(chan struct{}),
	}
	go func() {
		<-qConn.Context().Done()
		_ = s.Close()
	}()
	return s
}

func (s *asymL3Session) ID() [8]byte                 { return s.id }
func (s *asymL3Session) Protocol() core.ProtocolType { return core.ProtoAsymL3 }
func (s *asymL3Session) Done() <-chan struct{}       { return s.done }
func (s *asymL3Session) LiveLanes() int {
	select {
	case <-s.done:
		return 0
	default:
		return 1
	}
}

func (s *asymL3Session) OpenStream(ctx context.Context) (net.Conn, error) {
	st, err := s.qConn.OpenStreamSync(ctx)
	if err != nil {
		return nil, err
	}
	return &asymStreamConn{st: st, local: s.qConn.LocalAddr(), remote: s.qConn.RemoteAddr()}, nil
}

func (s *asymL3Session) OpenControlStream(ctx context.Context) (net.Conn, error) {
	return s.OpenStream(ctx)
}

func (s *asymL3Session) AcceptStream(ctx context.Context) (net.Conn, error) {
	st, err := s.qConn.AcceptStream(ctx)
	if err != nil {
		return nil, err
	}
	return &asymStreamConn{st: st, local: s.qConn.LocalAddr(), remote: s.qConn.RemoteAddr()}, nil
}

func (s *asymL3Session) Drain(timeout time.Duration) error {
	if timeout > 0 {
		select {
		case <-s.done:
			return nil
		case <-time.After(timeout):
		}
	}
	return s.Close()
}

func (s *asymL3Session) Close() error {
	s.closeOne.Do(func() {
		_ = s.qConn.CloseWithError(0, "closed")
		if s.pc != nil {
			_ = s.pc.Close()
		}
		if s.tr != nil {
			_ = s.tr.Close()
		}
		close(s.done)
	})
	return nil
}

type asymStreamConn struct {
	st       *quic.Stream
	local    net.Addr
	remote   net.Addr
	closed   atomic.Bool
	wrClosed atomic.Bool
}

func (c *asymStreamConn) Read(p []byte) (int, error)  { return c.st.Read(p) }
func (c *asymStreamConn) Write(p []byte) (int, error) { return c.st.Write(p) }
func (c *asymStreamConn) CloseWrite() error {
	if c.wrClosed.Swap(true) {
		return nil
	}
	return c.st.Close()
}
func (c *asymStreamConn) Close() error {
	if c.closed.Swap(true) {
		return nil
	}
	c.st.CancelRead(0)
	if !c.wrClosed.Swap(true) {
		return c.st.Close()
	}
	return nil
}
func (c *asymStreamConn) LocalAddr() net.Addr                { return c.local }
func (c *asymStreamConn) RemoteAddr() net.Addr               { return c.remote }
func (c *asymStreamConn) SetDeadline(t time.Time) error      { return c.st.SetDeadline(t) }
func (c *asymStreamConn) SetReadDeadline(t time.Time) error  { return c.st.SetReadDeadline(t) }
func (c *asymStreamConn) SetWriteDeadline(t time.Time) error { return c.st.SetWriteDeadline(t) }
func (c *asymStreamConn) Abort() {
	c.closed.Store(true)
	c.wrClosed.Store(true)
	c.st.CancelRead(quicStreamAbort)
	c.st.CancelWrite(quicStreamAbort)
}

func asymQUICConfig() *quic.Config {
	return &quic.Config{
		MaxIdleTimeout:                 60 * time.Second,
		KeepAlivePeriod:                15 * time.Second,
		MaxIncomingStreams:             1024,
		InitialStreamReceiveWindow:     2 << 20,
		MaxStreamReceiveWindow:         16 << 20,
		InitialConnectionReceiveWindow: 8 << 20,
		MaxConnectionReceiveWindow:     64 << 20,
		InitialPacketSize:              1200, // Safely under 1360B wire MTU after crypto+carrier+pad
		DisablePathMTUDiscovery:        true, // Prevents oversized probes from failing on udp53
	}
}

func generateAsymEphemeralCert() (tls.Certificate, error) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "localhost"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(365 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, priv.Public(), priv)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  priv,
	}, nil
}
