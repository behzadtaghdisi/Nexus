package forwarder

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"nexus-tunnel/pkg/config"
	"nexus-tunnel/pkg/core"
	"nexus-tunnel/pkg/failover"
)

type duplex struct {
	r *io.PipeReader
	w *io.PipeWriter
}

func newDuplexPair() (*duplex, *duplex) {
	ar, bw := io.Pipe()
	br, aw := io.Pipe()
	return &duplex{r: ar, w: aw}, &duplex{r: br, w: bw}
}
func (d *duplex) Read(p []byte) (int, error)       { return d.r.Read(p) }
func (d *duplex) Write(p []byte) (int, error)      { return d.w.Write(p) }
func (d *duplex) CloseWrite() error                { return d.w.Close() }
func (d *duplex) Close() error                     { _ = d.w.Close(); return d.r.Close() }
func (d *duplex) LocalAddr() net.Addr              { return &net.TCPAddr{} }
func (d *duplex) RemoteAddr() net.Addr             { return &net.TCPAddr{} }
func (d *duplex) SetDeadline(time.Time) error      { return nil }
func (d *duplex) SetReadDeadline(time.Time) error  { return nil }
func (d *duplex) SetWriteDeadline(time.Time) error { return nil }

type memSess struct {
	id        [8]byte
	proto     core.ProtocolType
	peer      *memSess
	acceptCh  chan net.Conn
	closed    chan struct{}
	once      sync.Once
	blackhole atomic.Bool
}

func newMemPair(p core.ProtocolType) (*memSess, *memSess) {
	var id [8]byte
	_, _ = rand.Read(id[:])
	e := &memSess{id: id, proto: p, acceptCh: make(chan net.Conn, 64), closed: make(chan struct{})}
	c := &memSess{id: id, proto: p, acceptCh: make(chan net.Conn, 64), closed: make(chan struct{})}
	e.peer, c.peer = c, e
	return e, c
}
func (m *memSess) ID() [8]byte                 { return m.id }
func (m *memSess) Protocol() core.ProtocolType { return m.proto }
func (m *memSess) LiveLanes() int              { return 4 }
func (m *memSess) Done() <-chan struct{}       { return m.closed }
func (m *memSess) Drain(time.Duration) error   { return m.Close() }
func (m *memSess) Close() error {
	m.once.Do(func() { close(m.closed) })
	return nil
}
func (m *memSess) OpenControlStream(ctx context.Context) (net.Conn, error) { return m.OpenStream(ctx) }
func (m *memSess) OpenStream(ctx context.Context) (net.Conn, error) {
	select {
	case <-m.closed:
		return nil, errors.New("closed")
	default:
	}
	a, b := newDuplexPair()
	if m.blackhole.Load() {
		go func() { _, _ = io.Copy(io.Discard, b); _ = b.Close() }()
		return a, nil
	}
	select {
	case m.peer.acceptCh <- b:
		return a, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}
func (m *memSess) AcceptStream(ctx context.Context) (net.Conn, error) {
	select {
	case c := <-m.acceptCh:
		return c, nil
	case <-m.closed:
		return nil, io.EOF
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func TestHeadDropQueueDropsOldestNotNewest(t *testing.T) {
	q := newUDPHeadDropQueue(16)
	for i := 0; i < 20; i++ {
		q.push(queuedUDP{data: []byte{byte(i)}, enqueued: time.Now()})
	}
	first, ok := q.popFresh(time.Second)
	if !ok || first.data[0] != 4 {
		t.Fatalf("expected oldest 0..3 dropped and 4 first, got ok=%v val=%v", ok, first.data)
	}
}

func TestV5NegativeAckAndPersistentCoreUDPSocketAndFailover(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Target UDP echo that reports the Core source port back inside the reply!
	udpEcho, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer udpEcho.Close()
	go func() {
		buf := make([]byte, 65535)
		for {
			n, from, err := udpEcho.ReadFromUDP(buf)
			if err != nil {
				return
			}
			reply := append([]byte(from.String()+"|"), buf[:n]...)
			_, _ = udpEcho.WriteToUDP(reply, from)
		}
	}()

	order := []core.ProtocolType{core.ProtoReality, core.ProtoXHTTP}
	fCfg := failover.Config{
		ProbeInterval: 40 * time.Millisecond,
		ProbeTimeout:  200 * time.Millisecond,
		FailThreshold: 2,
		RecoverChecks: 2,
		BaseHold:      200 * time.Millisecond,
	}

	edgeEng := failover.NewEngine(order, fCfg, nil)
	edgeFwd := NewEdgeForwarder(edgeEng, nil, Options{})
	coreEng := failover.NewEngine(order, fCfg, nil)
	coreFwd := NewCoreForwarder(coreEng, Options{})

	rE, rC := newMemPair(core.ProtoReality)
	xE, xC := newMemPair(core.ProtoXHTTP)
	edgeEng.AttachSession(ctx, rE)
	edgeEng.AttachSession(ctx, xE)
	edgeFwd.ServeSessionInbound(ctx, rE)
	edgeFwd.ServeSessionInbound(ctx, xE)
	coreEng.AttachSession(ctx, rC)
	coreEng.AttachSession(ctx, xC)
	coreFwd.ServeSession(ctx, rC)
	coreFwd.ServeSession(ctx, xC)
	edgeEng.StartEdge(ctx)
	coreEng.StartEdge(ctx)

	tmpU, _ := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	udpListen := tmpU.LocalAddr().String()
	_ = tmpU.Close()

	// Also test negative ACK against a closed port (must NOT demote healthy primary!)
	closedTmp, _ := net.Listen("tcp", "127.0.0.1:0")
	closedTarget := closedTmp.Addr().String()
	_ = closedTmp.Close()

	if err := edgeFwd.StartRules(ctx, []config.ForwardRule{
		{Name: "udp-persist", Protocol: "udp", Listen: udpListen, Target: udpEcho.LocalAddr().String()},
	}); err != nil {
		t.Fatal(err)
	}
	defer edgeFwd.Close()

	// 1. Negative ACK check: dialing closed target returns ErrTargetRefused, primary stays Healthy!
	if _, _, err := edgeFwd.openTunnelStream(ctx, failover.StreamTCP, closedTarget); !errors.Is(err, failover.ErrTargetRefused) {
		t.Fatalf("expected ErrTargetRefused for closed target, got %v", err)
	}
	if edgeEng.ActiveProtocol() != core.ProtoReality {
		t.Fatalf("closed target falsely switched active protocol to %s", edgeEng.ActiveProtocol())
	}

	// 2. UDP client sends packet -> observe Core source port -> force failover -> Core MUST reuse same source port!
	uc, err := net.Dial("udp", udpListen)
	if err != nil {
		t.Fatal(err)
	}
	defer uc.Close()

	readPeer := func(msg string) string {
		_ = uc.SetDeadline(time.Now().Add(3 * time.Second))
		if _, err := uc.Write([]byte(msg)); err != nil {
			t.Fatal(err)
		}
		rx := make([]byte, 2048)
		n, err := uc.Read(rx)
		if err != nil {
			t.Fatalf("read %s failed: %v", msg, err)
		}
		parts := bytes.SplitN(rx[:n], []byte("|"), 2)
		if len(parts) != 2 || string(parts[1]) != msg {
			t.Fatalf("bad echo: %q", string(rx[:n]))
		}
		return string(parts[0])
	}

	port1 := readPeer("before-failover")

	// Blackhole primary reality-direct -> failover to xhttp-h2 -> persistent UDP socket kept!
	rE.blackhole.Store(true)
	edgeFwd.AbortUDPFlowsForProtocol(core.ProtoReality)
	dl := time.Now().Add(3 * time.Second)
	for time.Now().Before(dl) && edgeEng.ActiveProtocol() != core.ProtoXHTTP {
		time.Sleep(25 * time.Millisecond)
	}
	if edgeEng.ActiveProtocol() != core.ProtoXHTTP {
		t.Fatalf("expected failover to xhttp-h2, got %s", edgeEng.ActiveProtocol())
	}
	time.Sleep(100 * time.Millisecond)
	port2 := readPeer("after-failover")
	if port1 != port2 {
		t.Fatalf("Core UDP source port changed across failover: %s -> %s", port1, port2)
	}
}
