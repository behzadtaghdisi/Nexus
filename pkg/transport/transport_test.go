package transport

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"io"
	"math/big"
	"net"
	"strings"
	"testing"
	"time"

	"nexus-tunnel/pkg/core"
	"nexus-tunnel/pkg/stealth"
)

func testCert(t *testing.T) tls.Certificate {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "test.local"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: k}
}

func TestAllThreeV5TransportsAndTrueHalfClose(t *testing.T) {
	psk := []byte("0123456789abcdef0123456789abcdef")
	auth := stealth.NewAuthenticator(psk)
	defer auth.Close()
	cert := testCert(t)

	edgeSessCh := make(chan core.Session, 6)
	directReg := NewDirectEdgeRegistry(20*time.Minute, func(s core.Session) { edgeSessCh <- s })
	defer directReg.CloseAll()
	xhttpReg := NewXHTTP2EdgeRegistry(func(s core.Session) { edgeSessCh <- s })
	defer xhttpReg.CloseAll()

	gate := stealth.NewGate(auth, "127.0.0.1:1", nil, func(conn net.Conn) {
		tlsConn, role, sid, err := WrapServerTLS(conn, cert, auth)
		if err != nil {
			t.Errorf("WrapServerTLS failed: %v", err)
			_ = conn.Close()
			return
		}
		switch role {
		case LaneRoleDirect:
			directReg.AttachIdleConn(sid, tlsConn)
		case LaneRoleDirectCtrl:
			directReg.AttachControlConn(sid, tlsConn)
		case LaneRoleXHTTP2:
			go xhttpReg.ServeConn(sid, tlsConn)
		default:
			_ = tlsConn.Close()
		}
	})

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go gate.HandleConn(c)
		}
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	// Verify BOTH full echo AND true CloseWrite() half-close (Edge -> Core)!
	verifyHalfClose := func(name string, coreSess, edgeSess core.Session) {
		t.Helper()
		defer coreSess.Close()
		defer edgeSess.Close()

		go func() {
			st, err := coreSess.AcceptStream(ctx)
			if err != nil {
				return
			}
			defer st.Close()
			// Read until EOF (proves Edge's CloseWrite() delivered EOF immediately!)
			data, err := io.ReadAll(st)
			if err != nil {
				return
			}
			_, _ = st.Write(append([]byte("FIN-OK:"), data...))
			if cw, ok := st.(core.CloseWriter); ok {
				_ = cw.CloseWrite()
			}
		}()

		st, err := edgeSess.OpenStream(ctx)
		if err != nil {
			t.Fatalf("%s Edge OpenStream: %v", name, err)
		}
		defer st.Close()

		payload := bytes.Repeat([]byte(name+"-"), 200)
		if _, err := st.Write(payload); err != nil {
			t.Fatalf("%s Write: %v", name, err)
		}
		cw, ok := st.(core.CloseWriter)
		if !ok {
			t.Fatalf("%s stream does not implement core.CloseWriter", name)
		}
		if err := cw.CloseWrite(); err != nil {
			t.Fatalf("%s CloseWrite: %v", name, err)
		}

		// Must receive response + EOF rapidly (NOT hang 30s!)
		_ = st.SetReadDeadline(time.Now().Add(4 * time.Second))
		got, err := io.ReadAll(st)
		want := append([]byte("FIN-OK:"), payload...)
		if err != nil || !bytes.Equal(got, want) {
			t.Fatalf("%s half-close echo failed: err=%v gotLen=%d wantLen=%d", name, err, len(got), len(want))
		}
	}

	// 1. reality-direct (Pre-Warmed 1-to-1 Pool + AnyTLS Padding + ClientHello Frag + Mutual EKM)
	dTr := NewDirectTransport(DirectConfig{
		SNIPool:     []string{"mirror.init7.net"},
		PoolSize:    4,
		TLSFragment: true,
		Auth:        auth,
	})
	dCore, err := dTr.Dial(ctx, ln.Addr().String())
	if err != nil {
		t.Fatalf("reality-direct dial: %v", err)
	}
	dEdge := <-edgeSessCh
	time.Sleep(100 * time.Millisecond) // allow idle pool to populate
	verifyHalfClose("reality-direct", dCore, dEdge)

	// 2. xhttp-h2 (Native Multi-Connection HTTP/2 + Zero smux + ClientHello Frag + Mutual EKM)
	xTr := NewXHTTP2Transport(XHTTP2Config{
		SNIPool:     []string{"mirror.init7.net"},
		H2Conns:     2,
		IdleStreams: 4,
		TLSFragment: true,
		Auth:        auth,
	})
	xCore, err := xTr.Dial(ctx, ln.Addr().String())
	if err != nil {
		t.Fatalf("xhttp-h2 dial: %v", err)
	}
	xEdge := <-edgeSessCh
	if xEdge.Protocol() != core.ProtoXHTTP {
		t.Fatalf("expected xhttp-h2 session, got %s (stale session resurrected!)", xEdge.Protocol())
	}
	time.Sleep(100 * time.Millisecond)
	verifyHalfClose("xhttp-h2", xCore, xEdge)

	// 3. quic-v2 (AES-128-GCM Obfuscation + Self-Healing Pool)
	c2sKey, s2cKey := auth.QUICAEADKeys()
	qSrv := NewQUICTransport(c2sKey, s2cKey, "localhost", 1200, nil, nil, &cert)
	qLn, err := qSrv.Listen(ctx, "127.0.0.1:0")
	if err != nil {
		t.Fatalf("quic-v2 listen: %v", err)
	}
	defer qLn.Close()
	qAddr := qLn.(*quicListener).pc.LocalAddr().String()
	qEdgeCh := make(chan core.Session, 1)
	go func() {
		if s, err := qLn.Accept(ctx); err == nil {
			qEdgeCh <- s
		}
	}()
	qCli := NewQUICTransport(c2sKey, s2cKey, "localhost", 1200, nil, nil, nil)
	qCore, err := qCli.Dial(ctx, qAddr)
	if err != nil {
		t.Fatalf("quic-v2 dial: %v", err)
	}
	verifyHalfClose("quic-v2", qCore, <-qEdgeCh)
}

func TestLengthMatchedCertChainAndNFTScript(t *testing.T) {
	c, err := buildLengthMatchedChain("mirror.init7.net", 3600)
	if err != nil || len(c.Certificate) != 2 {
		t.Fatalf("cert mimic failed: err=%v len=%d", err, len(c.Certificate))
	}
	tot := len(c.Certificate[0]) + len(c.Certificate[1])
	if tot < 3450 || tot > 3750 {
		t.Fatalf("chain size %d outside window", tot)
	}
	s := buildNFTScript("nexus_x", 20000, 24999, 4443, []int{21000, 22000, 50000})
	if !strings.Contains(s, "udp dport 20000-24999 udp dport != { 21000, 22000 } redirect to :4443") {
		t.Fatalf("unexpected nft script:\n%s", s)
	}
}

// Regression for P0-1: registering an in-flight dial after Drain()/Close() must NEVER panic on nil map!
func TestDirectSessionNoPanicOnRegisterDuringDrain(t *testing.T) {
	sess := newCoreDirectSession(randomSessionID(), "127.0.0.1:1", nil)
	_ = sess.Drain(10 * time.Millisecond)
	c1, c2 := net.Pipe()
	defer c2.Close()
	// Must safely close c1 without panicking!
	sess.registerCoreIdleConn(c1)
}

type writeCounterConn struct {
	net.Conn
	writes int
}

func (w *writeCounterConn) Write(p []byte) (int, error) {
	w.writes++
	return w.Conn.Write(p)
}

// Regression for P0-6: stealthStreamConn.Write must emit ONE contiguous underlying
// Write per chunk (1 TLS record), never 2 separate writes (3B header + payload)!
func TestStealthStreamConnSingleUnderlyingWritePerChunk(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	wc := &writeCounterConn{Conn: a}
	sc := newStealthStreamConn(wc, nil)
	sr := newStealthStreamConn(b, nil)

	payload := bytes.Repeat([]byte("A"), 4096)
	done := make(chan struct{})
	go func() {
		defer close(done)
		buf := make([]byte, len(payload))
		for i := 0; i < 10; i++ {
			if _, err := io.ReadFull(sr, buf); err != nil {
				t.Errorf("read %d failed: %v", i, err)
				return
			}
		}
	}()

	for i := 0; i < 10; i++ {
		if _, err := sc.Write(payload); err != nil {
			t.Fatal(err)
		}
	}
	<-done
	if wc.writes != 10 {
		t.Fatalf("expected exactly 10 underlying writes (1 per chunk), got %d", wc.writes)
	}
}

// Regression for P0-4: Edge OpenStream must wait briefly for a replenishing
// idle connection instead of failing immediately when pool hits 0.
func TestDirectSessionOpenStreamWaitsForReplenish(t *testing.T) {
	edge := NewEdgeDirectSession(randomSessionID(), 20*time.Minute)
	defer edge.Close()

	a, b := net.Pipe()
	defer b.Close()

	// Deliver an idle conn 120ms AFTER OpenStream starts waiting
	go func() {
		time.Sleep(120 * time.Millisecond)
		edge.AddEdgeIdleConn(a)
	}()
	// Consume the claim frame on peer side so Write succeeds
	go func() {
		var hdr [2]byte
		if _, err := io.ReadFull(b, hdr[:]); err == nil && hdr[1] > 0 {
			_, _ = io.CopyN(io.Discard, b, int64(hdr[1]))
		}
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	st, err := edge.OpenStream(ctx)
	if err != nil {
		t.Fatalf("OpenStream should have waited for replenished conn, got err: %v", err)
	}
	_ = st.Close()
}

// Regression for v5.1.2: a late in-flight connection carrying a closed SessionID
// must be rejected & closed instead of resurrecting a dead zombie session on Edge.
func TestDirectEdgeRegistryRejectsLateConnAfterClose(t *testing.T) {
	created := 0
	var first core.Session
	reg := NewDirectEdgeRegistry(20*time.Minute, func(s core.Session) {
		created++
		first = s
	})
	defer reg.CloseAll()

	sid := randomSessionID()
	a1, b1 := net.Pipe()
	defer b1.Close()
	reg.AttachIdleConn(sid, a1)
	if created != 1 || first == nil {
		t.Fatalf("expected 1 session created, got %d", created)
	}
	_ = first.Close()
	time.Sleep(30 * time.Millisecond) // allow <-s.Done() tombstone recording

	// Late in-flight connection with same sid must NOT create a 2nd zombie session!
	a2, b2 := net.Pipe()
	defer b2.Close()
	reg.AttachIdleConn(sid, a2)
	if created != 1 {
		t.Fatalf("closed session was resurrected! created=%d", created)
	}
}

// Regression for v5.2.1: XHTTP2EdgeRegistry must NOT announce a session to failover
// before a real HTTP/2 stream arrives (prevents premature lanes=0 failovers).
func TestXHTTP2EdgeDoesNotAnnounceEmptySession(t *testing.T) {
	announced := 0
	reg := NewXHTTP2EdgeRegistry(func(s core.Session) {
		announced++
	})
	defer reg.CloseAll()

	sid := randomSessionID()
	sess := reg.getOrCreate(sid)
	if sess == nil || announced != 0 {
		t.Fatalf("session should not be announced before first stream: sess=%v announced=%d", sess, announced)
	}
	if !sess.markAnnounced() || sess.markAnnounced() {
		t.Fatalf("markAnnounced must succeed exactly once")
	}
}
