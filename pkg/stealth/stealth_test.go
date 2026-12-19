package stealth

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"io"
	"math/big"
	"net"
	"sync/atomic"
	"testing"
	"time"
)

func TestMaskedSessionIDHasNoConstantLeadingBytesAndRejectsReplay(t *testing.T) {
	a := NewAuthenticator([]byte("0123456789abcdef0123456789abcdef"))
	defer a.Close()

	seenFirstByte := map[byte]bool{}
	for i := 0; i < 64; i++ {
		tok, err := a.GenerateSessionID()
		if err != nil {
			t.Fatal(err)
		}
		seenFirstByte[tok[0]] = true
		if err := a.VerifySessionID(tok[:]); err != nil {
			t.Fatalf("valid token rejected: %v", err)
		}
		if err := a.VerifySessionID(tok[:]); err != ErrReplayAttack {
			t.Fatalf("replay was not caught: got %v", err)
		}
	}
	if len(seenFirstByte) < 20 {
		t.Fatalf("leading byte lacks randomness: only %d distinct values in 64 tokens", len(seenFirstByte))
	}
}

func TestHKDFSubkeysAreDistinct(t *testing.T) {
	a := NewAuthenticator([]byte("0123456789abcdef0123456789abcdef"))
	defer a.Close()
	if bytes.Equal(a.kMask, a.kToken) || bytes.Equal(a.kClientProof, a.kServerProof) || bytes.Equal(a.kQUICC2S, a.kQUICS2C) || bytes.Equal(a.kQUICC2S, a.kPortHop[:16]) {
		t.Fatal("HKDF subkeys must be distinct")
	}
}

func selfSigned(t *testing.T) tls.Certificate {
	t.Helper()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "x"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: k}
}

func TestMutualEKMBindingAcceptsLegitAndRejectsImpersonator(t *testing.T) {
	a := NewAuthenticator([]byte("0123456789abcdef0123456789abcdef"))
	defer a.Close()
	var sid [8]byte
	copy(sid[:], []byte{1, 2, 3, 4, 5, 6, 7, 8})

	cli, srv := net.Pipe()
	srvOK := make(chan bool, 1)
	go func() {
		defer srv.Close()
		s := tls.Server(srv, &tls.Config{Certificates: []tls.Certificate{selfSigned(t)}, MinVersion: tls.VersionTLS13})
		if s.Handshake() != nil {
			srvOK <- false
			return
		}
		st := s.ConnectionState()
		ekm, err := ExportBinding(&st)
		if err != nil {
			srvOK <- false
			return
		}
		cp := make([]byte, ProofSize)
		_, _ = io.ReadFull(s, cp)
		if !a.VerifyClientProof(ekm, 0x11, sid, cp) {
			srvOK <- false
			return
		}
		_, _ = s.Write(a.ServerProof(ekm, 0x11, sid))
		srvOK <- true
	}()

	cl := tls.Client(cli, &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS13})
	if err := cl.Handshake(); err != nil {
		t.Fatal(err)
	}
	st := cl.ConnectionState()
	ekm, err := ExportBinding(&st)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = cl.Write(a.ClientProof(ekm, 0x11, sid))
	sp := make([]byte, ProofSize)
	if _, err := io.ReadFull(cl, sp); err != nil {
		t.Fatal(err)
	}
	if !a.VerifyServerProof(ekm, 0x11, sid, sp) || !<-srvOK {
		t.Fatal("legitimate mutual EKM binding failed")
	}
	_ = cl.Close()

	cli2, srv2 := net.Pipe()
	impersonated := make(chan bool, 1)
	go func() {
		defer srv2.Close()
		s := tls.Server(srv2, &tls.Config{Certificates: []tls.Certificate{selfSigned(t)}, MinVersion: tls.VersionTLS13})
		if s.Handshake() != nil {
			impersonated <- false
			return
		}
		st := s.ConnectionState()
		ekm, _ := ExportBinding(&st)
		cp := make([]byte, ProofSize)
		_, _ = io.ReadFull(s, cp)
		impersonated <- a.VerifyClientProof(ekm, 0x11, sid, cp)
	}()
	att := tls.Client(cli2, &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS13})
	_ = att.Handshake()
	_, _ = att.Write(make([]byte, ProofSize))
	if <-impersonated {
		t.Fatal("on-path attacker without PSK passed client EKM verification!")
	}
	_ = att.Close()
}

func TestGateAcceptsFragmentedClientHello(t *testing.T) {
	a := NewAuthenticator([]byte("0123456789abcdef0123456789abcdef"))
	defer a.Close()
	tok, _ := a.GenerateSessionID()

	var ok atomic.Bool
	done := make(chan struct{})
	g := NewGate(a, "127.0.0.1:1", nil, func(c net.Conn) {
		ok.Store(true)
		_ = c.Close()
		close(done)
	})

	cli, srv := net.Pipe()
	go g.HandleConn(srv)
	hello := make([]byte, 120)
	hello[0] = 0x16
	hello[5] = 0x01
	hello[43] = TokenSize
	copy(hello[44:], tok[:])
	for i := 0; i < len(hello); i += 9 {
		if _, err := cli.Write(hello[i:min(i+9, len(hello))]); err != nil {
			break
		}
		time.Sleep(2 * time.Millisecond)
	}
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("gate did not accept fragmented ClientHello")
	}
	if !ok.Load() || g.ProbesBlocked() != 0 {
		t.Fatal("legitimate client misclassified")
	}
	_ = cli.Close()
}
