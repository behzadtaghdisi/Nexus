package stealth

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"log"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"nexus-tunnel/pkg/core"
)

const (
	minHelloBytes    = 76
	peekBufSize      = 4096
	maxPreGateConns  = 512
	maxFallbackConns = 128
	maxFallbackPerIP = 16
	fallbackDeadline = 60 * time.Second
)

type PeekedConn struct {
	net.Conn
	reader io.Reader
}

func (p *PeekedConn) Read(b []byte) (int, error) {
	return p.reader.Read(b)
}

type Gate struct {
	auth             *Authenticator
	fallbackAddr     string
	allowedFallbacks map[string]string
	bus              *core.EventBus
	tunnelHandler    func(net.Conn)
	probesBlocked    atomic.Uint64

	preGateSem  chan struct{}
	fallbackSem chan struct{}

	ipMu   sync.Mutex
	ipConn map[string]int
}

func NewGate(auth *Authenticator, fallbackAddr string, bus *core.EventBus, handler func(net.Conn)) *Gate {
	return NewGateWithSNIFallbacks(auth, fallbackAddr, nil, bus, handler)
}

func NewGateWithSNIFallbacks(auth *Authenticator, fallbackAddr string, allowedSNIs []string, bus *core.EventBus, handler func(net.Conn)) *Gate {
	allowed := make(map[string]string, len(allowedSNIs)+1)
	if h, _, err := net.SplitHostPort(fallbackAddr); err == nil && h != "" && h != "127.0.0.1" && h != "localhost" {
		allowed[strings.ToLower(h)] = fallbackAddr
	}
	for _, s := range allowedSNIs {
		s = strings.TrimSpace(strings.ToLower(s))
		if s != "" && !strings.Contains(s, ":") {
			allowed[s] = net.JoinHostPort(s, "443")
		}
	}
	return &Gate{
		auth:             auth,
		fallbackAddr:     fallbackAddr,
		allowedFallbacks: allowed,
		bus:              bus,
		tunnelHandler:    handler,
		preGateSem:       make(chan struct{}, maxPreGateConns),
		fallbackSem:      make(chan struct{}, maxFallbackConns),
		ipConn:           make(map[string]int),
	}
}

func (g *Gate) ProbesBlocked() uint64 { return g.probesBlocked.Load() }

func (g *Gate) acquireIP(ip string) bool {
	g.ipMu.Lock()
	defer g.ipMu.Unlock()
	if g.ipConn[ip] >= maxFallbackPerIP {
		return false
	}
	g.ipConn[ip]++
	return true
}

func (g *Gate) releaseIP(ip string) {
	g.ipMu.Lock()
	if c := g.ipConn[ip]; c <= 1 {
		delete(g.ipConn, ip)
	} else {
		g.ipConn[ip] = c - 1
	}
	g.ipMu.Unlock()
}

func (g *Gate) HandleConn(conn net.Conn) {
	select {
	case g.preGateSem <- struct{}{}:
		defer func() { <-g.preGateSem }()
	default:
		_ = conn.Close()
		return
	}

	remoteIP, _, _ := net.SplitHostPort(conn.RemoteAddr().String())
	if remoteIP == "" {
		remoteIP = conn.RemoteAddr().String()
	}

	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	buf := make([]byte, peekBufSize)
	n, err := io.ReadAtLeast(conn, buf, minHelloBytes)
	_ = conn.SetReadDeadline(time.Time{})

	if err != nil && n == 0 && !isTimeoutErr(err) {
		_ = conn.Close()
		return
	}

	peeked := buf[:n]
	wrapped := &PeekedConn{
		Conn:   conn,
		reader: io.MultiReader(bytes.NewReader(peeked), conn),
	}

	if n >= minHelloBytes {
		sessionID, parseErr := extractTLSSessionID(peeked)
		if parseErr == nil {
			authErr := g.auth.VerifySessionID(sessionID)
			if authErr == nil {
				g.tunnelHandler(wrapped)
				return
			}
			if errors.Is(authErr, ErrExpiredToken) {
				log.Printf("[stealth-gate] REJECTED %s: %v (clock drift > %ds — sync with chrony/NTP)",
					conn.RemoteAddr(), authErr, MaxClockSkew)
			}
			g.reportProbe(remoteIP, authErr.Error())
		} else {
			g.reportProbe(remoteIP, "non_tls_or_scanner")
		}
	} else {
		g.reportProbe(remoteIP, "slow_or_short_probe")
	}

	dest := g.fallbackAddr
	if probedSNI := extractTLSSNI(peeked); probedSNI != "" {
		if matched, ok := g.allowedFallbacks[strings.ToLower(probedSNI)]; ok {
			dest = matched
		}
	}
	g.proxyToFallback(wrapped, remoteIP, dest)
}

func isTimeoutErr(err error) bool {
	if ne, ok := err.(net.Error); ok && ne.Timeout() {
		return true
	}
	return false
}

func extractTLSSessionID(pkt []byte) ([]byte, error) {
	if len(pkt) < 76 {
		return nil, errors.New("packet too short")
	}
	if pkt[0] != 0x16 {
		return nil, errors.New("not a tls handshake")
	}
	if pkt[5] != 0x01 {
		return nil, errors.New("not a client hello")
	}
	sessLen := int(pkt[43])
	if sessLen != TokenSize || len(pkt) < 44+sessLen {
		return nil, errors.New("unexpected session id length")
	}
	return pkt[44 : 44+sessLen], nil
}

func extractTLSSNI(pkt []byte) string {
	if len(pkt) < 48 || pkt[0] != 0x16 || pkt[5] != 0x01 {
		return ""
	}
	pos := 43
	sidLen := int(pkt[pos])
	pos += 1 + sidLen
	if pos+2 > len(pkt) {
		return ""
	}
	csLen := int(binary.BigEndian.Uint16(pkt[pos : pos+2]))
	pos += 2 + csLen
	if pos+1 > len(pkt) {
		return ""
	}
	compLen := int(pkt[pos])
	pos += 1 + compLen
	if pos+2 > len(pkt) {
		return ""
	}
	extTotal := int(binary.BigEndian.Uint16(pkt[pos : pos+2]))
	pos += 2
	extEnd := pos + extTotal
	if extEnd > len(pkt) {
		extEnd = len(pkt)
	}
	for pos+4 <= extEnd {
		extType := binary.BigEndian.Uint16(pkt[pos : pos+2])
		extLen := int(binary.BigEndian.Uint16(pkt[pos+2 : pos+4]))
		pos += 4
		if pos+extLen > extEnd {
			break
		}
		if extType == 0x0000 && extLen >= 5 {
			nameLen := int(binary.BigEndian.Uint16(pkt[pos+3 : pos+5]))
			if nameLen > 0 && pos+5+nameLen <= pos+extLen {
				return string(pkt[pos+5 : pos+5+nameLen])
			}
		}
		pos += extLen
	}
	return ""
}

func (g *Gate) proxyToFallback(client net.Conn, remoteIP, dest string) {
	defer client.Close()
	if !g.acquireIP(remoteIP) {
		return
	}
	defer g.releaseIP(remoteIP)

	select {
	case g.fallbackSem <- struct{}{}:
		defer func() { <-g.fallbackSem }()
	default:
		return
	}

	target, err := net.DialTimeout("tcp", dest, 5*time.Second)
	if err != nil {
		return
	}
	defer target.Close()

	dl := time.Now().Add(fallbackDeadline)
	_ = client.SetDeadline(dl)
	_ = target.SetDeadline(dl)

	done := make(chan struct{}, 2)
	go func() {
		_, _ = io.Copy(target, client)
		done <- struct{}{}
	}()
	go func() {
		_, _ = io.Copy(client, target)
		done <- struct{}{}
	}()
	<-done
	_ = target.Close()
	_ = client.Close()
	<-done
}

func (g *Gate) reportProbe(remoteIP, reason string) {
	g.probesBlocked.Add(1)
	if g.bus != nil {
		g.bus.Publish(core.Event{
			Type:     core.EventActiveProbeBlocked,
			Severity: "warn",
			Message:  "Unauthenticated connection redirected transparently to REALITY fallback",
			Data: map[string]any{
				"source_ip": remoteIP,
				"reason":    reason,
			},
		})
	}
}
