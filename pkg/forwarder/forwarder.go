package forwarder

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"nexus-tunnel/pkg/config"
	"nexus-tunnel/pkg/core"
	"nexus-tunnel/pkg/failover"
)

const (
	defaultRelayIdleTimeout = 2 * time.Hour // SSH-friendly!
	udpFlowIdleTime         = 180 * time.Second
	openStreamTimeout       = 4 * time.Second
	coreDialTimeout         = 7 * time.Second
	ackTimeout              = 10 * time.Second // strictly > coreDialTimeout
	maxUDPFrameBytes        = 65507
	maxUDPFlowsPerIP        = 256 // CGNAT-safe for mobile carriers
	udpHeadDropQueueCap     = 64
	udpHeadDropMaxAge       = 150 * time.Millisecond
)

func ExpandRule(r config.ForwardRule) ([]config.ForwardRule, error) {
	lHost, lPortStr, err := net.SplitHostPort(r.Listen)
	if err != nil {
		return nil, fmt.Errorf("invalid listen %q: %w", r.Listen, err)
	}
	tHost, tPortStr, err := net.SplitHostPort(r.Target)
	if err != nil {
		return nil, fmt.Errorf("invalid target %q: %w", r.Target, err)
	}
	lStart, lEnd, err := parsePortRange(lPortStr)
	if err != nil {
		return nil, fmt.Errorf("invalid listen port %q: %w", lPortStr, err)
	}
	tStart, tEnd, err := parsePortRange(tPortStr)
	if err != nil {
		return nil, fmt.Errorf("invalid target port %q: %w", tPortStr, err)
	}
	count := lEnd - lStart + 1
	if count > 200 {
		return nil, fmt.Errorf("port range too large (%d ports, max 200)", count)
	}
	if tStart != tEnd && (tEnd-tStart+1) != count {
		return nil, fmt.Errorf("listen/target range length mismatch")
	}

	protos := []string{strings.ToLower(r.Protocol)}
	if protos[0] == "both" || protos[0] == "tcp+udp" || protos[0] == "" {
		protos = []string{"tcp", "udp"}
	}

	var out []config.ForwardRule
	for i := 0; i < count; i++ {
		lp := lStart + i
		tp := tStart
		if tStart != tEnd {
			tp = tStart + i
		}
		for _, p := range protos {
			name := r.Name
			if count > 1 {
				name = fmt.Sprintf("%s-%d", r.Name, lp)
			}
			out = append(out, config.ForwardRule{
				Name:     name,
				Protocol: p,
				Listen:   net.JoinHostPort(lHost, strconv.Itoa(lp)),
				Target:   net.JoinHostPort(tHost, strconv.Itoa(tp)),
			})
		}
	}
	return out, nil
}

func UDPListenPorts(rules []config.ForwardRule) []int {
	var out []int
	for _, r := range rules {
		exp, err := ExpandRule(r)
		if err != nil {
			continue
		}
		for _, x := range exp {
			if x.Protocol != "udp" {
				continue
			}
			if _, ps, err := net.SplitHostPort(x.Listen); err == nil {
				if p, err := strconv.Atoi(ps); err == nil {
					out = append(out, p)
				}
			}
		}
	}
	return out
}

func parsePortRange(s string) (int, int, error) {
	if strings.Contains(s, "-") {
		parts := strings.SplitN(s, "-", 2)
		a, err1 := strconv.Atoi(strings.TrimSpace(parts[0]))
		b, err2 := strconv.Atoi(strings.TrimSpace(parts[1]))
		if err1 != nil || err2 != nil || a < 1 || b > 65535 || a > b {
			return 0, 0, fmt.Errorf("bad range %s", s)
		}
		return a, b, nil
	}
	p, err := strconv.Atoi(strings.TrimSpace(s))
	if err != nil || p < 1 || p > 65535 {
		return 0, 0, fmt.Errorf("bad port %s", s)
	}
	return p, p, nil
}

// ============================================================================
// Bidirectional TCP Relay with True Half-Close & Configurable Idle Timeout
// ============================================================================

func relayTCP(local, stream net.Conn, idleTimeout time.Duration, onActivity func()) {
	defer func() {
		_ = local.Close()
		_ = stream.Close()
	}()
	if idleTimeout <= 0 {
		idleTimeout = defaultRelayIdleTimeout
	}

	errs := make(chan error, 2)
	pump := func(dst, src net.Conn, trackActivity bool) {
		bp := core.GetCopyBuffer()
		defer core.PutCopyBuffer(bp)
		buf := *bp
		for {
			_ = src.SetReadDeadline(time.Now().Add(idleTimeout))
			n, rerr := src.Read(buf)
			if n > 0 {
				if trackActivity && onActivity != nil {
					onActivity()
				}
				if _, werr := dst.Write(buf[:n]); werr != nil {
					errs <- werr
					return
				}
			}
			if rerr != nil {
				if rerr == io.EOF {
					if cw, ok := dst.(core.CloseWriter); ok {
						_ = cw.CloseWrite()
					}
					errs <- nil
					return
				}
				errs <- rerr
				return
			}
		}
	}

	go pump(stream, local, false)
	go pump(local, stream, true)

	first := <-errs
	if first != nil {
		core.Abort(stream)
		_ = local.Close()
		<-errs
		return
	}
	// Clean half-close: let the still-open direction finish naturally under idleTimeout!
	<-errs
}

// ============================================================================
// Bounded Head-Drop UDP Queue (64 slots, 150ms max age -> Zero Multi-Sec Bloat!)
// ============================================================================

type queuedUDP struct {
	bufPtr   *[]byte // non-nil when backed by core.GetUDPBuffer()
	data     []byte
	enqueued time.Time
}

type udpHeadDropQueue struct {
	mu     sync.Mutex
	ring   []queuedUDP
	head   int
	tail   int
	count  int
	notify chan struct{}
}

func newUDPHeadDropQueue(capSize int) *udpHeadDropQueue {
	if capSize < 16 {
		capSize = 16
	}
	return &udpHeadDropQueue{
		ring:   make([]queuedUDP, capSize),
		notify: make(chan struct{}, 1),
	}
}

func (q *udpHeadDropQueue) push(pkt queuedUDP) {
	q.mu.Lock()
	if q.count == len(q.ring) {
		// Head-drop oldest stale packet and recycle its pooled buffer
		dropped := q.ring[q.head]
		q.ring[q.head] = queuedUDP{}
		q.head = (q.head + 1) % len(q.ring)
		q.count--
		if dropped.bufPtr != nil {
			core.PutUDPBuffer(dropped.bufPtr)
		}
	}
	q.ring[q.tail] = pkt
	q.tail = (q.tail + 1) % len(q.ring)
	q.count++
	q.mu.Unlock()

	select {
	case q.notify <- struct{}{}:
	default:
	}
}

func (q *udpHeadDropQueue) popFresh(maxAge time.Duration) (queuedUDP, bool) {
	q.mu.Lock()
	defer q.mu.Unlock()
	now := time.Now()
	for q.count > 0 {
		it := q.ring[q.head]
		q.ring[q.head] = queuedUDP{}
		q.head = (q.head + 1) % len(q.ring)
		q.count--
		if maxAge > 0 && now.Sub(it.enqueued) > maxAge {
			if it.bufPtr != nil {
				core.PutUDPBuffer(it.bufPtr)
			}
			continue
		}
		return it, true
	}
	return queuedUDP{}, false
}

func (q *udpHeadDropQueue) drainAll() {
	q.mu.Lock()
	for q.count > 0 {
		it := q.ring[q.head]
		q.ring[q.head] = queuedUDP{}
		q.head = (q.head + 1) % len(q.ring)
		q.count--
		if it.bufPtr != nil {
			core.PutUDPBuffer(it.bufPtr)
		}
	}
	q.mu.Unlock()
}

func writeUDPPacketFrame(bw *bufio.Writer, pkt []byte) error {
	if len(pkt) == 0 || len(pkt) > maxUDPFrameBytes {
		return nil
	}
	var hdr [2]byte
	binary.BigEndian.PutUint16(hdr[:], uint16(len(pkt)))
	if _, err := bw.Write(hdr[:]); err != nil {
		return err
	}
	_, err := bw.Write(pkt)
	return err
}

func readUDPPacketFrame(br *bufio.Reader, dst []byte) (int, error) {
	var hdr [2]byte
	if _, err := io.ReadFull(br, hdr[:]); err != nil {
		return 0, err
	}
	n := int(binary.BigEndian.Uint16(hdr[:]))
	if n == 0 || n > len(dst) {
		return 0, fmt.Errorf("invalid udp frame len %d", n)
	}
	if _, err := io.ReadFull(br, dst[:n]); err != nil {
		return 0, err
	}
	return n, nil
}

// ============================================================================
// Options
// ============================================================================

type Options struct {
	UDPSockBufBytes     int
	TCPNotsentLowat     int
	MaxConcurrentRelays int
	MaxUDPFlows         int
	RelayIdleTimeout    time.Duration
	StrictUDPSourceIP   *bool
}

func (o *Options) withDefaults() {
	if o.UDPSockBufBytes <= 0 {
		o.UDPSockBufBytes = core.DefaultUDPSockBuf
	}
	if o.TCPNotsentLowat <= 0 {
		o.TCPNotsentLowat = core.DefaultTCPNotsentLowat
	}
	if o.MaxConcurrentRelays <= 0 {
		o.MaxConcurrentRelays = 4096
	}
	if o.MaxUDPFlows <= 0 {
		o.MaxUDPFlows = 8192
	}
	if o.RelayIdleTimeout <= 0 {
		o.RelayIdleTimeout = defaultRelayIdleTimeout
	}
}

func (o *Options) strictUDPSourceIP() bool {
	if o.StrictUDPSourceIP == nil {
		return true
	}
	return *o.StrictUDPSourceIP
}

// ============================================================================
// EdgeForwarder (Iran Server) — Zero Data Races, Negative ACKs, Head-Drop UDP,
// Per-IP Anti-Reflection Cap
// ============================================================================

type edgeUDPFlow struct {
	key       string
	clientIP  string
	client    *net.UDPAddr
	listener  *net.UDPConn
	txQ       *udpHeadDropQueue
	warnedMTU atomic.Bool

	mu     sync.Mutex
	stream net.Conn
	proto  core.ProtocolType
	closed bool
	doneCh chan struct{}
}

func (f *edgeUDPFlow) setStream(st net.Conn, proto core.ProtocolType) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.closed {
		core.Abort(st)
		return false
	}
	f.stream = st
	f.proto = proto
	return true
}

func (f *edgeUDPFlow) matchProto(proto core.ProtocolType) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.proto == proto
}

func (f *edgeUDPFlow) close() {
	f.mu.Lock()
	if f.closed {
		f.mu.Unlock()
		return
	}
	f.closed = true
	st := f.stream
	close(f.doneCh)
	f.mu.Unlock()
	if st != nil {
		core.Abort(st)
	}
	f.txQ.drainAll()
}

type EdgeForwarder struct {
	engine *failover.Engine
	bus    *core.EventBus
	opts   Options

	activeTCP atomic.Int64
	activeUDP atomic.Int64

	udpFlows sync.Map
	ipMu     sync.Mutex
	ipFlows  map[string]int

	mu      sync.Mutex
	closers []io.Closer
}

func NewEdgeForwarder(engine *failover.Engine, bus *core.EventBus, opts Options) *EdgeForwarder {
	opts.withDefaults()
	return &EdgeForwarder{
		engine:  engine,
		bus:     bus,
		opts:    opts,
		ipFlows: make(map[string]int),
	}
}

func (e *EdgeForwarder) ActiveTCP() int64 { return e.activeTCP.Load() }
func (e *EdgeForwarder) ActiveUDP() int64 { return e.activeUDP.Load() }

func (e *EdgeForwarder) acquireClientIP(ip string) bool {
	e.ipMu.Lock()
	defer e.ipMu.Unlock()
	if e.ipFlows[ip] >= maxUDPFlowsPerIP {
		return false
	}
	e.ipFlows[ip]++
	return true
}

func (e *EdgeForwarder) releaseClientIP(ip string) {
	e.ipMu.Lock()
	if c := e.ipFlows[ip]; c <= 1 {
		delete(e.ipFlows, ip)
	} else {
		e.ipFlows[ip] = c - 1
	}
	e.ipMu.Unlock()
}

func (e *EdgeForwarder) ServeSessionInbound(ctx context.Context, sess core.Session) {
	go func() {
		defer e.engine.DetachSession(sess, "session closed")
		for {
			st, err := sess.AcceptStream(ctx)
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				kind, payload, err := failover.ReadStreamHeader(c, 10*time.Second)
				if err != nil {
					core.Abort(c)
					return
				}
				switch kind {
				case failover.StreamPing:
					_ = failover.ServePing(c)
				case failover.StreamSync:
					if epoch, p, ok := failover.ParseActiveSync(payload); ok {
						e.engine.SetPeerPreferred(epoch, p)
					}
					_ = failover.WriteAck(c, 5*time.Second)
				default:
					core.Abort(c)
				}
			}(st)
		}
	}()
}

func (e *EdgeForwarder) AbortUDPFlowsForProtocol(proto core.ProtocolType) {
	e.udpFlows.Range(func(k, v any) bool {
		f := v.(*edgeUDPFlow)
		if f.matchProto(proto) {
			e.udpFlows.Delete(k)
			f.close()
		}
		return true
	})
}

// StartRules returns an error if ANY configured listener fails to bind.
func (e *EdgeForwarder) StartRules(ctx context.Context, rules []config.ForwardRule) error {
	var firstErr error
	for _, rawRule := range rules {
		expanded, err := ExpandRule(rawRule)
		if err != nil {
			log.Printf("[edge-fwd] skipping rule %q: %v", rawRule.Name, err)
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		for _, r := range expanded {
			switch r.Protocol {
			case "tcp":
				if err := e.startTCPListener(ctx, r); err != nil {
					log.Printf("[edge-fwd] TCP rule %s (%s) failed: %v", r.Name, r.Listen, err)
					if firstErr == nil {
						firstErr = err
					}
				}
			case "udp":
				if err := e.startUDPListener(ctx, r); err != nil {
					log.Printf("[edge-fwd] UDP rule %s (%s) failed: %v", r.Name, r.Listen, err)
					if firstErr == nil {
						firstErr = err
					}
				}
			}
		}
	}
	return firstErr
}

// openTunnelStream tries up to 2 lanes on the preferred protocol BEFORE failing
// over to another protocol, and NEVER fails over when Core reports a destination
// error (AckTargetRefused / AckTargetTimeout / AckServerBusy).
func (e *EdgeForwarder) openTunnelStream(ctx context.Context, kind byte, headerPayload string) (net.Conn, core.ProtocolType, error) {
	cands := e.engine.Candidates()
	if len(cands) == 0 {
		return nil, "", errors.New("no healthy reverse tunnel session available")
	}
	var lastErr error
	for _, sess := range cands {
		maxTries := 2
		if sess.LiveLanes() <= 1 {
			maxTries = 1
		}
		for attempt := 0; attempt < maxTries; attempt++ {
			oCtx, cancel := context.WithTimeout(ctx, openStreamTimeout)
			st, err := sess.OpenStream(oCtx)
			cancel()
			if err != nil {
				lastErr = err
				if ctx.Err() != nil {
					return nil, "", ctx.Err()
				}
				continue
			}
			if err := failover.WriteStreamHeader(st, kind, headerPayload, ackTimeout); err != nil {
				core.Abort(st)
				lastErr = err
				continue
			}
			if err := failover.ReadAck(st, ackTimeout); err != nil {
				core.Abort(st)
				if failover.IsTargetError(err) {
					// Tunnel is completely healthy; destination refused/timed out!
					return nil, "", err
				}
				lastErr = err
				continue
			}
			return st, sess.Protocol(), nil
		}
		e.engine.ReportStreamError(sess.Protocol(), "stream open/ack failed: "+fmt.Sprint(lastErr))
	}
	if lastErr == nil {
		lastErr = errors.New("all tunnel protocols failed")
	}
	return nil, "", lastErr
}

func (e *EdgeForwarder) startTCPListener(ctx context.Context, rule config.ForwardRule) error {
	lc := net.ListenConfig{
		KeepAlive: 30 * time.Second,
		Control:   core.SocketControl(false, 0, e.opts.TCPNotsentLowat),
	}
	ln, err := lc.Listen(ctx, "tcp", rule.Listen)
	if err != nil {
		return err
	}
	e.mu.Lock()
	e.closers = append(e.closers, ln)
	e.mu.Unlock()

	log.Printf("[edge-fwd] TCP %s -> Core %s (%s)", rule.Listen, rule.Target, rule.Name)
	if e.bus != nil {
		e.bus.Publish(core.Event{
			Type:     core.EventForwardActive,
			Severity: "info",
			Message:  fmt.Sprintf("TCP forward active: %s -> %s", rule.Listen, rule.Target),
		})
	}

	go func() { <-ctx.Done(); _ = ln.Close() }()
	go func() {
		defer ln.Close()
		var delay time.Duration
		for {
			c, err := ln.Accept()
			if err != nil {
				if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
					return
				}
				if delay == 0 {
					delay = 5 * time.Millisecond
				} else if delay < time.Second {
					delay *= 2
				}
				time.Sleep(delay)
				continue
			}
			delay = 0
			go e.handleTCPClient(ctx, c, rule.Target)
		}
	}()
	return nil
}

func (e *EdgeForwarder) handleTCPClient(ctx context.Context, client net.Conn, target string) {
	if int(e.activeTCP.Load()) >= e.opts.MaxConcurrentRelays {
		_ = client.Close()
		return
	}
	st, proto, err := e.openTunnelStream(ctx, failover.StreamTCP, target)
	if err != nil {
		_ = client.Close()
		return
	}
	e.activeTCP.Add(1)
	defer e.activeTCP.Add(-1)
	relayTCP(client, st, e.opts.RelayIdleTimeout, func() { e.engine.NoteActivity(proto) })
}

func (e *EdgeForwarder) startUDPListener(ctx context.Context, rule config.ForwardRule) error {
	lc := net.ListenConfig{
		Control: core.SocketControl(true, e.opts.UDPSockBufBytes, 0),
	}
	pc, err := lc.ListenPacket(ctx, "udp", rule.Listen)
	if err != nil {
		return err
	}
	conn, ok := pc.(*net.UDPConn)
	if !ok {
		_ = pc.Close()
		return errors.New("expected *net.UDPConn")
	}
	e.mu.Lock()
	e.closers = append(e.closers, conn)
	e.mu.Unlock()

	log.Printf("[edge-fwd] UDP %s -> Core %s (%s) [Head-Drop 64-slot + Persistent Core Socket]", rule.Listen, rule.Target, rule.Name)
	if e.bus != nil {
		e.bus.Publish(core.Event{
			Type:     core.EventForwardActive,
			Severity: "info",
			Message:  fmt.Sprintf("UDP forward active: %s -> %s", rule.Listen, rule.Target),
		})
	}

	go func() { <-ctx.Done(); _ = conn.Close() }()
	go func() {
		defer conn.Close()
		buf := make([]byte, 65535)
		for {
			n, clientAddr, err := conn.ReadFromUDP(buf)
			if err != nil {
				if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
					return
				}
				time.Sleep(5 * time.Millisecond)
				continue
			}
			if n == 0 {
				continue
			}

			var qPkt queuedUDP
			if n <= 2048 {
				bp := core.GetUDPBuffer()
				cp := (*bp)[:n]
				copy(cp, buf[:n])
				qPkt = queuedUDP{bufPtr: bp, data: cp, enqueued: time.Now()}
			} else {
				cp := make([]byte, n)
				copy(cp, buf[:n])
				qPkt = queuedUDP{data: cp, enqueued: time.Now()}
			}

			key := rule.Listen + "|" + clientAddr.String()
			if v, ok := e.udpFlows.Load(key); ok {
				v.(*edgeUDPFlow).txQ.push(qPkt)
				continue
			}

			if int(e.activeUDP.Load()) >= e.opts.MaxUDPFlows {
				if qPkt.bufPtr != nil {
					core.PutUDPBuffer(qPkt.bufPtr)
				}
				continue
			}

			clientIP := clientAddr.IP.String()
			if !e.acquireClientIP(clientIP) {
				if qPkt.bufPtr != nil {
					core.PutUDPBuffer(qPkt.bufPtr)
				}
				continue
			}

			f := &edgeUDPFlow{
				key:      key,
				clientIP: clientIP,
				client:   clientAddr,
				listener: conn,
				txQ:      newUDPHeadDropQueue(udpHeadDropQueueCap),
				doneCh:   make(chan struct{}),
			}
			if actual, loaded := e.udpFlows.LoadOrStore(key, f); loaded {
				e.releaseClientIP(clientIP)
				actual.(*edgeUDPFlow).txQ.push(qPkt)
				continue
			}
			f.txQ.push(qPkt)
			e.activeUDP.Add(1)
			go e.runEdgeUDPFlow(ctx, f, rule.Target, clientAddr.String())
		}
	}()
	return nil
}

func (e *EdgeForwarder) runEdgeUDPFlow(ctx context.Context, f *edgeUDPFlow, target, clientKey string) {
	defer func() {
		e.udpFlows.Delete(f.key)
		f.close()
		e.releaseClientIP(f.clientIP)
		e.activeUDP.Add(-1)
	}()

	// Send "target|clientKey" so Core maintains a PERSISTENT local UDP source port
	// across failovers & stream reconnects (critical for OpenVPN/WireGuard!).
	hdrPayload := target + "|" + clientKey
	if len(hdrPayload) > 255 {
		hdrPayload = target
	}
	st, proto, err := e.openTunnelStream(ctx, failover.StreamUDP, hdrPayload)
	if err != nil {
		return
	}
	if !f.setStream(st, proto) {
		return
	}

	rxDone := make(chan struct{})
	go func() {
		defer close(rxDone)
		br := bufio.NewReaderSize(st, 32*1024)
		bp := core.GetUDPBuffer()
		defer core.PutUDPBuffer(bp)
		smallBuf := *bp
		var bigBuf []byte
		for {
			_ = st.SetReadDeadline(time.Now().Add(udpFlowIdleTime))
			var hdr [2]byte
			if _, err := io.ReadFull(br, hdr[:]); err != nil {
				f.close()
				return
			}
			n := int(binary.BigEndian.Uint16(hdr[:]))
			if n == 0 || n > maxUDPFrameBytes {
				f.close()
				return
			}
			var dst []byte
			if n <= len(smallBuf) {
				dst = smallBuf[:n]
			} else {
				if len(bigBuf) < n {
					bigBuf = make([]byte, n)
				}
				dst = bigBuf[:n]
			}
			if _, err := io.ReadFull(br, dst); err != nil {
				f.close()
				return
			}
			e.engine.NoteActivity(proto)
			if n > 1380 && f.warnedMTU.CompareAndSwap(false, true) {
				log.Printf("[edge-fwd] hint: large UDP reply (%dB) to %s — if Wi-Fi OpenVPN stalls, set tun-mtu 1300 & mssfix 1240", n, f.client)
			}
			_, _ = f.listener.WriteToUDP(dst, f.client)
		}
	}()

	bw := bufio.NewWriterSize(st, 32*1024)
	idle := time.NewTimer(udpFlowIdleTime)
	defer idle.Stop()

	// Flush any initial handshake packets queued during openTunnelStream WITHOUT
	// applying the 150ms head-drop TTL (stream open itself takes ~1 RTT).
	initFlushed := false
	for {
		pkt, ok := f.txQ.popFresh(0)
		if !ok {
			break
		}
		err := writeUDPPacketFrame(bw, pkt.data)
		if pkt.bufPtr != nil {
			core.PutUDPBuffer(pkt.bufPtr)
		}
		if err != nil {
			f.close()
			<-rxDone
			return
		}
		initFlushed = true
	}
	if initFlushed {
		if err := bw.Flush(); err != nil {
			f.close()
			<-rxDone
			return
		}
	}

	for {
		select {
		case <-ctx.Done():
			f.close()
			<-rxDone
			return
		case <-f.doneCh:
			<-rxDone
			return
		case <-idle.C:
			f.close()
			<-rxDone
			return
		case <-f.txQ.notify:
			if !idle.Stop() {
				select {
				case <-idle.C:
				default:
				}
			}
			idle.Reset(udpFlowIdleTime)

			flushed := false
			for batch := 0; batch < 16 && bw.Buffered() < 24*1024; batch++ {
				pkt, ok := f.txQ.popFresh(udpHeadDropMaxAge)
				if !ok {
					break
				}
				err := writeUDPPacketFrame(bw, pkt.data)
				if pkt.bufPtr != nil {
					core.PutUDPBuffer(pkt.bufPtr)
				}
				if err != nil {
					f.close()
					<-rxDone
					return
				}
				flushed = true
			}
			if flushed {
				if err := bw.Flush(); err != nil {
					f.close()
					<-rxDone
					return
				}
			}
		}
	}
}

func (e *EdgeForwarder) Close() {
	e.mu.Lock()
	for _, c := range e.closers {
		_ = c.Close()
	}
	e.closers = nil
	e.mu.Unlock()
	e.udpFlows.Range(func(k, v any) bool {
		v.(*edgeUDPFlow).close()
		e.udpFlows.Delete(k)
		return true
	})
}

// ============================================================================
// CoreForwarder (Foreign Server) — Persistent UDP Source Sockets + Negative ACKs
// ============================================================================

type persistentUDPSock struct {
	conn     *net.UDPConn
	remote   *net.UDPAddr
	lastUsed atomic.Int64

	// Owner handoff: allows a fresh stream after failover to cleanly take over
	// the EXACT SAME UDP socket/source port from a blackholed old handler with
	// zero FD leaks!
	ownerMu    sync.Mutex
	gen        uint64
	inUse      bool
	cancelOld  func()
	oldDone    chan struct{}
}

type CoreForwarder struct {
	engine *failover.Engine
	opts   Options

	activeTCP atomic.Int64
	activeUDP atomic.Int64

	udpCacheMu sync.Mutex
	udpCache   map[string]*persistentUDPSock
}

func NewCoreForwarder(engine *failover.Engine, opts Options) *CoreForwarder {
	opts.withDefaults()
	c := &CoreForwarder{
		engine:   engine,
		opts:     opts,
		udpCache: make(map[string]*persistentUDPSock),
	}
	go c.sweepUDPCache()
	return c
}

func (c *CoreForwarder) ActiveTCP() int64 { return c.activeTCP.Load() }
func (c *CoreForwarder) ActiveUDP() int64 { return c.activeUDP.Load() }

func (c *CoreForwarder) sweepUDPCache() {
	tk := time.NewTicker(30 * time.Second)
	defer tk.Stop()
	for range tk.C {
		cutoff := time.Now().Add(-udpFlowIdleTime).UnixNano()
		c.udpCacheMu.Lock()
		for k, s := range c.udpCache {
			s.ownerMu.Lock()
			idle := !s.inUse && s.lastUsed.Load() < cutoff
			s.ownerMu.Unlock()
			if idle {
				_ = s.conn.Close()
				delete(c.udpCache, k)
			}
		}
		c.udpCacheMu.Unlock()
	}
}

func (c *CoreForwarder) acquireUDPSocket(ctx context.Context, cacheKey string, rAddr *net.UDPAddr, cancelFn func(), doneCh chan struct{}) (*persistentUDPSock, uint64, error) {
	if cacheKey != "" {
		c.udpCacheMu.Lock()
		existing, ok := c.udpCache[cacheKey]
		c.udpCacheMu.Unlock()
		if ok {
			existing.ownerMu.Lock()
			prevCancel := existing.cancelOld
			prevDone := existing.oldDone
			existing.ownerMu.Unlock()

			// If a previous stream is still attached (e.g. stuck on a blackholed path
			// during failover), cancel it and wake its ReadFromUDP so we inherit the
			// exact same UDP source port cleanly!
			if prevCancel != nil {
				prevCancel()
				_ = existing.conn.SetReadDeadline(time.Now())
			}
			if prevDone != nil {
				select {
				case <-prevDone:
				case <-time.After(500 * time.Millisecond):
				case <-ctx.Done():
					return nil, 0, ctx.Err()
				}
			}

			existing.ownerMu.Lock()
			if !existing.inUse {
				existing.gen++
				gen := existing.gen
				existing.inUse = true
				existing.cancelOld = cancelFn
				existing.oldDone = doneCh
				existing.lastUsed.Store(time.Now().UnixNano())
				_ = existing.conn.SetReadDeadline(time.Time{})
				existing.ownerMu.Unlock()
				return existing, gen, nil
			}
			existing.ownerMu.Unlock()
		}
	}

	lc := net.ListenConfig{
		Control: core.SocketControl(true, c.opts.UDPSockBufBytes, 0),
	}
	pc, err := lc.ListenPacket(ctx, "udp", ":0")
	if err != nil {
		return nil, 0, err
	}
	uConn, ok := pc.(*net.UDPConn)
	if !ok {
		_ = pc.Close()
		return nil, 0, errors.New("expected *net.UDPConn")
	}
	ps := &persistentUDPSock{
		conn:      uConn,
		remote:    rAddr,
		gen:       1,
		inUse:     true,
		cancelOld: cancelFn,
		oldDone:   doneCh,
	}
	ps.lastUsed.Store(time.Now().UnixNano())

	if cacheKey != "" {
		c.udpCacheMu.Lock()
		old, exists := c.udpCache[cacheKey]
		c.udpCache[cacheKey] = ps
		c.udpCacheMu.Unlock()
		if exists && old != ps {
			old.ownerMu.Lock()
			inUse := old.inUse
			old.ownerMu.Unlock()
			if !inUse {
				_ = old.conn.Close()
			}
		}
	}
	return ps, 1, nil
}

func (c *CoreForwarder) releaseUDPSocket(cacheKey string, ps *persistentUDPSock, gen uint64, broken bool) {
	ps.lastUsed.Store(time.Now().UnixNano())
	ps.ownerMu.Lock()
	if ps.gen == gen {
		ps.inUse = false
		ps.cancelOld = nil
		ps.oldDone = nil
	}
	ps.ownerMu.Unlock()

	if broken || cacheKey == "" {
		_ = ps.conn.Close()
		if cacheKey != "" {
			c.udpCacheMu.Lock()
			if c.udpCache[cacheKey] == ps {
				delete(c.udpCache, cacheKey)
			}
			c.udpCacheMu.Unlock()
		}
		return
	}
	// If this socket was superseded in cache by a newer one, close it immediately (zero FD leak!)
	c.udpCacheMu.Lock()
	inCache := c.udpCache[cacheKey] == ps
	c.udpCacheMu.Unlock()
	if !inCache {
		_ = ps.conn.Close()
	}
}

func (c *CoreForwarder) ServeSession(ctx context.Context, sess core.Session) {
	go func() {
		defer c.engine.DetachSession(sess, "session closed")
		for {
			st, err := sess.AcceptStream(ctx)
			if err != nil {
				return
			}
			go c.handleStream(ctx, sess.Protocol(), st)
		}
	}()
}

func (c *CoreForwarder) handleStream(ctx context.Context, proto core.ProtocolType, st net.Conn) {
	kind, payload, err := failover.ReadStreamHeader(st, 10*time.Second)
	if err != nil {
		core.Abort(st)
		return
	}

	switch kind {
	case failover.StreamPing:
		_ = failover.ServePing(st)
		_ = st.Close()
		return
	case failover.StreamTCP:
		c.handleTCPStream(ctx, proto, st, payload)
	case failover.StreamUDP:
		c.handleUDPStream(ctx, proto, st, payload)
	default:
		core.Abort(st)
	}
}

func (c *CoreForwarder) handleTCPStream(ctx context.Context, proto core.ProtocolType, st net.Conn, target string) {
	if int(c.activeTCP.Load()) >= c.opts.MaxConcurrentRelays {
		_ = failover.WriteAckCode(st, failover.AckServerBusy, 3*time.Second)
		_ = st.Close()
		return
	}
	d := &net.Dialer{
		Timeout:   coreDialTimeout,
		KeepAlive: 30 * time.Second,
		Control:   core.SocketControl(false, 0, c.opts.TCPNotsentLowat),
	}
	dst, err := d.DialContext(ctx, "tcp", target)
	if err != nil {
		code := failover.AckTargetRefused
		if ne, ok := err.(net.Error); ok && ne.Timeout() {
			code = failover.AckTargetTimeout
		}
		_ = failover.WriteAckCode(st, code, 3*time.Second)
		_ = st.Close()
		return
	}
	if err := failover.WriteAck(st, ackTimeout); err != nil {
		_ = dst.Close()
		core.Abort(st)
		return
	}
	c.activeTCP.Add(1)
	defer c.activeTCP.Add(-1)
	relayTCP(dst, st, c.opts.RelayIdleTimeout, func() { c.engine.NoteActivity(proto) })
}

func (c *CoreForwarder) handleUDPStream(ctx context.Context, proto core.ProtocolType, st net.Conn, payload string) {
	if int(c.activeUDP.Load()) >= c.opts.MaxUDPFlows {
		_ = failover.WriteAckCode(st, failover.AckServerBusy, 3*time.Second)
		_ = st.Close()
		return
	}
	target := payload
	cacheKey := ""
	if t, ck, ok := strings.Cut(payload, "|"); ok && t != "" {
		target = t
		cacheKey = ck + "|" + t
	}
	rAddr, err := net.ResolveUDPAddr("udp", target)
	if err != nil {
		_ = failover.WriteAckCode(st, failover.AckTargetRefused, 3*time.Second)
		_ = st.Close()
		return
	}
	flowCtx, flowCancel := context.WithCancel(ctx)
	flowDone := make(chan struct{})
	ps, gen, err := c.acquireUDPSocket(ctx, cacheKey, rAddr, func() {
		flowCancel()
		core.Abort(st)
	}, flowDone)
	if err != nil {
		flowCancel()
		close(flowDone)
		_ = failover.WriteAckCode(st, failover.AckServerBusy, 3*time.Second)
		_ = st.Close()
		return
	}

	if err := failover.WriteAck(st, ackTimeout); err != nil {
		flowCancel()
		c.releaseUDPSocket(cacheKey, ps, gen, false)
		close(flowDone)
		core.Abort(st)
		return
	}

	c.activeUDP.Add(1)
	defer c.activeUDP.Add(-1)
	defer st.Close()

	strictIP := c.opts.strictUDPSourceIP()
	rxDone := make(chan struct{})
	var sockBroken atomic.Bool

	go func() {
		defer close(rxDone)
		bw := bufio.NewWriterSize(st, 32*1024)
		bp := core.GetUDPBuffer()
		defer core.PutUDPBuffer(bp)
		// Pooled 2KB buffer fits 99.9% of UDP/OpenVPN/WireGuard packets with zero 65KB per-flow alloc!
		buf := *bp
		for flowCtx.Err() == nil {
			_ = ps.conn.SetReadDeadline(time.Now().Add(2 * time.Second))
			n, from, err := ps.conn.ReadFromUDP(buf)
			if err != nil {
				if ne, ok := err.(net.Error); ok && ne.Timeout() {
					continue
				}
				sockBroken.Store(true)
				core.Abort(st)
				return
			}
			if strictIP && !from.IP.Equal(rAddr.IP) && !(from.IP.IsLoopback() && rAddr.IP.IsLoopback()) {
				continue
			}
			ps.lastUsed.Store(time.Now().UnixNano())
			if err := writeUDPPacketFrame(bw, buf[:n]); err != nil {
				return
			}
			if err := bw.Flush(); err != nil {
				return
			}
		}
	}()

	br := bufio.NewReaderSize(st, 32*1024)
	bp := core.GetUDPBuffer()
	defer core.PutUDPBuffer(bp)
	smallBuf := *bp
	var bigBuf []byte
	for flowCtx.Err() == nil {
		_ = st.SetReadDeadline(time.Now().Add(udpFlowIdleTime))
		var hdr [2]byte
		if _, err := io.ReadFull(br, hdr[:]); err != nil {
			break
		}
		n := int(binary.BigEndian.Uint16(hdr[:]))
		if n == 0 || n > maxUDPFrameBytes {
			break
		}
		var dst []byte
		if n <= len(smallBuf) {
			dst = smallBuf[:n]
		} else {
			if len(bigBuf) < n {
				bigBuf = make([]byte, n)
			}
			dst = bigBuf[:n]
		}
		if _, err := io.ReadFull(br, dst); err != nil {
			break
		}
		c.engine.NoteActivity(proto)
		ps.lastUsed.Store(time.Now().UnixNano())
		_, _ = ps.conn.WriteToUDP(dst, rAddr)
	}
	flowCancel()
	_ = ps.conn.SetReadDeadline(time.Now())
	<-rxDone
	_ = ps.conn.SetReadDeadline(time.Time{})
	c.releaseUDPSocket(cacheKey, ps, gen, sockBroken.Load())
	close(flowDone)
}
