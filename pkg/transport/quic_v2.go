package transport

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/quic-go/quic-go"

	"nexus-tunnel/pkg/autotune"
	"nexus-tunnel/pkg/core"
)

const (
	quicNonceSize    = 12 // Full 96-bit cryptographic random nonce + directional C2S/S2C keys
	quicTagSize      = 16 // AES-128-GCM 128-bit authentication tag
	quicPoolMagic    = byte(0xF5)
	quicPoolAck      = byte(0xF6)
	quicPoolHelloLen = 9 // [0xF5][8B sessionID]
	quicStreamAbort  = quic.StreamErrorCode(0x100)
)

var quicBufPool = sync.Pool{New: func() any { b := make([]byte, 0, 2048); return &b }}

// HoppingPacketConn wraps UDP with hardware-accelerated AES-128-GCM AEAD
// (HKDF-derived key, 12B counter nonce, 16B tag) and returns a stable virtual
// remote net.Addr when Port Hopping is active so quic-go never rejects rotated replies.
type HoppingPacketConn struct {
	net.PacketConn
	txAEAD      cipher.AEAD
	rxAEAD      cipher.AEAD
	hopper      *PortHopper
	remoteIP    net.IP
	virtRemote  net.Addr
	currentPort atomic.Int32
	isClient    bool
	bus         *core.EventBus
	stopCh      chan struct{}
	stopOnce    sync.Once
}

func NewHoppingPacketConn(raw net.PacketConn, c2sKey, s2cKey []byte, hopper *PortHopper, remoteAddr *net.UDPAddr, isClient bool, bus *core.EventBus, sockBuf int) (*HoppingPacketConn, error) {
	if sockBuf <= 0 {
		sockBuf = core.DefaultUDPSockBuf
	}
	if bc, ok := raw.(interface{ SetReadBuffer(int) error }); ok {
		_ = bc.SetReadBuffer(sockBuf)
	}
	if bc, ok := raw.(interface{ SetWriteBuffer(int) error }); ok {
		_ = bc.SetWriteBuffer(sockBuf)
	}
	txKey, rxKey := s2cKey, c2sKey
	if isClient {
		txKey, rxKey = c2sKey, s2cKey
	}
	txBlk, err := aes.NewCipher(txKey[:16])
	if err != nil {
		return nil, err
	}
	txGCM, err := cipher.NewGCM(txBlk)
	if err != nil {
		return nil, err
	}
	rxBlk, err := aes.NewCipher(rxKey[:16])
	if err != nil {
		return nil, err
	}
	rxGCM, err := cipher.NewGCM(rxBlk)
	if err != nil {
		return nil, err
	}
	h := &HoppingPacketConn{
		PacketConn: raw,
		txAEAD:     txGCM,
		rxAEAD:     rxGCM,
		hopper:     hopper,
		isClient:   isClient,
		bus:        bus,
		stopCh:     make(chan struct{}),
	}
	if remoteAddr != nil {
		h.remoteIP = remoteAddr.IP
		h.virtRemote = remoteAddr
	}
	if isClient && hopper != nil {
		h.currentPort.Store(int32(hopper.CurrentPort(time.Now())))
		go h.hopLoop()
	}
	return h, nil
}

func (h *HoppingPacketConn) hopLoop() {
	tk := time.NewTicker(2 * time.Second)
	defer tk.Stop()
	for {
		select {
		case <-h.stopCh:
			return
		case now := <-tk.C:
			next := int32(h.hopper.CurrentPort(now))
			prev := h.currentPort.Swap(next)
			if prev != next && h.bus != nil {
				h.bus.Publish(core.Event{
					Type:     core.EventPortHopped,
					Severity: "info",
					Message:  "QUIC UDP port rotated seamlessly",
					Data:     map[string]any{"old_port": prev, "new_port": next},
				})
			}
		}
	}
}

func (h *HoppingPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	bp := quicBufPool.Get().(*[]byte)
	need := quicNonceSize + len(p) + quicTagSize
	out := (*bp)[:0]
	if cap(out) < need {
		out = make([]byte, 0, need)
	}
	var nonce [quicNonceSize]byte
	_, _ = rand.Read(nonce[:])

	out = append(out, nonce[:]...)
	out = h.txAEAD.Seal(out, nonce[:], p, nil)

	target := addr
	if h.isClient && h.hopper != nil && h.remoteIP != nil {
		target = &net.UDPAddr{IP: h.remoteIP, Port: int(h.currentPort.Load())}
	}
	_, err := h.PacketConn.WriteTo(out, target)
	*bp = out[:0]
	quicBufPool.Put(bp)
	if err != nil {
		return 0, err
	}
	return len(p), nil
}

func (h *HoppingPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	bp := quicBufPool.Get().(*[]byte)
	defer func() { quicBufPool.Put(bp) }()
	need := len(p) + quicNonceSize + quicTagSize
	if cap(*bp) < need {
		*bp = make([]byte, 0, need)
	}
	buf := (*bp)[:need]
	for {
		n, addr, err := h.PacketConn.ReadFrom(buf)
		if err != nil {
			return 0, addr, err
		}
		if n <= quicNonceSize+quicTagSize {
			continue
		}
		nonce := buf[:quicNonceSize]
		ct := buf[quicNonceSize:n]
		plain, err := h.rxAEAD.Open(p[:0], nonce, ct, nil)
		if err != nil {
			continue // silent drop of unauthenticated / scanner UDP probes
		}
		retAddr := addr
		if h.isClient && h.hopper != nil && h.virtRemote != nil {
			retAddr = h.virtRemote
		}
		return len(plain), retAddr, nil
	}
}

func (h *HoppingPacketConn) Close() error {
	h.stopOnce.Do(func() { close(h.stopCh) })
	return h.PacketConn.Close()
}

type QUICTransport struct {
	c2sKey     []byte
	s2cKey     []byte
	sni        string
	packetSize uint16
	hopper     *PortHopper
	bus        *core.EventBus
	tlsCert    *tls.Certificate
	profile    *autotune.Profile
}

func NewQUICTransport(c2sKey, s2cKey []byte, sni string, packetSize int, hopper *PortHopper, bus *core.EventBus, cert *tls.Certificate) *QUICTransport {
	if sni == "" {
		sni = "mirror.init7.net"
	}
	// Cap at 1350B so +28B AEAD overhead stays <= 1378B (safe on 1420B/PPPoE links)
	ps := uint16(1200)
	if packetSize >= 1200 && packetSize <= 1350 {
		ps = uint16(packetSize)
	} else if packetSize > 1350 {
		ps = 1350
	}
	return &QUICTransport{
		c2sKey:     append([]byte(nil), c2sKey...),
		s2cKey:     append([]byte(nil), s2cKey...),
		sni:        sni,
		packetSize: ps,
		hopper:     hopper,
		bus:        bus,
		tlsCert:    cert,
	}
}

func (t *QUICTransport) SetProfile(p autotune.Profile) {
	cp := p
	t.profile = &cp
}

func (t *QUICTransport) Name() core.ProtocolType { return core.ProtoQUIC }

func (t *QUICTransport) sockBuf() int {
	if t.profile != nil && t.profile.UDPSockBufBytes > 0 {
		return t.profile.UDPSockBufBytes
	}
	return core.DefaultUDPSockBuf
}

func (t *QUICTransport) poolSize() int {
	if t.profile != nil && t.profile.QUICConns > 0 {
		return t.profile.QUICConns
	}
	return 2
}

func (t *QUICTransport) quicCfg() *quic.Config {
	initStream := uint64(2 * 1024 * 1024)
	maxStream := uint64(16 * 1024 * 1024)
	initConn := uint64(8 * 1024 * 1024)
	maxConn := uint64(64 * 1024 * 1024)
	maxStreams := int64(4096)
	if t.profile != nil {
		if t.profile.QUICInitStreamWin > 0 {
			initStream = uint64(t.profile.QUICInitStreamWin)
		}
		if t.profile.QUICMaxStreamWin > 0 {
			maxStream = uint64(t.profile.QUICMaxStreamWin)
		}
		if t.profile.QUICInitConnWin > 0 {
			initConn = uint64(t.profile.QUICInitConnWin)
		}
		if t.profile.QUICMaxConnWin > 0 {
			maxConn = uint64(t.profile.QUICMaxConnWin)
		}
		if t.profile.QUICMaxStreams > 0 {
			maxStreams = t.profile.QUICMaxStreams
		}
	}
	return &quic.Config{
		EnableDatagrams:                true,
		MaxIncomingStreams:             maxStreams,
		InitialPacketSize:              t.packetSize,
		DisablePathMTUDiscovery:        true,
		MaxIdleTimeout:                 30 * time.Second,
		KeepAlivePeriod:                10 * time.Second,
		InitialStreamReceiveWindow:     initStream,
		MaxStreamReceiveWindow:         maxStream,
		InitialConnectionReceiveWindow: initConn,
		MaxConnectionReceiveWindow:     maxConn,
	}
}

func (t *QUICTransport) dialOne(ctx context.Context, udpAddr *net.UDPAddr, sid [8]byte) (*quic.Conn, *quic.Transport, *HoppingPacketConn, error) {
	sb := t.sockBuf()
	lc := net.ListenConfig{Control: core.SocketControl(true, sb, 0)}
	rawPC, err := lc.ListenPacket(ctx, "udp", ":0")
	if err != nil {
		return nil, nil, nil, err
	}
	wrappedPC, err := NewHoppingPacketConn(rawPC, t.c2sKey, t.s2cKey, t.hopper, udpAddr, true, t.bus, sb)
	if err != nil {
		_ = rawPC.Close()
		return nil, nil, nil, err
	}
	tr := &quic.Transport{Conn: wrappedPC}

	// Always pass the stable udpAddr to quic-go; HoppingPacketConn rewrites
	// the wire destination port on WriteTo and restores virtRemote on ReadFrom!
	tlsConf := &tls.Config{
		ServerName:         t.sni,
		InsecureSkipVerify: true,
		MinVersion:         tls.VersionTLS13,
		NextProtos:         []string{"h3"},
	}
	qConn, err := tr.Dial(ctx, udpAddr, tlsConf, t.quicCfg())
	if err != nil {
		_ = tr.Close()
		_ = wrappedPC.Close()
		return nil, nil, nil, fmt.Errorf("quic dial: %w", err)
	}
	if err := sendQUICHello(ctx, qConn, sid); err != nil {
		_ = qConn.CloseWithError(0, "hello failed")
		_ = tr.Close()
		_ = wrappedPC.Close()
		return nil, nil, nil, fmt.Errorf("quic hello: %w", err)
	}
	return qConn, tr, wrappedPC, nil
}

func sendQUICHello(ctx context.Context, qConn *quic.Conn, sid [8]byte) error {
	hCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	st, err := qConn.OpenStreamSync(hCtx)
	if err != nil {
		return err
	}
	defer func() {
		st.CancelRead(0)
		_ = st.Close()
	}()
	_ = st.SetDeadline(time.Now().Add(5 * time.Second))
	var hello [quicPoolHelloLen]byte
	hello[0] = quicPoolMagic
	copy(hello[1:9], sid[:])
	if _, err := st.Write(hello[:]); err != nil {
		return err
	}
	var ack [1]byte
	if _, err := io.ReadFull(st, ack[:]); err != nil {
		return err
	}
	if ack[0] != quicPoolAck {
		return errors.New("bad quic ack")
	}
	return nil
}

func readQUICHello(ctx context.Context, qConn *quic.Conn) ([8]byte, error) {
	var sid [8]byte
	hCtx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	st, err := qConn.AcceptStream(hCtx)
	if err != nil {
		return sid, err
	}
	defer func() {
		st.CancelRead(0)
		_ = st.Close()
	}()
	_ = st.SetDeadline(time.Now().Add(5 * time.Second))
	var hello [quicPoolHelloLen]byte
	if _, err := io.ReadFull(st, hello[:]); err != nil {
		return sid, err
	}
	if hello[0] != quicPoolMagic {
		return sid, errors.New("unexpected quic magic")
	}
	copy(sid[:], hello[1:9])
	if _, err := st.Write([]byte{quicPoolAck}); err != nil {
		return sid, err
	}
	return sid, nil
}

func (t *QUICTransport) Dial(ctx context.Context, addr string) (core.Session, error) {
	udpAddr, err := net.ResolveUDPAddr("udp", addr)
	if err != nil {
		return nil, err
	}
	sid := randomSessionID()
	c0, tr0, pc0, err := t.dialOne(ctx, udpAddr, sid)
	if err != nil {
		return nil, err
	}
	sess := newQUICPoolSession(sid, udpAddr, t)
	sess.addConn(c0, tr0, pc0)

	total := t.poolSize()
	var wg sync.WaitGroup
	for i := 1; i < total; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			select {
			case <-time.After(time.Duration(100*idx) * time.Millisecond):
			case <-ctx.Done():
				return
			}
			if c, tr, pc, err := t.dialOne(ctx, udpAddr, sid); err == nil {
				sess.addConn(c, tr, pc)
			}
		}(i)
	}
	wg.Wait()
	sess.startSelfHeal()
	return sess, nil
}

func (t *QUICTransport) Listen(ctx context.Context, addr string) (core.Listener, error) {
	if t.tlsCert == nil {
		return nil, errors.New("tls certificate required for quic listener")
	}
	sb := t.sockBuf()
	lc := net.ListenConfig{Control: core.SocketControl(true, sb, 0)}
	rawPC, err := lc.ListenPacket(ctx, "udp", addr)
	if err != nil {
		return nil, err
	}
	wrappedPC, err := NewHoppingPacketConn(rawPC, t.c2sKey, t.s2cKey, t.hopper, nil, false, t.bus, sb)
	if err != nil {
		_ = rawPC.Close()
		return nil, err
	}
	tr := &quic.Transport{Conn: wrappedPC}
	tlsConf := &tls.Config{
		Certificates: []tls.Certificate{*t.tlsCert},
		NextProtos:   []string{"h3"},
		MinVersion:   tls.VersionTLS13,
	}
	ln, err := tr.Listen(tlsConf, t.quicCfg())
	if err != nil {
		_ = tr.Close()
		_ = wrappedPC.Close()
		return nil, err
	}
	ql := &quicListener{
		ln:         ln,
		tr:         tr,
		pc:         wrappedPC,
		pools:      make(map[[8]byte]*QUICPoolSession),
		closedSIDs: make(map[[8]byte]time.Time),
		readyCh:    make(chan core.Session, 32),
		closed:     make(chan struct{}),
	}
	go ql.acceptLoop(ctx)
	return ql, nil
}

type quicListener struct {
	ln         *quic.Listener
	tr         *quic.Transport
	pc         *HoppingPacketConn
	mu         sync.Mutex
	pools      map[[8]byte]*QUICPoolSession
	closedSIDs map[[8]byte]time.Time
	readyCh    chan core.Session
	closed     chan struct{}
	once       sync.Once
}

func (l *quicListener) acceptLoop(ctx context.Context) {
	for {
		conn, err := l.ln.Accept(ctx)
		if err != nil {
			select {
			case <-l.closed:
			default:
				_ = l.Close()
			}
			return
		}
		go l.handleConn(ctx, conn)
	}
}

func (l *quicListener) handleConn(ctx context.Context, conn *quic.Conn) {
	sid, err := readQUICHello(ctx, conn)
	if err != nil {
		_ = conn.CloseWithError(0, "hello error")
		return
	}
	l.mu.Lock()
	if exp, dead := l.closedSIDs[sid]; dead && time.Now().Before(exp) {
		l.mu.Unlock()
		_ = conn.CloseWithError(0, "session already closed")
		return
	}
	pool, exists := l.pools[sid]
	if !exists {
		pool = newQUICPoolSession(sid, nil, nil)
		l.pools[sid] = pool
		go func(id [8]byte, p *QUICPoolSession) {
			<-p.Done()
			l.mu.Lock()
			if l.pools[id] == p {
				delete(l.pools, id)
			}
			l.closedSIDs[id] = time.Now().Add(5 * time.Minute)
			l.mu.Unlock()
		}(sid, pool)
	}
	l.mu.Unlock()

	pool.addConn(conn, nil, nil)
	if !exists {
		select {
		case l.readyCh <- pool:
		case <-l.closed:
			_ = pool.Close()
		case <-ctx.Done():
			_ = pool.Close()
		}
	}
}

func (l *quicListener) Accept(ctx context.Context) (core.Session, error) {
	select {
	case s := <-l.readyCh:
		return s, nil
	case <-l.closed:
		return nil, net.ErrClosed
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (l *quicListener) Close() error {
	var err error
	l.once.Do(func() {
		close(l.closed)
		_ = l.ln.Close()
		_ = l.tr.Close()
		err = l.pc.Close()
	})
	return err
}

type quicMember struct {
	conn      *quic.Conn
	transport *quic.Transport
	pktConn   *HoppingPacketConn
	dead      atomic.Bool
}

func (m *quicMember) closeMember() {
	if m.dead.Swap(true) {
		return
	}
	_ = m.conn.CloseWithError(0, "shutdown")
	if m.transport != nil {
		_ = m.transport.Close()
	}
	if m.pktConn != nil {
		_ = m.pktConn.Close()
	}
}

type QUICPoolSession struct {
	id           [8]byte
	remoteAddr   *net.UDPAddr
	tr           *QUICTransport
	mu           sync.Mutex
	members      []*quicMember
	snap         atomic.Pointer[[]*quicMember]
	rr           atomic.Uint64
	draining     atomic.Bool
	activeStream atomic.Int64
	acceptCh     chan net.Conn
	ctx          context.Context
	cancel       context.CancelFunc
	closed       chan struct{}
	once         sync.Once
}

func newQUICPoolSession(id [8]byte, remote *net.UDPAddr, tr *QUICTransport) *QUICPoolSession {
	ctx, cancel := context.WithCancel(context.Background())
	s := &QUICPoolSession{
		id:         id,
		remoteAddr: remote,
		tr:         tr,
		acceptCh:   make(chan net.Conn, 1024),
		ctx:        ctx,
		cancel:     cancel,
		closed:     make(chan struct{}),
	}
	empty := make([]*quicMember, 0)
	s.snap.Store(&empty)
	return s
}

func (s *QUICPoolSession) ID() [8]byte                 { return s.id }
func (s *QUICPoolSession) Protocol() core.ProtocolType { return core.ProtoQUIC }
func (s *QUICPoolSession) Done() <-chan struct{}       { return s.closed }

func (s *QUICPoolSession) publishLocked() {
	cp := make([]*quicMember, len(s.members))
	copy(cp, s.members)
	s.snap.Store(&cp)
}

func (s *QUICPoolSession) addConn(conn *quic.Conn, tr *quic.Transport, pc *HoppingPacketConn) {
	m := &quicMember{conn: conn, transport: tr, pktConn: pc}
	s.mu.Lock()
	select {
	case <-s.closed:
		s.mu.Unlock()
		m.closeMember()
		return
	default:
	}
	s.members = append(s.members, m)
	s.publishLocked()
	s.mu.Unlock()

	go func() {
		for {
			st, err := m.conn.AcceptStream(s.ctx)
			if err != nil {
				return
			}
			wrapped := s.wrapStream(st, m.conn)
			select {
			case s.acceptCh <- wrapped:
			case <-s.closed:
				_ = wrapped.Close()
				return
			}
		}
	}()
	go func() {
		select {
		case <-m.conn.Context().Done():
			m.closeMember()
			s.removeMember(m)
		case <-s.closed:
			m.closeMember()
		}
	}()
}

func (s *QUICPoolSession) removeMember(target *quicMember) {
	s.mu.Lock()
	for i, m := range s.members {
		if m == target {
			s.members = append(s.members[:i], s.members[i+1:]...)
			break
		}
	}
	s.publishLocked()
	empty := len(s.members) == 0 && s.tr == nil
	s.mu.Unlock()
	if empty {
		_ = s.Close()
	}
}

func (s *QUICPoolSession) startSelfHeal() {
	if s.tr == nil || s.remoteAddr == nil {
		return
	}
	go func() {
		tk := time.NewTicker(8 * time.Second)
		defer tk.Stop()
		for {
			select {
			case <-s.closed:
				return
			case <-tk.C:
				if s.draining.Load() {
					return
				}
				missing := s.tr.poolSize() - s.LiveLanes()
				if missing <= 0 {
					continue
				}
				dCtx, cancel := context.WithTimeout(s.ctx, 8*time.Second)
				c, tr, pc, err := s.tr.dialOne(dCtx, s.remoteAddr, s.id)
				cancel()
				if err == nil {
					s.addConn(c, tr, pc)
				}
			}
		}
	}()
}

func (s *QUICPoolSession) LiveLanes() int {
	snap := s.snap.Load()
	if snap == nil {
		return 0
	}
	n := 0
	for _, m := range *snap {
		if !m.dead.Load() {
			n++
		}
	}
	return n
}

func (s *QUICPoolSession) ProbeLanes(ctx context.Context, probe core.LaneProbeFunc) (alive, total int, avgRTT time.Duration, err error) {
	snap := s.snap.Load()
	if snap == nil || len(*snap) == 0 {
		return 0, 0, 0, errors.New("no live quic members")
	}
	members := *snap
	var (
		wg      sync.WaitGroup
		mu      sync.Mutex
		rttSum  time.Duration
		lastErr error
	)
	for _, m := range members {
		wg.Add(1)
		go func(mem *quicMember) {
			defer wg.Done()
			st, oerr := mem.conn.OpenStreamSync(ctx)
			if oerr != nil {
				mem.closeMember()
				s.removeMember(mem)
				mu.Lock()
				lastErr = oerr
				mu.Unlock()
				return
			}
			wrapped := s.wrapStream(st, mem.conn)
			rtt, perr := probe(ctx, wrapped)
			_ = wrapped.Close()
			if perr != nil {
				mem.closeMember()
				s.removeMember(mem)
				mu.Lock()
				lastErr = perr
				mu.Unlock()
				return
			}
			mu.Lock()
			alive++
			rttSum += rtt
			mu.Unlock()
		}(m)
	}
	wg.Wait()
	if alive == 0 {
		if lastErr == nil {
			lastErr = errors.New("all quic members failed probe")
		}
		return 0, len(members), 0, lastErr
	}
	return alive, len(members), rttSum / time.Duration(alive), nil
}

func (s *QUICPoolSession) wrapStream(st *quic.Stream, conn *quic.Conn) net.Conn {
	s.activeStream.Add(1)
	return &quicStreamConn{Stream: st, conn: conn, sess: s}
}

func (s *QUICPoolSession) OpenControlStream(ctx context.Context) (net.Conn, error) {
	return s.OpenStream(ctx)
}

func (s *QUICPoolSession) OpenStream(ctx context.Context) (net.Conn, error) {
	if s.draining.Load() {
		return nil, errors.New("quic session draining")
	}
	snap := s.snap.Load()
	if snap == nil || len(*snap) == 0 {
		return nil, errors.New("quic session unavailable")
	}
	members := *snap
	start := int(s.rr.Add(1)) % len(members)
	var lastErr error
	for i := 0; i < len(members); i++ {
		m := members[(start+i)%len(members)]
		if m.dead.Load() {
			continue
		}
		st, err := m.conn.OpenStreamSync(ctx)
		if err == nil {
			return s.wrapStream(st, m.conn), nil
		}
		lastErr = err
	}
	if lastErr == nil {
		lastErr = errors.New("quic session unavailable")
	}
	return nil, lastErr
}

func (s *QUICPoolSession) AcceptStream(ctx context.Context) (net.Conn, error) {
	select {
	case st := <-s.acceptCh:
		return st, nil
	case <-s.closed:
		return nil, io.EOF
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (s *QUICPoolSession) Drain(timeout time.Duration) error {
	s.draining.Store(true)
	dl := time.NewTimer(timeout)
	defer dl.Stop()
	tk := time.NewTicker(100 * time.Millisecond)
	defer tk.Stop()
	for s.activeStream.Load() > 0 {
		select {
		case <-dl.C:
			return s.Close()
		case <-s.closed:
			return nil
		case <-tk.C:
		}
	}
	return s.Close()
}

func (s *QUICPoolSession) Close() error {
	s.once.Do(func() {
		close(s.closed)
		s.cancel()
		s.mu.Lock()
		members := s.members
		s.members = nil
		s.publishLocked()
		s.mu.Unlock()
		for _, m := range members {
			m.closeMember()
		}
	})
	return nil
}

type quicStreamConn struct {
	*quic.Stream
	conn     *quic.Conn
	sess     *QUICPoolSession
	closed   atomic.Bool
	wrClosed atomic.Bool
	done     sync.Once
}

func (q *quicStreamConn) release() { q.done.Do(func() { q.sess.activeStream.Add(-1) }) }
func (q *quicStreamConn) CloseWrite() error {
	if q.wrClosed.Swap(true) {
		return nil
	}
	return q.Stream.Close()
}
func (q *quicStreamConn) Close() error {
	if q.closed.Swap(true) {
		return nil
	}
	q.Stream.CancelRead(0)
	var err error
	if !q.wrClosed.Swap(true) {
		err = q.Stream.Close()
	}
	q.release()
	return err
}
func (q *quicStreamConn) Abort() {
	q.closed.Store(true)
	q.wrClosed.Store(true)
	q.Stream.CancelRead(quicStreamAbort)
	q.Stream.CancelWrite(quicStreamAbort)
	q.release()
}
func (q *quicStreamConn) LocalAddr() net.Addr  { return q.conn.LocalAddr() }
func (q *quicStreamConn) RemoteAddr() net.Addr { return q.conn.RemoteAddr() }
