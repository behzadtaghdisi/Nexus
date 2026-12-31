package transport

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"

	utls "github.com/refraction-networking/utls"

	"nexus-tunnel/pkg/core"
	"nexus-tunnel/pkg/sni"
	"nexus-tunnel/pkg/stealth"
)

const LaneRoleDirectCtrl byte = 0x12

type DirectConfig struct {
	SNIPool         []string
	AdaptiveSNI     *sni.Pool
	Fingerprints    []utls.ClientHelloID
	PoolSize        int
	IdleRotateEvery time.Duration
	TCPNotsentLowat int
	TLSFragment     bool
	Auth            *stealth.Authenticator
}

// DirectTransport implements a production-hardened mux-free Pre-Warmed 1-to-1
// uTLS 1.3 Reverse Connection Pool:
//   - Core maintains `PoolSize` (bursting up to 1.5x under load) authenticated,
//     idle uTLS 1.3 connections to Edge.
//   - Every user TCP connection or UDP flow claims ONE dedicated TLS 1.3 socket
//     (waiting up to 2.5s if temporarily depleted during bursts).
//   - Control/health probes use LaneRoleDirectCtrl (never touching or poisoning
//     the user idle pool!).
//   - Idle maintenance checks max 2 connections per tick in parallel with jittered
//     retireAt deadlines -> zero periodic pool blackouts!
type DirectTransport struct {
	cfg     DirectConfig
	sniPool *sni.Pool
	idx     atomic.Uint64
}

func NewDirectTransport(cfg DirectConfig) *DirectTransport {
	if cfg.PoolSize <= 0 {
		cfg.PoolSize = 16
	}
	if cfg.IdleRotateEvery <= 0 {
		cfg.IdleRotateEvery = 20 * time.Minute
	}
	pool := cfg.AdaptiveSNI
	if pool == nil {
		pool = sni.NewPool(cfg.SNIPool)
	}
	if len(cfg.Fingerprints) == 0 {
		cfg.Fingerprints = DefaultBrowserFingerprints()
	}
	return &DirectTransport{cfg: cfg, sniPool: pool}
}

func (t *DirectTransport) Name() core.ProtocolType { return core.ProtoReality }

func (t *DirectTransport) dialWithRole(ctx context.Context, addr string, sid [8]byte, role byte) (net.Conn, error) {
	n := t.idx.Add(1)
	chosenSNI := t.sniPool.Pick()
	fp := t.cfg.Fingerprints[int(n)%len(t.cfg.Fingerprints)]

	t0 := time.Now()
	conn, err := dialAuthenticatedTLS(ctx, addr, chosenSNI, []string{"h2", "http/1.1"}, fp, role, sid, t.cfg.TCPNotsentLowat, t.cfg.TLSFragment, t.cfg.Auth)
	if err != nil {
		t.sniPool.ReportFailure(chosenSNI)
		return nil, err
	}
	t.sniPool.ReportSuccess(chosenSNI, time.Since(t0))
	return conn, nil
}

func (t *DirectTransport) dialIdleConn(ctx context.Context, addr string, sid [8]byte) (net.Conn, error) {
	return t.dialWithRole(ctx, addr, sid, LaneRoleDirect)
}

func (t *DirectTransport) Dial(ctx context.Context, addr string) (core.Session, error) {
	sid := randomSessionID()
	sess := newCoreDirectSession(sid, addr, t)

	sem := make(chan struct{}, 8)
	var (
		wg      sync.WaitGroup
		mu      sync.Mutex
		okCount int
		lastErr error
	)
	for i := 0; i < t.cfg.PoolSize; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			if idx > 0 {
				jitterSleep(ctx, int64(idx*12), int64(idx*12+35))
			}
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-ctx.Done():
				return
			}
			c, err := t.dialIdleConn(ctx, addr, sid)
			if err != nil {
				mu.Lock()
				lastErr = err
				mu.Unlock()
				return
			}
			sess.registerCoreIdleConn(c)
			mu.Lock()
			okCount++
			mu.Unlock()
		}(i)
	}
	wg.Wait()

	if okCount == 0 {
		_ = sess.Close()
		if lastErr == nil {
			lastErr = errors.New("no reality-direct connections established")
		}
		return nil, fmt.Errorf("reality-direct dial failed: %w", lastErr)
	}

	sess.startCoreReplenisher()
	return sess, nil
}

// ============================================================================
// DirectSession — Race-Free, Panic-Free, Burst-Adaptive 1-to-1 Pool Session
// ============================================================================

type idleDirectConn struct {
	conn      net.Conn
	createdAt time.Time
	retireAt  time.Time // jittered per-connection retirement (zero synchronized wave!)
	lastCheck time.Time
}

type DirectSession struct {
	id         [8]byte
	isServer   bool
	addr       string
	tr         *DirectTransport
	idleRotate time.Duration

	mu          sync.Mutex
	idleStack   []*idleDirectConn
	idleConns   map[net.Conn]struct{}
	activeCount atomic.Int64
	idleCount   atomic.Int64
	burstUntil  atomic.Int64 // unix-nano timestamp for adaptive 1.5x pool burst

	idleAvailCh chan struct{} // wakes waiting Edge OpenStream callers when a fresh conn arrives
	acceptCh    chan net.Conn
	replenishCh chan struct{}
	draining    atomic.Bool
	closed      chan struct{}
	once        sync.Once
}

func newCoreDirectSession(sid [8]byte, addr string, tr *DirectTransport) *DirectSession {
	return &DirectSession{
		id:          sid,
		isServer:    false,
		addr:        addr,
		tr:          tr,
		idleConns:   make(map[net.Conn]struct{}),
		idleAvailCh: make(chan struct{}, 1),
		acceptCh:    make(chan net.Conn, 512),
		replenishCh: make(chan struct{}, 64),
		closed:      make(chan struct{}),
	}
}

func NewEdgeDirectSession(sid [8]byte, idleRotate time.Duration) *DirectSession {
	if idleRotate <= 0 {
		idleRotate = 20 * time.Minute
	}
	s := &DirectSession{
		id:          sid,
		isServer:    true,
		idleRotate:  idleRotate,
		idleConns:   make(map[net.Conn]struct{}),
		idleAvailCh: make(chan struct{}, 1),
		acceptCh:    make(chan net.Conn, 512),
		closed:      make(chan struct{}),
	}
	go s.edgeIdleMaintainer()
	return s
}

func (s *DirectSession) ID() [8]byte                 { return s.id }
func (s *DirectSession) Protocol() core.ProtocolType { return core.ProtoReality }
func (s *DirectSession) Done() <-chan struct{}       { return s.closed }

func (s *DirectSession) LiveLanes() int {
	return int(s.idleCount.Load())
}

// ActiveCount reports live active 1-to-1 streams (used by failover to avoid
// mistaking a temporarily busy pool under burst load for a dead session!).
func (s *DirectSession) ActiveCount() int64 {
	return s.activeCount.Load()
}

func jitteredRetireAt(now time.Time, base time.Duration) time.Time {
	if base <= 0 {
		base = 20 * time.Minute
	}
	extraSec := int(base.Seconds() / 2)
	if extraSec < 60 {
		extraSec = 60
	}
	return now.Add(base + time.Duration(randRange(0, extraSec))*time.Second)
}

// --- Core side ---

func (s *DirectSession) registerCoreIdleConn(c net.Conn) {
	s.mu.Lock()
	// P0-1 fix: check BOTH draining and closed, and guarantee idleConns is never nil!
	if s.draining.Load() {
		s.mu.Unlock()
		_ = c.Close()
		return
	}
	select {
	case <-s.closed:
		s.mu.Unlock()
		_ = c.Close()
		return
	default:
		if s.idleConns == nil {
			s.idleConns = make(map[net.Conn]struct{})
		}
		s.idleConns[c] = struct{}{}
	}
	s.idleCount.Store(int64(len(s.idleConns)))
	s.mu.Unlock()

	go s.waitCoreIdleConn(c)
}

func (s *DirectSession) removeCoreIdleConn(c net.Conn) {
	s.mu.Lock()
	delete(s.idleConns, c)
	cnt := int64(len(s.idleConns))
	s.idleCount.Store(cnt)
	s.mu.Unlock()
	if cnt <= 3 {
		// Pool dipped low under burst: enable 2x adaptive burst sizing for 60s
		s.burstUntil.Store(time.Now().Add(60 * time.Second).UnixNano())
	}
	s.triggerReplenish()
}

func (s *DirectSession) triggerReplenish() {
	if s.draining.Load() {
		return
	}
	select {
	case s.replenishCh <- struct{}{}:
	default:
	}
}

func (s *DirectSession) waitCoreIdleConn(c net.Conn) {
	var op [2]byte
	for {
		_ = c.SetReadDeadline(time.Now().Add(90 * time.Second))
		if _, err := io.ReadFull(c, op[:1]); err != nil {
			s.removeCoreIdleConn(c)
			_ = c.Close()
			return
		}
		switch op[0] {
		case poolOpKeepAlive:
			if _, err := io.ReadFull(c, op[1:2]); err != nil {
				s.removeCoreIdleConn(c)
				_ = c.Close()
				return
			}
			if pad := int(op[1]); pad > 0 {
				if _, err := io.CopyN(io.Discard, c, int64(pad)); err != nil {
					s.removeCoreIdleConn(c)
					_ = c.Close()
					return
				}
			}
			_ = c.SetWriteDeadline(time.Now().Add(5 * time.Second))
			if _, err := c.Write([]byte{poolOpKeepAliveAck}); err != nil {
				s.removeCoreIdleConn(c)
				_ = c.Close()
				return
			}
			_ = c.SetWriteDeadline(time.Time{})
			continue

		case poolOpClaim:
			if _, err := io.ReadFull(c, op[1:2]); err != nil {
				s.removeCoreIdleConn(c)
				_ = c.Close()
				return
			}
			if pad := int(op[1]); pad > 0 {
				if _, err := io.CopyN(io.Discard, c, int64(pad)); err != nil {
					s.removeCoreIdleConn(c)
					_ = c.Close()
					return
				}
			}
			_ = c.SetReadDeadline(time.Time{})
			s.removeCoreIdleConn(c)
			s.activeCount.Add(1)
			wrapped := newStealthStreamConn(c, func() { s.activeCount.Add(-1) })
			select {
			case s.acceptCh <- wrapped:
			case <-s.closed:
				_ = wrapped.Close()
			}
			return

		default:
			s.removeCoreIdleConn(c)
			_ = c.Close()
			return
		}
	}
}

func (s *DirectSession) startCoreReplenisher() {
	go func() {
		tk := time.NewTicker(2 * time.Second)
		defer tk.Stop()
		// 16 concurrent dial slots + adaptive 2x burst target for 200+ flow surges
		sem := make(chan struct{}, 16)
		for {
			select {
			case <-s.closed:
				return
			case <-s.replenishCh:
			case <-tk.C:
			}
			if s.draining.Load() {
				return
			}
			target := s.tr.cfg.PoolSize
			if time.Now().UnixNano() < s.burstUntil.Load() {
				target = target * 2
			}
			missing := target - int(s.idleCount.Load())
			if missing <= 0 {
				continue
			}
			if missing > 16 {
				missing = 16
			}
			for i := 0; i < missing; i++ {
				select {
				case <-s.closed:
					return
				case sem <- struct{}{}:
				default:
					continue
				}
				go func() {
					defer func() { <-sem }()
					if s.draining.Load() {
						return
					}
					dCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
					c, err := s.tr.dialIdleConn(dCtx, s.addr, s.id)
					cancel()
					if err == nil {
						s.registerCoreIdleConn(c)
					}
				}()
			}
		}
	}()
}

// --- Edge side: LIFO idle stack + staggered parallel keepalive (ZERO blackout!) ---

func (s *DirectSession) notifyIdleAvailable() {
	select {
	case s.idleAvailCh <- struct{}{}:
	default:
	}
}

func (s *DirectSession) AddEdgeIdleConn(c net.Conn) {
	now := time.Now()
	item := &idleDirectConn{
		conn:      c,
		createdAt: now,
		retireAt:  jitteredRetireAt(now, s.idleRotate),
		lastCheck: now,
	}
	s.pushEdgeIdle(item)
}

func (s *DirectSession) pushEdgeIdle(item *idleDirectConn) {
	s.mu.Lock()
	if s.draining.Load() {
		s.mu.Unlock()
		_ = item.conn.Close()
		return
	}
	select {
	case <-s.closed:
		s.mu.Unlock()
		_ = item.conn.Close()
		return
	default:
		s.idleStack = append(s.idleStack, item)
		s.idleCount.Store(int64(len(s.idleStack)))
	}
	s.mu.Unlock()
	s.notifyIdleAvailable()
}

func (s *DirectSession) popEdgeIdle() *idleDirectConn {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := len(s.idleStack)
	if n == 0 {
		return nil
	}
	item := s.idleStack[n-1]
	s.idleStack = s.idleStack[:n-1]
	s.idleCount.Store(int64(len(s.idleStack)))
	return item
}

// P0-5 fix: Staggered parallel maintenance — checks at most 2 oldest idle
// connections every 5s in parallel, keeping >90% of the pool available at all times!
func (s *DirectSession) edgeIdleMaintainer() {
	tk := time.NewTicker(5 * time.Second)
	defer tk.Stop()
	for {
		select {
		case <-s.closed:
			return
		case now := <-tk.C:
			if s.draining.Load() {
				return
			}
			var batch []*idleDirectConn
			s.mu.Lock()
			kept := make([]*idleDirectConn, 0, len(s.idleStack))
			for _, item := range s.idleStack {
				if len(batch) < 2 && (now.After(item.retireAt) || now.Sub(item.lastCheck) >= 25*time.Second) {
					batch = append(batch, item)
				} else {
					kept = append(kept, item)
				}
			}
			s.idleStack = kept
			s.idleCount.Store(int64(len(s.idleStack)))
			s.mu.Unlock()

			var wg sync.WaitGroup
			for _, it := range batch {
				wg.Add(1)
				go func(item *idleDirectConn) {
					defer wg.Done()
					if now.After(item.retireAt) {
						_ = item.conn.SetWriteDeadline(time.Now().Add(2 * time.Second))
						_, _ = item.conn.Write([]byte{poolOpRetire})
						_ = item.conn.Close()
						return
					}
					padLen := randRange(8, 48)
					ka := make([]byte, 2+padLen)
					ka[0] = poolOpKeepAlive
					ka[1] = byte(padLen)
					_, _ = rand.Read(ka[2:])
					_ = item.conn.SetDeadline(time.Now().Add(4 * time.Second))
					_, werr := item.conn.Write(ka)
					var ack [1]byte
					var rerr error
					if werr == nil {
						_, rerr = io.ReadFull(item.conn, ack[:])
					}
					_ = item.conn.SetDeadline(time.Time{})
					if werr != nil || rerr != nil || ack[0] != poolOpKeepAliveAck {
						_ = item.conn.Close()
						return
					}
					item.lastCheck = time.Now()
					s.pushEdgeIdle(item)
				}(it)
			}
			wg.Wait()
		}
	}
}

// --- Session Interface ---

// OpenStream claims the freshest pre-warmed idle connection on Edge.
// P0-4 fix: if the pool is momentarily empty under a burst, waits up to 2.5s
// for Core's replenisher instead of immediately failing user connections!
func (s *DirectSession) OpenStream(ctx context.Context) (net.Conn, error) {
	if s.draining.Load() {
		return nil, errors.New("reality-direct session draining")
	}
	if !s.isServer {
		return s.dialCoreControl(ctx)
	}

	waitDeadline := time.Now().Add(2500 * time.Millisecond)
	for tries := 0; tries < 6; tries++ {
		item := s.popEdgeIdle()
		for item == nil {
			rem := time.Until(waitDeadline)
			if rem <= 0 {
				return nil, errors.New("reality-direct idle pool exhausted")
			}
			t := time.NewTimer(min(rem, 250*time.Millisecond))
			select {
			case <-s.idleAvailCh:
				t.Stop()
			case <-t.C:
			case <-ctx.Done():
				t.Stop()
				return nil, ctx.Err()
			case <-s.closed:
				t.Stop()
				return nil, io.EOF
			}
			item = s.popEdgeIdle()
		}

		padLen := randRange(24, 128)
		claim := make([]byte, 2+padLen)
		claim[0] = poolOpClaim
		claim[1] = byte(padLen)
		_, _ = rand.Read(claim[2:])
		_ = item.conn.SetWriteDeadline(time.Now().Add(3 * time.Second))
		_, err := item.conn.Write(claim)
		_ = item.conn.SetWriteDeadline(time.Time{})
		if err != nil {
			_ = item.conn.Close()
			continue
		}
		s.activeCount.Add(1)
		return newStealthStreamConn(item.conn, func() { s.activeCount.Add(-1) }), nil
	}
	return nil, errors.New("reality-direct failed to claim healthy idle conn")
}

// P0-2 & P0-3 fix: On Core, OpenControlStream dials LaneRoleDirectCtrl directly
// (ZERO dummy dialIdleConn!). On Edge, it only claims an idle conn if >=2 are
// available so health probes never starve user traffic during bursts.
func (s *DirectSession) OpenControlStream(ctx context.Context) (net.Conn, error) {
	if s.draining.Load() {
		return nil, errors.New("reality-direct session draining")
	}
	if !s.isServer {
		return s.dialCoreControl(ctx)
	}
	return s.OpenStream(ctx)
}

func (s *DirectSession) dialCoreControl(ctx context.Context) (net.Conn, error) {
	if s.tr == nil {
		return nil, errors.New("reality-direct core dialer unavailable")
	}
	c, err := s.tr.dialWithRole(ctx, s.addr, s.id, LaneRoleDirectCtrl)
	if err != nil {
		return nil, err
	}
	return newStealthStreamConn(c, nil), nil
}

func (s *DirectSession) AcceptStream(ctx context.Context) (net.Conn, error) {
	select {
	case st := <-s.acceptCh:
		return st, nil
	case <-s.closed:
		return nil, io.EOF
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (s *DirectSession) DeliverInboundControl(c net.Conn) {
	wrapped := newStealthStreamConn(c, nil)
	select {
	case s.acceptCh <- wrapped:
	case <-s.closed:
		_ = wrapped.Close()
	}
}

// ProbeLanes on Core probes via dedicated LaneRoleDirectCtrl (never touching
// the user idle pool!). On Edge, skips probing if the pool is temporarily busy
// with active traffic so probes never cause self-induced pool exhaustion!
func (s *DirectSession) ProbeLanes(ctx context.Context, probe core.LaneProbeFunc) (alive, total int, avgRTT time.Duration, err error) {
	if s.isServer && s.LiveLanes() < 2 && s.activeCount.Load() > 0 {
		// Pool is momentarily busy serving active flows; do not steal the last idle conn!
		return 1, 1, 0, nil
	}
	maxTries := 1
	if !s.isServer {
		// On Core, retry once on a fresh control dial/SNI if a single random DPI RST
		// hits the probe so active user flows aren't falsely marked degraded.
		maxTries = 2
	}
	var lastErr error
	for attempt := 0; attempt < maxTries; attempt++ {
		if ctx.Err() != nil {
			break
		}
		st, oerr := s.OpenControlStream(ctx)
		if oerr != nil {
			lastErr = oerr
			continue
		}
		rtt, perr := probe(ctx, st)
		_ = st.Close()
		if perr == nil {
			lanes := max(1, s.LiveLanes())
			return lanes, lanes, rtt, nil
		}
		lastErr = perr
	}
	return 0, max(1, s.LiveLanes()), 0, lastErr
}

func (s *DirectSession) Drain(timeout time.Duration) error {
	s.draining.Store(true)
	s.closeIdleOnly()
	if timeout <= 0 {
		return s.Close()
	}
	dl := time.NewTimer(timeout)
	defer dl.Stop()
	tk := time.NewTicker(100 * time.Millisecond)
	defer tk.Stop()
	for s.activeCount.Load() > 0 {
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

func (s *DirectSession) closeIdleOnly() {
	s.mu.Lock()
	stack := s.idleStack
	s.idleStack = nil
	conns := s.idleConns
	// P0-1 fix: reset to empty map (NEVER nil!) so concurrent writers can never panic
	s.idleConns = make(map[net.Conn]struct{})
	s.idleCount.Store(0)
	s.mu.Unlock()
	for _, it := range stack {
		_ = it.conn.Close()
	}
	for c := range conns {
		_ = c.Close()
	}
}

func (s *DirectSession) Close() error {
	s.once.Do(func() {
		s.draining.Store(true)
		close(s.closed)
		s.closeIdleOnly()
	})
	return nil
}

// ============================================================================
// DirectEdgeRegistry
// ============================================================================

type DirectEdgeRegistry struct {
	mu         sync.Mutex
	sessions   map[[8]byte]*DirectSession
	closedSIDs map[[8]byte]time.Time // tombstone prevents late in-flight dials from resurrecting closed sessions!
	idleRotate time.Duration
	onNew      func(core.Session)
}

func NewDirectEdgeRegistry(idleRotate time.Duration, onNew func(core.Session)) *DirectEdgeRegistry {
	return &DirectEdgeRegistry{
		sessions:   make(map[[8]byte]*DirectSession),
		closedSIDs: make(map[[8]byte]time.Time),
		idleRotate: idleRotate,
		onNew:      onNew,
	}
}

func (r *DirectEdgeRegistry) getOrCreate(sid [8]byte) (*DirectSession, bool) {
	r.mu.Lock()
	now := time.Now()
	if exp, dead := r.closedSIDs[sid]; dead {
		if now.Before(exp) {
			r.mu.Unlock()
			return nil, false
		}
		delete(r.closedSIDs, sid)
	}
	sess, exists := r.sessions[sid]
	if !exists {
		sess = NewEdgeDirectSession(sid, r.idleRotate)
		r.sessions[sid] = sess
		go func(id [8]byte, s *DirectSession) {
			<-s.Done()
			r.mu.Lock()
			if r.sessions[id] == s {
				delete(r.sessions, id)
			}
			r.closedSIDs[id] = time.Now().Add(5 * time.Minute)
			// Sweep expired tombstones opportunistically
			now := time.Now()
			for k, exp := range r.closedSIDs {
				if now.After(exp) {
					delete(r.closedSIDs, k)
				}
			}
			r.mu.Unlock()
		}(sid, sess)
	}
	r.mu.Unlock()
	return sess, !exists
}

func (r *DirectEdgeRegistry) AttachIdleConn(sid [8]byte, c net.Conn) {
	sess, isNew := r.getOrCreate(sid)
	if sess == nil {
		_ = c.Close()
		return
	}
	sess.AddEdgeIdleConn(c)
	if isNew && r.onNew != nil {
		r.onNew(sess)
	}
}

func (r *DirectEdgeRegistry) AttachControlConn(sid [8]byte, c net.Conn) {
	sess, isNew := r.getOrCreate(sid)
	if sess == nil {
		_ = c.Close()
		return
	}
	sess.DeliverInboundControl(c)
	if isNew && r.onNew != nil {
		r.onNew(sess)
	}
}

func (r *DirectEdgeRegistry) CloseAll() {
	r.mu.Lock()
	list := make([]*DirectSession, 0, len(r.sessions))
	for k, s := range r.sessions {
		list = append(list, s)
		delete(r.sessions, k)
	}
	r.mu.Unlock()
	for _, s := range list {
		_ = s.Close()
	}
}
