package transport

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"sync"
	"sync/atomic"
	"time"

	utls "github.com/refraction-networking/utls"
	"golang.org/x/net/http2"

	"nexus-tunnel/pkg/core"
	"nexus-tunnel/pkg/sni"
	"nexus-tunnel/pkg/stealth"
)

var defaultXHTTP2Paths = []string{
	"/api/v2/assets/feed",
	"/cdn/static/bundles",
	"/v1/metrics/collect",
	"/content/chunks/live",
}

type XHTTP2Config struct {
	SNIPool         []string
	AdaptiveSNI     *sni.Pool
	Path            string
	Host            string
	Fingerprints    []utls.ClientHelloID
	H2Conns         int
	IdleStreams     int
	TCPNotsentLowat int
	TLSFragment     bool
	Auth            *stealth.Authenticator
}

type XHTTP2Transport struct {
	cfg     XHTTP2Config
	sniPool *sni.Pool
	idx     atomic.Uint64
}

func NewXHTTP2Transport(cfg XHTTP2Config) *XHTTP2Transport {
	if cfg.H2Conns <= 0 {
		cfg.H2Conns = 4
	}
	if cfg.IdleStreams <= 0 {
		cfg.IdleStreams = 12
	}
	pool := cfg.AdaptiveSNI
	if pool == nil {
		pool = sni.NewPool(cfg.SNIPool)
	}
	if len(cfg.Fingerprints) == 0 {
		cfg.Fingerprints = DefaultBrowserFingerprints()
	}
	return &XHTTP2Transport{cfg: cfg, sniPool: pool}
}

func (t *XHTTP2Transport) Name() core.ProtocolType { return core.ProtoXHTTP }

type h2Lane struct {
	id          uint64
	h2c         *http2.ClientConn
	raw         net.Conn
	sni         string
	ua          string
	activeIdle  atomic.Int64
	activeFlows atomic.Int64
	consecFails atomic.Int32 // P0-7 fix: require >=3 consecutive fails before evicting!
	draining    atomic.Bool
	dead        atomic.Bool
	closeOnce   sync.Once
}

func (l *h2Lane) close() {
	l.closeOnce.Do(func() {
		l.dead.Store(true)
		_ = l.h2c.Close()
		_ = l.raw.Close()
	})
}

// drainAndClose removes the lane from new stream selection first and gives
// active downloads/SSH up to grace before closing the underlying H2 TCP conn.
func (l *h2Lane) drainAndClose(grace time.Duration) {
	if l.draining.Swap(true) {
		return
	}
	go func() {
		dl := time.Now().Add(grace)
		for l.activeFlows.Load() > 0 && time.Now().Before(dl) {
			time.Sleep(250 * time.Millisecond)
		}
		l.close()
	}()
}

func (t *XHTTP2Transport) dialH2Lane(ctx context.Context, addr string, sid [8]byte) (*h2Lane, error) {
	n := t.idx.Add(1)
	chosenSNI := t.sniPool.Pick()
	fp := t.cfg.Fingerprints[int(n)%len(t.cfg.Fingerprints)]

	t0 := time.Now()
	uConn, err := dialAuthenticatedTLS(ctx, addr, chosenSNI, []string{"h2"}, fp, LaneRoleXHTTP2, sid, t.cfg.TCPNotsentLowat, t.cfg.TLSFragment, t.cfg.Auth)
	if err != nil {
		t.sniPool.ReportFailure(chosenSNI)
		return nil, fmt.Errorf("xhttp-h2 %w", err)
	}
	t.sniPool.ReportSuccess(chosenSNI, time.Since(t0))

	h2Tr := &http2.Transport{
		ReadIdleTimeout: 15 * time.Second,
		PingTimeout:     10 * time.Second,
	}
	h2c, err := h2Tr.NewClientConn(uConn)
	if err != nil {
		_ = uConn.Close()
		return nil, fmt.Errorf("xhttp-h2 client conn: %w", err)
	}
	return &h2Lane{
		id:  n,
		h2c: h2c,
		raw: uConn,
		sni: chosenSNI,
		ua:  userAgentForFingerprint(fp),
	}, nil
}

func (t *XHTTP2Transport) openH2Stream(ctx, sessCtx context.Context, lane *h2Lane, mode string) (*h2ClientStreamConn, error) {
	host := t.cfg.Host
	if host == "" {
		host = lane.sni
	}
	p := t.cfg.Path
	if p == "" {
		p = defaultXHTTP2Paths[int(t.idx.Add(1))%len(defaultXHTTP2Paths)]
	}

	reqCtx, reqCancel := context.WithCancel(sessCtx)
	pr, pw := io.Pipe()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, "https://"+host+p, pr)
	if err != nil {
		reqCancel()
		return nil, err
	}
	req.Header.Set("User-Agent", lane.ua)
	req.Header.Set("Content-Type", "application/octet-stream")
	req.Header.Set("Accept-Language", "en-US,en;q=0.9")
	req.Header.Set("Origin", "https://"+host)
	req.Header.Set("Referer", fmt.Sprintf("https://%s/app/%s", host, randomHexID(4)))
	req.Header.Set("Cookie", fmt.Sprintf("_ch=%s; _ctx=%s", mode, randomAlnum(48, 160)))
	req.Header.Set("Sec-Fetch-Mode", "cors")
	req.Header.Set("Sec-Fetch-Site", "same-origin")

	type res struct {
		resp *http.Response
		err  error
	}
	ch := make(chan res, 1)
	go func() {
		r, err := lane.h2c.RoundTrip(req)
		ch <- res{r, err}
	}()

	var resp *http.Response
	select {
	case r := <-ch:
		if r.err != nil {
			reqCancel()
			_ = pw.Close()
			return nil, r.err
		}
		resp = r.resp
	case <-ctx.Done():
		reqCancel()
		_ = pw.CloseWithError(ctx.Err())
		go func() {
			if r := <-ch; r.resp != nil {
				_ = r.resp.Body.Close()
			}
		}()
		return nil, ctx.Err()
	case <-sessCtx.Done():
		reqCancel()
		_ = pw.Close()
		return nil, io.EOF
	}

	if resp.StatusCode != http.StatusOK {
		_ = resp.Body.Close()
		_ = pw.Close()
		reqCancel()
		return nil, fmt.Errorf("xhttp-h2 status %d", resp.StatusCode)
	}

	c := &h2ClientStreamConn{
		r:      resp.Body,
		w:      pw,
		local:  lane.raw.LocalAddr(),
		remote: lane.raw.RemoteAddr(),
		cancel: reqCancel,
	}
	c.dl.abort[0] = func() { _ = c.r.Close() }
	c.dl.abort[1] = func() { _ = c.w.CloseWithError(os.ErrDeadlineExceeded) }
	return c, nil
}

func (t *XHTTP2Transport) Dial(ctx context.Context, addr string) (core.Session, error) {
	sid := randomSessionID()
	sess := newCoreXHTTP2Session(sid, addr, t)

	var (
		wg      sync.WaitGroup
		mu      sync.Mutex
		okCount int
		lastErr error
	)
	for i := 0; i < t.cfg.H2Conns; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			if idx > 0 {
				jitterSleep(ctx, int64(idx*25), int64(idx*25+55))
			}
			lane, err := t.dialH2Lane(ctx, addr, sid)
			if err != nil {
				mu.Lock()
				lastErr = err
				mu.Unlock()
				return
			}
			sess.addCoreLane(lane)
			mu.Lock()
			okCount++
			mu.Unlock()
		}(i)
	}
	wg.Wait()

	if okCount == 0 {
		_ = sess.Close()
		if lastErr == nil {
			lastErr = errors.New("no xhttp-h2 connections established")
		}
		return nil, fmt.Errorf("xhttp-h2 dial failed: %w", lastErr)
	}

	sess.fillInitialIdleStreams(ctx)
	sess.startCoreMaintainer()
	return sess, nil
}

// ============================================================================
// XHTTP2Session — Production-Hardened Native HTTP/2 Pool Session
// ============================================================================

type XHTTP2Session struct {
	id       [8]byte
	isServer bool
	addr     string
	tr       *XHTTP2Transport

	mu        sync.Mutex
	lanes     []*h2Lane
	edgeIdle  []*idleDirectConn
	laneRR    atomic.Uint64
	idleCount atomic.Int64
	activeCnt atomic.Int64

	idleAvailCh chan struct{}
	acceptCh    chan net.Conn
	replenishCh chan struct{}
	draining    atomic.Bool
	ctx         context.Context
	cancel      context.CancelFunc
	closed      chan struct{}
	once        sync.Once
}

func newCoreXHTTP2Session(sid [8]byte, addr string, tr *XHTTP2Transport) *XHTTP2Session {
	ctx, cancel := context.WithCancel(context.Background())
	return &XHTTP2Session{
		id:          sid,
		isServer:    false,
		addr:        addr,
		tr:          tr,
		idleAvailCh: make(chan struct{}, 1),
		acceptCh:    make(chan net.Conn, 512),
		replenishCh: make(chan struct{}, 64),
		ctx:         ctx,
		cancel:      cancel,
		closed:      make(chan struct{}),
	}
}

func NewEdgeXHTTP2Session(sid [8]byte) *XHTTP2Session {
	ctx, cancel := context.WithCancel(context.Background())
	s := &XHTTP2Session{
		id:          sid,
		isServer:    true,
		idleAvailCh: make(chan struct{}, 1),
		acceptCh:    make(chan net.Conn, 512),
		ctx:         ctx,
		cancel:      cancel,
		closed:      make(chan struct{}),
	}
	go s.edgeIdleKeeper()
	return s
}

func (s *XHTTP2Session) ID() [8]byte                 { return s.id }
func (s *XHTTP2Session) Protocol() core.ProtocolType { return core.ProtoXHTTP }
func (s *XHTTP2Session) Done() <-chan struct{}       { return s.closed }

func (s *XHTTP2Session) LiveLanes() int {
	if s.isServer {
		return int(s.idleCount.Load())
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for _, l := range s.lanes {
		if !l.dead.Load() && !l.draining.Load() {
			n++
		}
	}
	return n
}

func (s *XHTTP2Session) addCoreLane(l *h2Lane) {
	s.mu.Lock()
	if s.draining.Load() {
		s.mu.Unlock()
		l.close()
		return
	}
	select {
	case <-s.closed:
		s.mu.Unlock()
		l.close()
		return
	default:
		s.lanes = append(s.lanes, l)
	}
	s.mu.Unlock()
}

// P0-7 fix: Record failure against a lane; only retire & gracefully drain after
// >=3 consecutive failures (or if the underlying H2 ClientConn is already closed).
func (s *XHTTP2Session) recordLaneFailure(target *h2Lane) {
	fails := target.consecFails.Add(1)
	if fails < 3 && target.h2c.CanTakeNewRequest() {
		return
	}
	s.mu.Lock()
	for i, l := range s.lanes {
		if l == target {
			s.lanes = append(s.lanes[:i], s.lanes[i+1:]...)
			break
		}
	}
	s.mu.Unlock()
	target.drainAndClose(15 * time.Second)
	s.triggerReplenish()
}

func (s *XHTTP2Session) triggerReplenish() {
	if s.draining.Load() {
		return
	}
	select {
	case s.replenishCh <- struct{}{}:
	default:
	}
}

func (s *XHTTP2Session) pickCoreLane() *h2Lane {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.lanes) == 0 {
		return nil
	}
	start := int(s.laneRR.Add(1)) % len(s.lanes)
	for i := 0; i < len(s.lanes); i++ {
		l := s.lanes[(start+i)%len(s.lanes)]
		if !l.dead.Load() && !l.draining.Load() {
			return l
		}
	}
	return nil
}

func (s *XHTTP2Session) openCoreIdleStream(ctx context.Context, lane *h2Lane) error {
	st, err := s.tr.openH2Stream(ctx, s.ctx, lane, "pool")
	if err != nil {
		return err
	}
	lane.consecFails.Store(0)
	lane.activeIdle.Add(1)
	s.idleCount.Add(1)
	go s.waitCoreH2Idle(lane, st)
	return nil
}

func (s *XHTTP2Session) fillInitialIdleStreams(ctx context.Context) {
	var wg sync.WaitGroup
	for i := 0; i < s.tr.cfg.IdleStreams; i++ {
		lane := s.pickCoreLane()
		if lane == nil {
			break
		}
		wg.Add(1)
		go func(l *h2Lane) {
			defer wg.Done()
			oCtx, cancel := context.WithTimeout(ctx, 6*time.Second)
			_ = s.openCoreIdleStream(oCtx, l)
			cancel()
		}(lane)
	}
	wg.Wait()
}

func (s *XHTTP2Session) waitCoreH2Idle(lane *h2Lane, st *h2ClientStreamConn) {
	defer func() {
		lane.activeIdle.Add(-1)
		s.idleCount.Add(-1)
		s.triggerReplenish()
	}()

	var op [2]byte
	for {
		_ = st.SetReadDeadline(time.Now().Add(90 * time.Second))
		if _, err := io.ReadFull(st, op[:1]); err != nil {
			_ = st.Close()
			return
		}
		switch op[0] {
		case poolOpKeepAlive:
			if _, err := io.ReadFull(st, op[1:2]); err != nil {
				_ = st.Close()
				return
			}
			if pad := int(op[1]); pad > 0 {
				if _, err := io.CopyN(io.Discard, st, int64(pad)); err != nil {
					_ = st.Close()
					return
				}
			}
			_ = st.SetWriteDeadline(time.Now().Add(5 * time.Second))
			if _, err := st.Write([]byte{poolOpKeepAliveAck}); err != nil {
				_ = st.Close()
				return
			}
			_ = st.SetWriteDeadline(time.Time{})
			continue

		case poolOpClaim:
			if _, err := io.ReadFull(st, op[1:2]); err != nil {
				_ = st.Close()
				return
			}
			if pad := int(op[1]); pad > 0 {
				if _, err := io.CopyN(io.Discard, st, int64(pad)); err != nil {
					_ = st.Close()
					return
				}
			}
			_ = st.SetReadDeadline(time.Time{})
			lane.activeFlows.Add(1)
			s.activeCnt.Add(1)
			wrapped := newStealthStreamConn(st, func() {
				lane.activeFlows.Add(-1)
				s.activeCnt.Add(-1)
			})
			select {
			case s.acceptCh <- wrapped:
			case <-s.closed:
				_ = wrapped.Close()
			}
			return

		default:
			_ = st.Close()
			return
		}
	}
}

func (s *XHTTP2Session) startCoreMaintainer() {
	go func() {
		tk := time.NewTicker(3 * time.Second)
		defer tk.Stop()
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
			missingLanes := s.tr.cfg.H2Conns - s.LiveLanes()
			if missingLanes > 2 {
				missingLanes = 2
			}
			for i := 0; i < missingLanes; i++ {
				dCtx, cancel := context.WithTimeout(s.ctx, 8*time.Second)
				l, err := s.tr.dialH2Lane(dCtx, s.addr, s.id)
				cancel()
				if err != nil {
					break
				}
				s.addCoreLane(l)
			}

			missingIdle := s.tr.cfg.IdleStreams - int(s.idleCount.Load())
			if missingIdle > 8 {
				missingIdle = 8
			}
			for i := 0; i < missingIdle; i++ {
				lane := s.pickCoreLane()
				if lane == nil {
					break
				}
				oCtx, cancel := context.WithTimeout(s.ctx, 6*time.Second)
				err := s.openCoreIdleStream(oCtx, lane)
				cancel()
				if err != nil {
					s.recordLaneFailure(lane)
				}
			}
		}
	}()
}

// ProbeLanes probes each H2 connection with threshold-based eviction (P0-7 fix:
// never kills active downloads on a single transient timeout!).
func (s *XHTTP2Session) ProbeLanes(ctx context.Context, probe core.LaneProbeFunc) (alive, total int, avgRTT time.Duration, err error) {
	if s.isServer {
		if s.LiveLanes() < 2 && s.activeCnt.Load() > 0 {
			return 1, 1, 0, nil
		}
		st, oerr := s.OpenControlStream(ctx)
		if oerr != nil {
			return 0, max(1, s.LiveLanes()), 0, oerr
		}
		defer st.Close()
		rtt, perr := probe(ctx, st)
		if perr != nil {
			return 0, max(1, s.LiveLanes()), 0, perr
		}
		l := max(1, s.LiveLanes())
		return l, l, rtt, nil
	}

	s.mu.Lock()
	lanes := make([]*h2Lane, len(s.lanes))
	copy(lanes, s.lanes)
	s.mu.Unlock()
	if len(lanes) == 0 {
		return 0, 0, 0, errors.New("no live xhttp-h2 connections")
	}

	var (
		wg      sync.WaitGroup
		mu      sync.Mutex
		rttSum  time.Duration
		lastErr error
	)
	for _, lane := range lanes {
		wg.Add(1)
		go func(l *h2Lane) {
			defer wg.Done()
			st, oerr := s.tr.openH2Stream(ctx, s.ctx, l, "ctrl")
			if oerr != nil {
				s.recordLaneFailure(l)
				mu.Lock()
				lastErr = oerr
				mu.Unlock()
				return
			}
			wrapped := newStealthStreamConn(st, nil)
			rtt, perr := probe(ctx, wrapped)
			_ = wrapped.Close()
			if perr != nil {
				s.recordLaneFailure(l)
				mu.Lock()
				lastErr = perr
				mu.Unlock()
				return
			}
			l.consecFails.Store(0)
			mu.Lock()
			alive++
			rttSum += rtt
			mu.Unlock()
		}(lane)
	}
	wg.Wait()

	if alive == 0 {
		if lastErr == nil {
			lastErr = errors.New("all xhttp-h2 lanes failed probe")
		}
		return 0, len(lanes), 0, lastErr
	}
	return alive, len(lanes), rttSum / time.Duration(alive), nil
}

// --- Edge side: idle HTTP/2 stream pool + parallel staggered keeper ---

func (s *XHTTP2Session) notifyIdleAvailable() {
	select {
	case s.idleAvailCh <- struct{}{}:
	default:
	}
}

func (s *XHTTP2Session) AddEdgeIdleStream(st net.Conn) {
	now := time.Now()
	s.pushEdgeIdle(&idleDirectConn{
		conn:      st,
		createdAt: now,
		retireAt:  jitteredRetireAt(now, 25*time.Minute),
		lastCheck: now,
	})
}

// pushEdgeIdle preserves the original createdAt & retireAt (fixes P1 createdAt reset bug!)
func (s *XHTTP2Session) pushEdgeIdle(it *idleDirectConn) {
	s.mu.Lock()
	if s.draining.Load() {
		s.mu.Unlock()
		_ = it.conn.Close()
		return
	}
	select {
	case <-s.closed:
		s.mu.Unlock()
		_ = it.conn.Close()
		return
	default:
		s.edgeIdle = append(s.edgeIdle, it)
		s.idleCount.Store(int64(len(s.edgeIdle)))
	}
	s.mu.Unlock()
	s.notifyIdleAvailable()
}

func (s *XHTTP2Session) DeliverInboundControl(st net.Conn) {
	wrapped := newStealthStreamConn(st, nil)
	select {
	case s.acceptCh <- wrapped:
	case <-s.closed:
		_ = wrapped.Close()
	}
}

func (s *XHTTP2Session) popEdgeIdle() *idleDirectConn {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := len(s.edgeIdle)
	if n == 0 {
		return nil
	}
	it := s.edgeIdle[n-1]
	s.edgeIdle = s.edgeIdle[:n-1]
	s.idleCount.Store(int64(len(s.edgeIdle)))
	return it
}

// P0-5 + P1 fix: check at most 2 streams every 5s in parallel and push back
// the SAME item with preserved createdAt & jittered retireAt!
func (s *XHTTP2Session) edgeIdleKeeper() {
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
			kept := make([]*idleDirectConn, 0, len(s.edgeIdle))
			for _, it := range s.edgeIdle {
				if len(batch) < 2 && (now.After(it.retireAt) || now.Sub(it.lastCheck) >= 25*time.Second) {
					batch = append(batch, it)
				} else {
					kept = append(kept, it)
				}
			}
			s.edgeIdle = kept
			s.idleCount.Store(int64(len(s.edgeIdle)))
			s.mu.Unlock()

			var wg sync.WaitGroup
			for _, item := range batch {
				wg.Add(1)
				go func(it *idleDirectConn) {
					defer wg.Done()
					if now.After(it.retireAt) {
						_ = it.conn.SetWriteDeadline(time.Now().Add(2 * time.Second))
						_, _ = it.conn.Write([]byte{poolOpRetire})
						_ = it.conn.Close()
						return
					}
					padLen := randRange(8, 48)
					ka := make([]byte, 2+padLen)
					ka[0] = poolOpKeepAlive
					ka[1] = byte(padLen)
					_, _ = rand.Read(ka[2:])
					_ = it.conn.SetDeadline(time.Now().Add(4 * time.Second))
					_, werr := it.conn.Write(ka)
					var ack [1]byte
					var rerr error
					if werr == nil {
						_, rerr = io.ReadFull(it.conn, ack[:])
					}
					_ = it.conn.SetDeadline(time.Time{})
					if werr != nil || rerr != nil || ack[0] != poolOpKeepAliveAck {
						_ = it.conn.Close()
						return
					}
					it.lastCheck = time.Now()
					s.pushEdgeIdle(it)
				}(item)
			}
			wg.Wait()
		}
	}
}

func (s *XHTTP2Session) OpenStream(ctx context.Context) (net.Conn, error) {
	if s.draining.Load() {
		return nil, errors.New("xhttp-h2 session draining")
	}
	if !s.isServer {
		return s.OpenControlStream(ctx)
	}
	waitDeadline := time.Now().Add(2500 * time.Millisecond)
	for tries := 0; tries < 6; tries++ {
		it := s.popEdgeIdle()
		for it == nil {
			rem := time.Until(waitDeadline)
			if rem <= 0 {
				return nil, errors.New("xhttp-h2 idle stream pool exhausted")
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
			it = s.popEdgeIdle()
		}

		padLen := randRange(24, 128)
		claim := make([]byte, 2+padLen)
		claim[0] = poolOpClaim
		claim[1] = byte(padLen)
		_, _ = rand.Read(claim[2:])
		_ = it.conn.SetWriteDeadline(time.Now().Add(3 * time.Second))
		_, err := it.conn.Write(claim)
		_ = it.conn.SetWriteDeadline(time.Time{})
		if err != nil {
			_ = it.conn.Close()
			continue
		}
		s.activeCnt.Add(1)
		return newStealthStreamConn(it.conn, func() { s.activeCnt.Add(-1) }), nil
	}
	return nil, errors.New("xhttp-h2 failed to claim idle stream")
}

func (s *XHTTP2Session) OpenControlStream(ctx context.Context) (net.Conn, error) {
	if s.draining.Load() {
		return nil, errors.New("xhttp-h2 session draining")
	}
	if s.isServer {
		return s.OpenStream(ctx)
	}
	lane := s.pickCoreLane()
	if lane == nil {
		return nil, errors.New("xhttp-h2 no live connection")
	}
	st, err := s.tr.openH2Stream(ctx, s.ctx, lane, "ctrl")
	if err != nil {
		s.recordLaneFailure(lane)
		return nil, err
	}
	lane.consecFails.Store(0)
	return newStealthStreamConn(st, nil), nil
}

func (s *XHTTP2Session) AcceptStream(ctx context.Context) (net.Conn, error) {
	select {
	case st := <-s.acceptCh:
		return st, nil
	case <-s.closed:
		return nil, io.EOF
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// Drain closes ONLY idle pre-opened streams immediately and waits for active
// user flows to finish cleanly (symmetric with DirectSession.Drain!).
func (s *XHTTP2Session) Drain(timeout time.Duration) error {
	s.draining.Store(true)
	s.mu.Lock()
	idle := s.edgeIdle
	s.edgeIdle = nil
	s.idleCount.Store(0)
	s.mu.Unlock()
	for _, it := range idle {
		_ = it.conn.Close()
	}
	if timeout <= 0 {
		return s.Close()
	}
	dl := time.NewTimer(timeout)
	defer dl.Stop()
	tk := time.NewTicker(100 * time.Millisecond)
	defer tk.Stop()
	for s.activeCnt.Load() > 0 {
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

func (s *XHTTP2Session) Close() error {
	s.once.Do(func() {
		s.draining.Store(true)
		close(s.closed)
		s.cancel()
		s.mu.Lock()
		lanes := s.lanes
		idle := s.edgeIdle
		s.lanes = nil
		s.edgeIdle = nil
		s.idleCount.Store(0)
		s.mu.Unlock()
		for _, l := range lanes {
			l.close()
		}
		for _, it := range idle {
			_ = it.conn.Close()
		}
	})
	return nil
}

// ============================================================================
// Edge-Side Native HTTP/2 Server + Session Registry
// ============================================================================

type XHTTP2EdgeRegistry struct {
	mu         sync.Mutex
	sessions   map[[8]byte]*XHTTP2Session
	closedSIDs map[[8]byte]time.Time
	onNew      func(core.Session)
}

func NewXHTTP2EdgeRegistry(onNew func(core.Session)) *XHTTP2EdgeRegistry {
	return &XHTTP2EdgeRegistry{
		sessions:   make(map[[8]byte]*XHTTP2Session),
		closedSIDs: make(map[[8]byte]time.Time),
		onNew:      onNew,
	}
}

func (r *XHTTP2EdgeRegistry) getOrCreate(sid [8]byte) (*XHTTP2Session, bool) {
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
		sess = NewEdgeXHTTP2Session(sid)
		r.sessions[sid] = sess
		go func(id [8]byte, s *XHTTP2Session) {
			<-s.Done()
			r.mu.Lock()
			if r.sessions[id] == s {
				delete(r.sessions, id)
			}
			r.closedSIDs[id] = time.Now().Add(5 * time.Minute)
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

func (r *XHTTP2EdgeRegistry) ServeConn(sid [8]byte, tlsConn net.Conn) {
	sess, isNew := r.getOrCreate(sid)
	if sess == nil {
		_ = tlsConn.Close()
		return
	}
	if isNew && r.onNew != nil {
		r.onNew(sess)
	}

	h2Srv := &http2.Server{
		MaxUploadBufferPerConnection: 16 << 20,
		MaxUploadBufferPerStream:     4 << 20,
		MaxConcurrentStreams:         1024,
		ReadIdleTimeout:              15 * time.Second,
		PingTimeout:                  10 * time.Second,
	}
	handler := http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		flusher, ok := w.(http.Flusher)
		if !ok {
			http.Error(w, "streaming unsupported", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("ETag", `W/"`+randomAlnum(40, 140)+`"`)
		w.Header().Set("X-Request-Id", randomHexID(12))
		w.WriteHeader(http.StatusOK)
		flusher.Flush()

		sc := &h2ServerStreamConn{
			r:       req.Body,
			w:       w,
			flusher: flusher,
			reqCtx:  req.Context(),
			local:   tlsConn.LocalAddr(),
			remote:  tlsConn.RemoteAddr(),
			done:    make(chan struct{}),
		}
		sc.dl.abort[0] = func() { _ = sc.r.Close() }
		sc.dl.abort[1] = func() { _ = sc.Close() }

		mode := "pool"
		if ck, err := req.Cookie("_ch"); err == nil && ck.Value != "" {
			mode = ck.Value
		}
		if mode == "ctrl" {
			sess.DeliverInboundControl(sc)
		} else {
			sess.AddEdgeIdleStream(sc)
		}

		select {
		case <-sc.done:
		case <-req.Context().Done():
			_ = sc.Close()
		}
	})
	h2Srv.ServeConn(tlsConn, &http2.ServeConnOpts{Handler: handler})
}

func (r *XHTTP2EdgeRegistry) CloseAll() {
	r.mu.Lock()
	list := make([]*XHTTP2Session, 0, len(r.sessions))
	for k, s := range r.sessions {
		list = append(list, s)
		delete(r.sessions, k)
	}
	r.mu.Unlock()
	for _, s := range list {
		_ = s.Close()
	}
}

type h2ClientStreamConn struct {
	r        io.ReadCloser
	w        *io.PipeWriter
	local    net.Addr
	remote   net.Addr
	cancel   context.CancelFunc
	dl       rwDeadlines
	rmu      sync.Mutex
	wrClosed atomic.Bool
	aborted  atomic.Bool
	closed   atomic.Bool
	once     sync.Once
}

func (c *h2ClientStreamConn) Read(b []byte) (int, error) {
	c.rmu.Lock()
	defer c.rmu.Unlock()
	if c.closed.Load() {
		return 0, net.ErrClosed
	}
	n, err := c.r.Read(b)
	return n, c.dl.fix(0, err)
}
func (c *h2ClientStreamConn) Write(b []byte) (int, error) {
	n, err := c.w.Write(b)
	return n, c.dl.fix(1, err)
}
func (c *h2ClientStreamConn) CloseWrite() error {
	c.wrClosed.Store(true)
	return c.w.Close()
}
func (c *h2ClientStreamConn) Close() error {
	c.once.Do(func() {
		c.closed.Store(true)
		c.dl.stop()
		_ = c.w.Close()
		// After a clean CloseWrite(), allow the HTTP/2 server (Edge) to finish
		// consuming our final DATA(streamOpFIN, END_STREAM) frame and close the
		// response stream cleanly before calling r.Close()/cancel() — otherwise
		// golang.org/x/net/http2 immediately emits RST_STREAM(CANCEL) which can
		// abort Edge's unread tail with "stream error: stream ID N; CANCEL".
		if c.wrClosed.Load() && !c.aborted.Load() && c.rmu.TryLock() {
			go func() {
				defer c.rmu.Unlock()
				timer := time.AfterFunc(2*time.Second, func() {
					if c.cancel != nil {
						c.cancel()
					}
				})
				_, _ = io.Copy(io.Discard, c.r)
				timer.Stop()
				_ = c.r.Close()
				if c.cancel != nil {
					c.cancel()
				}
			}()
			return
		}
		_ = c.r.Close()
		if c.cancel != nil {
			c.cancel()
		}
	})
	return nil
}
func (c *h2ClientStreamConn) Abort() {
	c.aborted.Store(true)
	_ = c.w.CloseWithError(io.ErrClosedPipe)
	_ = c.Close()
}
func (c *h2ClientStreamConn) LocalAddr() net.Addr  { return c.local }
func (c *h2ClientStreamConn) RemoteAddr() net.Addr { return c.remote }
func (c *h2ClientStreamConn) SetDeadline(t time.Time) error {
	_ = c.dl.set(0, t)
	return c.dl.set(1, t)
}
func (c *h2ClientStreamConn) SetReadDeadline(t time.Time) error  { return c.dl.set(0, t) }
func (c *h2ClientStreamConn) SetWriteDeadline(t time.Time) error { return c.dl.set(1, t) }

type h2ServerStreamConn struct {
	r       io.ReadCloser
	w       io.Writer
	flusher http.Flusher
	reqCtx  context.Context
	local   net.Addr
	remote  net.Addr
	done    chan struct{}
	once    sync.Once
	wmu     sync.Mutex
	closed  atomic.Bool
	dl      rwDeadlines
}

func (c *h2ServerStreamConn) Read(b []byte) (int, error) {
	n, err := c.r.Read(b)
	return n, c.dl.fix(0, err)
}
func (c *h2ServerStreamConn) Write(b []byte) (int, error) {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	if c.closed.Load() || (c.reqCtx != nil && c.reqCtx.Err() != nil) {
		return 0, io.ErrClosedPipe
	}
	n, err := c.w.Write(b)
	if err == nil {
		c.flusher.Flush()
	}
	return n, c.dl.fix(1, err)
}
func (c *h2ServerStreamConn) Close() error {
	c.once.Do(func() {
		c.closed.Store(true)
		c.dl.stop()
		_ = c.r.Close()
		close(c.done)
	})
	return nil
}
func (c *h2ServerStreamConn) Abort()               { _ = c.Close() }
func (c *h2ServerStreamConn) LocalAddr() net.Addr  { return c.local }
func (c *h2ServerStreamConn) RemoteAddr() net.Addr { return c.remote }
func (c *h2ServerStreamConn) SetDeadline(t time.Time) error {
	_ = c.dl.set(0, t)
	return c.dl.set(1, t)
}
func (c *h2ServerStreamConn) SetReadDeadline(t time.Time) error  { return c.dl.set(0, t) }
func (c *h2ServerStreamConn) SetWriteDeadline(t time.Time) error { return c.dl.set(1, t) }
