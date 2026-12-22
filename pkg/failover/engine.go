package failover

import (
	"context"
	"errors"
	"fmt"
	"log"
	"math"
	"net"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"nexus-tunnel/pkg/autotune"
	"nexus-tunnel/pkg/core"
)

type LinkState string

const (
	StateUnknown  LinkState = "unknown"
	StateHealthy  LinkState = "healthy"
	StateDegraded LinkState = "degraded"
	StateDown     LinkState = "down"
)

type ProtocolStatus struct {
	Protocol   core.ProtocolType `json:"protocol"`
	State      LinkState         `json:"state"`
	RTTMs      float64           `json:"rtt_ms"`
	JitterMs   float64           `json:"jitter_ms"`
	ProbeFail  float64           `json:"probe_fail_pct"`
	LiveLanes  int               `json:"live_lanes"`
	Flaps      int               `json:"flaps"`
	LastError  string            `json:"last_error,omitempty"`
	LastOK     time.Time         `json:"last_ok,omitempty"`
}

type TelemetrySnapshot struct {
	Timestamp      time.Time         `json:"timestamp"`
	Version        string            `json:"version"`
	Role           string            `json:"role"`
	Instance       string            `json:"instance"`
	ActiveProtocol core.ProtocolType `json:"active_protocol"`
	ActiveTCP      int64             `json:"active_tcp"`
	ActiveUDP      int64             `json:"active_udp"`
	ProbesBlocked  uint64            `json:"probes_blocked"`
	AutoTune       *autotune.Profile `json:"auto_tune,omitempty"`
	Protocols      []ProtocolStatus  `json:"protocols"`
}

type Config struct {
	ProbeInterval  time.Duration
	ProbeTimeout   time.Duration
	FailThreshold  int
	RecoverChecks  int
	BaseHold       time.Duration
	MaxHold        time.Duration
	FlapDecay      time.Duration
	RemoteAddrs    map[core.ProtocolType]string
	OnSessionReady func(core.Session)
	OnSessionDown  func(core.ProtocolType, core.Session, string)
}

func (c *Config) withDefaults() {
	if c.ProbeInterval <= 0 {
		c.ProbeInterval = 6 * time.Second
	}
	if c.ProbeTimeout <= 0 {
		c.ProbeTimeout = 4 * time.Second
	}
	if c.FailThreshold <= 0 {
		c.FailThreshold = 3
	}
	if c.RecoverChecks <= 0 {
		c.RecoverChecks = 2
	}
	if c.BaseHold <= 0 {
		c.BaseHold = 10 * time.Second
	}
	if c.MaxHold < c.BaseHold {
		c.MaxHold = 2 * time.Minute
	}
	if c.FlapDecay <= 0 {
		c.FlapDecay = 5 * time.Minute
	}
}

type slot struct {
	proto          core.ProtocolType
	priorityIdx    int
	transport      core.Transport
	lastActivityNs atomic.Int64 // Lock-free activity timestamp (zero mutex per Read!)
	lastForceNs    atomic.Int64 // Rate-limits forced error probes to prevent probe storms

	mu           sync.Mutex
	sess         core.Session
	state        LinkState
	rttMs        float64
	lastRTTMs    float64
	jitterMs     float64
	probeFailPct float64
	inited       bool
	consecFail   int
	consecOK     int
	flaps        int
	holdUntil    time.Time
	healthyAt    time.Time
	lastOK       time.Time
	lastErr      string
	probes       int
	redialing    bool
}

type ctxBox struct {
	ctx context.Context
}

type Engine struct {
	cfg           Config
	bus           *core.EventBus
	order         []core.ProtocolType
	slots         map[core.ProtocolType]*slot
	peerPrefMu    sync.RWMutex
	peerPref      core.ProtocolType
	peerPrefEpoch uint64
	syncEpoch     atomic.Uint64
	lastSyncNs    atomic.Int64
	active        atomic.Pointer[core.ProtocolType]
	runCtxVal     atomic.Value // stores ctxBox (zero data race!)
	stopCh        chan struct{}
	stopOnce      sync.Once
}

func NewEngine(order []core.ProtocolType, cfg Config, bus *core.EventBus) *Engine {
	cfg.withDefaults()
	if len(order) == 0 {
		order = []core.ProtocolType{core.ProtoReality, core.ProtoXHTTP}
	}
	e := &Engine{
		cfg:    cfg,
		bus:    bus,
		order:  append([]core.ProtocolType(nil), order...),
		slots:  make(map[core.ProtocolType]*slot, len(order)),
		stopCh: make(chan struct{}),
	}
	for idx, p := range e.order {
		e.slots[p] = &slot{proto: p, priorityIdx: idx, state: StateDown}
	}
	return e
}

func (e *Engine) getRunCtx() context.Context {
	if v := e.runCtxVal.Load(); v != nil {
		return v.(ctxBox).ctx
	}
	return nil
}

func (e *Engine) RegisterTransport(tr core.Transport) {
	if sl, ok := e.slots[tr.Name()]; ok {
		sl.mu.Lock()
		sl.transport = tr
		sl.mu.Unlock()
	}
}

func (e *Engine) StartCore(ctx context.Context) {
	e.runCtxVal.Store(ctxBox{ctx: ctx})
	var wg sync.WaitGroup
	for _, p := range e.order {
		sl := e.slots[p]
		wg.Add(1)
		go func(s *slot) {
			defer wg.Done()
			if err := e.dialSlot(ctx, s, "bootstrap"); err != nil {
				log.Printf("[failover] bootstrap %s failed: %v (retrying in background)", s.proto, err)
				go e.redialLoop(ctx, s)
			}
		}(sl)
	}
	wg.Wait()
	e.recomputeActive(ctx, true)
	go e.monitorLoop(ctx)
}

func (e *Engine) StartEdge(ctx context.Context) {
	e.runCtxVal.Store(ctxBox{ctx: ctx})
	go e.monitorLoop(ctx)
}

func (e *Engine) AttachSession(ctx context.Context, sess core.Session) {
	sl, ok := e.slots[sess.Protocol()]
	if !ok {
		_ = sess.Close()
		return
	}

	now := time.Now()
	sl.mu.Lock()
	old := sl.sess
	if old != nil && old.ID() == sess.ID() {
		sl.mu.Unlock()
		return
	}
	sl.sess = sess
	sl.consecFail = 0
	sl.consecOK = 0
	sl.lastErr = ""
	sl.lastActivityNs.Store(now.UnixNano())
	if sl.flaps == 0 || !now.Before(sl.holdUntil) {
		sl.state = StateHealthy
		sl.healthyAt = now
		sl.lastOK = now
	} else {
		sl.state = StateUnknown
	}
	sl.mu.Unlock()

	if old != nil && old != sess {
		go func(o core.Session) { _ = o.Drain(30 * time.Second) }(old)
	}

	if e.cfg.OnSessionReady != nil {
		e.cfg.OnSessionReady(sess)
	}
	e.recomputeActive(ctx, false)
}

func (e *Engine) DetachSession(sess core.Session, reason string) {
	sl, ok := e.slots[sess.Protocol()]
	if !ok {
		return
	}
	sl.mu.Lock()
	if sl.sess != sess {
		sl.mu.Unlock()
		return
	}
	sl.sess = nil
	e.markDownLocked(sl, reason)
	hasDialer := sl.transport != nil
	sl.mu.Unlock()

	if e.cfg.OnSessionDown != nil {
		go e.cfg.OnSessionDown(sl.proto, sess, reason)
	}
	ctx := e.getRunCtx()
	e.recomputeActive(ctx, true)
	if hasDialer && ctx != nil && ctx.Err() == nil {
		go e.redialLoop(ctx, sl)
	}
}

func (e *Engine) SetPeerPreferred(epoch uint64, p core.ProtocolType) {
	if _, ok := e.slots[p]; !ok {
		return
	}
	e.peerPrefMu.Lock()
	if epoch > 0 && epoch < e.peerPrefEpoch {
		e.peerPrefMu.Unlock()
		return
	}
	changed := e.peerPref != p
	e.peerPref = p
	if epoch > e.peerPrefEpoch {
		e.peerPrefEpoch = epoch
	}
	e.peerPrefMu.Unlock()
	if changed {
		log.Printf("[failover] synced authoritative peer preference: %s (epoch=%d)", p, epoch)
		e.recomputeActive(e.getRunCtx(), false)
	}
}

// NoteActivity records inbound data-plane bytes lock-free (zero mutex overhead!).
func (e *Engine) NoteActivity(proto core.ProtocolType) {
	if sl, ok := e.slots[proto]; ok {
		sl.lastActivityNs.Store(time.Now().UnixNano())
	}
}

// ReportStreamError triggers a rate-limited (max 1 per 3s per protocol) forced
// lane verification so port scans on Edge cannot trigger probe storms.
func (e *Engine) ReportStreamError(proto core.ProtocolType, reason string) {
	sl, ok := e.slots[proto]
	if !ok {
		return
	}
	nowNs := time.Now().UnixNano()
	prev := sl.lastForceNs.Load()
	if nowNs-prev < int64(3*time.Second) || !sl.lastForceNs.CompareAndSwap(prev, nowNs) {
		return
	}
	sl.mu.Lock()
	sl.lastErr = reason
	sess := sl.sess
	sl.mu.Unlock()
	ctx := e.getRunCtx()
	if sess != nil && ctx != nil && ctx.Err() == nil {
		go e.probeSlot(ctx, sl, true)
	}
}

func (e *Engine) ActiveProtocol() core.ProtocolType {
	if p := e.active.Load(); p != nil {
		return *p
	}
	return "connecting"
}

// Candidates ranks live sessions using health state, Core's peerPref, configured
// priority bias, AND live RTT + Jitter metrics (so a high-jitter degraded link
// smoothly yields to a crisp standby!).
func (e *Engine) Candidates() []core.Session {
	e.peerPrefMu.RLock()
	pref := e.peerPref
	e.peerPrefMu.RUnlock()

	type scored struct {
		sess  core.Session
		score float64
		tier  int // 0=healthy, 1=degraded/unknown
	}
	var list []scored
	for _, p := range e.order {
		sl := e.slots[p]
		sl.mu.Lock()
		sess := sl.sess
		st := sl.state
		rtt := sl.rttMs
		jit := sl.jitterMs
		failPct := sl.probeFailPct
		pIdx := sl.priorityIdx
		sl.mu.Unlock()
		if sess == nil || st == StateDown {
			continue
		}
		tier := 0
		if st != StateHealthy {
			tier = 1
		}
		sc := 100.0 - float64(pIdx)*8.0 - math.Min(30.0, jit*1.2) - math.Min(30.0, failPct*1.5)
		if rtt > 80.0 {
			sc -= math.Min(15.0, (rtt-80.0)*0.1)
		}
		if p == pref && st == StateHealthy {
			sc += 20.0
		}
		// Instant burst spillover: if this session's idle pool is momentarily
		// depleted (0 live lanes), yield to healthy standbys with ready lanes
		// instead of stalling new flows waiting for replenishment.
		if sess.LiveLanes() == 0 {
			sc -= 35.0
		}
		list = append(list, scored{sess: sess, score: sc, tier: tier})
	}
	sort.Slice(list, func(i, j int) bool {
		if list[i].tier != list[j].tier {
			return list[i].tier < list[j].tier
		}
		return list[i].score > list[j].score
	})
	out := make([]core.Session, len(list))
	for i, x := range list {
		out[i] = x.sess
	}
	return out
}

func (e *Engine) Statuses() []ProtocolStatus {
	out := make([]ProtocolStatus, 0, len(e.order))
	for _, p := range e.order {
		sl := e.slots[p]
		sl.mu.Lock()
		lanes := 0
		if sl.sess != nil {
			lanes = sl.sess.LiveLanes()
		}
		out = append(out, ProtocolStatus{
			Protocol:  sl.proto,
			State:     sl.state,
			RTTMs:     math.Round(sl.rttMs*10) / 10,
			JitterMs:  math.Round(sl.jitterMs*100) / 100,
			ProbeFail: math.Round(sl.probeFailPct*100) / 100,
			LiveLanes: lanes,
			Flaps:     sl.flaps,
			LastError: sl.lastErr,
			LastOK:    sl.lastOK,
		})
		sl.mu.Unlock()
	}
	return out
}

func (e *Engine) dialSlot(ctx context.Context, sl *slot, reason string) error {
	sl.mu.Lock()
	tr := sl.transport
	sl.mu.Unlock()
	if tr == nil {
		return errors.New("no dialer registered")
	}
	addr := e.cfg.RemoteAddrs[sl.proto]
	if addr == "" {
		return fmt.Errorf("no remote address for %s", sl.proto)
	}

	dCtx, cancel := context.WithTimeout(ctx, 18*time.Second)
	defer cancel()
	sess, err := tr.Dial(dCtx, addr)
	if err != nil {
		sl.mu.Lock()
		sl.lastErr = err.Error()
		sl.mu.Unlock()
		return err
	}

	rtt, pingErr := Ping(ctx, sess, 64, e.cfg.ProbeTimeout)
	if pingErr != nil {
		_ = sess.Close()
		sl.mu.Lock()
		sl.lastErr = "initial ping: " + pingErr.Error()
		sl.mu.Unlock()
		return pingErr
	}

	now := time.Now()
	rttMs := float64(rtt.Microseconds()) / 1000.0
	sl.mu.Lock()
	old := sl.sess
	sl.sess = sess
	sl.rttMs = rttMs
	sl.lastRTTMs = rttMs
	sl.jitterMs = 0
	sl.probeFailPct = 0
	sl.inited = true
	sl.consecFail = 0
	sl.consecOK = 1
	sl.lastOK = now
	sl.lastActivityNs.Store(now.UnixNano())
	sl.lastErr = ""
	if sl.flaps == 0 || !now.Before(sl.holdUntil) {
		sl.state = StateHealthy
		sl.healthyAt = now
	} else {
		sl.state = StateUnknown
	}
	sl.mu.Unlock()

	if old != nil && old != sess {
		go func(o core.Session) { _ = o.Drain(30 * time.Second) }(old)
	}

	log.Printf("[failover] %s connected (%s, lanes=%d, rtt=%.1fms)", sl.proto, reason, sess.LiveLanes(), rttMs)
	if e.cfg.OnSessionReady != nil {
		e.cfg.OnSessionReady(sess)
	}
	return nil
}

func (e *Engine) redialLoop(ctx context.Context, sl *slot) {
	sl.mu.Lock()
	if sl.redialing || sl.transport == nil {
		sl.mu.Unlock()
		return
	}
	sl.redialing = true
	sl.mu.Unlock()
	defer func() {
		sl.mu.Lock()
		sl.redialing = false
		sl.mu.Unlock()
	}()

	backoff := time.Second
	const maxBackoff = 15 * time.Second
	for {
		select {
		case <-ctx.Done():
			return
		case <-e.stopCh:
			return
		default:
		}

		sl.mu.Lock()
		up := sl.sess != nil && sl.state != StateDown
		sl.mu.Unlock()
		if up {
			return
		}

		if err := e.dialSlot(ctx, sl, "auto_redial"); err == nil {
			e.recomputeActive(ctx, true)
			return
		} else {
			log.Printf("[failover] redial %s failed (retry in %s): %v", sl.proto, backoff, err)
		}

		t := time.NewTimer(backoff)
		select {
		case <-ctx.Done():
			t.Stop()
			return
		case <-e.stopCh:
			t.Stop()
			return
		case <-t.C:
		}
		backoff *= 2
		if backoff > maxBackoff {
			backoff = maxBackoff
		}
	}
}

func (e *Engine) monitorLoop(ctx context.Context) {
	tk := time.NewTicker(e.cfg.ProbeInterval)
	defer tk.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-e.stopCh:
			return
		case <-tk.C:
			var wg sync.WaitGroup
			for _, p := range e.order {
				sl := e.slots[p]
				wg.Add(1)
				go func(s *slot) {
					defer wg.Done()
					e.probeSlot(ctx, s, false)
				}(sl)
			}
			wg.Wait()
			// Periodically re-sync active protocol epoch every 30s (fixes asymmetric drift!)
			forceSync := time.Now().UnixNano()-e.lastSyncNs.Load() >= int64(30*time.Second)
			e.recomputeActive(ctx, forceSync)
		}
	}
}

func (e *Engine) probeSlot(ctx context.Context, sl *slot, force bool) {
	sl.mu.Lock()
	sess := sl.sess
	hasDialer := sl.transport != nil
	st := sl.state
	sl.probes++
	probeNum := sl.probes
	lastAct := sl.lastActivityNs.Load()
	activeRecently := lastAct != 0 && time.Now().UnixNano()-lastAct < int64(e.cfg.ProbeInterval*2)
	sl.mu.Unlock()

	if sess == nil {
		if hasDialer {
			go e.redialLoop(ctx, sl)
		}
		return
	}

	if !force && st == StateHealthy && activeRecently && probeNum%3 != 0 {
		return
	}

	size := 64
	if force || st != StateHealthy {
		size = 4096
	}

	var (
		rtt   time.Duration
		err   error
		alive int
		total int
	)
	// Per-lane probing whenever supported by the session: evicts individual dead
	// lanes immediately and only marks the session Down when ALL lanes fail!
	if lp, ok := sess.(core.LaneProber); ok {
		alive, total, rtt, err = lp.ProbeLanes(ctx, func(pCtx context.Context, c net.Conn) (time.Duration, error) {
			return PingOnStream(pCtx, c, size, e.cfg.ProbeTimeout)
		})
	} else {
		rtt, err = Ping(ctx, sess, size, e.cfg.ProbeTimeout)
		if err == nil {
			alive, total = 1, 1
		}
	}
	if ctx.Err() != nil {
		return
	}

	now := time.Now()
	var wentDown bool
	var prevState LinkState
	sl.mu.Lock()
	if sl.sess != sess {
		sl.mu.Unlock()
		return
	}
	prevState = sl.state
	if err == nil && alive > 0 {
		// rtt == 0 indicates Edge skipped probing because pool was actively serving burst traffic.
		if rtt > 0 {
			rttMs := float64(rtt.Microseconds()) / 1000.0
			if !sl.inited {
				sl.rttMs = rttMs
				sl.lastRTTMs = rttMs
				sl.jitterMs = 0
				sl.probeFailPct = 0
				sl.inited = true
			} else {
				diff := math.Min(60.0, math.Abs(rttMs-sl.lastRTTMs))
				sl.jitterMs += (diff - sl.jitterMs) / 16.0
				sl.lastRTTMs = rttMs
				sl.rttMs = 0.25*rttMs + 0.75*sl.rttMs
				if total > 0 {
					lostFrac := float64(total-alive) / float64(total) * 100.0
					sl.probeFailPct = 0.20*lostFrac + 0.80*sl.probeFailPct
				} else {
					sl.probeFailPct *= 0.85
				}
			}
		}
		sl.consecFail = 0
		sl.consecOK++
		sl.lastOK = now
		sl.lastErr = ""
		if sl.state == StateHealthy {
			if sl.flaps > 0 && now.Sub(sl.healthyAt) > e.cfg.FlapDecay {
				sl.flaps = 0
			}
		} else {
			need := e.cfg.RecoverChecks
			if sl.flaps == 0 {
				need = 1
			}
			if sl.consecOK >= need && !now.Before(sl.holdUntil) {
				sl.state = StateHealthy
				sl.healthyAt = now
			}
		}
	} else {
		sl.consecOK = 0
		sl.consecFail++
		sl.probeFailPct = 0.25*100.0 + 0.75*sl.probeFailPct
		if err != nil {
			sl.lastErr = err.Error()
		}
		if sl.consecFail >= e.cfg.FailThreshold {
			sl.sess = nil
			e.markDownLocked(sl, sl.lastErr)
			wentDown = true
		} else if sl.state == StateHealthy {
			sl.state = StateDegraded
		}
	}
	newState := sl.state
	flaps := sl.flaps
	sl.mu.Unlock()

	if prevState != newState && e.bus != nil {
		sev := "info"
		if newState == StateDown || newState == StateDegraded {
			sev = "warn"
		}
		e.bus.Publish(core.Event{
			Type:     core.EventLinkHealthChanged,
			Severity: sev,
			Message:  fmt.Sprintf("Link %s: %s -> %s", sl.proto, prevState, newState),
			Data:     map[string]any{"protocol": sl.proto, "from": prevState, "to": newState, "flaps": flaps},
		})
	}

	if wentDown {
		log.Printf("[failover] %s declared DOWN (%s) — draining & failing over", sl.proto, sl.lastErr)
		go func() { _ = sess.Drain(15 * time.Second) }()
		if e.cfg.OnSessionDown != nil {
			go e.cfg.OnSessionDown(sl.proto, sess, sl.lastErr)
		}
		if hasDialer {
			go e.redialLoop(ctx, sl)
		}
	}
}

func (e *Engine) markDownLocked(sl *slot, reason string) {
	if sl.state == StateDown {
		sl.lastErr = reason
		return
	}
	if sl.state == StateHealthy {
		sl.flaps++
	}
	hold := e.cfg.BaseHold
	for i := 1; i < sl.flaps && hold < e.cfg.MaxHold; i++ {
		hold *= 2
	}
	if hold > e.cfg.MaxHold {
		hold = e.cfg.MaxHold
	}
	if sl.flaps == 0 {
		hold = 0
	}
	sl.holdUntil = time.Now().Add(hold)
	sl.state = StateDown
	sl.consecOK = 0
	sl.lastErr = reason
}

func (e *Engine) recomputeActive(ctx context.Context, forceSync bool) {
	cands := e.Candidates()
	if len(cands) == 0 {
		return
	}
	chosen := cands[0]
	chosenProto := chosen.Protocol()

	prev := e.active.Load()
	changed := prev == nil || *prev != chosenProto
	cp := chosenProto
	e.active.Store(&cp)

	if changed {
		from := core.ProtocolType("none")
		if prev != nil {
			from = *prev
		}
		log.Printf("[failover] active protocol: %s -> %s (lanes=%d)", from, chosenProto, chosen.LiveLanes())
		if e.bus != nil {
			e.bus.Publish(core.Event{
				Type:     core.EventProtocolSwitched,
				Severity: "warn",
				Message:  fmt.Sprintf("Active transport switched: %s -> %s", from, chosenProto),
				Data:     map[string]any{"from": from, "to": chosenProto, "lanes": chosen.LiveLanes()},
			})
		}
	}

	sl := e.slots[chosenProto]
	sl.mu.Lock()
	isCore := sl.transport != nil
	sl.mu.Unlock()
	if isCore && (changed || forceSync) && ctx != nil && ctx.Err() == nil {
		// Wall-clock monotonic epoch (UnixNano) survives Core restarts cleanly!
		nowNs := uint64(time.Now().UnixNano())
		var epoch uint64
		for {
			prev := e.syncEpoch.Load()
			epoch = nowNs
			if epoch <= prev {
				epoch = prev + 1
			}
			if e.syncEpoch.CompareAndSwap(prev, epoch) {
				break
			}
		}
		e.lastSyncNs.Store(time.Now().UnixNano())
		go func(s core.Session, ep uint64, p core.ProtocolType) {
			_ = SendActiveSync(ctx, s, ep, p, 3*time.Second)
		}(chosen, epoch, chosenProto)
	}
}

func (e *Engine) ComponentName() string { return "unified_failover_engine" }

func (e *Engine) ResetToDefault() error {
	for _, p := range e.order {
		sl := e.slots[p]
		sl.mu.Lock()
		sl.flaps = 0
		sl.holdUntil = time.Time{}
		sl.probeFailPct = 0
		sl.jitterMs = 0
		sl.lastErr = ""
		sl.mu.Unlock()
	}
	return nil
}

func (e *Engine) Close() {
	e.stopOnce.Do(func() {
		close(e.stopCh)
		for _, p := range e.order {
			sl := e.slots[p]
			sl.mu.Lock()
			sess := sl.sess
			sl.sess = nil
			sl.mu.Unlock()
			if sess != nil {
				_ = sess.Close()
			}
		}
	})
}
