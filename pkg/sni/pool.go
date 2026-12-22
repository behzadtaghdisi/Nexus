package sni

import (
	"log"
	"sync"
	"sync/atomic"
	"time"
)

type entry struct {
	host       string
	fails      int
	successes  uint64
	quarantine time.Time
	rttMs      float64
}

// Pool manages a set of SNIs dynamically at runtime:
//   - Round-robins cleanly across all healthy SNIs so parallel lanes don't hammer one domain.
//   - Automatically quarantines any SNI that suffers >=2 consecutive handshake failures
//     with exponential backoff (2m -> 6m -> 18m -> 30m), preventing a DPI-poisoned SNI
//     from breaking reconnects or self-healing lanes.
//   - Automatically rehabilitates quarantined SNIs once backoff expires.
type Pool struct {
	mu      sync.Mutex
	entries []*entry
	rr      atomic.Uint64
}

func NewPool(hosts []string) *Pool {
	seen := make(map[string]bool)
	entries := make([]*entry, 0, len(hosts))
	for _, h := range hosts {
		if h == "" || seen[h] {
			continue
		}
		seen[h] = true
		entries = append(entries, &entry{host: h})
	}
	if len(entries) == 0 {
		entries = append(entries, &entry{host: "mirror.init7.net"})
	}
	return &Pool{entries: entries}
}

func (p *Pool) Pick() string {
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.entries) == 0 {
		return "mirror.init7.net"
	}
	now := time.Now()
	healthy := make([]*entry, 0, len(p.entries))
	for _, e := range p.entries {
		if now.After(e.quarantine) {
			healthy = append(healthy, e)
		}
	}
	if len(healthy) == 0 {
		// If every SNI is quarantined, pick the one whose quarantine expires soonest.
		best := p.entries[0]
		for _, e := range p.entries[1:] {
			if e.quarantine.Before(best.quarantine) {
				best = e
			}
		}
		return best.host
	}
	if len(healthy) == 1 {
		return healthy[0].host
	}
	// Power-of-Two-Choices (P2C) weighted by live EWMA RTT:
	// steers more traffic to lower-RTT SNIs while still probing unmeasured ones.
	idx := int(p.rr.Add(1)-1) % len(healthy)
	a := healthy[idx]
	b := healthy[(idx+1)%len(healthy)]
	if a.rttMs > 0 && b.rttMs > 0 && b.rttMs < a.rttMs {
		return b.host
	}
	return a.host
}

func (p *Pool) ReportSuccess(host string, rtt time.Duration) {
	p.mu.Lock()
	defer p.mu.Unlock()
	ms := float64(rtt.Microseconds()) / 1000.0
	for _, e := range p.entries {
		if e.host == host {
			e.fails = 0
			e.quarantine = time.Time{}
			e.successes++
			if e.rttMs == 0 {
				e.rttMs = ms
			} else {
				e.rttMs = 0.25*ms + 0.75*e.rttMs
			}
			return
		}
	}
}

func (p *Pool) ReportFailure(host string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, e := range p.entries {
		if e.host == host {
			e.fails++
			if e.fails >= 2 {
				hold := 2 * time.Minute
				for i := 2; i < e.fails && hold < 30*time.Minute; i++ {
					hold *= 3
				}
				if hold > 30*time.Minute {
					hold = 30 * time.Minute
				}
				e.quarantine = time.Now().Add(hold)
				log.Printf("[sni-pool] quarantined degraded SNI %q for %s (fails=%d)", host, hold, e.fails)
			}
			return
		}
	}
}

func (p *Pool) Hosts() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := make([]string, len(p.entries))
	for i, e := range p.entries {
		out[i] = e.host
	}
	return out
}
