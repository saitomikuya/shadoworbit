package scheduler

import (
	"sync"
	"time"
)

type sweepMonitor struct {
	mu       sync.Mutex
	last     time.Time
	duration time.Duration
	failed   bool
	total    uint64
}

func (m *sweepMonitor) finish(start time.Time, failed bool) {
	now := time.Now()
	m.mu.Lock()
	m.last, m.duration, m.failed = now, now.Sub(start), failed
	m.total++
	m.mu.Unlock()
}

// Diagnostics is the bounded, aggregate-only view for authenticated operators.
type Diagnostics struct {
	Sweeps       uint64 `json:"sweeps"`
	LastMicros   int64  `json:"last_us"`
	AgeMillis    int64  `json:"age_ms"`
	LagMillis    int64  `json:"lag_ms"`
	Failed       bool   `json:"failed"`
	DNSPending   int    `json:"dns_pending"`
	DNSMerged    uint64 `json:"dns_merged"`
	DNSOverflow  uint64 `json:"dns_overflow"`
	ConfigSent   uint64 `json:"config_sent"`
	ConfigMerged uint64 `json:"config_merged"`
}

func (s *Scheduler) Diagnostics() (d Diagnostics) {
	if s == nil {
		return
	}
	m := &s.sweeps
	m.mu.Lock()
	d.Sweeps, d.LastMicros, d.Failed = m.total, m.duration.Microseconds(), m.failed
	if !m.last.IsZero() {
		age := time.Since(m.last)
		d.AgeMillis = age.Milliseconds()
		d.LagMillis = max(0, (age - s.sweepInterval).Milliseconds())
	}
	m.mu.Unlock()
	if q := s.dns; q != nil {
		q.mu.Lock()
		d.DNSPending, d.DNSMerged, d.DNSOverflow = len(q.tasks), q.coalesced, q.overflow
		q.mu.Unlock()
	}
	if s.hub != nil {
		d.ConfigSent, d.ConfigMerged = s.hub.DispatchStats()
	}
	return
}

// Ready distinguishes a stalled scheduler from a healthy but idle service.
// External provider outages do not block a successful local sweep.
func (s *Scheduler) Ready() bool {
	s.lifecycleMu.Lock()
	running := s.started && !s.stopped && s.ctx != nil && s.ctx.Err() == nil
	s.lifecycleMu.Unlock()
	m := &s.sweeps
	m.mu.Lock()
	defer m.mu.Unlock()
	return running && !m.failed && !m.last.IsZero() && time.Since(m.last) < max(5*time.Second, 3*s.sweepInterval)
}
