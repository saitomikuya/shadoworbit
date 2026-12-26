package scheduler

import (
	"context"
	"errors"
	"sync"
	"time"

	"snell-panel/internal/panel/store"
)

const (
	dnsWorkers  = 2
	dnsCapacity = 1024
	dnsDeadline = 15 * time.Second
	dnsRecheck  = 5 * time.Minute
)

type dnsTarget struct {
	id    int64
	group bool
}
type dnsObservation struct {
	address                string
	eligible, coreA, coreB bool
	used                   int64
}
type dnsTask struct {
	superseded     bool
	generation     uint64
	at             time.Time
	trigger        string
	attempt        int
	running, dirty bool
	cancel         context.CancelFunc
}

type DNSProgress struct {
	LastCheckTrigger string     `json:"last_check_trigger,omitempty"`
	Trigger          string     `json:"trigger"`
	State            string     `json:"state"`
	NextRetry        *time.Time `json:"next_retry,omitempty"`
}

type dnsQueue struct {
	checked                         map[dnsTarget]string
	observations                    map[int64]dnsObservation
	refresh                         sync.Mutex
	mu                              sync.Mutex
	wake                            chan struct{}
	routing                         map[int64]store.DNSRouting
	tasks                           map[dnsTarget]*dnsTask
	status                          map[dnsTarget]DNSProgress
	coalesced, overflow, generation uint64
	lastDiscovery                   time.Time
}

func newDNSQueue() *dnsQueue {
	return &dnsQueue{checked: make(map[dnsTarget]string), observations: make(map[int64]dnsObservation), wake: make(chan struct{}, dnsWorkers), tasks: make(map[dnsTarget]*dnsTask),
		status: make(map[dnsTarget]DNSProgress), routing: make(map[int64]store.DNSRouting)}
}

func (s *Scheduler) DNSStatus(id int64, group bool) *DNSProgress {
	if s == nil || s.dns == nil {
		return nil
	}
	q := s.dns
	q.mu.Lock()
	defer q.mu.Unlock()
	k := dnsTarget{id, group}
	v, ok := q.status[k]
	if !ok {
		return nil
	}
	v.LastCheckTrigger = q.checked[k]
	return &v
}

func (s *Scheduler) checkDNS(k dnsTarget, trigger string) {
	q := s.dns
	q.mu.Lock()
	defer q.mu.Unlock()
	q.checked[k] = trigger
	if _, exists := q.status[k]; !exists {
		q.status[k] = DNSProgress{Trigger: trigger, State: "idle"}
	}
}

func (s *Scheduler) clearDNSRetry(k dnsTarget, trigger string) {
	if s == nil || s.dns == nil {
		return
	}
	q := s.dns
	q.mu.Lock()
	defer q.mu.Unlock()
	if trigger != "" {
		q.checked[k] = trigger
	} else {
		trigger = q.checked[k]
	}
	if t := q.tasks[k]; t != nil {
		if t.running {
			return
		}
		delete(q.tasks, k)
	}
	q.status[k] = DNSProgress{Trigger: trigger, State: "idle"}
}

func (q *dnsQueue) signal() {
	select {
	case q.wake <- struct{}{}:
	default:
	}
}

// Queue identities only. The worker reads current state under the same lock
// used by manual sync, so an old snapshot can't win after a delayed retry.
func (q *dnsQueue) scheduleLocked(k dnsTarget, trigger string, now time.Time) {
	if k.id <= 0 {
		return
	}
	if task := q.tasks[k]; task != nil {
		q.coalesced++
		if task.running {
			task.dirty = true
		}
		if trigger == "node_state" || trigger == "configuration" {
			task.trigger = trigger
			task.superseded = task.running
			task.attempt = 0
			task.at = now.Add(150 * time.Millisecond)
			if task.cancel != nil {
				task.cancel()
			}
			q.signal()
		}
		return
	}
	if len(q.tasks) >= dnsCapacity {
		q.overflow++
		return
	}
	q.tasks[k] = &dnsTask{at: now.Add(150 * time.Millisecond), trigger: trigger}
	q.status[k] = DNSProgress{Trigger: trigger, State: "queued"}
	q.signal()
}

func (s *Scheduler) queueTrafficDNS(n *store.Node) {
	q := s.dns
	q.mu.Lock()
	defer q.mu.Unlock()
	route := q.routing[n.ID]
	if route.GroupID == 0 {
		return
	}
	_, _, used, budget := NodeRemainingTraffic(n)
	next := dnsObservation{address: n.PublicIP, eligible: n.Enabled && !n.IsTrafficPaused && (budget == 0 || used < budget), coreA: n.CoreAHealthy, coreB: n.CoreBHealthy, used: used}
	last, ok := q.observations[n.ID]
	stateChanged := !ok || last.eligible != next.eligible || last.coreA != next.coreA || last.coreB != next.coreB || last.address != next.address
	if !stateChanged {
		diff := next.used - last.used
		if diff < 0 {
			diff = -diff
		}
		minDelta := int64(64 << 20) // 64 MiB minimum delta to avoid re-evaluating LB on every 10s sample
		if budget > 0 {
			if onePct := budget / 100; onePct > 0 && onePct < minDelta {
				minDelta = onePct
			}
		}
		if diff < minDelta {
			return
		}
	}
	q.observations[n.ID] = next
	reason := "traffic"
	if stateChanged {
		reason = "node_state"
	}
	q.scheduleLocked(dnsTarget{route.GroupID, true}, reason, time.Now())
}

func (s *Scheduler) queueNodeDNS(id int64) {
	q := s.dns
	now := time.Now()
	q.mu.Lock()
	defer q.mu.Unlock()
	r := q.routing[id]
	trigger := "node_state"
	if r.GroupID > 0 {
		q.scheduleLocked(dnsTarget{r.GroupID, true}, trigger, now)
	}
	if r.DDNS {
		q.scheduleLocked(dnsTarget{id, false}, trigger, now)
	}
}

// RefreshDNSRouting is invoked at startup, on configuration changes and as a
// periodic fallback. This runs one small ID-only query independent of node count.
func (s *Scheduler) RefreshDNSRouting(ctx context.Context, changed bool) error {
	if s == nil || s.store == nil {
		return nil
	}
	s.dns.refresh.Lock()
	defer s.dns.refresh.Unlock()
	rows, err := s.store.DNSRouting(ctx)
	if err != nil {
		return err
	}
	routes := make(map[int64]store.DNSRouting, len(rows))
	active := make(map[dnsTarget]struct{})
	for _, r := range rows {
		if r.NodeID > 0 {
			routes[r.NodeID] = r
		}
		if r.GroupID > 0 {
			active[dnsTarget{r.GroupID, true}] = struct{}{}
		}
		if r.DDNS {
			active[dnsTarget{r.NodeID, false}] = struct{}{}
		}
	}
	q := s.dns
	q.mu.Lock()
	defer q.mu.Unlock()
	now := time.Now()
	first := q.lastDiscovery.IsZero()
	fallback := !changed && (first || now.Sub(q.lastDiscovery) >= time.Minute)
	for id := range q.observations {
		if q.routing[id].GroupID != routes[id].GroupID || routes[id].GroupID == 0 {
			delete(q.observations, id)
		}
	}
	q.routing = routes
	if fallback {
		q.lastDiscovery = now
	}
	for k := range q.status {
		if _, ok := active[k]; !ok {
			if t := q.tasks[k]; t != nil && t.cancel != nil {
				t.cancel()
			}
			delete(q.tasks, k)
			delete(q.status, k)
			delete(q.checked, k)
		}
	}
	for k := range active {
		if first {
			q.scheduleLocked(k, "startup", now)
		} else if fallback {
			q.scheduleLocked(k, "sweep", now)
		}
	}
	return nil
}

func (q *dnsQueue) take(ctx context.Context) (dnsTarget, *dnsTask, context.Context, time.Duration) {
	q.mu.Lock()
	defer q.mu.Unlock()
	var key dnsTarget
	var job *dnsTask
	for k, t := range q.tasks {
		if !t.running && (job == nil || job.at.After(t.at)) {
			job = t
			key = k
		}
	}
	if job == nil {
		return key, nil, nil, time.Minute
	}
	if delay := time.Until(job.at); delay > 0 {
		return key, nil, nil, delay
	}
	q.generation++
	job.generation = q.generation
	job.running = true
	job.superseded = false
	job.dirty = false
	run, cancel := context.WithTimeout(ctx, dnsDeadline)
	job.cancel = cancel
	q.status[key] = DNSProgress{State: "running", Trigger: job.trigger}
	// Send the worker an immutable copy. scheduleLocked can change pending state.
	snapshot := *job
	return key, &snapshot, run, 0
}

func (q *dnsQueue) complete(key dnsTarget, run *dnsTask, err error) {
	q.mu.Lock()
	defer q.mu.Unlock()
	t := q.tasks[key]
	if t == nil || !t.running || t.generation != run.generation {
		return
	}
	t.running = false
	t.cancel = nil
	now := time.Now()
	if errors.Is(err, store.ErrNotFound) {
		delete(q.status, key)
		delete(q.checked, key)
		delete(q.tasks, key)
		return
	}
	if t.dirty && (err == nil || t.superseded) {
		t.at = now.Add(150 * time.Millisecond)
		t.attempt = 0
		if t.trigger == run.trigger {
			t.trigger = "changed"
		}
		q.status[key] = DNSProgress{State: "queued", Trigger: t.trigger}
	} else if err != nil {
		t.attempt++
		t.at = now.Add(min(time.Second<<min(t.attempt, 9), dnsRecheck))
		at := t.at.UTC()
		q.status[key] = DNSProgress{State: "retrying", Trigger: t.trigger, NextRetry: &at}
	} else {
		delete(q.tasks, key)
		q.status[key] = DNSProgress{State: "idle", Trigger: run.trigger}
	}
	q.signal()
}

func (s *Scheduler) runDNS(ctx context.Context) {
	defer s.wg.Done()
	q := s.dns
	for ctx.Err() == nil {
		key, job, run, delay := q.take(ctx)
		if job == nil {
			t := time.NewTimer(delay)
			select {
			case <-ctx.Done():
				t.Stop()
				return
			case <-q.wake:
				t.Stop()
			case <-t.C:
			}
			continue
		}
		var err error
		if key.group {
			var g *store.LBGroup
			g, err = s.EvaluateLBGroup(run, key.id, LBEvalOptions{Trigger: job.trigger})
			if err == nil && g != nil && g.Enabled && !isLBExhaustedOnly(g) && g.LastSyncError != "" {
				err = errors.New("group sync pending")
			}
		} else {
			var n *store.Node
			n, err = s.EvaluateNodeDDNS(run, key.id, DDNSEvalOptions{Trigger: job.trigger})
			if err == nil && n != nil && n.Enabled && n.DDNSEnabled && n.DDNSLastSyncError != "" &&
				(s.hub == nil || s.hub.IsOnline(n.ID)) {
				err = errors.New("address sync pending")
			}
		}
		if err == nil && run.Err() != nil {
			err = run.Err()
		}
		job.cancel()
		q.complete(key, job, err)
	}
}

func needsDNSCheck(at *time.Time, now time.Time, trigger string) bool {
	return at == nil || now.Before(*at) || now.Sub(*at) >= dnsRecheck || trigger == "startup" || trigger == "group_update" || trigger == "configuration"
}

func isLBExhaustedOnly(g *store.LBGroup) bool {
	if g == nil || !g.IsExhausted {
		return false
	}
	return g.LastSyncError == "分组内暂无健康可用节点" || g.LastSyncError == "分组内未配置成员节点"
}
