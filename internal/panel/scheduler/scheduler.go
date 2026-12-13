package scheduler

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"reflect"
	"sync"
	"time"

	"snell-panel/internal/panel/hub"
	"snell-panel/internal/panel/store"
	"snell-panel/internal/panel/webhook"
)

type userLifecycleState struct {
	expired   bool
	exhausted bool
}

// Scheduler coordinates periodic heartbeat sweeps, traffic threshold enforcement,
// monthly billing resets, user expiry/quota hot-syncs, and kernel version synchronization.
type Scheduler struct {
	dns       *dnsQueue
	rollout   kernelRollout
	resources resourceMonitor
	store     *store.Store
	hub       *hub.Hub
	notifier  AlertNotifier

	logger                  *slog.Logger
	now                     func() time.Time
	sweepInterval           time.Duration
	trafficLogPruneInterval time.Duration
	kernelSyncInterval      time.Duration
	githubAPIBaseURL        string
	httpClient              *http.Client
	dnsProviderFactory      DNSProviderFactory

	lifecycleMu sync.Mutex
	started     bool
	stopped     bool
	ctx         context.Context
	cancel      context.CancelFunc
	wg          sync.WaitGroup

	// Fixed stripes avoid leaking a mutex for every historical identity.
	nodeLocks, userLocks, groupLocks, ddnsLocks [128]sync.Mutex

	kernelsMu sync.Mutex
	sweeps    sweepMonitor

	mu         sync.Mutex
	nodeWarned map[int64]bool
	userStates map[int64]userLifecycleState
}

// NewScheduler constructs a Scheduler with the given dependencies and options.
func NewScheduler(st *store.Store, h *hub.Hub, notifier AlertNotifier, opts ...Option) *Scheduler {
	s := &Scheduler{
		dns:                     newDNSQueue(),
		store:                   st,
		hub:                     h,
		notifier:                sanitizeNotifier(notifier),
		logger:                  slog.Default(),
		now:                     time.Now,
		sweepInterval:           defaultSweepInterval,
		trafficLogPruneInterval: defaultTrafficLogPruneInterval,
		kernelSyncInterval:      0,
		githubAPIBaseURL:        defaultGitHubAPIBaseURL,
		httpClient:              &http.Client{Timeout: defaultHTTPTimeout},
		nodeWarned:              make(map[int64]bool),
		userStates:              make(map[int64]userLifecycleState),
	}

	for _, opt := range opts {
		if opt != nil {
			opt(s)
		}
	}

	return s
}

func sanitizeNotifier(n AlertNotifier) AlertNotifier {
	if n == nil {
		return nil
	}
	v := reflect.ValueOf(n)
	switch v.Kind() {
	case reflect.Ptr, reflect.Interface, reflect.Map, reflect.Slice, reflect.Chan, reflect.Func:
		if v.IsNil() {
			return nil
		}
	}
	return n
}

// WireHub registers the OnTrafficUpdated callback on the Hub if h != nil.
// The callback detaches from the agent session context with a bounded timeout so an
// immediate agent disconnect does not abort threshold persistence, sync, or alerts.
func (s *Scheduler) WireHub() {
	if s.hub == nil {
		return
	}
	if s.store != nil {
		ctx, cancel := context.WithTimeout(context.Background(), trafficCallbackTimeout)
		if all, err := s.store.GetAllSettings(ctx); err == nil {
			s.ConfigureResources(ResourceConfigFromSettings(all))
		} else {
			s.logger.Warn("scheduler: failed to load resource settings")
		}
		cancel()
	}
	s.hub.SetOnKernelResult(s.kernelResult)
	s.hub.SetOnTrafficUpdated(func(cbCtx context.Context, node *store.Node, updatedUserIDs []int64) {
		s.lifecycleMu.Lock()
		stopped := s.stopped
		schedCtx := s.ctx
		s.lifecycleMu.Unlock()

		if stopped || (schedCtx != nil && schedCtx.Err() != nil) {
			return
		}

		base := context.Background()
		if cbCtx != nil {
			base = context.WithoutCancel(cbCtx)
		}
		detachedCtx, cancel := context.WithTimeout(base, trafficCallbackTimeout)
		if schedCtx != nil {
			stopAfter := context.AfterFunc(schedCtx, cancel)
			defer stopAfter()
		}
		defer cancel()

		if node != nil && node.ID > 0 {
			if err := s.EvaluateNodeThreshold(detachedCtx, node.ID); err != nil {
				s.logger.Warn("scheduler: evaluate node threshold failed", "node_id", node.ID, "err", err)
			}
			s.observeResources(detachedCtx, node)
			s.queueTrafficDNS(node)
		}
		if len(updatedUserIDs) > 0 {
			if err := s.EvaluateUsers(detachedCtx, updatedUserIDs); err != nil {
				s.logger.Warn("scheduler: evaluate users failed", "err", err)
			}
		}
	})

	s.hub.SetOnNodeStateChanged(func(_ context.Context, nodeID int64) {
		s.lifecycleMu.Lock()
		stopped := s.stopped
		schedCtx := s.ctx
		s.lifecycleMu.Unlock()

		if stopped || (schedCtx != nil && schedCtx.Err() != nil) || nodeID <= 0 {
			return
		}

		if !s.hub.IsOnline(nodeID) {
			s.forgetResources(nodeID)
			s.stopRolloutIfOffline(nodeID)
		}
		s.queueNodeDNS(nodeID)
	})
}

// Start wires the hub traffic callback and begins background periodic sweeps.
// Calling Start more than once is a no-op.
func (s *Scheduler) Start(ctx context.Context) {
	if ctx == nil {
		ctx = context.Background()
	}

	s.lifecycleMu.Lock()
	if s.started || s.stopped {
		s.lifecycleMu.Unlock()
		return
	}
	s.ctx, s.cancel = context.WithCancel(ctx)
	s.started = true
	loopCtx := s.ctx
	s.wg.Add(2 + dnsWorkers)
	s.lifecycleMu.Unlock()

	s.WireHub()

	for range dnsWorkers {
		go s.runDNS(loopCtx)
	}
	go s.runLoop(loopCtx)
	go s.runMaintenance(loopCtx)
}

// Stop cancels the scheduler's internal context and waits for all background goroutines
// to exit cleanly. Stop is idempotent.
func (s *Scheduler) Stop() {
	s.lifecycleMu.Lock()
	if s.stopped {
		s.lifecycleMu.Unlock()
		s.wg.Wait()
		return
	}
	s.stopped = true
	cancel := s.cancel
	s.lifecycleMu.Unlock()

	s.rollout.mu.Lock()
	s.rollout.closed = true
	s.rollout.halt("面板停止，任务结束")
	s.rollout.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	s.wg.Wait()
}

func (s *Scheduler) runLoop(ctx context.Context) {
	defer s.wg.Done()

	if ctx.Err() != nil {
		return
	}

	// Run an initial sweep so expired users, missed resets, or breached thresholds
	// are reconciled immediately on startup without waiting for the first tick.
	s.runSweep(ctx)

	sweepTicker := time.NewTicker(s.sweepInterval)
	defer sweepTicker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-sweepTicker.C:
			s.runSweep(ctx)
		}
	}
}

// Remote release discovery and log retention never hold up heartbeats,
// threshold enforcement or account expiry.
func (s *Scheduler) runMaintenance(ctx context.Context) {
	defer s.wg.Done()
	var pruneTicker *time.Ticker
	var pruneCh <-chan time.Time
	if s.trafficLogPruneInterval > 0 {
		pruneTicker = time.NewTicker(s.trafficLogPruneInterval)
		pruneCh = pruneTicker.C
		defer pruneTicker.Stop()
	}

	var kernelTicker *time.Ticker
	var kernelCh <-chan time.Time
	if s.kernelSyncInterval > 0 {
		kernelTicker = time.NewTicker(s.kernelSyncInterval)
		kernelCh = kernelTicker.C
		defer kernelTicker.Stop()

		if s.store != nil && ctx.Err() == nil {
			cache, err := s.readKernelCache(ctx)
			if err == nil && (len(cache.SingBox) == 0 || len(cache.ShadowTLS) == 0) {
				syncCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
				if _, err := s.SyncKernels(syncCtx); err != nil && ctx.Err() == nil {
					s.logger.Warn("scheduler: initial kernel sync failed", "err", err)
				}
				cancel()
			}
		}
	}

	for {
		select {
		case <-ctx.Done():
			return
		case <-pruneCh:
			if s.store != nil {
				if _, err := s.store.PruneConfiguredTrafficUsageLogs(ctx); err != nil && ctx.Err() == nil {
					s.logger.Warn("scheduler: periodic traffic usage log prune failed", "err", err)
				}
			}
		case <-kernelCh:
			if _, err := s.SyncKernels(ctx); err != nil && ctx.Err() == nil {
				s.logger.Warn("scheduler: periodic kernel sync failed", "err", err)
			}
		}
	}
}

func (s *Scheduler) runSweep(ctx context.Context) {
	if ctx.Err() != nil {
		return
	}
	started := time.Now()
	failed := false
	defer func() { s.sweeps.finish(started, failed || ctx.Err() != nil) }()
	if s.hub != nil {
		if err := s.hub.CheckHeartbeats(ctx, 0); err != nil && !errors.Is(err, hub.ErrHubClosed) && ctx.Err() == nil {
			failed = true
			s.logger.Warn("scheduler: check heartbeats failed", "err", err)
		}
	}
	if s.store == nil || ctx.Err() != nil {
		return
	}
	now := s.now()
	if err := s.RunBillingResets(ctx, now); err != nil && ctx.Err() == nil {
		failed = true
		s.logger.Warn("scheduler: billing resets failed", "err", err)
	}
	if ctx.Err() != nil {
		return
	}
	if err := s.SweepNodeThresholds(ctx); err != nil && ctx.Err() == nil {
		failed = true
		s.logger.Warn("scheduler: sweep node thresholds failed", "err", err)
	}
	if ctx.Err() != nil {
		return
	}
	if err := s.SweepUsers(ctx, now); err != nil && ctx.Err() == nil {
		failed = true
		s.logger.Warn("scheduler: sweep users failed", "err", err)
	}
	if ctx.Err() != nil {
		return
	}
	if err := s.RefreshDNSRouting(ctx, false); err != nil && ctx.Err() == nil {
		failed = true
		s.logger.Warn("scheduler: DNS routing refresh failed", "err", err)
	}
}

func (s *Scheduler) nodeLock(id int64) *sync.Mutex  { return &s.nodeLocks[uint64(id)%128] }
func (s *Scheduler) userLock(id int64) *sync.Mutex  { return &s.userLocks[uint64(id)%128] }
func (s *Scheduler) groupLock(id int64) *sync.Mutex { return &s.groupLocks[uint64(id)%128] }
func (s *Scheduler) ddnsLock(id int64) *sync.Mutex  { return &s.ddnsLocks[uint64(id)%128] }

func (s *Scheduler) notify(ctx context.Context, evt webhook.AlertEvent) {
	if s.notifier == nil {
		return
	}
	s.notifier.Notify(ctx, evt)
}

func (s *Scheduler) syncNodeIgnoringOffline(ctx context.Context, nodeID int64) {
	if s.hub == nil || !s.hub.IsOnline(nodeID) {
		return
	}
	if err := s.hub.SyncNode(ctx, nodeID); err != nil &&
		!errors.Is(err, hub.ErrNodeOffline) &&
		!errors.Is(err, hub.ErrHubClosed) &&
		!errors.Is(err, store.ErrNotFound) {
		s.logger.Warn("scheduler: sync node failed", "node_id", nodeID, "err", err)
	}
}

func (s *Scheduler) hubConnectionState(nodeID int64) (bool, time.Time) {
	if s.hub == nil {
		return false, time.Time{}
	}
	if !s.hub.IsOnline(nodeID) {
		return false, time.Time{}
	}
	if tel, ok := s.hub.GetTelemetry(nodeID); ok && !tel.LastSeenAt.IsZero() {
		return true, tel.LastSeenAt.UTC()
	}
	return true, s.now().UTC()
}
