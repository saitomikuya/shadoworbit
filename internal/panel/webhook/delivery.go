package webhook

import (
	"context"
	"errors"
	"fmt"
	"net"
	"time"

	"snell-panel/internal/panel/store"
)

const (
	maxPending  = 2048
	maxAttempts = 3
)

// DeliveryStatus contains no URLs, provider replies, names, headers or bodies.
type DeliveryStatus struct {
	State     string     `json:"state"`
	Event     string     `json:"event"`
	Attempt   int        `json:"attempt"`
	Updated   time.Time  `json:"updated"`
	NextRetry *time.Time `json:"next_retry,omitempty"`
	Error     string     `json:"error,omitempty"`
}

type delivery struct {
	cancel   context.CancelFunc
	resolved bool
	severity string
}

func isInfoNotification(evt AlertEvent) bool {
	return !evt.Resolved && evt.Severity == SeverityInfo
}

type httpFailure int

func (s httpFailure) Error() string { return fmt.Sprintf("webhook: HTTP %d", s) }
func (s httpFailure) Unwrap() error { return ErrProviderResponse }

// DeliveryError is safe to log and expose to authorized operators. A network
// error may include a URL with a secret query string or signed path.
func DeliveryError(err error) string {
	var status httpFailure
	var network net.Error
	switch {
	case err == nil:
		return ""
	case errors.As(err, &status):
		return fmt.Sprintf("HTTP %d", status)
	case errors.Is(err, context.DeadlineExceeded):
		return "投递超时"
	case errors.Is(err, ErrPrivateIPBlocked):
		return "目标地址受限"
	case errors.Is(err, ErrInvalidURL):
		return "通知地址格式无效"
	case errors.Is(err, ErrInvalidSecretConfig):
		return "签名、请求头或模板无效"
	case errors.Is(err, ErrProviderResponse):
		return "接收平台未确认成功"
	case errors.As(err, &network):
		return "网络请求失败"
	default:
		return "投递失败，请核对通道配置"
	}
}

func retryable(err error) bool {
	var status httpFailure
	var network net.Error
	if errors.As(err, &status) {
		return status == 408 || status == 425 || status == 429 || status >= 500
	}
	if errors.Is(err, ErrPrivateIPBlocked) || errors.Is(err, context.Canceled) {
		return false
	}
	return errors.Is(err, context.DeadlineExceeded) || errors.As(err, &network)
}

func WithRetryInterval(d time.Duration) Option {
	return func(e *Engine) {
		if d > 0 {
			e.retryInterval = d
		}
	}
}

func (e *Engine) muted(ctx context.Context, evt AlertEvent) bool {
	if evt.TargetType != TargetTypeNode {
		return false
	}
	switch evt.Type {
	case EventNodeOffline, EventNodeOnline, EventProcessCrashed, EventHighResourceUsage:
		if check, ok := e.store.(interface {
			AlertsMuted(context.Context, int64, time.Time) bool
		}); ok {
			return check.AlertsMuted(ctx, evt.TargetID, e.now())
		}
	}
	return false
}

// A single FIFO dispatcher serializes state transitions. Delivery to an
// individual channel is independent, and retries don't occupy an HTTP slot.
func (e *Engine) enqueue(event AlertEvent) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.closed {
		return
	}
	for i := len(e.queue) - 1; i >= 0; i-- {
		p := e.queue[i]
		if p.TargetType != event.TargetType || p.TargetID != event.TargetID || p.Dimension != event.Dimension {
			continue
		}
		if p.Type == event.Type && p.Resolved == event.Resolved && p.Severity == event.Severity {
			e.queue[i] = event
			return
		}
		break
	}
	if len(e.queue) >= maxPending {
		e.dropped++
		return
	}
	e.queue = append(e.queue, event)
	if e.draining {
		return
	}
	e.draining = true
	e.wg.Add(1)
	go e.drain()
}

func (e *Engine) drain() {
	defer e.wg.Done()
	for {
		e.mu.Lock()
		if e.closed || len(e.queue) == 0 {
			e.queue = nil
			e.draining = false
			e.mu.Unlock()
			return
		}
		next := e.queue[0]
		e.queue[0] = AlertEvent{}
		e.queue = e.queue[1:]
		e.mu.Unlock()
		e.dispatch(e.baseCtx, next)
	}
}

func (e *Engine) forget(key cooldownKey) {
	if old := e.jobs[key]; old != nil {
		old.cancel()
		delete(e.jobs, key)
	}
	delete(e.cooldown, key)
	delete(e.status, key)
}

func (e *Engine) schedule(ch store.WebhookChannel, evt AlertEvent, cooldown time.Duration) {
	now := e.now().UTC()
	key := cooldownKey{ChannelID: ch.ID, EventType: evt.Type, TargetType: evt.TargetType, TargetID: evt.TargetID, Dimension: evt.Dimension}
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.closed {
		return
	}
	if old := e.jobs[key]; old != nil {
		if evt.Resolved == old.resolved && evt.Severity == old.severity {
			return
		}
		e.forget(key)
	}
	if evt.Resolved {
		delete(e.cooldown, key)
		for _, p := range resolvedParentEvents[evt.Type] {
			parent := key
			parent.EventType = p
			e.forget(parent)
		}
	} else if isInfoNotification(evt) {
		delete(e.cooldown, key)
	} else {
		for recovery, parents := range resolvedParentEvents {
			for _, p := range parents {
				if p == evt.Type {
					other := key
					other.EventType = recovery
					e.forget(other)
				}
			}
		}
		if last, ok := e.cooldown[key]; ok && cooldown > 0 && now.Sub(last) < cooldown {
			return
		}
	}
	if len(e.cooldown) > 1024 {
		for k, ts := range e.cooldown {
			if now.Sub(ts) >= cooldown {
				delete(e.cooldown, k)
			}
		}
	}
	if len(e.status) > 1024 {
		for k, v := range e.status {
			if e.jobs[k] == nil && now.Sub(v.Updated) >= max(cooldown, 24*time.Hour) {
				e.forget(k)
			}
		}
	}
	if e.running >= maxPending {
		e.dropped++
		e.status[key] = DeliveryStatus{State: "failed", Event: evt.Type, Updated: now, Error: "待投递任务已满"}
		return
	}
	ctx, cancel := context.WithCancel(e.baseCtx)
	job := &delivery{cancel: cancel, resolved: evt.Resolved, severity: evt.Severity}
	e.jobs[key] = job
	e.running++
	e.status[key] = DeliveryStatus{State: "sending", Event: evt.Type, Updated: now}
	e.wg.Add(1)
	go e.send(ctx, job, key, ch, evt)
}

func (e *Engine) send(ctx context.Context, job *delivery, key cooldownKey, ch store.WebhookChannel, evt AlertEvent) {
	defer e.wg.Done()
	defer job.cancel()
	defer func() {
		e.mu.Lock()
		e.running--
		if e.jobs[key] == job {
			delete(e.jobs, key)
			if ctx.Err() != nil {
				delete(e.status, key)
			}
		}
		e.mu.Unlock()
	}()
	for attempt := 1; attempt <= maxAttempts; attempt++ {
		select {
		case <-ctx.Done():
			return
		case e.sem <- struct{}{}:
		}
		try, cancel := context.WithTimeout(ctx, e.deliveryTimeout)
		var err error
		if attempt > 1 {
			// Re-check mutable subscription and mute state before retrying.
			if reader, ok := e.store.(interface {
				GetWebhookChannelByID(context.Context, int64) (*store.WebhookChannel, error)
			}); ok {
				var current *store.WebhookChannel
				current, err = reader.GetWebhookChannelByID(try, ch.ID)
				if errors.Is(err, store.ErrNotFound) || (err == nil && (!current.Enabled || !matchesSubscription(current.SubscribedEvents, evt))) {
					cancel()
					<-e.sem
					job.cancel()
					return
				}
				if err == nil {
					ch = *current
				}
			}
			if err == nil && e.muted(try, evt) {
				cancel()
				<-e.sem
				job.cancel()
				return
			}
		}
		if err == nil {
			err = e.deliverOne(try, ch, evt)
		}
		cancel()
		<-e.sem
		if ctx.Err() != nil {
			return
		}
		now := e.now().UTC()
		state := DeliveryStatus{State: "delivered", Event: evt.Type, Attempt: attempt, Updated: now}
		var wait time.Duration
		if err != nil {
			state.Error = DeliveryError(err)
			state.State = "failed"
			if attempt < maxAttempts && retryable(err) {
				wait = e.retryInterval << (attempt - 1)
				next := now.Add(wait)
				state.State = "retrying"
				state.NextRetry = &next
			}
		}
		e.mu.Lock()
		if e.jobs[key] != job {
			e.mu.Unlock()
			return
		}
		if err == nil && !evt.Resolved && evt.Severity != SeverityInfo {
			e.cooldown[key] = now
		}
		e.status[key] = state
		// After a terminal error, a new event may retry immediately.
		if wait == 0 {
			delete(e.jobs, key)
		}
		e.mu.Unlock()
		if err != nil {
			e.logger.Warn("webhook delivery failed", "channel_id", ch.ID, "event", evt.Type,
				"target_id", evt.TargetID, "attempt", attempt, "error", state.Error)
		}
		if wait == 0 {
			return
		}
		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
	}
}

// Status prioritizes retrying or failed notifications over an unrelated
// success. Only the most recent status per channel is exposed in lists.
func (e *Engine) Status() (map[int64]DeliveryStatus, uint64) {
	if e == nil {
		return nil, 0
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	out := make(map[int64]DeliveryStatus)
	for k, v := range e.status {
		prev, ok := out[k.ChannelID]
		if !ok || (v.Error != "" && prev.Error == "") || ((v.Error == "") == (prev.Error == "") && v.Updated.After(prev.Updated)) {
			out[k.ChannelID] = v
		}
	}
	return out, e.dropped
}

func (e *Engine) ResetChannel(id int64) {
	if e == nil {
		return
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	for k := range e.status {
		if k.ChannelID == id {
			e.forget(k)
		}
	}
	for k := range e.cooldown {
		if k.ChannelID == id {
			delete(e.cooldown, k)
		}
	}
	for k := range e.jobs {
		if k.ChannelID == id {
			e.forget(k)
		}
	}
}
