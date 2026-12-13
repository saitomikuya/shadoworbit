package scheduler

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"snell-panel/internal/panel/store"
	"snell-panel/internal/panel/webhook"
)

func isUserExpired(u *store.User, nowUTC time.Time) bool {
	return u != nil && u.ExpireAt != nil && !u.ExpireAt.After(nowUTC)
}

func isUserQuotaExhausted(u *store.User) bool {
	return u != nil && u.IsQuotaExhausted()
}

// SweepUsers evaluates all users for expiry and quota exhaustion transitions,
// hot-syncs affected nodes once per unique node, and prunes deleted user IDs.
func (s *Scheduler) SweepUsers(ctx context.Context, now time.Time) error {
	if s.store == nil {
		return errors.New("scheduler: nil store")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if now.IsZero() {
		now = s.now()
	}
	return s.evaluateUserIDs(ctx, nil, now.UTC())
}

// EvaluateUsers evaluates the specified user IDs for expiry and quota exhaustion transitions,
// deduplicating affected nodes across the batch and syncing each affected node once.
func (s *Scheduler) EvaluateUsers(ctx context.Context, userIDs []int64) error {
	if s.store == nil {
		return errors.New("scheduler: nil store")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if len(userIDs) == 0 {
		return nil
	}

	return s.evaluateUserIDs(ctx, userIDs, s.now().UTC())
}

func lifecycleOf(user *store.User, now time.Time) userLifecycleState {
	return userLifecycleState{expired: isUserExpired(user, now), exhausted: isUserQuotaExhausted(user)}
}

// Lock candidate stripes in a fixed order, re-read only their rows, and
// release before building any node configs. Billing holds one stripe at a time.
func (s *Scheduler) lockLifecycle(ids []int64) func() {
	var wanted [128]bool
	for _, id := range ids {
		wanted[uint64(id)%128] = true
	}
	for i, yes := range wanted {
		if yes {
			s.userLocks[i].Lock()
		}
	}
	return func() {
		for i, yes := range wanted {
			if yes {
				s.userLocks[i].Unlock()
			}
		}
	}
}

func (s *Scheduler) evaluateUserIDs(ctx context.Context, userIDs []int64, nowUTC time.Time) error {
	// SQLite deduplicates the supplied IDs. Track only non-active states and
	// check missing IDs from the start of this scan (not newly created IDs).
	missing := make(map[int64]struct{})
	s.mu.Lock()
	if userIDs == nil {
		for id := range s.userStates {
			missing[id] = struct{}{}
		}
	} else {
		for _, id := range userIDs {
			if id > 0 {
				missing[id] = struct{}{}
			}
		}
	}
	s.mu.Unlock()
	users, err := s.store.LifecycleUsers(ctx, userIDs)
	if err != nil {
		return err
	}
	var changed []int64
	s.mu.Lock()
	for i := range users {
		u := &users[i]
		delete(missing, u.ID)
		if s.userStates[u.ID] != lifecycleOf(u, nowUTC) {
			changed = append(changed, u.ID)
		}
	}
	for id := range missing {
		delete(s.userStates, id)
	}
	s.mu.Unlock()
	if len(changed) == 0 {
		return ctx.Err()
	}

	unlock := s.lockLifecycle(changed)
	users, err = s.store.LifecycleUsers(ctx, changed)
	if err != nil {
		unlock()
		return err
	}
	var reconfigure []int64
	var expiredAlerts, quotaAlerts []webhook.AlertEvent
	for i := range users {
		user := &users[i]
		next := lifecycleOf(user, nowUTC)
		s.mu.Lock()
		prev := s.userStates[user.ID]
		s.mu.Unlock()
		newlyExpired := !prev.expired && next.expired
		newlyExhausted := !prev.exhausted && next.exhausted
		recoveredToActive := (prev.expired || prev.exhausted) && !next.expired && !next.exhausted

		if user.Enabled && (newlyExpired || newlyExhausted || recoveredToActive) {
			reconfigure = append(reconfigure, user.ID)
			if newlyExpired {
				expiredAlerts = append(expiredAlerts, webhook.AlertEvent{
					Type:       webhook.EventUserExpired,
					Severity:   webhook.SeverityWarning,
					TargetType: webhook.TargetTypeUser,
					TargetID:   user.ID,
					TargetName: user.Username,
					Title:      fmt.Sprintf("用户账号已到期：%s", user.Username),
					Message:    fmt.Sprintf("用户 %s 的订阅已于 %s 到期，已自动撤销节点访问权限", user.Username, webhook.FormatLocalTime(user.ExpireAt.UTC())),
					Resolved:   false,
					Timestamp:  nowUTC,
				})
			}
			if newlyExhausted {
				used := uint64(max(int64(0), user.UsedUpBytes)) + uint64(max(int64(0), user.UsedDownBytes))
				quotaAlerts = append(quotaAlerts, webhook.AlertEvent{
					Type:       webhook.EventUserQuotaExhausted,
					Severity:   webhook.SeverityWarning,
					TargetType: webhook.TargetTypeUser,
					TargetID:   user.ID,
					TargetName: user.Username,
					Title:      fmt.Sprintf("用户流量配额耗尽：%s", user.Username),
					Message:    fmt.Sprintf("用户 %s 流量配额已用尽（%s / %s），已自动暂停访问权限", user.Username, webhook.FormatBytes(used), webhook.FormatBytes(uint64(user.TrafficQuotaBytes))),
					Resolved:   false,
					Timestamp:  nowUTC,
				})
			}
		}

	}

	affectedNodes, err := s.store.BumpAuthorizedNodes(ctx, reconfigure)
	if err != nil {
		unlock()
		return err // don't consume a transition that wasn't durably scheduled
	}
	s.mu.Lock()
	for _, id := range changed {
		delete(s.userStates, id)
	}
	for i := range users {
		if st := lifecycleOf(&users[i], nowUTC); st != (userLifecycleState{}) {
			s.userStates[users[i].ID] = st
		}
	}
	s.mu.Unlock()
	unlock()

	for _, nid := range affectedNodes {
		s.syncNodeIgnoringOffline(ctx, nid)
	}

	if len(expiredAlerts) > 0 && s.isAlertEnabled(ctx, settingAlertUserExpired) {
		for _, evt := range expiredAlerts {
			s.notify(ctx, evt)
		}
	}
	if len(quotaAlerts) > 0 && s.isAlertEnabled(ctx, settingAlertUserQuotaExhausted) {
		for _, evt := range quotaAlerts {
			s.notify(ctx, evt)
		}
	}

	return nil
}

func (s *Scheduler) isAlertEnabled(ctx context.Context, settingKey string) bool {
	val, err := s.store.GetSettingOrDefault(ctx, settingKey, "true")
	if err != nil {
		return true
	}
	switch strings.ToLower(strings.TrimSpace(val)) {
	case "false", "0", "off":
		return false
	default:
		return true
	}
}

func (s *Scheduler) clearUserExhausted(userID int64) {
	s.mu.Lock()
	if st, ok := s.userStates[userID]; ok {
		st.exhausted = false
		s.userStates[userID] = st
	}
	s.mu.Unlock()
}
