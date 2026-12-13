package scheduler

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"snell-panel/internal/panel/hub"
	"snell-panel/internal/panel/webhook"
)

func daysInMonth(year int, month time.Month) int {
	return time.Date(year, month+1, 0, 12, 0, 0, 0, time.UTC).Day()
}

// MostRecentBoundary returns the latest due local reset, including a
// short previous month missed while the Panel was offline. Resolve skipped
// midnights to the first representable second of that civil day.
func MostRecentBoundary(now time.Time, day int) time.Time {
	day = min(31, max(1, day))
	y, m, d := now.Date()
	if d < min(day, daysInMonth(y, m)) {
		prev := time.Date(y, m, 0, 12, 0, 0, 0, time.UTC)
		y, m, _ = prev.Date()
	}
	target := min(day, daysInMonth(y, m))
	loc := now.Location()
	noon := time.Date(y, m, target, 12, 0, 0, 0, loc)
	lo, hi := noon.Unix()-36*3600, noon.Unix()
	for lo+1 < hi {
		mid := lo + (hi-lo)/2
		yy, mm, dd := time.Unix(mid, 0).In(loc).Date()
		if yy == y && mm == m && dd == target {
			hi = mid
		} else {
			lo = mid
		}
	}
	return time.Unix(hi, 0).In(loc)
}

// NextBoundary returns the next local reset date, including short months.
func NextBoundary(now time.Time, day int) time.Time {
	if day < 1 || day > 31 {
		return time.Time{}
	}
	y, m, _ := now.Date()
	end := time.Date(y, m+1, 0, 12, 0, 0, 0, now.Location())
	candidate := MostRecentBoundary(end, day)
	if candidate.After(now) {
		return candidate
	}
	return MostRecentBoundary(time.Date(y, m+2, 0, 12, 0, 0, 0, now.Location()), day)
}

// RunBillingResets serializes settlement with threshold checks and performs
// network work only after the atomic accounting changes have committed.
func (s *Scheduler) RunBillingResets(ctx context.Context, now time.Time) error {
	if s.store == nil {
		return errors.New("scheduler: nil store")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if now.IsZero() {
		now = s.now()
	}
	candidates, err := s.store.CycleCandidates(ctx)
	if err != nil {
		return err
	}
	for _, c := range candidates {
		if err := ctx.Err(); err != nil {
			return err
		}
		boundary := MostRecentBoundary(now, c.Day)
		month := boundary.Format("2006-01")
		if c.Month >= month || (!c.Last.Before(boundary) && month != now.Format("2006-01")) {
			continue
		}
		var lock sync.Locker
		if c.User {
			lock = s.userLock(c.ID)
		} else {
			lock = s.nodeLock(c.ID)
		}
		lock.Lock()
		online := false
		if !c.User {
			online, _ = s.hubConnectionState(c.ID)
		}
		result, err := s.store.SettleCycle(ctx, c, boundary, online)
		if err == nil && result.Changed {
			if c.User {
				s.clearUserExhausted(c.ID)
			} else {
				s.setNodeWarned(c.ID, false)
			}
		}
		lock.Unlock()
		if err != nil {
			return err
		}
		if !result.Changed {
			continue
		}
		if !c.User && s.hub != nil {
			s.hub.BroadcastPublicStatus()
		}
		if !result.Recovered {
			continue
		}
		if c.User {
			if s.hub != nil {
				if err := s.hub.SyncNodesForUser(ctx, c.ID); err != nil && !errors.Is(err, hub.ErrNodeOffline) && !errors.Is(err, hub.ErrHubClosed) {
					s.logger.Warn("sync after quota settlement", "user_id", c.ID, "error", err)
				}
			}
		} else {
			s.syncNodeIgnoringOffline(ctx, c.ID)
			s.notify(ctx, webhook.AlertEvent{Type: webhook.EventTrafficRecovered, Severity: webhook.SeverityInfo,
				TargetType: webhook.TargetTypeNode, TargetID: c.ID, TargetName: result.NodeName,
				Title: fmt.Sprintf("节点月度重置恢复：%s", result.NodeName), Message: fmt.Sprintf("节点 %s 已完成 %s 账期结算，服务已恢复", result.NodeName, month),
				Resolved: true, Timestamp: now.UTC()})
		}
	}
	return nil
}
