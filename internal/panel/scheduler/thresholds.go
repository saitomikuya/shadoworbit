package scheduler

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"snell-panel/internal/panel/store"
	"snell-panel/internal/panel/webhook"
	"snell-panel/internal/protocol"
)

// CountedTraffic is shared with the end-of-cycle reconciliation.
func CountedTraffic(rx, tx int64, mode string) int64 { return store.CountedTraffic(rx, tx, mode) }

// EvaluateNodeThreshold evaluates a single node's traffic threshold state machine
// under a per-node mutex, re-reading authoritative state from the store.
func (s *Scheduler) EvaluateNodeThreshold(ctx context.Context, nodeID int64) error {
	if s.store == nil {
		return errors.New("scheduler: nil store")
	}
	if nodeID <= 0 {
		return fmt.Errorf("%w: invalid node id %d", ErrInvalidArgument, nodeID)
	}
	if ctx == nil {
		ctx = context.Background()
	}

	mu := s.nodeLock(nodeID)
	mu.Lock()
	defer mu.Unlock()

	for attempt := 0; attempt < 3; attempt++ {
		node, err := s.store.GetNodeByID(ctx, nodeID)
		if err != nil {
			if errors.Is(err, store.ErrNotFound) {
				s.setNodeWarned(nodeID, false)
			}
			return err
		}
		err = s.evaluateNodeLocked(ctx, node)
		if !errors.Is(err, store.ErrConflict) {
			return err
		}
	}
	return store.ErrConflict
}

// SweepNodeThresholds evaluates all nodes' traffic threshold state machines
// and prunes warning state for deleted nodes.
func (s *Scheduler) SweepNodeThresholds(ctx context.Context) error {
	if s.store == nil {
		return errors.New("scheduler: nil store")
	}
	if ctx == nil {
		ctx = context.Background()
	}

	nodes, err := s.store.TrafficStates(ctx)
	if err != nil {
		return err
	}

	present := make(map[int64]struct{}, len(nodes))
	for _, n := range nodes {
		present[n.ID] = struct{}{}
	}
	s.pruneNodeWarned(present)

	pct, enabled := s.readWarningThresholdPercent(ctx)
	for _, n := range nodes {
		if err := ctx.Err(); err != nil {
			return err
		}
		counted := CountedTraffic(n.RX, n.TX, n.Mode)
		pause := n.Threshold > 0 && counted >= n.Threshold
		warn := pause || (enabled && n.Enabled && reachesWarning(n.Threshold, counted, pct))
		s.mu.Lock()
		changed := pause != n.Paused || warn != s.nodeWarned[n.ID]
		s.mu.Unlock()
		if !changed {
			continue
		}
		// The scan is only a hint. Re-check the current row under its lock
		// so a concurrent settlement cannot be undone by an old snapshot.
		if err := s.EvaluateNodeThreshold(ctx, n.ID); err != nil && !errors.Is(err, store.ErrNotFound) {
			return err
		}
	}
	return nil
}

func (s *Scheduler) evaluateNodeLocked(ctx context.Context, node *store.Node) error {
	counted := CountedTraffic(node.CycleRxBytes, node.CycleTxBytes, node.TrafficCountMode)
	nowUTC := s.now().UTC()

	// 1. Threshold reached or exceeded -> Pause.
	if node.TrafficThresholdBytes > 0 && counted >= node.TrafficThresholdBytes {
		if !node.IsTrafficPaused {
			reason := fmt.Sprintf("traffic threshold reached (%d / %d bytes, mode=%s)", counted, node.TrafficThresholdBytes, node.TrafficCountMode)
			if err := s.store.TransitionPause(ctx, node, true, reason, false, time.Time{}); err != nil {
				return err
			}
			s.syncNodeIgnoringOffline(ctx, node.ID)
			if s.hub != nil {
				s.hub.BroadcastPublicStatus()
			}
			s.setNodeWarned(node.ID, true)

			if node.Enabled {
				s.notify(ctx, webhook.AlertEvent{
					Type:       webhook.EventTrafficPaused,
					Severity:   webhook.SeverityCritical,
					TargetType: webhook.TargetTypeNode,
					TargetID:   node.ID,
					TargetName: node.Name,
					Title:      fmt.Sprintf("节点流量超限暂停：%s", node.Name),
					Message:    fmt.Sprintf("节点 %s 本周期流量已达熔断阈值（%s / %s），已自动暂停服务", node.Name, webhook.FormatBytes(uint64(counted)), webhook.FormatBytes(uint64(node.TrafficThresholdBytes))),
					Detail:     fmt.Sprintf("执行动作：%s；统计方式：%s", formatThresholdActionCN(node.ThresholdAction), formatTrafficModeCN(node.TrafficCountMode)),
					Resolved:   false,
					Timestamp:  nowUTC,
				})
			}
		} else {
			s.setNodeWarned(node.ID, true)
		}
		return nil
	}

	// 2. Auto-recovery when previously paused and threshold raised/removed or traffic dropped.
	if node.IsTrafficPaused && (node.TrafficThresholdBytes <= 0 || counted < node.TrafficThresholdBytes) {
		online, lastSeen := s.hubConnectionState(node.ID)
		if err := s.store.TransitionPause(ctx, node, false, "", online, lastSeen); err != nil {
			return err
		}
		s.syncNodeIgnoringOffline(ctx, node.ID)
		if s.hub != nil {
			s.hub.BroadcastPublicStatus()
		}
		s.setNodeWarned(node.ID, false)

		msg := fmt.Sprintf("节点 %s 本周期流量（%s）已低于熔断阈值（%s），代理服务已自动恢复", node.Name, webhook.FormatBytes(uint64(counted)), webhook.FormatBytes(uint64(node.TrafficThresholdBytes)))
		if node.TrafficThresholdBytes <= 0 {
			msg = fmt.Sprintf("节点 %s 已取消流量熔断限制（当前周期已用 %s），代理服务已自动恢复", node.Name, webhook.FormatBytes(uint64(counted)))
		}
		s.notify(ctx, webhook.AlertEvent{
			Type:       webhook.EventTrafficRecovered,
			Severity:   webhook.SeverityInfo,
			TargetType: webhook.TargetTypeNode,
			TargetID:   node.ID,
			TargetName: node.Name,
			Title:      fmt.Sprintf("节点流量恢复：%s", node.Name),
			Message:    msg,
			Resolved:   true,
			Timestamp:  nowUTC,
		})
		return nil
	}

	// 3. Not paused and threshold disabled -> clear warning state.
	if node.TrafficThresholdBytes <= 0 {
		s.setNodeWarned(node.ID, false)
		return nil
	}

	// 4. Check warning threshold percentage.
	warnPct, warnEnabled := s.readWarningThresholdPercent(ctx)
	if !warnEnabled {
		s.setNodeWarned(node.ID, false)
		return nil
	}

	if node.Enabled && reachesWarning(node.TrafficThresholdBytes, counted, warnPct) {
		if s.claimNodeWarned(node.ID) {
			s.notify(ctx, webhook.AlertEvent{
				Type:       webhook.EventTrafficWarning,
				Severity:   webhook.SeverityWarning,
				TargetType: webhook.TargetTypeNode,
				TargetID:   node.ID,
				TargetName: node.Name,
				Title:      fmt.Sprintf("节点流量预警：%s", node.Name),
				Message:    fmt.Sprintf("节点 %s 本周期流量已达到 %d%% 预警阈值（%s / %s）", node.Name, warnPct, webhook.FormatBytes(uint64(counted)), webhook.FormatBytes(uint64(node.TrafficThresholdBytes))),
				Detail:     fmt.Sprintf("统计方式：%s", formatTrafficModeCN(node.TrafficCountMode)),
				Resolved:   false,
				Timestamp:  nowUTC,
			})
		}
	} else {
		s.setNodeWarned(node.ID, false)
	}

	return nil
}

func reachesWarning(threshold, counted int64, pct int) bool {
	if threshold <= 0 || pct <= 0 || pct >= 100 {
		return false
	}
	// Divide first so even MaxInt64 thresholds are safe.
	warnBytes := (threshold/100)*int64(pct) + ((threshold%100)*int64(pct))/100
	return warnBytes > 0 && counted >= warnBytes
}

func (s *Scheduler) readWarningThresholdPercent(ctx context.Context) (int, bool) {
	val, err := s.store.GetSettingOrDefault(ctx, settingWarningThresholdPercent, strconv.Itoa(defaultWarningThresholdPercent))
	if err != nil {
		return defaultWarningThresholdPercent, true
	}
	trimmed := strings.TrimSpace(val)
	if trimmed == "" {
		return defaultWarningThresholdPercent, true
	}
	pct, convErr := strconv.Atoi(trimmed)
	if convErr != nil {
		return defaultWarningThresholdPercent, true
	}
	if pct <= 0 || pct >= 100 {
		return 0, false
	}
	return pct, true
}

func (s *Scheduler) setNodeWarned(nodeID int64, warned bool) {
	s.mu.Lock()
	if warned {
		s.nodeWarned[nodeID] = true
	} else {
		delete(s.nodeWarned, nodeID)
	}
	s.mu.Unlock()
}

func (s *Scheduler) claimNodeWarned(nodeID int64) bool {
	s.mu.Lock()
	already := s.nodeWarned[nodeID]
	s.nodeWarned[nodeID] = true
	s.mu.Unlock()
	return !already
}

func (s *Scheduler) pruneNodeWarned(present map[int64]struct{}) {
	s.mu.Lock()
	for id := range s.nodeWarned {
		if _, ok := present[id]; !ok {
			delete(s.nodeWarned, id)
		}
	}
	s.mu.Unlock()
}

func formatThresholdActionCN(action string) string {
	switch action {
	case protocol.ThresholdActionStopSSOnly:
		return "仅停止 SS2022（保留管理员 Snell）"
	default:
		return "停止全部代理（Snell + SS2022）"
	}
}

func formatTrafficModeCN(mode string) string {
	switch mode {
	case protocol.TrafficCountTxOnly:
		return "仅统计上传"
	case protocol.TrafficCountRxOnly:
		return "仅统计下载"
	case protocol.TrafficCountMaxDir:
		return "取单向最大值"
	default:
		return "双向合计（上传+下载）"
	}
}
