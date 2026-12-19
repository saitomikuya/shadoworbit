package scheduler

import (
	"context"
	"fmt"
	"math"
	"strconv"
	"sync"
	"time"

	"snell-panel/internal/panel/store"
	"snell-panel/internal/panel/webhook"
)

// Threshold zero opts out, including for existing installations.
type ResourceConfig struct {
	CPUPercent    int `json:"cpu_alert_percent"`
	MemoryPercent int `json:"memory_alert_percent"`
	CPUSeconds    int `json:"cpu_alert_seconds"`
	MemorySeconds int `json:"memory_alert_seconds"`
}

func ResourceConfigFromSettings(all map[string]string) ResourceConfig {
	pick := func(k string, low, high, fallback int) int {
		n, err := strconv.Atoi(all[k])
		if err != nil || n < low || n > high {
			return fallback
		}
		return n
	}
	return ResourceConfig{
		CPUPercent: pick("cpu_alert_percent", 0, 100, 0), MemoryPercent: pick("memory_alert_percent", 0, 100, 0),
		CPUSeconds: pick("cpu_alert_seconds", 10, 86400, 180), MemorySeconds: pick("memory_alert_seconds", 10, 86400, 180),
	}
}

type ResourceEvent struct {
	Metric      string     `json:"metric"`
	Active      bool       `json:"active"`
	FiredAt     time.Time  `json:"fired_at"`
	RecoveredAt *time.Time `json:"recovered_at,omitempty"`
}

type resourceWindow struct {
	since, last time.Time
	event       ResourceEvent
}

type resourceMonitor struct {
	mu     sync.Mutex
	config ResourceConfig
	nodes  map[int64]*[2]resourceWindow
}

func (s *Scheduler) ConfigureResources(config ResourceConfig) {
	if s == nil {
		return
	}
	rm := &s.resources
	rm.mu.Lock()
	defer rm.mu.Unlock()
	if rm.config != config || rm.nodes == nil {
		rm.nodes = make(map[int64]*[2]resourceWindow)
		rm.config = config
	}
}

func (s *Scheduler) forgetResources(id int64) {
	s.resources.mu.Lock()
	delete(s.resources.nodes, id)
	s.resources.mu.Unlock()
}

func (s *Scheduler) ResourceEvents(id int64) []ResourceEvent {
	if s == nil {
		return nil
	}
	rm := &s.resources
	rm.mu.Lock()
	defer rm.mu.Unlock()
	var out []ResourceEvent
	if windows := rm.nodes[id]; windows != nil {
		for _, w := range windows {
			if !w.event.FiredAt.IsZero() {
				out = append(out, w.event)
			}
		}
	}
	return out
}

// Agents sample at most 10s apart. Never count a long gap, an invalid
// reading, a duplicate timestamp, or a wall-clock step as a sustained spike.
func (w *resourceWindow) sample(at time.Time, value float64, threshold, seconds int, metric string) *ResourceEvent {
	if threshold == 0 || math.IsNaN(value) || value < 0 || value > 100 {
		w.since = time.Time{}
		return nil
	}
	if at.Equal(w.last) {
		return nil
	}
	if at.Before(w.last) || at.Sub(w.last) > 20*time.Second {
		w.since = time.Time{}
	}
	w.last = at
	high := value >= float64(threshold)
	low := value <= float64(max(0, threshold-5))
	hold := time.Duration(seconds) * time.Second
	if w.event.Active {
		hold = min(30*time.Second, hold)
	}
	if (!w.event.Active && !high) || (w.event.Active && !low) {
		w.since = time.Time{}
		return nil
	}
	if w.since.IsZero() {
		w.since = at
		return nil
	}
	if at.Sub(w.since) < hold {
		return nil
	}
	w.since = time.Time{}
	if w.event.Active {
		w.event.Active = false
		w.event.RecoveredAt = &at
	} else {
		w.event = ResourceEvent{Metric: metric, Active: true, FiredAt: at}
	}
	result := w.event
	return &result
}

func (s *Scheduler) observeResources(ctx context.Context, n *store.Node) {
	if !n.Enabled {
		s.forgetResources(n.ID)
		return
	}
	rm := &s.resources
	now := s.now().UTC()
	rm.mu.Lock()
	cfg := rm.config
	if cfg.CPUPercent == 0 && cfg.MemoryPercent == 0 {
		rm.mu.Unlock()
		return
	}
	windows := rm.nodes[n.ID]
	if windows == nil {
		windows = &[2]resourceWindow{}
		rm.nodes[n.ID] = windows
	}
	memory := math.NaN()
	if n.MemTotalBytes > 0 && n.MemUsedBytes <= n.MemTotalBytes {
		memory = 100 * float64(n.MemUsedBytes) / float64(n.MemTotalBytes)
	}
	cpu := windows[0].sample(now, n.CPUPercent, cfg.CPUPercent, cfg.CPUSeconds, "CPU")
	ram := windows[1].sample(now, memory, cfg.MemoryPercent, cfg.MemorySeconds, "内存")
	rm.mu.Unlock()
	for i, transition := range []*ResourceEvent{cpu, ram} {
		if transition == nil {
			continue
		}
		severity, label := webhook.SeverityWarning, "持续高负载"
		if !transition.Active {
			severity, label = webhook.SeverityInfo, "负载已恢复"
		}
		metric := transition.Metric
		sep := ""
		if metric == "CPU" {
			sep = " "
		}
		title := fmt.Sprintf("%s%s持续高负载：%s", metric, sep, n.Name)
		if !transition.Active {
			title = fmt.Sprintf("%s%s负载恢复：%s", metric, sep, n.Name)
		}
		thresholdPct := []int{cfg.CPUPercent, cfg.MemoryPercent}[i]
		thresholdSecs := []int{cfg.CPUSeconds, cfg.MemorySeconds}[i]
		detail := fmt.Sprintf("告警阈值：%d%%（持续 %s）", thresholdPct, webhook.FormatDuration(time.Duration(thresholdSecs)*time.Second))
		s.notify(ctx, webhook.AlertEvent{
			Type: webhook.EventHighResourceUsage, Dimension: metric, TargetType: webhook.TargetTypeNode,
			TargetID: n.ID, TargetName: n.Name, Timestamp: now, Severity: severity, Resolved: !transition.Active,
			Title:   title,
			Message: fmt.Sprintf("节点 %s 的 %s %s，当前使用率 %.1f%%", n.Name, metric, label, []float64{n.CPUPercent, memory}[i]),
			Detail:  detail,
		})
	}
}
