package scheduler

import (
	"context"
	"math"
	"strings"
	"testing"
	"time"

	"snell-panel/internal/panel/store"
	"snell-panel/internal/panel/webhook"
)

type loadEvents []webhook.AlertEvent

func (e *loadEvents) Notify(_ context.Context, v webhook.AlertEvent) { *e = append(*e, v) }

func TestResourceWindowsAndReconfiguration(t *testing.T) {
	now := time.Date(2026, 12, 13, 8, 0, 0, 0, time.UTC)
	var events loadEvents
	s := NewScheduler(nil, nil, &events, WithNow(func() time.Time { return now }))
	config := ResourceConfig{CPUPercent: 90, CPUSeconds: 20, MemoryPercent: 80, MemorySeconds: 30}
	node := &store.Node{ID: 9, Enabled: true, Name: "fixture", MemTotalBytes: 100}
	tick := func(seconds int, cpu float64, memory uint64) {
		now = now.Add(time.Duration(seconds) * time.Second)
		node.CPUPercent = cpu
		node.MemUsedBytes = memory
		s.observeResources(t.Context(), node)
	}
	check := func(count int) {
		t.Helper()
		if len(events) != count {
			t.Fatalf("want %d transitions at %v, got %+v", count, now, events)
		}
	}
	tick(0, 99, 99)
	tick(10, 99, 99)
	tick(10, 99, 99)
	check(0) // Existing panels opt in.
	s.ConfigureResources(config)
	tick(1, 99, 81)
	tick(10, 85, 0)
	tick(10, 99, 100)
	tick(10, math.NaN(), 105)
	tick(10, 99, 99)
	tick(25, 99, 99) // A long pause restarts both windows.
	tick(10, 90, 80)
	check(0)
	tick(10, 90, 80)
	check(1)
	tick(10, 96, 92)
	check(2)
	if events[0].Dimension != "CPU" || events[1].Dimension != "内存" || events[0].Resolved || events[1].Resolved {
		t.Fatalf("%+v", events)
	}
	if !strings.Contains(events[0].Title, node.Name) || !strings.Contains(events[0].Detail, "90%") {
		t.Fatalf("expected node name in title and threshold in detail: %+v", events[0])
	}
	for range 10 {
		tick(10, 88, 76)
	} // Hysteresis avoids flapping.
	check(2)
	tick(10, 85, 75)
	tick(10, 83, 71)
	tick(10, 84, 70)
	check(3)
	tick(10, 84, 70)
	check(4)
	if !events[2].Resolved || !events[3].Resolved {
		t.Fatalf("%+v", events)
	}
	states := s.ResourceEvents(node.ID)
	if len(states) != 2 || states[0].Active || states[1].RecoveredAt == nil {
		t.Fatalf("%+v", states)
	}
	tick(10, 100, 100)
	tick(10, 100, 100)
	s.forgetResources(node.ID)
	tick(10, 100, 100)
	check(4)
	config.MemoryPercent = 0
	s.ConfigureResources(config)
	tick(10, 100, 100)
	tick(10, 100, 100)
	check(4)
	tick(10, 100, 100)
	check(5)
	node.Enabled = false
	tick(10, 100, 100)
	if len(s.ResourceEvents(node.ID)) != 0 {
		t.Fatal("disabled node retained stale state")
	}
}

func TestResourcePolicyDefaultsAndLimits(t *testing.T) {
	v := ResourceConfigFromSettings(map[string]string{"memory_alert_percent": "101", "cpu_alert_seconds": "9", "memory_alert_seconds": "86401", "cpu_alert_percent": "95"})
	if v.CPUPercent != 95 || v.MemoryPercent != 0 || v.CPUSeconds != 180 || v.MemorySeconds != 180 {
		t.Fatal(v)
	}
}
