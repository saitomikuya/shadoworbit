package scheduler_test

import (
	"context"
	"sync"
	"testing"
	"time"

	"snell-panel/internal/panel/dnsprovider"
	"snell-panel/internal/panel/hub"
	"snell-panel/internal/panel/scheduler"
	"snell-panel/internal/panel/store"
	"snell-panel/internal/panel/webhook"
	"snell-panel/internal/protocol"
)

type stalledDNS struct {
	dnsprovider.Provider
	started chan struct{}
	once    sync.Once
	mu      sync.Mutex
	applied []string
}

func (f *stalledDNS) SyncARecords(ctx context.Context, _, _ string, _ int, _ bool, desired []dnsprovider.DesiredRecord) ([]dnsprovider.SyncedRecord, error) {
	// Simulate a cloud read which does not observe cancellation until it returns.
	f.once.Do(func() { close(f.started); time.Sleep(10 * time.Second) })
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.applied = append(f.applied, desired[0].IP)
	return []dnsprovider.SyncedRecord{{IP: desired[0].IP, RecordSetID: "fixture"}}, nil
}

func TestStalledCloudDoesNotHoldTrafficOrQuotas(t *testing.T) {
	if testing.Short() {
		t.Skip("10s mock cloud delay")
	}
	ctx := t.Context()
	st := openTestStore(t)
	if err := st.SetSettingsBatch(ctx, map[string]string{
		scheduler.SettingHuaweiCloudDNSAK: "local", scheduler.SettingHuaweiCloudDNSSK: "local",
	}); err != nil {
		t.Fatal(err)
	}
	n, token := createTestNode(t, st, "primary", true)
	b, tokenB := createTestNode(t, st, "secondary", true)
	g := &store.LBGroup{Name: "fake", Enabled: true, DNSZoneID: "fake", DNSZoneName: "example.invalid", DNSDomain: "test.example.invalid",
		DNSTTL: 60, Strategy: protocol.LBStrategyFailover, FailoverThresholdPercent: 90, SnellConfig: n.SnellConfig, SSConfig: n.SSConfig}
	if _, err := st.CreateLBGroup(ctx, g, []int64{n.ID, b.ID}); err != nil {
		t.Fatal(err)
	}
	u := createTestUser(t, st, "usage", true)
	u.TrafficQuotaBytes = 500
	if err := st.UpdateUser(ctx, u); err != nil {
		t.Fatal(err)
	}
	if err := st.SetUserNodes(ctx, u.ID, []int64{n.ID, b.ID}); err != nil {
		t.Fatal(err)
	}
	notifier := newMockNotifier()
	h := hub.NewHub(st, notifier)
	defer h.Close()
	dns := &stalledDNS{started: make(chan struct{})}
	s := scheduler.NewScheduler(st, h, notifier, scheduler.WithDNSProviderFactory(func(_, _, _ string) (dnsprovider.Provider, error) { return dns, nil }))
	s.Start(ctx)
	defer s.Stop()
	for _, spec := range []struct{ token, ip string }{{token, "192.0.2.1"}, {tokenB, "192.0.2.2"}} {
		socket, _ := dialAgent(t, h, spec.token)
		readEnvelope(t, socket, 3*time.Second)
		sendEnvelope(t, socket, protocol.MsgTypeAgentHello, "hi", protocol.AgentHello{OS: "linux", Arch: "amd64", PublicIPv4: spec.ip})
		m := protocol.AgentMetrics{TS: time.Now().Unix(), NicRxDelta: 5, Health: protocol.AgentHealth{Snell: true, ShadowTLS: true, SingBox: true}}
		sendEnvelope(t, socket, protocol.MsgTypeAgentMetrics, "first", m)
		if spec.token == token {
			select {
			case <-dns.started:
			case <-time.After(4 * time.Second):
				t.Fatal("group never reached cloud")
			}
			start := time.Now()
			m.NicRxDelta = 1200
			m.UserDeltas = []protocol.UserTrafficDelta{{UserID: u.ID, Username: u.Username, UpBytes: 600}}
			sendEnvelope(t, socket, protocol.MsgTypeAgentMetrics, "over", m)
			waitUntil(t, 2*time.Second, func() bool {
				fresh, err := st.GetNodeByID(ctx, n.ID)
				if err != nil || !fresh.IsTrafficPaused {
					return false
				}
				for _, e := range notifier.Events() {
					if e.Type == webhook.EventUserQuotaExhausted && e.TargetID == u.ID {
						return true
					}
				}
				return false
			}, "threshold and user quota before cloud responds")
			t.Logf("threshold and user quota confirmed after %v", time.Since(start))
		}
	}
	waitUntil(t, 2*time.Second, func() bool {
		fresh, err := st.GetNodeByID(ctx, b.ID)
		return err == nil && fresh.CycleRxBytes == 5
	}, "secondary metrics during stalled cloud")
	waitUntil(t, 13*time.Second, func() bool {
		cur, err := st.GetLBGroupByID(ctx, g.ID)
		return err == nil && cur.ActiveNodeID != nil && *cur.ActiveNodeID == b.ID
	}, "queued group re-evaluated against latest members")
	dns.mu.Lock()
	defer dns.mu.Unlock()
	if len(dns.applied) != 1 || dns.applied[0] != "192.0.2.2" {
		t.Fatalf("stale DNS writes %v", dns.applied)
	}
}
