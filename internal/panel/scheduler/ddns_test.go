package scheduler

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"snell-panel/internal/panel/dnsprovider"
	"snell-panel/internal/panel/store"
	"snell-panel/internal/panel/webhook"
	"snell-panel/internal/protocol"
)

type ddnsRecordCall struct {
	zoneID     string
	fqdn       string
	recordType string
	ttl        int
	ip         string
}

type fakeDDNSProvider struct {
	mu      sync.Mutex
	calls   []ddnsRecordCall
	failFor map[string]error
}

func (f *fakeDDNSProvider) ListPublicZones(_ context.Context) ([]dnsprovider.Zone, error) {
	return []dnsprovider.Zone{{ID: "z1", Name: "example.com"}}, nil
}

func (f *fakeDDNSProvider) ListRecordSets(_ context.Context, _, _, _ string) ([]dnsprovider.RecordSet, error) {
	return nil, nil
}

func (f *fakeDDNSProvider) SyncARecords(ctx context.Context, zoneID, fqdn string, ttl int, weighted bool, desired []dnsprovider.DesiredRecord) ([]dnsprovider.SyncedRecord, error) {
	return f.SyncRecords(ctx, zoneID, fqdn, "A", ttl, weighted, desired)
}

func (f *fakeDDNSProvider) SyncRecords(_ context.Context, zoneID, fqdn, recordType string, ttl int, _ bool, desired []dnsprovider.DesiredRecord) ([]dnsprovider.SyncedRecord, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.failFor != nil {
		if err := f.failFor[recordType]; err != nil {
			return nil, err
		}
	}
	out := make([]dnsprovider.SyncedRecord, 0, len(desired))
	for _, d := range desired {
		f.calls = append(f.calls, ddnsRecordCall{
			zoneID:     zoneID,
			fqdn:       fqdn,
			recordType: recordType,
			ttl:        ttl,
			ip:         d.IP,
		})
		out = append(out, dnsprovider.SyncedRecord{IP: d.IP, RecordSetID: "rs-" + recordType + "-" + d.IP})
	}
	return out, nil
}

func (f *fakeDDNSProvider) getCalls() []ddnsRecordCall {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]ddnsRecordCall(nil), f.calls...)
}

func (f *fakeDDNSProvider) setFail(recordType string, err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.failFor == nil {
		f.failFor = make(map[string]error)
	}
	if err == nil {
		delete(f.failFor, recordType)
	} else {
		f.failFor[recordType] = err
	}
}

type ddnsFakeNotifier struct {
	mu     sync.Mutex
	events []webhook.AlertEvent
}

func (n *ddnsFakeNotifier) Notify(_ context.Context, evt webhook.AlertEvent) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.events = append(n.events, evt)
}

func setupDDNSSchedulerTest(t *testing.T, prov dnsprovider.Provider) (*store.Store, *Scheduler, *ddnsFakeNotifier, func()) {
	t.Helper()
	ctx := context.Background()
	st := openLBTestStore(t)
	if err := st.SetSetting(ctx, SettingHuaweiCloudDNSAK, "test-ak"); err != nil {
		t.Fatal(err)
	}
	if err := st.SetSetting(ctx, SettingHuaweiCloudDNSSK, "test-sk"); err != nil {
		t.Fatal(err)
	}
	notifier := &ddnsFakeNotifier{}
	now := time.Date(2026, 11, 29, 10, 0, 0, 0, time.UTC)
	sched := NewScheduler(
		st,
		nil,
		notifier,
		WithNow(func() time.Time { return now }),
		WithDNSProviderFactory(func(_, _, _ string) (dnsprovider.Provider, error) {
			return prov, nil
		}),
	)
	return st, sched, notifier, func() { _ = st.Close() }
}

func TestSchedulerNodeDDNS_IPv4IPChangeAndIdempotency(t *testing.T) {
	prov := &fakeDDNSProvider{}
	st, sched, notifier, cleanup := setupDDNSSchedulerTest(t, prov)
	defer cleanup()
	ctx := context.Background()

	n := &store.Node{
		Name:           "HK-DDNS",
		TokenHash:      "tok-ddns-v4",
		PublicIP:       "1.2.3.4",
		Enabled:        true,
		Status:         protocol.NodeStatusOnline,
		DDNSEnabled:    true,
		DDNSZoneID:     "z1",
		DDNSZoneName:   "example.com",
		DDNSDomain:     "hk1.example.com",
		DDNSRecordType: protocol.DDNSRecordTypeA,
		DDNSTTL:        120,
	}
	if err := st.CreateNode(ctx, n); err != nil {
		t.Fatal(err)
	}

	// 1. Initial sync -> creates A record and emits node_ddns_updated.
	res, err := sched.EvaluateNodeDDNS(ctx, n.ID, DDNSEvalOptions{Trigger: "sweep"})
	if err != nil {
		t.Fatalf("EvaluateNodeDDNS failed: %v", err)
	}
	if res.DDNSLastSyncedIPv4 != "1.2.3.4" || res.DDNSLastSyncAt == nil || res.DDNSLastSyncError != "" {
		t.Fatalf("unexpected sync state: %+v", res)
	}
	if len(prov.getCalls()) != 1 || prov.getCalls()[0].recordType != "A" || prov.getCalls()[0].ip != "1.2.3.4" {
		t.Fatalf("unexpected dns calls: %+v", prov.getCalls())
	}
	if len(notifier.events) != 1 || notifier.events[0].Type != webhook.EventNodeDDNSUpdated || notifier.events[0].Resolved {
		t.Fatalf("expected 1 unresolved info node_ddns_updated event, got %+v", notifier.events)
	}

	// 2. Second sweep with same IP -> no-op (no provider call, no webhook).
	if _, err := sched.EvaluateNodeDDNS(ctx, n.ID, DDNSEvalOptions{Trigger: "sweep"}); err != nil {
		t.Fatal(err)
	}
	if len(prov.getCalls()) != 1 || len(notifier.events) != 1 {
		t.Fatalf("expected idempotent no-op, got calls=%d events=%d", len(prov.getCalls()), len(notifier.events))
	}

	// 3. IP changes -> updates A record and emits node_ddns_updated.
	if err := st.UpdateNodePublicIPs(ctx, n.ID, "5.6.7.8", ""); err != nil {
		t.Fatal(err)
	}
	res, err = sched.EvaluateNodeDDNS(ctx, n.ID, DDNSEvalOptions{Trigger: "node_state"})
	if err != nil {
		t.Fatal(err)
	}
	if res.DDNSLastSyncedIPv4 != "5.6.7.8" {
		t.Fatalf("expected synced ipv4 5.6.7.8, got %q", res.DDNSLastSyncedIPv4)
	}
	if len(prov.getCalls()) != 2 || prov.getCalls()[1].ip != "5.6.7.8" {
		t.Fatalf("unexpected calls after IP change: %+v", prov.getCalls())
	}
	if len(notifier.events) != 2 || notifier.events[1].Type != webhook.EventNodeDDNSUpdated {
		t.Fatalf("expected second node_ddns_updated event, got %+v", notifier.events)
	}
}

func TestSchedulerNodeDDNS_AAAAAndDualStack(t *testing.T) {
	prov := &fakeDDNSProvider{}
	st, sched, _, cleanup := setupDDNSSchedulerTest(t, prov)
	defer cleanup()
	ctx := context.Background()

	// AAAA-only node.
	n6 := &store.Node{
		Name:           "V6-Node",
		TokenHash:      "tok-ddns-v6",
		PublicIPv6:     "2001:db8::1",
		Enabled:        true,
		Status:         protocol.NodeStatusOnline,
		DDNSEnabled:    true,
		DDNSZoneID:     "z1",
		DDNSZoneName:   "example.com",
		DDNSDomain:     "v6.example.com",
		DDNSRecordType: protocol.DDNSRecordTypeAAAA,
		DDNSTTL:        60,
	}
	if err := st.CreateNode(ctx, n6); err != nil {
		t.Fatal(err)
	}
	res6, err := sched.EvaluateNodeDDNS(ctx, n6.ID, DDNSEvalOptions{Trigger: "sweep"})
	if err != nil {
		t.Fatal(err)
	}
	if res6.DDNSLastSyncedIPv6 != "2001:db8::1" || res6.DDNSLastSyncedIPv4 != "" {
		t.Fatalf("unexpected AAAA sync state: %+v", res6)
	}

	// Dual-stack node with only IPv4 initially -> syncs A without error.
	nDual := &store.Node{
		Name:           "Dual-Node",
		TokenHash:      "tok-ddns-dual",
		PublicIP:       "9.9.9.9",
		Enabled:        true,
		Status:         protocol.NodeStatusOnline,
		DDNSEnabled:    true,
		DDNSZoneID:     "z1",
		DDNSZoneName:   "example.com",
		DDNSDomain:     "dual.example.com",
		DDNSRecordType: protocol.DDNSRecordTypeDual,
		DDNSTTL:        60,
	}
	if err := st.CreateNode(ctx, nDual); err != nil {
		t.Fatal(err)
	}
	resDual, err := sched.EvaluateNodeDDNS(ctx, nDual.ID, DDNSEvalOptions{Trigger: "sweep"})
	if err != nil {
		t.Fatal(err)
	}
	if resDual.DDNSLastSyncedIPv4 != "9.9.9.9" || resDual.DDNSLastSyncedIPv6 != "" || resDual.DDNSLastSyncError != "" {
		t.Fatalf("expected partial dual sync without error, got %+v", resDual)
	}

	// Now IPv6 becomes available -> syncs AAAA too without re-syncing unchanged A.
	if err := st.UpdateNodePublicIPs(ctx, nDual.ID, "", "2001:db8::9"); err != nil {
		t.Fatal(err)
	}
	callsBefore := len(prov.getCalls())
	resDual, err = sched.EvaluateNodeDDNS(ctx, nDual.ID, DDNSEvalOptions{Trigger: "node_state"})
	if err != nil {
		t.Fatal(err)
	}
	newCalls := prov.getCalls()[callsBefore:]
	if len(newCalls) != 1 || newCalls[0].recordType != "AAAA" || newCalls[0].ip != "2001:db8::9" {
		t.Fatalf("expected single AAAA call for dual node, got %+v", newCalls)
	}
	if resDual.DDNSLastSyncedIPv4 != "9.9.9.9" || resDual.DDNSLastSyncedIPv6 != "2001:db8::9" {
		t.Fatalf("unexpected dual synced IPs: %+v", resDual)
	}
}

func TestSchedulerNodeDDNS_OfflineSkipAndErrorRecovery(t *testing.T) {
	prov := &fakeDDNSProvider{}
	st, sched, notifier, cleanup := setupDDNSSchedulerTest(t, prov)
	defer cleanup()
	ctx := context.Background()

	nOffline := &store.Node{
		Name:           "Offline-Node",
		TokenHash:      "tok-ddns-off",
		PublicIP:       "10.0.0.1",
		Enabled:        true,
		Status:         protocol.NodeStatusOffline,
		DDNSEnabled:    true,
		DDNSZoneID:     "z1",
		DDNSZoneName:   "example.com",
		DDNSDomain:     "off.example.com",
		DDNSRecordType: protocol.DDNSRecordTypeA,
		DDNSTTL:        60,
	}
	if err := st.CreateNode(ctx, nOffline); err != nil {
		t.Fatal(err)
	}

	// Auto sweep skips offline node.
	if err := sched.SweepNodeDDNS(ctx); err != nil {
		t.Fatal(err)
	}
	if len(prov.getCalls()) != 0 {
		t.Fatalf("expected offline node skipped in sweep, got %+v", prov.getCalls())
	}

	// ForceSync on offline node still works if valid IP is present; simulate provider failure first.
	prov.setFail("A", errors.New("dns api timeout"))
	res, err := sched.EvaluateNodeDDNS(ctx, nOffline.ID, DDNSEvalOptions{ForceSync: true, Trigger: "manual"})
	if err == nil {
		t.Fatal("expected ForceSync error when provider fails")
	}
	if res.DDNSLastSyncError == "" {
		t.Fatal("expected DDNSLastSyncError recorded")
	}
	if len(notifier.events) != 1 || notifier.events[0].Type != webhook.EventNodeDDNSFailed || notifier.events[0].Resolved {
		t.Fatalf("expected 1 unresolved node_ddns_failed alert, got %+v", notifier.events)
	}
	if notifier.events[0].Detail == "" || strings.Contains(notifier.events[0].Message, notifier.events[0].Detail) {
		t.Fatalf("expected non-duplicated detail in node_ddns_failed: msg=%q detail=%q", notifier.events[0].Message, notifier.events[0].Detail)
	}

	// Repeat failure should NOT spam duplicate failed alerts.
	if _, err := sched.EvaluateNodeDDNS(ctx, nOffline.ID, DDNSEvalOptions{ForceSync: true, Trigger: "manual"}); err == nil {
		t.Fatal("expected error on second failure")
	}
	if len(notifier.events) != 1 {
		t.Fatalf("expected no duplicate alert on repeated failure, got %d", len(notifier.events))
	}

	// Recovery clears error and sends resolved + updated notifications.
	prov.setFail("A", nil)
	res, err = sched.EvaluateNodeDDNS(ctx, nOffline.ID, DDNSEvalOptions{ForceSync: true, Trigger: "manual"})
	if err != nil {
		t.Fatalf("expected recovery success, got %v", err)
	}
	if res.DDNSLastSyncError != "" || res.DDNSLastSyncedIPv4 != "10.0.0.1" {
		t.Fatalf("unexpected recovery state: %+v", res)
	}
	if len(notifier.events) != 3 {
		t.Fatalf("expected 3 total events (failed, failed-resolved, updated), got %+v", notifier.events)
	}
	if notifier.events[1].Type != webhook.EventNodeDDNSFailed || !notifier.events[1].Resolved {
		t.Fatalf("expected resolved node_ddns_failed, got %+v", notifier.events[1])
	}
	if notifier.events[2].Type != webhook.EventNodeDDNSUpdated || notifier.events[2].Resolved {
		t.Fatalf("expected unresolved info node_ddns_updated, got %+v", notifier.events[2])
	}
}
