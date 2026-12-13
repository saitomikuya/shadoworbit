package scheduler

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"snell-panel/internal/panel/store"
	"snell-panel/internal/protocol"
)

func TestDNSQueueBoundedCoalescingAndBackoff(t *testing.T) {
	q := newDNSQueue()
	key := dnsTarget{17, true}
	now := time.Now().Add(-time.Second)
	for range 10000 {
		q.scheduleLocked(key, "traffic", now)
	}
	if len(q.tasks) != 1 || q.coalesced != 9999 {
		t.Fatal("duplicate work not merged")
	}
	ctx := context.Background()
	_, job, _, _ := q.take(ctx)
	if job == nil {
		t.Fatal("task not available")
	}
	job.cancel()
	q.complete(key, job, errors.New("cloud offline"))
	retry := q.tasks[key].at
	for range 100 {
		q.scheduleLocked(key, "traffic", now)
	}
	if q.tasks[key].at != retry || q.status[key].NextRetry == nil || retry.Before(time.Now()) {
		t.Fatal("backoff lost")
	}
	q.scheduleLocked(key, "node_state", now)
	_, job, run, _ := q.take(ctx)
	q.scheduleLocked(key, "node_state", now)
	if run.Err() == nil {
		t.Fatal("superseded DNS request not cancelled")
	}
	q.complete(key, job, run.Err())
	if q.status[key].State != "queued" {
		t.Fatal("latest state not queued")
	}
	for i := range dnsCapacity * 2 {
		q.scheduleLocked(dnsTarget{int64(i + 1), false}, "traffic", now)
	}
	if len(q.tasks) != dnsCapacity || q.overflow == 0 {
		t.Fatal("queue grew unbounded")
	}
}

func TestDNSRecheckHistoryAndStaleResults(t *testing.T) {
	provider := &fakeDDNSProvider{}
	st, s, _, done := setupDDNSSchedulerTest(t, provider)
	defer done()
	ctx := t.Context()
	now := s.now()
	s.now = func() time.Time { return now }
	n := &store.Node{Name: "dns", TokenHash: "fixture", PublicIP: "192.0.2.5", Enabled: true, Status: protocol.NodeStatusOnline,
		DDNSEnabled: true, DDNSZoneID: "z", DDNSZoneName: "example.invalid", DDNSDomain: "edge.example.invalid",
		DDNSRecordType: protocol.DDNSRecordTypeA, DDNSTTL: 60}
	if err := st.CreateNode(ctx, n); err != nil {
		t.Fatal(err)
	}
	sweep := func(want int) {
		t.Helper()
		if _, err := s.EvaluateNodeDDNS(ctx, n.ID, DDNSEvalOptions{Trigger: "sweep"}); err != nil {
			t.Fatal(err)
		}
		if got := len(provider.getCalls()); got != want {
			t.Fatalf("checks=%d want %d", got, want)
		}
	}
	sweep(1)
	now = now.Add(dnsRecheck - time.Second)
	sweep(1)
	now = now.Add(time.Second)
	sweep(2)
	before := *n
	n.DDNSDomain = "new.example.invalid"
	if err := st.UpdateNode(ctx, n); err != nil {
		t.Fatal(err)
	}
	if err := st.UpdateNodeDDNSSyncState(ctx, n.ID, store.NodeDDNSSyncState{Expected: &before, LastSyncedIPv4: "192.0.2.10"}); err == nil {
		t.Fatal("old sync applied after reconfiguration")
	}
	hist, err := st.ListPreviousDNS(ctx, "node")
	if err != nil || len(hist[n.ID]) != 1 || hist[n.ID][0].Domain != before.DDNSDomain || hist[n.ID][0].Addresses != before.PublicIP {
		t.Fatalf("missing retired record %+v err=%v", hist, err)
	}
	for i := range 8 {
		n.DDNSDomain = fmt.Sprintf("test-%d.example.invalid", i)
		if err := st.UpdateNode(ctx, n); err != nil {
			t.Fatal(err)
		}
	}
	hist, err = st.ListPreviousDNS(ctx, "node")
	if err != nil || len(hist[n.ID]) != 5 {
		t.Fatal("history not bounded")
	}
}
