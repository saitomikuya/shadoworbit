package scheduler_test

import (
	"context"
	"encoding/json"
	"errors"
	"sync"
	"testing"
	"time"

	"snell-panel/internal/panel/hub"
	"snell-panel/internal/panel/scheduler"
	"snell-panel/internal/panel/store"
	"snell-panel/internal/protocol"
)

func TestLifecycleWriteFailureCanRetryOnce(t *testing.T) {
	st := openTestStore(t)
	ctx := context.Background()
	node, _ := createTestNode(t, st, "retry", true)
	u := createTestUser(t, st, "retry", true)
	if err := st.SetUserNodes(ctx, u.ID, []int64{node.ID}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.AddUserTrafficDelta(ctx, u.ID, u.TrafficQuotaBytes, 0); err != nil {
		t.Fatal(err)
	}
	original, err := st.GetNodeByID(ctx, node.ID)
	if err != nil {
		t.Fatal(err)
	}
	notify := newMockNotifier()
	s := scheduler.NewScheduler(st, nil, notify)
	if _, err := st.DB().Exec(`CREATE TRIGGER fail_bump BEFORE UPDATE OF config_revision ON nodes BEGIN SELECT RAISE(ABORT,'test failed revision'); END;`); err != nil {
		t.Fatal(err)
	}
	if err := s.EvaluateUsers(ctx, []int64{u.ID}); err == nil {
		t.Fatal("expected rolled back transition")
	}
	if len(notify.Events()) > 0 {
		t.Fatal("alert before commit")
	}
	if _, err := st.DB().Exec("DROP TRIGGER fail_bump"); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := s.SweepUsers(ctx, time.Now()); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	after, err := st.GetNodeByID(ctx, node.ID)
	if err != nil {
		t.Fatal(err)
	}
	if after.ConfigRevision != original.ConfigRevision+1 || len(notify.Events()) != 1 {
		t.Fatalf("retries revision delta %d, alerts %d", after.ConfigRevision-original.ConfigRevision, len(notify.Events()))
	}
}

func TestTrafficPauseRejectsStaleCounters(t *testing.T) {
	st := openTestStore(t)
	ctx := context.Background()
	n, _ := createTestNode(t, st, "edited", true)
	stale, err := st.AddNodeTrafficDelta(ctx, n.ID, n.TrafficThresholdBytes, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.CalibrateNodeTraffic(ctx, n.ID, 0, 0); err != nil {
		t.Fatal(err)
	}
	if err := st.TransitionPause(ctx, stale, true, "late", false, time.Time{}); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("stale decision: %v", err)
	}
	fresh, err := st.GetNodeByID(ctx, n.ID)
	if err != nil || fresh.IsTrafficPaused {
		t.Fatal("stale decision applied")
	}
}

func TestBurstDeliversLatestConfigOverWS(t *testing.T) {
	st := openTestStore(t)
	h := hub.NewHub(st, nil)
	defer h.Close()
	ctx := context.Background()
	n, tok := createTestNode(t, st, "rapid", true)
	conn, _ := dialAgent(t, h, tok)
	_ = readEnvelope(t, conn, 3*time.Second)
	var end int64
	for i := 0; i < 30; i++ {
		rev, err := st.IncrementNodeConfigRevision(ctx, n.ID)
		if err != nil {
			t.Fatal(err)
		}
		end = rev
		if err := h.SyncNode(ctx, n.ID); err != nil {
			t.Fatal(err)
		}
	}
	var last int64
	for i := 1; i <= 30; i++ {
		e := readEnvelope(t, conn, 3*time.Second)
		var c protocol.ServerConfigSync
		if err := json.Unmarshal(e.Payload, &c); err != nil {
			t.Fatal(err)
		}
		if c.ConfigRevision <= last {
			t.Fatalf("stale revision %d after %d", c.ConfigRevision, last)
		}
		last = c.ConfigRevision
		if last == end {
			_, merged := h.DispatchStats()
			if int(merged)+i != 30 {
				t.Fatalf("got %d merged and %d received", merged, i)
			}
			t.Logf("30 rapid updates, %d merged, %d frames", merged, i)
			return
		}
	}
	t.Fatalf("never saw revision %d", end)
}
