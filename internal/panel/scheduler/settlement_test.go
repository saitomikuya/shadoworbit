package scheduler_test

import (
	"context"
	"snell-panel/internal/panel/scheduler"
	"snell-panel/internal/protocol"
	"testing"
	"time"
)

func TestMissedMonthEndAndMeterReplay(t *testing.T) {
	ctx := context.Background()
	st := openTestStore(t)
	n, _ := createTestNode(t, st, "month-end", true)
	n.BillingResetDay = 31
	user := createTestUser(t, st, "month-end-user", true)
	user.BillingResetDay = 31
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	check(st.UpdateNode(ctx, n))
	check(st.UpdateUser(ctx, user))
	stamp := func(m time.Month, day int) time.Time { return time.Date(2026, m, day, 0, 0, 0, 0, time.Local) }
	start := stamp(10, 31)
	now := stamp(12, 1)
	check(st.ResetNodeCycleTraffic(ctx, n.ID, start))
	check(st.ResetUserTraffic(ctx, user.ID, start))
	check(st.CalibrateNodeTraffic(ctx, n.ID, 500, 250))
	check(st.SetNodeTrafficPaused(ctx, n.ID, true, "previously over"))
	m := protocol.AgentMetrics{BatchEpoch: "aabbccddeeff00112233445566778899", BatchSequence: 1, CapturedAt: stamp(11, 29).Unix(), NicRxDelta: 20, UserDeltas: []protocol.UserTrafficDelta{{UserID: user.ID, DownBytes: 700}}}
	if _, err := st.ApplyReportedMetrics(ctx, n.ID, m, nil, now); err != nil {
		t.Fatal(err)
	}
	// A late sweep must keep usage already received from the new cycle.
	m.BatchSequence = 2
	m.CapturedAt = stamp(11, 30).Add(time.Hour).Unix()
	m.UserDeltas[0].DownBytes = 30
	res, err := st.ApplyReportedMetrics(ctx, n.ID, m, nil, now)
	check(err)
	if res.Duplicate {
		t.Fatal("first delivery rejected")
	}
	replay, err := st.ApplyReportedMetrics(ctx, n.ID, m, nil, now)
	check(err)
	if !replay.Duplicate {
		t.Fatal("replay accepted")
	}
	sched := scheduler.NewScheduler(st, nil, nil)
	check(sched.RunBillingResets(ctx, now))
	m.BatchSequence = 4
	if _, err = st.ApplyReportedMetrics(ctx, n.ID, m, nil, now); err == nil {
		t.Fatal("out of order accepted")
	}
	m.BatchSequence = 3
	m.CapturedAt = stamp(11, 29).Unix()
	_, err = st.DB().Exec("CREATE TRIGGER fail_write BEFORE UPDATE ON users BEGIN SELECT RAISE(ABORT,'fail commit'); END;")
	check(err)
	if _, err = st.ApplyReportedMetrics(ctx, n.ID, m, nil, now); err == nil {
		t.Fatal("injected failure ignored")
	}
	_, err = st.DB().Exec("DROP TRIGGER fail_write")
	check(err)
	res, err = st.ApplyReportedMetrics(ctx, n.ID, m, nil, now)
	check(err)
	if res.Duplicate {
		t.Fatal("receipt escaped rollback")
	}
	check(sched.RunBillingResets(ctx, now))
	node, err := st.GetNodeByID(ctx, n.ID)
	check(err)
	u, err := st.GetUserByID(ctx, user.ID)
	check(err)
	if node.IsTrafficPaused || node.CycleRxBytes != 20 || node.TotalRxBytes != 60 || u.UsedDownBytes != 30 || !node.LastResetAt.Equal(stamp(11, 30)) {
		t.Fatalf("cycle=%d total=%d paused=%t user=%d last=%v", node.CycleRxBytes, node.TotalRxBytes, node.IsTrafficPaused, u.UsedDownBytes, node.LastResetAt)
	}
	var logged int64
	check(st.DB().QueryRow("SELECT SUM(rx_bytes) FROM traffic_usage_logs WHERE user_id=?", user.ID).Scan(&logged))
	if logged != 760 {
		t.Fatalf("historic usage=%d", logged)
	}
}
