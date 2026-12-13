package collector

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"snell-panel/internal/protocol"
)

func TestDurableSequenceAcrossRestart(t *testing.T) {
	opts := Options{DataDir: t.TempDir(), MinuteBuckets: true}
	c, err := New(opts)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if err := c.addNICDelta(11, 22); err != nil {
		t.Fatal(err)
	}
	first, _, err := c.StageBatch(ctx, protocol.AgentHealth{}, true)
	if err != nil || first.BatchSequence != 1 || first.BatchEpoch == "" {
		t.Fatalf("freeze: %v %+v", err, first)
	}
	if err := c.addNICDelta(3, 4); err != nil {
		t.Fatal(err)
	}
	c.Stop()
	c, err = New(opts)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Stop()
	if _, _, err = c.StageBatch(ctx, protocol.AgentHealth{}, false); err == nil {
		t.Fatal("downgrade would double bill")
	}
	replay, ack, err := c.StageBatch(ctx, protocol.AgentHealth{}, true)
	if err != nil || replay.NicRxDelta != 11 || replay.NicTxDelta != 22 || replay.BatchSequence != first.BatchSequence || replay.BatchEpoch != first.BatchEpoch || replay.CapturedAt != first.CapturedAt {
		t.Fatalf("replay mismatch: %+v, %v", replay, err)
	}
	if err = ack(); err != nil {
		t.Fatal(err)
	}
	next, nextAck, err := c.StageBatch(ctx, protocol.AgentHealth{}, true)
	if err != nil || next.BatchSequence != 2 || next.NicRxDelta != 3 || next.NicTxDelta != 4 {
		t.Fatalf("pending tail: %+v, %v", next, err)
	}
	if err = ack(); err != nil {
		t.Fatal(err)
	}
	if err = nextAck(); err != nil {
		t.Fatal(err)
	}
	pending, _ := c.SnapshotAndStageMetrics(ctx, protocol.AgentHealth{})
	if pending.NicRxDelta != 0 || pending.NicTxDelta != 0 {
		t.Fatal("unexpected pending usage")
	}
}

func TestUsageWindowEdges(t *testing.T) {
	w := newEmptyWAL()
	ts := time.Date(2026, 12, 1, 23, 59, 59, 0, time.UTC).Unix()
	for i, at := range []int64{ts, ts + 1, ts + 59} {
		w.appendWindow(at, uint64(i+1), 0, 0, nil, nil)
	}
	if len(w.Windows) != 2 || w.Windows[0].Rx != 1 || w.Windows[1].Rx != 5 {
		t.Fatal("minute aggregation crossed billing boundary")
	}
}

func TestFinalSampleBeforeProcessChangeAndWALFailure(t *testing.T) {
	pid := 13
	srv := newMockStatsServer()
	key := "user>>>alice>>>traffic>>>downlink"
	srv.SetCounter(key, 1024)
	c, err := New(Options{DataDir: t.TempDir(), StatsAddr: startTestStatsGRPCServer(t, srv), StatsPIDFunc: func() int { return pid }, MinuteBuckets: true})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Stop()
	c.SetActiveUsers([]protocol.SSUserEntry{{Username: "alice", UserID: 41}})
	ctx := context.Background()
	orig := c.walPath
	c.walPath = filepath.Dir(orig)
	if err := c.pollStats(ctx); err == nil {
		t.Fatal("expected failed WAL write")
	}
	c.walPath = orig
	if err := c.pollStats(ctx); err != nil {
		t.Fatal(err)
	}
	srv.SetCounter(key, 1250)
	if err := c.FlushUserTraffic(ctx); err != nil {
		t.Fatal(err)
	}
	pid++
	c.SetActiveUsers([]protocol.SSUserEntry{{Username: "alice", UserID: 42}})
	srv.SetCounter(key, 3500)
	if err := c.FlushUserTraffic(ctx); err != nil {
		t.Fatal(err)
	}
	for i, want := range []uint64{1250, 3500} {
		b, ack, e := c.StageBatch(ctx, protocol.AgentHealth{}, true)
		if e != nil || len(b.UserDeltas) != 1 || b.UserDeltas[0].UserID != int64(41+i) || b.UserDeltas[0].DownBytes != want {
			t.Fatalf("metered %+v, %v", b, e)
		}
		if err := ack(); err != nil {
			t.Fatal(err)
		}
	}
}
func TestPromotionOfUnsentLegacyInterval(t *testing.T) {
	c, err := New(Options{DataDir: t.TempDir(), MinuteBuckets: true})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Stop()
	if err := c.addNICDelta(11, 22); err != nil {
		t.Fatal(err)
	}
	stage := func(ack bool) (protocol.AgentMetrics, func() error) {
		m, retire, err := c.StageBatch(t.Context(), protocol.AgentHealth{}, ack)
		if err != nil {
			t.Fatal(err)
		}
		return m, retire
	}
	_, stale := stage(false)
	first, retire := stage(true)
	if err := stale(); err != nil {
		t.Fatal(err)
	}
	replay, _ := stage(true)
	if first.BatchSequence != 1 || replay.BatchEpoch != first.BatchEpoch || replay.NicRxDelta != 11 {
		t.Fatalf("lost legacy interval %+v", replay)
	}
	if err := retire(); err != nil {
		t.Fatal(err)
	}
}
