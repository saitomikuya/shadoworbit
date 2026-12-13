package wsclient

import (
	"context"
	"os"
	"path/filepath"
	"snell-panel/internal/agent/collector"
	"snell-panel/internal/protocol"
	"testing"
	"time"
)

func TestSocketWriteIsNotLedgerCommit(t *testing.T) {
	dataDir := t.TempDir()
	procNetDev := filepath.Join(dataDir, "proc_net_dev")
	initialDev := "Inter-|   Receive                                                |  Transmit\n" +
		" face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed\n" +
		"  eth0: 1000 10 0 0 0 0 0 0 2000 20 0 0 0 0 0 0\n"
	if err := os.WriteFile(procNetDev, []byte(initialDev), 0o600); err != nil {
		t.Fatal(err)
	}

	col, err := collector.New(collector.Options{
		DataDir:             dataDir,
		Interface:           "eth0",
		ProcNetDevPath:      procNetDev,
		PublicIPEndpointsV4: []string{},
		PublicIPEndpointsV6: []string{},
	})
	if err != nil {
		t.Fatalf("collector.New failed: %v", err)
	}
	col.SetStatsEnabled(false)

	// Baseline poll, then increment NIC counters so WAL contains rx=5000, tx=7000.
	if err := col.PollOnce(context.Background()); err != nil {
		t.Fatalf("baseline PollOnce failed: %v", err)
	}
	nextDev := "Inter-|   Receive                                                |  Transmit\n" +
		" face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed\n" +
		"  eth0: 6000 20 0 0 0 0 0 0 9000 30 0 0 0 0 0 0\n"
	if err := os.WriteFile(procNetDev, []byte(nextDev), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := col.PollOnce(context.Background()); err != nil {
		t.Fatalf("delta PollOnce failed: %v", err)
	}

	c, err := New(Options{PanelURL: "ws://127.0.0.1:1", NodeToken: "synthetic-test-value", MetricsInterval: time.Second, StageMetrics: func(ctx context.Context) (protocol.AgentMetrics, func() error, error) {
		return col.StageMetrics(ctx, protocol.AgentHealth{})
	}})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	c.runMetricsLoop(ctx, func(ctx context.Context, b []byte) error {
		env, e := protocol.ParseEnvelope(b)
		if e != nil {
			t.Fatal(e)
		}
		var msg protocol.AgentMetrics
		if e = env.DecodePayload(&msg); e != nil {
			t.Fatal(e)
		}
		t.Logf("WS write ok but no server commit / ACK: %d+%d", msg.NicRxDelta, msg.NicTxDelta)
		cancel()
		return nil
	}, cancel, make(chan string))
	m, _, e := col.StageMetrics(context.Background(), protocol.AgentHealth{})
	if e != nil {
		t.Fatal(e)
	}
	t.Logf("WAL after successful write only: %d+%d", m.NicRxDelta, m.NicTxDelta)
	if m.NicRxDelta != 5000 || m.NicTxDelta != 7000 {
		t.Error("unconfirmed batch already cleared")
	}
}
