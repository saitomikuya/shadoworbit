package hub_test

import (
	"context"
	"snell-panel/internal/panel/hub"
	"snell-panel/internal/protocol"
	"testing"
	"time"
)

func TestLegacyIdenticalFrameNotAppliedTwice(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	st := openTestStore(t)
	n, tok := createTestNode(t, st, "repeat", true)
	h := hub.NewHub(st, nil)
	defer h.Close()
	srv := newTestServer(t, h)
	c, _, e := dialAgentWS(ctx, srv.URL, tok)
	if e != nil {
		t.Fatal(e)
	}
	defer c.CloseNow()
	if e = sendAgentEnvelope(ctx, c, protocol.MsgTypeAgentHello, "hi", protocol.AgentHello{OS: "linux", Arch: "arm64"}); e != nil {
		t.Fatal(e)
	}
	msg := protocol.AgentMetrics{TS: time.Now().Unix(), NicRxDelta: 5000, NicTxDelta: 7000, AdminSnellBytes: 10}
	for i := 0; i < 2; i++ {
		if e = sendAgentEnvelope(ctx, c, protocol.MsgTypeAgentMetrics, "same-id", msg); e != nil {
			t.Fatal(e)
		}
	}
	for i := 0; i < 100; i++ {
		r, e := st.GetNodeByID(ctx, n.ID)
		if e != nil {
			t.Fatal(e)
		}
		if r.CycleRxBytes == 10000 || i == 99 {
			t.Logf("identical frames: expected once 5000+7000, actual %d+%d", r.CycleRxBytes, r.CycleTxBytes)
			if r.CycleRxBytes != 5000 || r.CycleTxBytes != 7000 {
				t.Error("no ledger deduplication")
			}
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
}
