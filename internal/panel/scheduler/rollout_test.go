package scheduler_test

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"snell-panel/internal/panel/hub"
	"snell-panel/internal/panel/scheduler"
	"snell-panel/internal/protocol"
)

func TestRolloutRejectsStaleResultAndHaltsAfterCanary(t *testing.T) {
	ctx := context.Background()
	st := openTestStore(t)
	h := hub.NewHub(st, nil)
	defer h.Close()
	sched := scheduler.NewScheduler(st, h, nil)
	sched.WireHub()
	defer sched.Stop()
	a, ta := createTestNode(t, st, "first", true)
	b, tb := createTestNode(t, st, "second", true)
	ca, _ := dialAgent(t, h, ta)
	cb, _ := dialAgent(t, h, tb)
	_ = readEnvelope(t, ca, 3*time.Second)
	_ = readEnvelope(t, cb, 3*time.Second)
	hello := protocol.AgentHello{OS: "linux", Arch: "amd64", VerifiedUpdates: true}
	sendEnvelope(t, ca, protocol.MsgTypeAgentHello, "hello", hello)
	sendEnvelope(t, cb, protocol.MsgTypeAgentHello, "hello", hello)
	waitUntil(t, 3*time.Second, func() bool {
		x, _ := h.GetTelemetry(a.ID)
		y, _ := h.GetTelemetry(b.ID)
		return x.VerifiedUpdates && y.VerifiedUpdates
	}, "capabilities")
	req := scheduler.KernelUpdateRequest{NodeIDs: []int64{a.ID, b.ID}, Kernel: protocol.KernelSnellServer, Version: "v5.0.0"}
	result, err := sched.DispatchKernelUpdate(ctx, req)
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Dispatched) != 1 || result.Results[1].Status != "waiting" {
		t.Fatalf("not staged: %+v", result)
	}
	if _, err := sched.DispatchKernelUpdate(ctx, req); err == nil {
		t.Fatal("accepted overlapping batch")
	}
	var cmd protocol.ServerKernelUpdate
	if err := json.Unmarshal(readEnvelope(t, ca, 3*time.Second).Payload, &cmd); err != nil {
		t.Fatal(err)
	}
	event := protocol.AgentEvent{Event: protocol.EventKernelUpdateResult, Kernel: cmd.Kernel, Version: cmd.Version, UpdateID: "stale", Status: "update_success"}
	sendEnvelope(t, ca, protocol.MsgTypeAgentEvent, "stale", event)
	event.UpdateID = cmd.UpdateID
	event.Status = "update_failed"
	sendEnvelope(t, ca, protocol.MsgTypeAgentEvent, "failure", event)
	waitUntil(t, 3*time.Second, func() bool { return !sched.KernelRollout().Active }, "rollout stopped")
	view := sched.KernelRollout()
	if len(view.Dispatched) != 1 || view.Results[0].Status != "failed" || view.Results[1].Status != "halted" {
		t.Fatalf("continued after failure: %+v", view)
	}
	if !result.Active || result.Results[0].Status != "dispatched" {
		t.Fatal("published response mutated")
	}
}
