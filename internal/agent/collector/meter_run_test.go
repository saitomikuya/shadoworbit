package collector

import (
	"testing"
	"time"

	"snell-panel/internal/protocol"
)

func TestMeterRunInterruptedBetweenSamples(t *testing.T) {
	dir := t.TempDir()
	t0 := time.Unix(1800000000, 0)
	start := func(at time.Time, want bool) *MeterRun {
		run, dirty, err := BeginMeterRun(dir, at)
		if err != nil || dirty != want {
			t.Fatalf("dirty=%v want %v: %v", dirty, want, err)
		}
		return run
	}
	start(t0, false)
	opts := Options{MinuteBuckets: true, DataDir: dir}
	c, err := New(opts)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		err = c.addUserDeltas(map[string]walUserDelta{"test": {UserID: 7, DownBytes: 1024}}, map[string]int64{"test": 7})
		if err != nil {
			t.Fatal(err)
		}
		if _, syncs := c.WALStats(); syncs < int64(i+1) || c.walUnsynced {
			t.Fatal("user sample not durable")
		}
	}

	// Model power loss before the next 10s stats poll. Do not call Stop,
	// Finish, or a final flush. Only the two completed samples can be recovered.
	reboot := t0.Add(2*defaultStatsInterval + 9*time.Second)
	run := start(reboot, true)
	if run.Warning(reboot) != reboot.Unix() {
		t.Fatal("missing interruption warning")
	}
	after, err := New(opts)
	if err != nil {
		t.Fatal(err)
	}
	defer after.Stop()
	batch, ack, err := after.StageBatch(t.Context(), protocol.AgentHealth{}, true)
	if err != nil || len(batch.UserDeltas) != 1 || batch.UserDeltas[0].DownBytes != 2048 {
		t.Fatalf("incorrect durable balance: %v %+v", err, batch.UserDeltas)
	}
	if err = ack(); err != nil {
		t.Fatal(err)
	}
	if err = run.Finish(); err != nil {
		t.Fatal(err)
	}
	next := start(reboot.Add(time.Minute), false)
	if next.Warning(reboot.Add(time.Hour)) == 0 || next.Warning(reboot.Add(24*time.Hour)) != 0 {
		t.Fatal("warning should persist through normal restarts and expire")
	}
}
