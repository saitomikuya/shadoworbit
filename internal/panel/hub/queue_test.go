package hub

import (
	"context"
	"fmt"
	"sync/atomic"
	"testing"
)

func TestConfigBurstIsBoundedByNodesAndCommandBarriers(t *testing.T) {
	for _, n := range []int{14, 50, 100} {
		t.Run(fmt.Sprint(n), func(t *testing.T) {
			var merged atomic.Uint64
			for i := 0; i < n; i++ {
				s := &agentSession{ctx: context.Background(), merged: &merged, sendCh: make(chan *outboundFrame, agentSendQueueCap), lastSyncedRev: -1}
				// Don't delay or replace the initial handshake, or cross any ACK.
				for rev := int64(1); rev <= 101; rev++ {
					if rev == 52 {
						if err := s.enqueue([]byte("ack")); err != nil {
							t.Fatal(err)
						}
					}
					if err := s.queue([]byte(fmt.Sprint(rev)), rev); err != nil {
						t.Fatal(err)
					}
					s.lastSyncedRev = rev
				}
				if len(s.sendCh) != 4 {
					t.Fatalf("unexpected queued count: %d", len(s.sendCh))
				}
				for _, want := range []string{"1", "51", "ack", "101"} {
					got := <-s.sendCh
					if string(got.bytes) != want {
						t.Fatalf("wanted %s got %q", want, got.bytes)
					}
				}
			}
			if merged.Load() != uint64(n*98) {
				t.Fatal(merged.Load())
			}
			t.Logf("%d queued updates, %d data frames, %d merged; initial and ACK excluded", 100*n, 2*n, merged.Load())
		})
	}
}
