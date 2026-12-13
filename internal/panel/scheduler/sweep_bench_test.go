package scheduler_test

import (
	"context"
	"fmt"
	"testing"
	"time"

	"snell-panel/internal/panel/scheduler"
)

// BenchmarkSweepSteady exercises the two lifecycle scans with the same number
// of nodes and users, one grant per user, no transitions, a real WAL and no network.
func BenchmarkSweepSteady(b *testing.B) {
	for _, size := range []int{14, 50, 100} {
		b.Run(fmt.Sprint(size), func(b *testing.B) {
			ctx := context.Background()
			st := openTestStore(b)
			sched := scheduler.NewScheduler(st, nil, nil)
			for i := 0; i < size; i++ {
				node, _ := createTestNode(b, st, fmt.Sprintf("n%d", i), true)
				user := createTestUser(b, st, fmt.Sprintf("u%d", i), true)
				if err := st.SetUserNodes(ctx, user.ID, []int64{node.ID}); err != nil {
					b.Fatal(err)
				}
			}
			now := time.Now()
			sweep := func() {
				if err := sched.SweepNodeThresholds(ctx); err != nil {
					b.Fatal(err)
				}
				if err := sched.SweepUsers(ctx, now); err != nil {
					b.Fatal(err)
				}
			}
			sweep()
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				sweep()
			}
			b.StopTimer()
		})
	}
}
