package store_test

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"snell-panel/internal/panel/store"
	"testing"
	"time"
)

var ctx = context.Background()

func must(t *testing.T, e error) {
	t.Helper()
	if e != nil {
		t.Fatal(e)
	}
}
func db(t *testing.T) *store.Store {
	s, e := store.Open(ctx, ":memory:")
	must(t, e)
	t.Cleanup(func() { s.Close() })
	return s
}
func node(t *testing.T, s *store.Store, id int) *store.Node {
	n := &store.Node{Name: fmt.Sprintf("test-%d", id), TokenHash: fmt.Sprintf("hash-%d", id), Enabled: true, BillingResetDay: 31}
	must(t, s.CreateNode(ctx, n))
	return n
}
func row(t *testing.T, s *store.Store, id int64, minute int) {
	at := time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC).Add(time.Duration(minute) * time.Minute)
	ts := at.Format(time.RFC3339)
	_, err := s.DB().ExecContext(ctx, "INSERT INTO traffic_usage_logs(node_id,user_id,log_minute,rx_bytes,tx_bytes,updated_at) VALUES (?,0,?,1,0,?)", id, ts, ts)
	must(t, err)
}
func pages(t *testing.T, s *store.Store, merge bool, lim int) {
	f := store.TrafficUsageLogFilter{Limit: 5000, Merge: merge}
	all, err := s.QueryTrafficUsageLogs(ctx, f)
	must(t, err)
	f.Limit = lim
	count, vol, p := 0, 0, 0
	for ; p <= len(all); p++ {
		batch, has, next, e := s.QueryTrafficUsageLogsPage(ctx, f)
		must(t, e)
		for _, r := range batch {
			if count >= len(all) || r != all[count] {
				t.Fatalf("page order %d: %+v", count, r)
			}
			count++
			vol += int(r.RxBytes)
		}
		if !has {
			break
		}
		f.Before = next
	}
	var total int
	for _, r := range all {
		total += int(r.RxBytes)
	}
	t.Logf("merge=%v limit=%d requests=%d full=%d rows, %d bytes vs paged=%d rows, %d bytes", merge, lim, p+1, len(all), total, count, vol)
	if count != len(all) || vol != total {
		t.Errorf("paged result differs from complete slice")
	}
}
func TestSameMinute(t *testing.T) {
	for _, b := range []bool{true, false} {
		t.Run(fmt.Sprint(b), func(t *testing.T) {
			s := db(t)
			for i := 1; i <= 112; i++ {
				row(t, s, node(t, s, i).ID, 0)
			}
			for _, n := range []int{1, 2, 100, 500} {
				pages(t, s, b, n)
			}
		})
	}
}
func TestOverlapMissing(t *testing.T) {
	s := db(t)
	a, b := node(t, s, 1), node(t, s, 2)
	for i := 0; i <= 10; i++ {
		row(t, s, a.ID, i)
	}
	row(t, s, b.ID, 7)
	pages(t, s, true, 1)
}
func TestOverlapRecount(t *testing.T) {
	s := db(t)
	a, b, c := node(t, s, 1), node(t, s, 2), node(t, s, 3)
	for i := 0; i <= 10; i++ {
		row(t, s, a.ID, i)
	}
	row(t, s, b.ID, 7)
	row(t, s, c.ID, 6)
	pages(t, s, true, 2)
}
func TestLocalMidnight(t *testing.T) {
	if os.Getenv("SO_TZ_TEST") == "" {
		cmd := exec.Command(os.Args[0], "-test.run=^TestLocalMidnight$")
		cmd.Env = append(os.Environ(), "SO_TZ_TEST=1", "TZ=Asia/Shanghai")
		if out, e := cmd.CombinedOutput(); e != nil {
			t.Fatalf("%v: %s", e, out)
		}
		return
	}
	s := db(t)
	n := node(t, s, 1)
	loc := time.FixedZone("CST", 8*3600)
	for _, h := range []int{0, 9} {
		_, e := s.ApplyAgentMetricsAt(ctx, n.ID, 0, 0, nil, 20, nil, time.Date(2026, 12, 3, h, 30, 0, 0, loc))
		must(t, e)
	}
	sum, e := s.QueryTrafficUsageSummary(ctx, store.TrafficUsageLogFilter{From: "2026-11-30T16:00:00Z", To: "2026-12-06T16:00:00Z"})
	must(t, e)
	t.Logf("2 samples in one local day 2026-12-03: %+v", sum.Buckets)
	if len(sum.Buckets) != 1 || sum.Buckets[0].Bucket != "2026-12-03" || sum.TotalBytes != 40 {
		t.Error("day chart uses UTC buckets")
	}
}

func TestStableHistoryDuringRetentionAndUpsert(t *testing.T) {
	for _, merge := range []bool{true, false} {
		t.Run(fmt.Sprint(merge), func(t *testing.T) {
			s, e := store.Open(ctx, t.TempDir()+"/ledger.db")
			must(t, e)
			defer s.Close()
			n := node(t, s, 1)
			at := time.Now().UTC().Truncate(time.Minute)
			add := func(i int) { must(t, s.RecordAdminSnellTraffic(ctx, n.ID, 20, at.Add(time.Duration(i)*time.Hour))) }
			for i := 0; i < 5; i++ {
				add(i)
			}
			f := store.TrafficUsageLogFilter{Limit: 2, Merge: merge}
			p, e := s.QueryTrafficView(ctx, f, true)
			must(t, e)
			if p.Summary.TotalBytes != 100 || p.Matched != 5 || p.TotalStored != 5 || !p.HasMore {
				t.Fatalf("first page: %+v", p)
			}
			f.Before = p.NextBefore
			other := f
			other.NodeID = n.ID
			if _, err := s.QueryTrafficView(ctx, other, true); !errors.Is(err, store.ErrExpiredCursor) {
				t.Fatalf("reused wrong filters: %v", err)
			}
			done := make(chan error, 1)
			go func() {
				for _, i := range []int{1, 7} {
					if err := s.RecordAdminSnellTraffic(ctx, n.ID, 42, at.Add(time.Duration(i)*time.Hour)); err != nil {
						done <- err
						return
					}
				}
				_, err := s.PruneTrafficUsageLogs(ctx, 2)
				done <- err
			}()
			must(t, <-done)
			count := 2
			for i := 0; i < 3; i++ {
				p, e = s.QueryTrafficView(ctx, f, true)
				must(t, e)
				for _, r := range p.Items {
					if r.RxBytes != 20 || r.ID != int64(5-count) || p.Summary.TotalBytes != 100 || p.TotalStored != 5 {
						t.Fatalf("changed during paging: %+v", p)
					}
					count++
				}
				if !p.HasMore {
					break
				}
				f.Before = p.NextBefore
			}
			if count != 5 {
				t.Fatalf("lost rows: %d", count)
			}
			f.Before = ""
			fresh, e := s.QueryTrafficView(ctx, f, true)
			must(t, e)
			if fresh.TotalStored != 2 || fresh.Summary.TotalBytes != 62 {
				t.Fatalf("stale first page: %+v", fresh)
			}
			f.Before = at.Add(5 * time.Hour).Format(time.RFC3339)
			legacy, e := s.QueryTrafficView(ctx, f, false)
			must(t, e)
			if len(legacy.Items) != 1 || legacy.Items[0].ID != 5 {
				t.Fatal("legacy before")
			}
		})
	}
}
