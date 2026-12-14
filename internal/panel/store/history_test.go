package store_test

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"reflect"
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
			if fresh.TotalStored != 2 || fresh.Matched != 2 || fresh.Summary.TotalBytes != 184 {
				t.Fatalf("stale first page or lost historical rollup: %+v", fresh)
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

func TestHistoryRefreshAcrossCheckpoint(t *testing.T) {
	s := db(t)
	at := time.Now().UTC().Truncate(time.Minute)
	var nodes []*store.Node
	for i := 1; i <= 6; i++ {
		nodes = append(nodes, node(t, s, i))
	}
	add := func(i, m int) {
		must(t, s.RecordAdminSnellTraffic(ctx, nodes[i].ID, int64(i+1), at.Add(time.Duration(m)*time.Minute)))
	}
	for i := range nodes {
		for m := -240; m <= 0; m += i + 1 {
			add(i, m)
		}
		// Tied end times, interleaved sessions and different starts across cut.
		add(i, 0)
	}
	full := store.TrafficUsageLogFilter{Limit: 5000, Merge: true}
	check := func(query store.TrafficUsageLogFilter) store.HistoryPage {
		t.Helper()
		page, err := s.QueryTrafficView(ctx, query, true)
		must(t, err)
		// A legacy before cursor bypasses the checkpoint and performs a
		// single uninterrupted descending scan of the same table.
		query.Before = "9999-12-30T23:59:59Z"
		reference, err := s.QueryTrafficView(ctx, query, true)
		must(t, err)
		if page.HasMore || !reflect.DeepEqual(page, reference) {
			t.Fatalf("checkpoint differs from full query %+v: %d vs %d entries, %d vs %d bytes",
				query, page.Matched, reference.Matched, page.Summary.TotalBytes, reference.Summary.TotalBytes)
		}
		return page
	}
	start := check(full)
	add(1, 0)
	add(2, 1)
	scanned := s.DBTimings()["history_rows"]
	updated, err := s.QueryTrafficView(ctx, full, true)
	must(t, err)
	if delta := s.DBTimings()["history_rows"] - scanned; delta < 2 || delta > 18 {
		t.Fatalf("refresh scanned %d of %d rows", delta, updated.TotalStored)
	}
	if updated.Summary.TotalBytes != start.Summary.TotalBytes+5 {
		t.Fatalf("lost in-place update")
	}
	check(full)
	add(3, -82) // delayed batch bridges two old sessions
	add(5, -3)
	check(full)
	for _, gap := range []int{1, 3, 5, 12, 1440} {
		query := full
		query.MergeGapMinutes = gap
		query.From = at.Add(-2 * time.Hour).Format(time.RFC3339)
		query.To = at.Add(time.Hour).Format(time.RFC3339)
		check(query)
		add(0, 2)
		check(query)
		query.NodeID = nodes[1].ID
		check(query)
		query.Merge = false
		check(query)
	}
	_, err = s.PruneTrafficUsageLogs(ctx, 60)
	must(t, err)
	sum, err := s.QueryTrafficUsageSummary(ctx, full)
	must(t, err)
	raw := check(store.TrafficUsageLogFilter{Limit: 100})
	if raw.Matched != 60 || !reflect.DeepEqual(raw.Summary, sum) {
		t.Fatal("summary cache reused as detail or stale after prune")
	}
}

func TestConcurrentHistoryCheckpoints(t *testing.T) {
	s, e := store.Open(ctx, t.TempDir()+"/history.db")
	must(t, e)
	defer s.Close()
	n := node(t, s, 1)
	start := time.Now().UTC().Truncate(time.Minute)
	done := make(chan error, 1)
	go func() {
		for i := 0; i < 100; i++ {
			if err := s.RecordAdminSnellTraffic(ctx, n.ID, 1, start.Add(-time.Duration(i%11)*time.Minute)); err != nil {
				done <- err
				return
			}
		}
		done <- nil
	}()
	filter := store.TrafficUsageLogFilter{Merge: true, Limit: 100}
	for i := 0; i < 100; i++ {
		page, err := s.QueryTrafficView(ctx, filter, true)
		must(t, err)
		var total int64
		for _, item := range page.Items {
			total += item.RxBytes
		}
		if total != page.Summary.TotalBytes || total > 100 {
			t.Fatal("torn history summary")
		}
	}
	must(t, <-done)
	p, e := s.QueryTrafficView(ctx, filter, true)
	must(t, e)
	if p.Matched != 1 || p.TotalStored != 11 || p.Items[0].RxBytes != 100 || p.Summary.TotalBytes != 100 {
		t.Fatalf("final state: %+v", p)
	}
}

func TestDailyTrendRetainedAfterLogPruning(t *testing.T) {
	s := db(t)
	n1, n2 := node(t, s, 1), node(t, s, 2)
	base := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	// Record 10 calendar days of traffic across 2 nodes (20 minute rows total).
	for d := 0; d < 10; d++ {
		day := base.AddDate(0, 0, d)
		must(t, s.RecordAdminSnellTraffic(ctx, n1.ID, int64((d+1)*100), day))
		must(t, s.RecordAdminSnellTraffic(ctx, n2.ID, int64((d+1)*50), day.Add(5*time.Minute)))
	}
	// Prune minute-level logs aggressively down to 3 rows (less than 2 days!).
	pruned, err := s.PruneTrafficUsageLogs(ctx, 3)
	must(t, err)
	if pruned != 17 {
		t.Fatalf("expected 17 minute rows pruned, got %d", pruned)
	}
	page, err := s.QueryTrafficView(ctx, store.TrafficUsageLogFilter{Limit: 100, Merge: true}, true)
	must(t, err)
	if page.TotalStored != 3 {
		t.Fatalf("expected 3 retained minute logs, got %d", page.TotalStored)
	}
	// All 10 daily buckets and full per-node totals must remain intact!
	if page.Summary == nil || len(page.Summary.Buckets) != 10 || page.Summary.TotalBytes != 55*150 {
		t.Fatalf("expected all 10 daily buckets (8250 B) retained after pruning, got %+v", page.Summary)
	}
	// Node-filtered summary must also retain all 10 days for n1 (55 * 100 = 5500 B).
	n1Sum, err := s.QueryTrafficUsageSummary(ctx, store.TrafficUsageLogFilter{NodeID: n1.ID})
	must(t, err)
	if len(n1Sum.Buckets) != 10 || n1Sum.TotalBytes != 5500 {
		t.Fatalf("expected n1 10-day rollup (5500 B) retained, got %+v", n1Sum)
	}
}

func TestMinBytesFiltersNoiseAndIdleBridges(t *testing.T) {
	s := db(t)
	n1, n2, n3 := node(t, s, 1), node(t, s, 2), node(t, s, 3)
	now := time.Now().UTC().Truncate(time.Minute)

	// 1. Two real >= 2 MiB sessions separated by 30 minutes of 500 B/min idle Snell housekeeping noise.
	// Without idle-minute filtering, 5-minute merge would glue all 32 minutes into one 32-minute session.
	must(t, s.RecordAdminSnellTraffic(ctx, n1.ID, 2*1024*1024, now.Add(-40*time.Minute)))
	for m := -39; m <= -10; m++ {
		must(t, s.RecordAdminSnellTraffic(ctx, n1.ID, 500, now.Add(time.Duration(m)*time.Minute)))
	}
	must(t, s.RecordAdminSnellTraffic(ctx, n1.ID, 3*1024*1024, now.Add(-9*time.Minute)))

	// 2. A standalone 64 KiB url-test probe on n2 well outside merge gap (< 1 MiB session threshold),
	// plus an unjoined 400 KiB boundary probe on n3 near checkpoint cut.
	must(t, s.RecordAdminSnellTraffic(ctx, n2.ID, 64*1024, now.Add(-20*time.Minute)))
	must(t, s.RecordAdminSnellTraffic(ctx, n3.ID, 400*1024, now.Add(-3*time.Minute)))

	// 3. A session straddling checkpoint cut (now - 1m): 600 KiB at now-2m + 600 KiB at now = 1200 KiB (>= 1 MiB).
	must(t, s.RecordAdminSnellTraffic(ctx, n2.ID, 600*1024, now.Add(-2*time.Minute)))
	must(t, s.RecordAdminSnellTraffic(ctx, n2.ID, 600*1024, now))

	filter := store.TrafficUsageLogFilter{
		Limit:    100,
		Merge:    true,
		MinBytes: 1024 * 1024,
	}
	page, err := s.QueryTrafficView(ctx, filter, true)
	must(t, err)

	// Must produce exact 3 real >= 1 MiB sessions:
	//   - n2 straddling cut (1200 KiB, now-2m -> now)
	//   - n1 recent session (3 MiB, now-9m)
	//   - n1 older session (2 MiB, now-40m, NOT bridged by 500 B/min idle noise!)
	if page.Matched != 3 || len(page.Items) != 3 {
		t.Fatalf("expected 3 filtered >=1MiB sessions, got matched=%d items=%+v", page.Matched, page.Items)
	}
	if page.Items[0].NodeID != n2.ID || page.Items[0].RxBytes != 1200*1024 {
		t.Fatalf("expected straddling session joined across checkpoint to 1200 KiB, got %+v", page.Items[0])
	}
	if page.Items[1].NodeID != n1.ID || page.Items[1].RxBytes != 3*1024*1024 || page.Items[1].StartTime != page.Items[1].EndTime {
		t.Fatalf("expected unbridged 3 MiB session, got %+v", page.Items[1])
	}
	if page.Items[2].NodeID != n1.ID || page.Items[2].RxBytes != 2*1024*1024 || page.Items[2].StartTime != page.Items[2].EndTime {
		t.Fatalf("expected unbridged 2 MiB session, got %+v", page.Items[2])
	}

	// Verify checkpoint path equals uninterrupted single-pass scan bit-for-bit.
	refFilter := filter
	refFilter.Before = "9999-12-30T23:59:59Z"
	refPage, err := s.QueryTrafficView(ctx, refFilter, true)
	must(t, err)
	if !reflect.DeepEqual(page, refPage) {
		t.Fatalf("checkpoint filtered view differs from single-pass scan:\ngot:  %+v\nwant: %+v", page.Items, refPage.Items)
	}
}
