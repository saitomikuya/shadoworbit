package store

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"
)

func previewFixture(t *testing.T, spacing int) (*Store, int64) {
	t.Helper()
	t.Setenv("SHADOWORBIT_READERS", "1")
	db := openTestStore(t)
	n := &Node{Name: "fixture", TokenHash: "unused", Enabled: true, BillingResetDay: 1}
	if err := db.CreateNode(t.Context(), n); err != nil {
		t.Fatal(err)
	}
	// A single SQL statement keeps the test independent of machine speed.
	_, err := db.DB().ExecContext(t.Context(), `
WITH RECURSIVE series(i) AS (VALUES (1) UNION ALL SELECT i+1 FROM series WHERE i<4200)
INSERT INTO traffic_usage_logs(node_id,user_id,log_minute,rx_bytes,tx_bytes)
SELECT ?,0,strftime('%Y-%m-%dT%H:%M:00Z','2024-01-01',printf('+%d minutes',i*?)),i,1 FROM series`, n.ID, spacing)
	if err != nil {
		t.Fatal(err)
	}
	return db, n.ID
}

func TestHistoryDetailPrefixPinnedAfterCancellationAndRetention(t *testing.T) {
	for _, merge := range []bool{false, true} {
		t.Run(fmt.Sprint(merge), func(t *testing.T) {
			s, id := previewFixture(t, 15)
			f := TrafficUsageLogFilter{Limit: 100, Merge: merge}
			req, cancel := context.WithCancel(t.Context())
			first, err := s.QueryTrafficView(req, f, false)
			cancel() // client disconnects immediately after getting the first page
			if err != nil || first.Matched != -1 || first.TotalStored != 4200 || !first.HasMore || len(first.Items) != 100 || first.Summary != nil {
				t.Fatalf("expected a stable prefix: %v, matched=%d count=%d", err, first.Matched, len(first.Items))
			}
			if err := s.RecordAdminSnellTraffic(t.Context(), id, 1234, time.Now()); err != nil {
				t.Fatal(err)
			}
			if _, err := s.PruneTrafficUsageLogs(t.Context(), 5); err != nil {
				t.Fatal(err)
			}
			items := first.Items
			f.Before = first.NextBefore
			for i := 0; i < 50; i++ {
				next, err := s.QueryTrafficView(t.Context(), f, true)
				if err != nil || next.Matched != 4200 || next.TotalStored != 4200 || next.Summary == nil || next.Summary.TotalBytes != 4200*4201/2+4200 {
					t.Fatalf("cursor lost its read transaction: %v, matched=%d", err, next.Matched)
				}
				items = append(items, next.Items...)
				if !next.HasMore {
					break
				}
				f.Before = next.NextBefore
			}
			if len(items) != 4200 {
				t.Fatalf("count=%d", len(items))
			}
			for i, item := range items {
				if item.ID != int64(4200-i) || item.RxBytes != item.ID {
					t.Fatalf("row %d: %+v", i, item)
				}
			}
			f.Before = ""
			refreshed, err := s.QueryTrafficView(t.Context(), f, true)
			if err != nil || refreshed.TotalStored != 5 || refreshed.Matched != 5 || refreshed.Items[0].RxBytes != 1234 {
				t.Fatalf("a pruned segment was reused: matched=%d err=%v", refreshed.Matched, err)
			}
		})
	}
}

func TestHistoryPrefixDoesNotSplitOpenSessionOrBoundaryTie(t *testing.T) {
	s, id := previewFixture(t, 1)
	// The most recent minute of two sessions ties. The session with the
	// higher ID may keep extending past lookahead, changing the tie order.
	other := &Node{Name: "other", TokenHash: "other", Enabled: true, BillingResetDay: 1}
	if err := s.CreateNode(t.Context(), other); err != nil {
		t.Fatal(err)
	}
	if _, err := s.DB().ExecContext(t.Context(), `INSERT INTO traffic_usage_logs(node_id,user_id,log_minute,rx_bytes,tx_bytes)
SELECT ?,0,log_minute,1,0 FROM traffic_usage_logs ORDER BY id DESC LIMIT 1`, other.ID); err != nil {
		t.Fatal(err)
	}
	f := TrafficUsageLogFilter{Limit: 1, Merge: true}
	first, err := s.QueryTrafficView(t.Context(), f, false)
	if err != nil || first.Matched != 2 || !first.HasMore || len(first.Items) != 1 || first.Items[0].NodeID != other.ID {
		t.Fatalf("invalid first page: %+v err=%v", first, err)
	}
	f.Before = first.NextBefore
	last, err := s.QueryTrafficView(t.Context(), f, false)
	if err != nil || last.HasMore || len(last.Items) != 1 || last.Items[0].NodeID != id || last.Items[0].RxBytes != 4200*4201/2 {
		t.Fatalf("incomplete merge: %+v err=%v", last, err)
	}
}

func TestHistoryPrefixRefreshUsesRecentRowsOnly(t *testing.T) {
	s, id := previewFixture(t, 15)
	f := TrafficUsageLogFilter{Limit: 100, Merge: true}
	first, err := s.QueryTrafficView(t.Context(), f, false)
	if err != nil || first.Matched != -1 {
		t.Fatalf("no prefix: %v", err)
	}
	if err := s.RecordAdminSnellTraffic(t.Context(), id, 43, time.Now()); err != nil {
		t.Fatal(err)
	}
	page, err := s.QueryTrafficView(t.Context(), f, true)
	if err != nil || page.Matched != 4201 || page.Summary.TotalBytes != 4200*4201/2+4200+43 || page.Items[0].RxBytes != 43 {
		t.Fatalf("stale refresh: %v matched=%d", err, page.Matched)
	}
	if rows := s.DBTimings()["history_rows"]; rows > 4200+328+2 {
		t.Fatalf("scanned the entire snapshot again: %d", rows)
	}
}

func TestPendingHistoryWaitRespectsCancellation(t *testing.T) {
	h := historyCache{filling: &pendingHistory{id: "pending", done: make(chan struct{})}}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if !errors.Is(h.waitForPage(ctx, "pending"), context.Canceled) {
		t.Fatal("wanted cancellation")
	}
	if err := h.waitForPage(ctx, "unrelated"); err != nil {
		t.Fatal(err)
	}
	close(h.filling.done)
	if err := h.waitForPage(t.Context(), "pending"); err != nil {
		t.Fatal(err)
	}
}

func TestHistoryCloseReleasesBackgroundReader(t *testing.T) {
	s, _ := previewFixture(t, 15)
	p, err := s.QueryTrafficView(t.Context(), TrafficUsageLogFilter{Limit: 10}, false)
	if err != nil || p.Matched != -1 {
		t.Fatalf("no stable prefix: %v", err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s.history.mu.Lock()
	defer s.history.mu.Unlock()
	if s.history.filling != nil || !s.history.closed {
		t.Fatal("read transaction still active after close")
	}
}

func TestHistoryIncludeSummaryReturnsInstantPrefixWithoutFullScan(t *testing.T) {
	t.Setenv("SHADOWORBIT_READERS", "2")
	db := openTestStore(t)
	n := &Node{Name: "fast-summary", TokenHash: "unused", Enabled: true, BillingResetDay: 1}
	if err := db.CreateNode(t.Context(), n); err != nil {
		t.Fatal(err)
	}
	if _, err := db.DB().ExecContext(t.Context(), `
WITH RECURSIVE series(i) AS (VALUES (1) UNION ALL SELECT i+1 FROM series WHERE i<10000)
INSERT INTO traffic_usage_logs(node_id,user_id,log_minute,rx_bytes,tx_bytes)
SELECT ?,0,strftime('%Y-%m-%dT%H:%M:00Z','2026-01-01',printf('+%d minutes',i*15)),i,1 FROM series`, n.ID); err != nil {
		t.Fatal(err)
	}
	page, err := db.QueryTrafficView(t.Context(), TrafficUsageLogFilter{Limit: 100, Merge: true}, true)
	if err != nil {
		t.Fatal(err)
	}
	wantTotal := int64(10000*10001/2 + 10000)
	if len(page.Items) != 100 || !page.HasMore || page.Summary == nil || page.Summary.TotalBytes != wantTotal {
		t.Fatalf("unexpected instant summary+prefix page: len=%d hasMore=%v sum=%+v", len(page.Items), page.HasMore, page.Summary)
	}
	// Concurrent second filter must also return full summary + 100 rows without blocking on background scan.
	page2, err := db.QueryTrafficView(t.Context(), TrafficUsageLogFilter{NodeID: n.ID, Limit: 100, Merge: true}, true)
	if err != nil || len(page2.Items) != 100 || page2.Summary == nil || page2.Summary.TotalBytes != wantTotal {
		t.Fatalf("second concurrent filter failed: err=%v len=%d sum=%+v", err, len(page2.Items), page2.Summary)
	}
}
