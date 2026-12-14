package store

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Each cursor refers to the immutable, ordered rows of a single short WAL
// transaction. Neither an open transaction nor a pooled connection is pinned
// while a human reads a page. A refresh can never splice new data into it.
const (
	historyLifetime  = 5 * time.Minute
	historyReuse     = 10 * time.Second
	maxHistoryViews  = 16
	historyRowBudget = 512_000
)

var ErrExpiredCursor = errors.New("traffic snapshot expired")

type historyCache struct {
	mu                   sync.Mutex
	revision             atomic.Uint64
	loads, hits, scanned atomic.Int64
	incomplete           atomic.Int64
	closed               bool
	pasts                []*historySegment
	build                chan struct{}
	filling              *pendingHistory
	dirtyFrom            string         // earliest change since the sole builder started
	views                []*historyView // most recently read first
}

func (c *historyCache) invalidate() { c.changed("") }

// Only the recent time range needs refreshing for a live report. Backfilled
// minutes, retention, and node/user metadata changes can affect older rows too.
// Previously issued cursors always keep their own immutable view.
func (c *historyCache) changed(minute string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.dirtyFrom = min(c.dirtyFrom, minute)
	if len(c.pasts) > 0 {
		kept := c.pasts[:0]
		for _, p := range c.pasts {
			if minute >= p.cut {
				kept = append(kept, p)
			}
		}
		c.pasts = kept
	}
	c.revision.Add(1)
}

type historyFilter struct {
	node, user int64
	from, to   string
	gap        int
	minBytes   int64
}

func historyKey(f TrafficUsageLogFilter) historyFilter {
	k := historyFilter{node: f.NodeID, user: -1, from: f.From, to: f.To, minBytes: max(0, f.MinBytes)}
	if f.UserID != nil {
		k.user = *f.UserID
	}
	if f.Merge {
		k.gap = min(f.MergeGapMinutes, MaxTrafficLogMergeGapMinutes)
		if k.gap <= 0 {
			k.gap = DefaultTrafficLogMergeGapMinutes
		}
	}
	return k
}

type historyEntry struct {
	id, node, user, rx, tx, first, last int64
	updated                             string
}
type historyView struct {
	id, before     string
	key            historyFilter
	created        time.Time
	version        uint64
	nodes          map[int64]trafficNodeMeta
	users          map[int64]string
	prunedCutoff   string
	summaryOnly    bool
	includeSummary bool
	partial        bool
	recent, older  []historyEntry
	page           HistoryPage
}

func (v *historyView) count() int { return len(v.recent) + len(v.older) }
func (v *historyView) entry(i int) historyEntry {
	if i < len(v.recent) {
		return v.recent[i]
	}
	return v.older[i-len(v.recent)]
}
func (v *historyView) cost() int {
	n := cap(v.recent) + cap(v.older)
	if v.page.Summary != nil {
		n += len(v.page.Summary.Buckets)
	}
	return n
}

type HistoryPage struct {
	Items       []TrafficUsageLog    `json:"items"`
	TotalStored int64                `json:"total_stored"`
	MaxEntries  int                  `json:"max_entries"`
	Earliest    string               `json:"earliest"`
	Latest      string               `json:"latest"`
	BillingZone string               `json:"billing_zone"`
	Today       string               `json:"today"`
	Matched     int                  `json:"matched"` // -1 for a detail-only prefix still being counted
	HasMore     bool                 `json:"has_more"`
	NextBefore  string               `json:"next_before"`
	Summary     *TrafficUsageSummary `json:"summary,omitempty"`
}

func (c *historyCache) lookup(key historyFilter, id, before string, summaryOnly bool) *historyView {
	c.mu.Lock()
	defer c.mu.Unlock()
	for i, v := range c.views {
		age := time.Since(v.created)
		if age > historyLifetime || (!summaryOnly && v.summaryOnly) {
			continue
		}
		if id != "" {
			if v.id != id || v.key != key {
				continue
			}
		} else {
			if v.version != c.revision.Load() || age > historyReuse || v.before != before {
				continue
			}
			candidate := v.key
			if summaryOnly {
				candidate.gap = 0
				candidate.minBytes = 0
			}
			if candidate != key {
				continue
			}
		}
		copy(c.views[1:], c.views[:i])
		c.views[0] = v
		c.hits.Add(1)
		return v
	}
	return nil
}

func (c *historyCache) store(v *historyView) {
	c.mu.Lock()
	defer c.mu.Unlock()
	// A large single view can use the configured retention limit. Only keep
	// additional views if the combined entry/bucket budget still fits.
	views := make([]*historyView, 1, maxHistoryViews)
	views[0] = v
	size := v.cost()
	for _, old := range c.views {
		cost := old.cost()
		if size+cost > historyRowBudget || len(views) == maxHistoryViews || time.Since(old.created) > historyLifetime {
			continue
		}
		size += cost
		views = append(views, old)
	}
	c.views = views
}

func (s *Store) historySnapshot(ctx context.Context, f TrafficUsageLogFilter, summaryOnly bool, previewLimit int, includeSummary bool) (*historyView, int, error) {
	if err := ctx.Err(); err != nil {
		return nil, 0, err
	}
	key := historyKey(f)
	if summaryOnly {
		key.gap = 0
		key.minBytes = 0
		f.Before = ""
		includeSummary = true
	}
	h := &s.history
	if strings.HasPrefix(f.Before, "v1.") {
		id, raw, ok := strings.Cut(f.Before[3:], ".")
		offset, err := strconv.Atoi(raw)
		if !ok || len(id) != 32 || err != nil || offset < 1 {
			return nil, 0, ErrInvalidArgument
		}
		if err := h.waitForPage(ctx, id); err != nil {
			return nil, 0, err
		}
		v := h.lookup(key, id, "", false)
		if v == nil {
			return nil, 0, ErrExpiredCursor
		}
		if offset >= v.count() {
			return nil, 0, ErrInvalidArgument
		}
		return v, offset, nil
	}
	if v := h.lookup(key, "", f.Before, summaryOnly); v != nil {
		return v, 0, nil
	}
	if s.reader == nil || f.Before != "" {
		previewLimit = 0
	}
	// If the background builder is busy filling another filter's full cursor and a spare
	// read-only connection is available, serve an instant stateless preview + rollup summary
	// rather than blocking the UI behind a multi-second 200k-row background scan.
	acquired := false
	if previewLimit > 0 && s.reader != nil && s.reader.Stats().MaxOpenConnections > 1 {
		select {
		case h.build <- struct{}{}:
			acquired = true
		default:
			var fastID [16]byte
			if _, err := rand.Read(fastID[:]); err != nil {
				return nil, 0, err
			}
			fastView := &historyView{
				id:             hex.EncodeToString(fastID[:]),
				key:            key,
				before:         f.Before,
				version:        h.revision.Load(),
				includeSummary: includeSummary,
			}
			res, err := fastView.loadStatelessPreview(ctx, s.readDB(), h, previewLimit)
			if err != nil {
				return nil, 0, err
			}
			if res != nil {
				return res, 0, nil
			}
		}
	}
	continuing := false
	if !acquired {
		select {
		case h.build <- struct{}{}:
			acquired = true
		case <-ctx.Done():
			return nil, 0, ctx.Err()
		}
	}
	defer func() {
		if acquired && !continuing {
			<-h.build
		}
	}()
	if v := h.lookup(key, "", f.Before, summaryOnly); v != nil {
		return v, 0, nil
	}
	var id [16]byte
	if _, err := rand.Read(id[:]); err != nil {
		return nil, 0, err
	}
	// A new sample during a cold read prevents reusing the whole view.
	// It does not invalidate history from before the affected minute.
	h.mu.Lock()
	h.dirtyFrom = "\xff" // after any RFC3339 timestamp, "" invalidates everything
	version := h.revision.Load()
	h.mu.Unlock()
	v := &historyView{
		id:             hex.EncodeToString(id[:]),
		key:            key,
		before:         f.Before,
		version:        version,
		summaryOnly:    summaryOnly,
		includeSummary: includeSummary,
	}
	h.loads.Add(1)
	result, err := v.load(ctx, s.readDB(), h, previewLimit)
	continuing = result != nil && result.partial
	return result, 0, err
}

func (s *Store) QueryTrafficUsageLogsPage(ctx context.Context, f TrafficUsageLogFilter) ([]TrafficUsageLog, bool, string, error) {
	p, err := s.QueryTrafficView(ctx, f, false)
	return p.Items, p.HasMore, p.NextBefore, err
}

func (s *Store) QueryTrafficUsageSummary(ctx context.Context, f TrafficUsageLogFilter) (*TrafficUsageSummary, error) {
	v, _, err := s.historySnapshot(ctx, f, true, 0, true)
	if err != nil {
		return nil, err
	}
	return v.page.Summary, nil
}

func (s *Store) QueryTrafficView(ctx context.Context, f TrafficUsageLogFilter, includeSummary bool) (HistoryPage, error) {
	n := min(f.Limit, 5000)
	if n <= 0 {
		n = 500
	}
	previewLimit := 0
	if n <= 500 {
		previewLimit = n
	}
	v, start, err := s.historySnapshot(ctx, f, false, previewLimit, includeSummary)
	if err != nil {
		return HistoryPage{}, err
	}
	p := v.page
	if !includeSummary {
		p.Summary = nil
	}
	end := min(start+n, v.count())
	p.Matched = v.count()
	if v.partial {
		p.Matched = -1 // detail-only preview, exact count on subsequent pages
	}
	p.Items = make([]TrafficUsageLog, 0, end-start)
	for i := start; i < end; i++ {
		e := v.entry(i)
		meta := v.nodes[e.node]
		t := time.Unix(e.last, 0).UTC().Format(time.RFC3339)
		r := TrafficUsageLog{ID: e.id, NodeID: e.node, NodeName: meta.name, RegionTag: meta.regionTag, UserID: e.user, Username: v.users[e.user], LogMinute: t, RxBytes: e.rx, TxBytes: e.tx, UpdatedAt: e.updated}
		if v.key.gap > 0 {
			r.StartTime = time.Unix(e.first, 0).UTC().Format(time.RFC3339)
			r.EndTime = t
		}
		p.Items = append(p.Items, r)
	}
	if end < v.count() {
		p.HasMore = true
		if v.partial && v.id == "" && end > 0 {
			// Stateless fast-preview cursor uses timestamp boundary before oldest returned session start.
			oldest := v.entry(end - 1)
			p.NextBefore = time.Unix(oldest.first, 0).UTC().Format(time.RFC3339)
		} else {
			p.NextBefore = "v1." + v.id + "." + strconv.Itoa(end)
		}
	}
	return p, nil
}

func (v *historyView) metadata(ctx context.Context, tx *sql.Tx) error {
	var err error
	v.nodes, v.users, err = loadTrafficLogMaps(ctx, tx)
	if err != nil {
		return err
	}
	v.users[0] = "管理员 (Snell)"
	now := time.Now()
	v.page.Today = now.Format(time.DateOnly)
	v.page.BillingZone = now.Location().String()
	if v.page.BillingZone == "Local" {
		v.page.BillingZone = "UTC" + now.Format("-07:00")
	}
	var maxEntries string
	if err := tx.QueryRowContext(ctx, `SELECT
   (SELECT COUNT(*) FROM traffic_usage_logs),
   COALESCE((SELECT MIN(log_minute) FROM traffic_usage_logs),''),
   COALESCE((SELECT MAX(log_minute) FROM traffic_usage_logs),''),
   COALESCE((SELECT value FROM system_settings WHERE key = 'traffic_log_max_entries'),''),
   COALESCE((SELECT pruned_cutoff FROM traffic_log_meta WHERE id = 1),'')`).
		Scan(&v.page.TotalStored, &v.page.Earliest, &v.page.Latest, &maxEntries, &v.prunedCutoff); err != nil {
		return err
	}
	v.page.MaxEntries, _ = strconv.Atoi(strings.TrimSpace(maxEntries))
	if v.page.MaxEntries <= 0 {
		v.page.MaxEntries = DefaultTrafficLogMaxEntries
	}
	return nil
}

func (v *historyView) finish(ctx context.Context, tx *sql.Tx, h *historyCache) error {
	past, err := v.loadSegments(ctx, tx, h, time.Now())
	if err != nil {
		return err
	}
	if err = tx.Commit(); err != nil {
		return mapSQLiteErr(err)
	}
	if past != nil {
		h.mu.Lock()
		if past.cut <= h.dirtyFrom {
			const maxCheckpoints = 6
			next := make([]*historySegment, 1, maxCheckpoints)
			next[0] = past
			budget := len(past.entries)
			for _, old := range h.pasts {
				if old.key == past.key || time.Since(old.created) > historyLifetime {
					continue
				}
				if len(next) >= maxCheckpoints || budget+len(old.entries) > historyRowBudget/2 {
					continue
				}
				budget += len(old.entries)
				next = append(next, old)
			}
			h.pasts = next
		}
		h.mu.Unlock()
	}
	v.created = time.Now()
	h.store(v)
	return nil
}
