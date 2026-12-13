package store

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"sort"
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
	historyRowBudget = 256_000
)

var ErrExpiredCursor = errors.New("traffic snapshot expired")

type historyCache struct {
	mu          sync.Mutex
	revision    atomic.Uint64
	loads, hits atomic.Int64
	build       chan struct{}
	views       []*historyView // most recently read first
}

func (c *historyCache) invalidate() { c.revision.Add(1) }

type historyFilter struct {
	node, user int64
	from, to   string
	gap        int
}

func historyKey(f TrafficUsageLogFilter) historyFilter {
	k := historyFilter{node: f.NodeID, user: -1, from: f.From, to: f.To}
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
	id, before string
	key        historyFilter
	created    time.Time
	version    uint64
	nodes      map[int64]trafficNodeMeta
	users      map[int64]string
	entries    []historyEntry
	page       HistoryPage
}
type HistoryPage struct {
	Items       []TrafficUsageLog    `json:"items"`
	TotalStored int64                `json:"total_stored"`
	MaxEntries  int                  `json:"max_entries"`
	Earliest    string               `json:"earliest"`
	Latest      string               `json:"latest"`
	BillingZone string               `json:"billing_zone"`
	Today       string               `json:"today"`
	Matched     int                  `json:"matched"`
	HasMore     bool                 `json:"has_more"`
	NextBefore  string               `json:"next_before"`
	Summary     *TrafficUsageSummary `json:"summary,omitempty"`
}

func (c *historyCache) lookup(key historyFilter, id, before string, summaryOnly bool) *historyView {
	c.mu.Lock()
	defer c.mu.Unlock()
	for i, v := range c.views {
		age := time.Since(v.created)
		if age > historyLifetime {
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
	size := cap(v.entries) + len(v.page.Summary.Buckets)
	for _, old := range c.views {
		cost := cap(old.entries) + len(old.page.Summary.Buckets)
		if size+cost > historyRowBudget || len(views) == maxHistoryViews || time.Since(old.created) > historyLifetime {
			continue
		}
		size += cost
		views = append(views, old)
	}
	c.views = views
}

func (s *Store) historySnapshot(ctx context.Context, f TrafficUsageLogFilter, summaryOnly bool) (*historyView, int, error) {
	if err := ctx.Err(); err != nil {
		return nil, 0, err
	}
	key := historyKey(f)
	if summaryOnly {
		key.gap = 0
		f.Before = ""
	}
	h := &s.history
	if strings.HasPrefix(f.Before, "v1.") {
		id, raw, ok := strings.Cut(f.Before[3:], ".")
		offset, err := strconv.Atoi(raw)
		if !ok || len(id) != 32 || err != nil || offset < 1 {
			return nil, 0, ErrInvalidArgument
		}
		v := h.lookup(key, id, "", false)
		if v == nil {
			return nil, 0, ErrExpiredCursor
		}
		if offset >= len(v.entries) {
			return nil, 0, ErrInvalidArgument
		}
		return v, offset, nil
	}
	if v := h.lookup(key, "", f.Before, summaryOnly); v != nil {
		return v, 0, nil
	}
	// One cold scan at a time caps memory and coalesces duplicate requests.
	// Hot pages and writes never wait for this gate.
	select {
	case h.build <- struct{}{}:
		defer func() { <-h.build }()
	case <-ctx.Done():
		return nil, 0, ctx.Err()
	}
	if v := h.lookup(key, "", f.Before, summaryOnly); v != nil {
		return v, 0, nil
	}
	var id [16]byte
	if _, err := rand.Read(id[:]); err != nil {
		return nil, 0, err
	}
	v := &historyView{id: hex.EncodeToString(id[:]), key: key, before: f.Before, version: h.revision.Load()}
	h.loads.Add(1)
	if err := v.load(ctx, s.readDB()); err != nil {
		return nil, 0, err
	}
	v.created = time.Now()
	h.store(v)
	return v, 0, nil
}
func (s *Store) QueryTrafficUsageLogsPage(ctx context.Context, f TrafficUsageLogFilter) ([]TrafficUsageLog, bool, string, error) {
	p, err := s.QueryTrafficView(ctx, f, false)
	return p.Items, p.HasMore, p.NextBefore, err
}
func (s *Store) QueryTrafficUsageSummary(ctx context.Context, f TrafficUsageLogFilter) (*TrafficUsageSummary, error) {
	v, _, err := s.historySnapshot(ctx, f, true)
	if err != nil {
		return nil, err
	}
	return v.page.Summary, nil
}

func (s *Store) QueryTrafficView(ctx context.Context, f TrafficUsageLogFilter, includeSummary bool) (HistoryPage, error) {
	v, start, err := s.historySnapshot(ctx, f, false)
	if err != nil {
		return HistoryPage{}, err
	}
	p := v.page
	if !includeSummary {
		p.Summary = nil
	}
	n := min(f.Limit, 5000)
	if n <= 0 {
		n = 500
	}
	end := min(start+n, len(v.entries))
	p.Matched = len(v.entries)
	p.Items = make([]TrafficUsageLog, 0, end-start)
	for _, e := range v.entries[start:end] {
		meta := v.nodes[e.node]
		t := time.Unix(e.last, 0).UTC().Format(time.RFC3339)
		r := TrafficUsageLog{ID: e.id, NodeID: e.node, NodeName: meta.name, RegionTag: meta.regionTag, UserID: e.user, Username: v.users[e.user], LogMinute: t, RxBytes: e.rx, TxBytes: e.tx, UpdatedAt: e.updated}
		if v.key.gap > 0 {
			r.StartTime = time.Unix(e.first, 0).UTC().Format(time.RFC3339)
			r.EndTime = t
		}
		p.Items = append(p.Items, r)
	}
	if end < len(v.entries) {
		p.HasMore = true
		p.NextBefore = "v1." + v.id + "." + strconv.Itoa(end)
	}
	return p, nil
}

func (v *historyView) load(ctx context.Context, db *sql.DB) error {
	tx, err := db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return err
	}
	defer tx.Rollback()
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
   COALESCE((SELECT value FROM system_settings WHERE key = 'traffic_log_max_entries'),'')`).
		Scan(&v.page.TotalStored, &v.page.Earliest, &v.page.Latest, &maxEntries); err != nil {
		return err
	}
	v.page.MaxEntries, _ = strconv.Atoi(strings.TrimSpace(maxEntries))
	if v.page.MaxEntries <= 0 {
		v.page.MaxEntries = DefaultTrafficLogMaxEntries
	}
	var (
		clauses []string
		args    []any
	)
	if v.key.node > 0 {
		clauses = append(clauses, "l.node_id = ?")
		args = append(args, v.key.node)
	}
	if v.key.user >= 0 {
		clauses = append(clauses, "l.user_id = ?")
		args = append(args, v.key.user)
	}
	if v.key.from != "" {
		clauses = append(clauses, "l.log_minute >= ?")
		args = append(args, v.key.from)
	}
	if v.key.to != "" {
		clauses = append(clauses, "l.log_minute <= ?")
		args = append(args, v.key.to)
	}
	if v.before != "" {
		clauses = append(clauses, "l.log_minute < ?")
		args = append(args, v.before)
	}

	query := `
SELECT l.id, l.node_id, l.user_id, l.log_minute, l.rx_bytes, l.tx_bytes, l.updated_at
FROM traffic_usage_logs l`
	if len(clauses) > 0 {
		query += " WHERE " + strings.Join(clauses, " AND ")
	}
	query += " ORDER BY l.log_minute DESC, l.id DESC"
	granularity := "day"
	layout := time.DateOnly
	if v.key.from != "" && v.key.to != "" {
		if fTime, fOk := parseTrafficLogTime(v.key.from); fOk {
			if tTime, tOk := parseTrafficLogTime(v.key.to); tOk && tTime.Sub(fTime) <= 48*time.Hour {
				granularity = "hour"
				layout = "2006-01-02T15"
			}
		}
	}

	summary := &TrafficUsageSummary{
		Granularity: granularity,
		Buckets:     []TrafficUsageChartBucket{},
		TopNodes:    []TrafficUsageBreakdownItem{},
		TopUsers:    []TrafficUsageBreakdownItem{},
	}

	rows, err := tx.QueryContext(ctx, query, args...)
	if err != nil {
		return mapSQLiteErr(err)
	}
	defer rows.Close()
	bucketMap := make(map[string]*TrafficUsageChartBucket)
	nodeAgg := make(map[int64]*TrafficUsageBreakdownItem)
	userAgg := make(map[int64]*TrafficUsageBreakdownItem)
	active := make(map[mergeGroupKey]int)
	var lastMinute, bucket string
	var at time.Time
	var row historyEntry
	var minute string
	for rows.Next() {
		if err := rows.Scan(&row.id, &row.node, &row.user, &minute, &row.rx, &row.tx, &row.updated); err != nil {
			return mapSQLiteErr(err)
		}
		nodeID, userID, rxBytes, txBytes := row.node, row.user, row.rx, row.tx
		nMeta, nok := v.nodes[nodeID]
		uname, uok := v.users[userID]
		if !nok || !uok {
			continue
		}
		if lastMinute != minute || at.IsZero() {
			var valid bool
			at, valid = parseTrafficLogTime(minute)
			if !valid {
				return fmt.Errorf("invalid history timestamp, record %d", row.id)
			}
			lastMinute = minute
			bucket = at.In(time.Local).Format(layout)
		}
		row.first = at.Unix()
		row.last = row.first
		appendRow := true
		if v.key.gap > 0 {
			k := mergeGroupKey{nodeID, userID}
			if i, ok := active[k]; ok {
				session := &v.entries[i]
				if session.first-row.last <= int64(v.key.gap)*60 {
					session.first = row.first
					session.rx += row.rx
					session.tx += row.tx
					appendRow = false
				}
			}
			if appendRow {
				active[k] = len(v.entries)
			}
		}
		if appendRow {
			v.entries = append(v.entries, row)
		}
		total := rxBytes + txBytes
		summary.TotalRxBytes += rxBytes
		summary.TotalTxBytes += txBytes
		summary.TotalBytes += total

		bItem, bOk := bucketMap[bucket]
		if !bOk {
			bItem = &TrafficUsageChartBucket{Bucket: bucket}
			bucketMap[bucket] = bItem
		}
		bItem.RxBytes += rxBytes
		bItem.TxBytes += txBytes
		bItem.TotalBytes += total
		if userID == 0 {
			bItem.AdminBytes += total
			summary.AdminBytes += total
		}

		nItem, nAggOk := nodeAgg[nodeID]
		if !nAggOk {
			nItem = &TrafficUsageBreakdownItem{
				ID:        nodeID,
				Name:      nMeta.name,
				RegionTag: nMeta.regionTag,
			}
			nodeAgg[nodeID] = nItem
		}
		nItem.RxBytes += rxBytes
		nItem.TxBytes += txBytes
		nItem.TotalBytes += total

		uItem, uAggOk := userAgg[userID]
		if !uAggOk {
			uItem = &TrafficUsageBreakdownItem{
				ID:   userID,
				Name: uname,
			}
			userAgg[userID] = uItem
		}
		uItem.RxBytes += rxBytes
		uItem.TxBytes += txBytes
		uItem.TotalBytes += total
	}
	if err := rows.Err(); err != nil {
		return mapSQLiteErr(err)
	}

	buckets := make([]TrafficUsageChartBucket, 0, len(bucketMap))
	for _, b := range bucketMap {
		buckets = append(buckets, *b)
	}
	sort.Slice(buckets, func(i, j int) bool {
		return buckets[i].Bucket < buckets[j].Bucket
	})
	summary.Buckets = buckets

	topNodes := make([]TrafficUsageBreakdownItem, 0, len(nodeAgg))
	for _, item := range nodeAgg {
		topNodes = append(topNodes, *item)
	}
	sort.Slice(topNodes, func(i, j int) bool {
		if topNodes[i].TotalBytes != topNodes[j].TotalBytes {
			return topNodes[i].TotalBytes > topNodes[j].TotalBytes
		}
		return topNodes[i].ID < topNodes[j].ID
	})
	if len(topNodes) > 8 {
		topNodes = topNodes[:8]
	}
	summary.TopNodes = topNodes

	topUsers := make([]TrafficUsageBreakdownItem, 0, len(userAgg))
	for _, item := range userAgg {
		topUsers = append(topUsers, *item)
	}
	sort.Slice(topUsers, func(i, j int) bool {
		if topUsers[i].TotalBytes != topUsers[j].TotalBytes {
			return topUsers[i].TotalBytes > topUsers[j].TotalBytes
		}
		return topUsers[i].ID < topUsers[j].ID
	})
	if len(topUsers) > 8 {
		topUsers = topUsers[:8]
	}
	summary.TopUsers = topUsers

	if err := tx.Commit(); err != nil {
		return err
	}
	if v.key.gap > 0 {
		// End times are already ordered. A session's start is known only after
		// scanning all minutes for that node/user, including overlapping spans.
		for i := 0; i < len(v.entries); {
			end := i + 1
			for end < len(v.entries) && v.entries[end].last == v.entries[i].last {
				end++
			}
			if end-i > 1 {
				tied := v.entries[i:end]
				sort.Slice(tied, func(a, b int) bool {
					if tied[a].first != tied[b].first {
						return tied[a].first > tied[b].first
					}
					return tied[a].id > tied[b].id
				})
			}
			i = end
		}
	}
	v.page.Summary = summary
	return nil
}
