package store

import (
	"context"
	"database/sql"
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"
)

// A checkpoint contains the immutable rows before cut for one filter. The
// minute index can then answer a refresh with a short >= cut range scan.
// Bound it to one recent query. Rebuild on late traffic or metadata changes,
// and periodically advance the boundary even during sustained writes.
type historySegment struct {
	key          historyFilter
	cut          string
	created      time.Time
	summaryOnly  bool
	entries      []historyEntry
	lastRead     int64
	buckets      map[string]*TrafficUsageChartBucket
	nodes, users map[int64]*TrafficUsageBreakdownItem
}

func (v *historyView) checkpoint(h *historyCache, now time.Time) *historySegment {
	h.mu.Lock()
	defer h.mu.Unlock()
	p := h.past
	if p == nil || v.version != h.revision.Load() || now.Sub(p.created) > historyLifetime || now.Before(p.created) {
		return nil
	}
	key := p.key
	if v.summaryOnly {
		key.gap = 0
	} else if p.summaryOnly {
		return nil
	}
	if key != v.key {
		return nil
	}
	return p
}

func (v *historyView) loadSegments(ctx context.Context, tx *sql.Tx, h *historyCache, now time.Time) (*historySegment, error) {
	granularity, layout := "day", time.DateOnly
	if start, ok := parseTrafficLogTime(v.key.from); ok {
		if end, ok := parseTrafficLogTime(v.key.to); ok && end.Sub(start) <= 48*time.Hour {
			granularity, layout = "hour", "2006-01-02T15"
		}
	}

	var past *historySegment
	// Oversized histories and legacy timestamp cursors are streamed in a
	// single pass, without keeping an additional index in memory.
	if v.before == "" && v.page.TotalStored <= historyRowBudget/2 {
		past = v.checkpoint(h, now)
		if past == nil {
			cut := now.UTC().Truncate(time.Minute).Add(-time.Minute).Format(time.RFC3339)
			var err error
			past, err = v.scanSegment(ctx, tx, h, layout, "", cut, 0)
			if err != nil {
				return nil, err
			}
			past.cut, past.key, past.created, past.summaryOnly = cut, v.key, now, v.summaryOnly
		}
	}
	from := ""
	if past != nil {
		from = past.cut
	}
	recent, err := v.scanSegment(ctx, tx, h, layout, from, v.before, 0)
	if err != nil {
		return nil, err
	}
	if past != nil {
		// Maps in the checkpoint are shared by later requests. Merge into
		// this request's private aggregates, never into the checkpoint.
		for key, b := range past.buckets {
			if item := recent.buckets[key]; item != nil {
				item.RxBytes += b.RxBytes
				item.TxBytes += b.TxBytes
				item.AdminBytes += b.AdminBytes
				item.TotalBytes += b.TotalBytes
			} else {
				recent.buckets[key] = b
			}
		}
		combineBreakdowns(recent.nodes, past.nodes)
		combineBreakdowns(recent.users, past.users)
		if !v.summaryOnly {
			v.joinSessions(recent, past)
		}
	}
	v.recent = recent.entries
	v.page.Summary = recent.summary(granularity)
	return past, nil
}

func combineBreakdowns(dst, src map[int64]*TrafficUsageBreakdownItem) {
	for id, b := range src {
		if item := dst[id]; item != nil {
			item.RxBytes += b.RxBytes
			item.TxBytes += b.TxBytes
			item.TotalBytes += b.TotalBytes
		} else {
			dst[id] = b
		}
	}
}

// Rows on either side have already been grouped by user and node. Only the
// oldest session on the recent side can join the newest on the older side.
// Everything strictly beyond the gap can be shared unchanged, including the
// common case of tens of thousands of short, unrelated sessions.
func (v *historyView) joinSessions(recent, past *historySegment) {
	v.older = past.entries
	gap := int64(v.key.gap) * 60
	if gap == 0 || len(recent.entries) == 0 || len(v.older) == 0 {
		return
	}
	cutoff := recent.entries[len(recent.entries)-1].last - gap
	// A long session can start well before its end. Base the boundary on
	// its start, even if a newer overlapping session ended before it.
	active := make(map[mergeGroupKey]int)
	for i, e := range recent.entries {
		if e.first-gap <= v.older[0].last {
			active[mergeGroupKey{e.node, e.user}] = i
			cutoff = min(cutoff, e.first-gap)
		}
	}
	if len(active) == 0 {
		return
	}
	n := 0
	for n < len(v.older) && v.older[n].last >= cutoff {
		old := v.older[n]
		n++
		key := mergeGroupKey{old.node, old.user}
		if i, ok := active[key]; ok {
			delete(active, key)
			row := &recent.entries[i]
			if row.first-old.last <= gap {
				row.first = old.first
				row.rx += old.rx
				row.tx += old.tx
				continue
			}
		}
		recent.entries = append(recent.entries, old)
	}
	v.older = v.older[n:]
	orderSessions(recent.entries)
}

func orderSessions(entries []historyEntry) {
	// End times are already ordered. Start times become final only after
	// merging overlapping sessions, so re-order just the tied end times.
	for i := 0; i < len(entries); {
		end := i + 1
		ordered := true
		for end < len(entries) && entries[end].last == entries[i].last {
			a, b := entries[end-1], entries[end]
			if a.first < b.first || a.first == b.first && a.id < b.id {
				ordered = false
			}
			end++
		}
		if !ordered {
			slices.SortFunc(entries[i:end], func(a, b historyEntry) int {
				switch {
				case a.first > b.first || a.first == b.first && a.id > b.id:
					return -1
				case a.first == b.first && a.id == b.id:
					return 0
				default:
					return 1
				}
			})
		}
		i = end
	}
}

func (v *historyView) scanSegment(ctx context.Context, tx *sql.Tx, h *historyCache, layout, from, before string, limit int) (*historySegment, error) {
	from = max(from, v.key.from)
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
	if from != "" {
		clauses = append(clauses, "l.log_minute >= ?")
		args = append(args, from)
	}
	if v.key.to != "" {
		clauses = append(clauses, "l.log_minute <= ?")
		args = append(args, v.key.to)
	}
	if before != "" {
		clauses = append(clauses, "l.log_minute < ?")
		args = append(args, before)
	}

	var query string
	if v.summaryOnly {
		// Allows SQLite to satisfy summary-only cold scans entirely from
		// COVERING INDEX idx_traffic_usage_logs_minute_cover without table lookups.
		query = `
SELECT l.node_id, l.user_id, l.log_minute, l.rx_bytes, l.tx_bytes
FROM traffic_usage_logs l`
		if len(clauses) > 0 {
			query += " WHERE " + strings.Join(clauses, " AND ")
		}
		query += " ORDER BY l.log_minute DESC"
	} else {
		query = `
SELECT l.id, l.node_id, l.user_id, l.log_minute, l.rx_bytes, l.tx_bytes, l.updated_at
FROM traffic_usage_logs l`
		if len(clauses) > 0 {
			query += " WHERE " + strings.Join(clauses, " AND ")
		}
		query += " ORDER BY l.log_minute DESC, l.id DESC"
	}
	if limit > 0 {
		query += " LIMIT ?"
		args = append(args, limit)
	}

	part := &historySegment{}
	rows, err := tx.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, mapSQLiteErr(err)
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
	var updatedRaw sql.RawBytes
	var scanned int64
	defer func() { h.scanned.Add(scanned) }()
	for rows.Next() {
		scanned++
		if v.summaryOnly {
			if err := rows.Scan(&row.node, &row.user, &minute, &row.rx, &row.tx); err != nil {
				return nil, mapSQLiteErr(err)
			}
		} else {
			if err := rows.Scan(&row.id, &row.node, &row.user, &minute, &row.rx, &row.tx, &updatedRaw); err != nil {
				return nil, mapSQLiteErr(err)
			}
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
				return nil, fmt.Errorf("invalid history timestamp, record %d", row.id)
			}
			lastMinute = minute
			bucket = at.In(time.Local).Format(layout)
		}
		row.first = at.Unix()
		row.last = row.first
		part.lastRead = row.last
		appendRow := !v.summaryOnly
		if appendRow && v.key.gap > 0 {
			k := mergeGroupKey{nodeID, userID}
			if i, ok := active[k]; ok {
				session := &part.entries[i]
				if session.first-row.last <= int64(v.key.gap)*60 {
					session.first = row.first
					session.rx += row.rx
					session.tx += row.tx
					appendRow = false
				}
			}
			if appendRow {
				active[k] = len(part.entries)
			}
		}
		if appendRow {
			row.updated = string(updatedRaw)
			part.entries = append(part.entries, row)
		}
		total := rxBytes + txBytes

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
		return nil, mapSQLiteErr(err)
	}
	if v.key.gap > 0 {
		orderSessions(part.entries)
	}
	part.buckets, part.nodes, part.users = bucketMap, nodeAgg, userAgg
	return part, nil
}

func (p *historySegment) summary(granularity string) *TrafficUsageSummary {
	summary := &TrafficUsageSummary{Granularity: granularity, TopNodes: topBreakdowns(p.nodes), TopUsers: topBreakdowns(p.users), Buckets: make([]TrafficUsageChartBucket, 0, len(p.buckets))}
	for _, b := range p.buckets {
		summary.TotalBytes += b.TotalBytes
		summary.TotalRxBytes += b.RxBytes
		summary.TotalTxBytes += b.TxBytes
		summary.AdminBytes += b.AdminBytes
		summary.Buckets = append(summary.Buckets, *b)
	}
	sort.Slice(summary.Buckets, func(i, j int) bool { return summary.Buckets[i].Bucket < summary.Buckets[j].Bucket })
	return summary
}

func topBreakdowns(agg map[int64]*TrafficUsageBreakdownItem) []TrafficUsageBreakdownItem {
	items := make([]TrafficUsageBreakdownItem, 0, len(agg))
	for _, item := range agg {
		items = append(items, *item)
	}
	sort.Slice(items, func(i, j int) bool {
		if items[i].TotalBytes != items[j].TotalBytes {
			return items[i].TotalBytes > items[j].TotalBytes
		}
		return items[i].ID < items[j].ID
	})
	if len(items) > 8 {
		items = items[:8]
	}

	return items
}
