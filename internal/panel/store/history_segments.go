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
	key         historyFilter
	cut         string
	created     time.Time
	summaryOnly bool
	entries     []historyEntry
	lastRead    int64
}

func (v *historyView) checkpoint(h *historyCache, now time.Time) *historySegment {
	h.mu.Lock()
	defer h.mu.Unlock()
	for _, p := range h.pasts {
		if p == nil || now.Sub(p.created) > historyLifetime || now.Before(p.created) {
			continue
		}
		if !p.summaryOnly && p.key == v.key {
			return p
		}
	}
	return nil
}

func (v *historyView) loadSegments(ctx context.Context, tx *sql.Tx, h *historyCache, now time.Time) (*historySegment, error) {
	if v.page.Summary == nil {
		summary, err := v.queryRollupSummaryTx(ctx, tx)
		if err != nil {
			return nil, err
		}
		v.page.Summary = summary
	}
	if v.summaryOnly {
		return nil, nil
	}

	var past *historySegment
	// Oversized histories and legacy timestamp cursors are streamed in a
	// single pass, without keeping an additional index in memory.
	if v.before == "" && v.page.TotalStored <= historyRowBudget/2 {
		past = v.checkpoint(h, now)
		if past == nil {
			cut := now.UTC().Truncate(time.Minute).Add(-time.Minute).Format(time.RFC3339)
			var err error
			past, err = v.scanSegment(ctx, tx, h, "", cut, 0)
			if err != nil {
				return nil, err
			}
			if v.key.minBytes > 0 && v.key.gap > 0 {
				if cutAt, ok := parseTrafficLogTime(cut); ok {
					keepAfter := cutAt.Unix() - int64(v.key.gap)*60
					kept := past.entries[:0]
					for _, e := range past.entries {
						if e.rx+e.tx >= v.key.minBytes || e.last >= keepAfter {
							kept = append(kept, e)
						}
					}
					past.entries = kept
				}
			}
			past.cut, past.key, past.created = cut, v.key, now
		}
	}
	from := ""
	if past != nil {
		from = past.cut
	}
	recent, err := v.scanSegment(ctx, tx, h, from, v.before, 0)
	if err != nil {
		return nil, err
	}
	if past != nil {
		v.joinSessions(recent, past)
	}
	if v.key.minBytes > 0 && v.key.gap > 0 {
		if past != nil {
			if cutAt, ok := parseTrafficLogTime(past.cut); ok {
				keepAfter := cutAt.Unix() - int64(v.key.gap)*60
				for len(v.older) > 0 && v.older[0].last >= keepAfter {
					old := v.older[0]
					v.older = v.older[1:]
					if old.rx+old.tx >= v.key.minBytes {
						recent.entries = append(recent.entries, old)
					}
				}
			}
		}
		kept := recent.entries[:0]
		for _, e := range recent.entries {
			if e.rx+e.tx >= v.key.minBytes {
				kept = append(kept, e)
			}
		}
		recent.entries = kept
		if past != nil {
			sortEntriesDesc(recent.entries)
		}
	}
	v.recent = recent.entries
	return past, nil
}

func (v *historyView) queryRollupSummaryTx(ctx context.Context, tx *sql.Tx) (*TrafficUsageSummary, error) {
	granularity, layout := "day", time.DateOnly
	start, hasStart := parseTrafficLogTime(v.key.from)
	end, hasEnd := parseTrafficLogTime(v.key.to)
	spanEnd := end
	if !hasEnd {
		spanEnd = time.Now()
	}
	if hasStart && spanEnd.After(start) && spanEnd.Sub(start) <= 48*time.Hour {
		granularity, layout = "hour", "2006-01-02T15"
	}

	effectiveBefore := ""
	var beforeTime time.Time
	hasBefore := false
	if v.before != "" && !strings.HasPrefix(v.before, "v1.") {
		effectiveBefore = v.before
		beforeTime, hasBefore = parseTrafficLogTime(effectiveBefore)
	}

	bucketMap := make(map[string]*TrafficUsageChartBucket)
	nodeAgg := make(map[int64]*TrafficUsageBreakdownItem)
	userAgg := make(map[int64]*TrafficUsageBreakdownItem)
	var lastStamp, curBucket string

	accumulate := func(stamp string, nodeID, userID, rxBytes, txBytes int64) error {
		nMeta, nok := v.nodes[nodeID]
		uname, uok := v.users[userID]
		if !nok || !uok || (rxBytes == 0 && txBytes == 0) {
			return nil
		}
		if stamp != lastStamp || curBucket == "" {
			at, valid := parseTrafficLogTime(stamp)
			if !valid {
				return fmt.Errorf("invalid rollup timestamp %q", stamp)
			}
			lastStamp = stamp
			curBucket = at.In(time.Local).Format(layout)
		}
		total := rxBytes + txBytes
		bItem, ok := bucketMap[curBucket]
		if !ok {
			bItem = &TrafficUsageChartBucket{Bucket: curBucket}
			bucketMap[curBucket] = bItem
		}
		bItem.RxBytes += rxBytes
		bItem.TxBytes += txBytes
		bItem.TotalBytes += total
		if userID == 0 {
			bItem.AdminBytes += total
		}

		nItem, ok := nodeAgg[nodeID]
		if !ok {
			nItem = &TrafficUsageBreakdownItem{ID: nodeID, Name: nMeta.name, RegionTag: nMeta.regionTag}
			nodeAgg[nodeID] = nItem
		}
		nItem.RxBytes += rxBytes
		nItem.TxBytes += txBytes
		nItem.TotalBytes += total

		uItem, ok := userAgg[userID]
		if !ok {
			uItem = &TrafficUsageBreakdownItem{ID: userID, Name: uname}
			userAgg[userID] = uItem
		}
		uItem.RxBytes += rxBytes
		uItem.TxBytes += txBytes
		uItem.TotalBytes += total
		return nil
	}

	scanMinuteWindow := func(minGe, minLe, minLt string) error {
		var clauses []string
		var args []any
		if v.key.node > 0 {
			clauses = append(clauses, "l.node_id = ?")
			args = append(args, v.key.node)
		}
		if v.key.user >= 0 {
			clauses = append(clauses, "l.user_id = ?")
			args = append(args, v.key.user)
		}
		if minGe != "" {
			clauses = append(clauses, "l.log_minute >= ?")
			args = append(args, minGe)
		}
		if minLe != "" {
			clauses = append(clauses, "l.log_minute <= ?")
			args = append(args, minLe)
		}
		if minLt != "" {
			clauses = append(clauses, "l.log_minute < ?")
			args = append(args, minLt)
		}
		q := `SELECT l.log_minute, l.node_id, l.user_id, l.rx_bytes, l.tx_bytes FROM traffic_usage_logs l`
		if len(clauses) > 0 {
			q += " WHERE " + strings.Join(clauses, " AND ")
		}
		rows, err := tx.QueryContext(ctx, q, args...)
		if err != nil {
			return mapSQLiteErr(err)
		}
		defer rows.Close()
		var stamp string
		var nid, uid, rx, txBytes int64
		for rows.Next() {
			if err := rows.Scan(&stamp, &nid, &uid, &rx, &txBytes); err != nil {
				return mapSQLiteErr(err)
			}
			if err := accumulate(stamp, nid, uid, rx, txBytes); err != nil {
				return err
			}
		}
		return mapSQLiteErr(rows.Err())
	}

	hourUnpruned := func(h time.Time) bool {
		if v.prunedCutoff == "" {
			return true
		}
		return h.Format(time.RFC3339) > v.prunedCutoff
	}

	fullStartHour := ""
	var partialStartHour time.Time
	hasPartialStart := false
	if hasStart {
		h0 := start.Truncate(time.Hour)
		if start.Equal(h0) {
			fullStartHour = h0.Format(time.RFC3339)
		} else if hourUnpruned(h0) {
			hasPartialStart = true
			partialStartHour = h0
			fullStartHour = h0.Add(time.Hour).Format(time.RFC3339)
		} else {
			fullStartHour = h0.Format(time.RFC3339)
		}
	} else if v.key.from != "" {
		fullStartHour = v.key.from
	}

	fullEndHourExclusive := ""
	var partialEndHour time.Time
	hasPartialEnd := false
	if hasEnd || hasBefore {
		// Find tightest upper instant and whether it is inclusive or exclusive.
		upper := end
		inclusive := true
		if !hasEnd || (hasBefore && beforeTime.Before(end)) {
			upper = beforeTime
			inclusive = false
		} else if hasBefore && beforeTime.Equal(end) {
			inclusive = false
		}

		hEnd := upper.Truncate(time.Hour)
		isExactHourExclusive := !inclusive && upper.Equal(hEnd)
		isFullHourInclusive := inclusive && upper.Sub(hEnd) >= 59*time.Minute+59*time.Second
		if isExactHourExclusive {
			fullEndHourExclusive = hEnd.Format(time.RFC3339)
		} else if isFullHourInclusive {
			fullEndHourExclusive = hEnd.Add(time.Hour).Format(time.RFC3339)
		} else if hasPartialStart && hEnd.Equal(partialStartHour) {
			// Single sub-hour query: partialStartHour already covers [from, upper].
			fullEndHourExclusive = hEnd.Format(time.RFC3339)
		} else if hourUnpruned(hEnd) {
			hasPartialEnd = true
			partialEndHour = hEnd
			fullEndHourExclusive = hEnd.Format(time.RFC3339)
		} else {
			fullEndHourExclusive = hEnd.Add(time.Hour).Format(time.RFC3339)
		}
	}

	if hasPartialStart {
		nextH := partialStartHour.Add(time.Hour).Format(time.RFC3339)
		minLt := nextH
		if effectiveBefore != "" && effectiveBefore < minLt {
			minLt = effectiveBefore
		}
		if err := scanMinuteWindow(v.key.from, v.key.to, minLt); err != nil {
			return nil, err
		}
	}

	if fullEndHourExclusive == "" || fullStartHour == "" || fullStartHour < fullEndHourExclusive {
		var rClauses []string
		var rArgs []any
		if v.key.node > 0 {
			rClauses = append(rClauses, "r.node_id = ?")
			rArgs = append(rArgs, v.key.node)
		}
		if v.key.user >= 0 {
			rClauses = append(rClauses, "r.user_id = ?")
			rArgs = append(rArgs, v.key.user)
		}
		if fullStartHour != "" {
			rClauses = append(rClauses, "r.log_hour >= ?")
			rArgs = append(rArgs, fullStartHour)
		}
		if fullEndHourExclusive != "" {
			rClauses = append(rClauses, "r.log_hour < ?")
			rArgs = append(rArgs, fullEndHourExclusive)
		}
		rq := `SELECT r.log_hour, r.node_id, r.user_id, r.rx_bytes, r.tx_bytes FROM traffic_hourly_rollups r`
		if len(rClauses) > 0 {
			rq += " WHERE " + strings.Join(rClauses, " AND ")
		}
		rows, err := tx.QueryContext(ctx, rq, rArgs...)
		if err != nil {
			return nil, mapSQLiteErr(err)
		}
		defer rows.Close()
		var stamp string
		var nid, uid, rx, txBytes int64
		for rows.Next() {
			if err := rows.Scan(&stamp, &nid, &uid, &rx, &txBytes); err != nil {
				return nil, mapSQLiteErr(err)
			}
			if err := accumulate(stamp, nid, uid, rx, txBytes); err != nil {
				return nil, err
			}
		}
		if err := rows.Err(); err != nil {
			return nil, mapSQLiteErr(err)
		}
	}

	if hasPartialEnd {
		minGe := partialEndHour.Format(time.RFC3339)
		if v.key.from > minGe {
			minGe = v.key.from
		}
		if err := scanMinuteWindow(minGe, v.key.to, effectiveBefore); err != nil {
			return nil, err
		}
	}

	return buildSummaryFromMaps(granularity, bucketMap, nodeAgg, userAgg), nil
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

func sortEntriesDesc(entries []historyEntry) {
	slices.SortFunc(entries, func(a, b historyEntry) int {
		if a.last != b.last {
			if a.last > b.last {
				return -1
			}
			return 1
		}
		if a.first != b.first {
			if a.first > b.first {
				return -1
			}
			return 1
		}
		if a.id > b.id {
			return -1
		}
		if a.id < b.id {
			return 1
		}
		return 0
	})
}

const minActiveMinuteBytes int64 = 10 * 1024

func (v *historyView) scanSegment(ctx context.Context, tx *sql.Tx, h *historyCache, from, before string, limit int) (*historySegment, error) {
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
	if v.key.minBytes > 0 {
		minRow := v.key.minBytes
		if v.key.gap > 0 {
			minRow = min(minActiveMinuteBytes, v.key.minBytes)
		}
		clauses = append(clauses, "(l.rx_bytes + l.tx_bytes) >= ?")
		args = append(args, minRow)
	}

	query := `
SELECT l.id, l.node_id, l.user_id, l.log_minute, l.rx_bytes, l.tx_bytes
FROM traffic_usage_logs l`
	if len(clauses) > 0 {
		query += " WHERE " + strings.Join(clauses, " AND ")
	}
	query += " ORDER BY l.log_minute DESC, l.id DESC"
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
	active := make(map[mergeGroupKey]int)
	var lastMinute string
	var at time.Time
	var row historyEntry
	var minute string
	var scanned int64
	defer func() { h.scanned.Add(scanned) }()
	for rows.Next() {
		scanned++
		if err := rows.Scan(&row.id, &row.node, &row.user, &minute, &row.rx, &row.tx); err != nil {
			return nil, mapSQLiteErr(err)
		}
		nodeID, userID := row.node, row.user
		_, nok := v.nodes[nodeID]
		_, uok := v.users[userID]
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
		}
		row.first = at.Unix()
		row.last = row.first
		part.lastRead = row.last
		appendRow := true
		if v.key.gap > 0 {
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
			row.updated = minute
			part.entries = append(part.entries, row)
		}
	}
	if err := rows.Err(); err != nil {
		return nil, mapSQLiteErr(err)
	}
	if v.key.gap > 0 {
		orderSessions(part.entries)
	}
	return part, nil
}

func buildSummaryFromMaps(
	granularity string,
	buckets map[string]*TrafficUsageChartBucket,
	nodes map[int64]*TrafficUsageBreakdownItem,
	users map[int64]*TrafficUsageBreakdownItem,
) *TrafficUsageSummary {
	summary := &TrafficUsageSummary{
		Granularity: granularity,
		TopNodes:    topBreakdowns(nodes),
		TopUsers:    topBreakdowns(users),
		Buckets:     make([]TrafficUsageChartBucket, 0, len(buckets)),
	}
	for _, b := range buckets {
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
