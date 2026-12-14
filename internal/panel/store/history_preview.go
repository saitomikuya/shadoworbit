package store

import (
	"context"
	"database/sql"
	"time"
)

// A detail-only client can see the first page as soon as its last row and
// all ties are final. The full cursor is built from the same read transaction.
// Only the one builder holding h.build can be filling a cursor.
type pendingHistory struct {
	id     string
	done   chan struct{}
	cancel context.CancelFunc
}

func (h *historyCache) stopPending() {
	h.mu.Lock()
	h.closed = true
	p := h.filling
	h.mu.Unlock()
	if p != nil {
		p.cancel()
		<-p.done
	}
}

func (h *historyCache) waitForPage(ctx context.Context, id string) error {
	h.mu.Lock()
	p := h.filling
	h.mu.Unlock()
	if p == nil || id != p.id {
		return nil
	}
	select {
	case <-p.done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (v *historyView) load(ctx context.Context, db *sql.DB, h *historyCache, limit int) (*historyView, error) {
	// After returning a prefix the HTTP context ends. Retain a strict deadline
	// and honor cancellation right up to the point the cursor is handed off.
	work := ctx
	cancel := func() {}
	detach := func() bool { return false }
	if limit > 0 {
		deadline := time.Now().Add(10 * time.Second)
		if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
			deadline = d
		}
		work, cancel = context.WithDeadline(context.WithoutCancel(ctx), deadline)
		detach = context.AfterFunc(ctx, cancel)
	}
	tx, err := db.BeginTx(work, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		detach()
		cancel()
		return nil, err
	}
	cleanup := func() {
		detach()
		_ = tx.Rollback()
		cancel()
	}
	if err := v.metadata(work, tx); err != nil {
		cleanup()
		return nil, err
	}
	if limit > 0 && v.page.TotalStored > 4096 && v.page.TotalStored <= historyRowBudget/2 && v.checkpoint(h, time.Now()) == nil {
		first, err := v.preview(work, tx, h, limit)
		if err != nil {
			cleanup()
			return nil, err
		}
		if first != nil {
			if v.includeSummary {
				sum, sumErr := v.queryRollupSummaryTx(work, tx)
				if sumErr != nil {
					cleanup()
					return nil, sumErr
				}
				v.page.Summary = sum
				first.page.Summary = sum
			}
			if detach() {
				p := &pendingHistory{id: v.id, done: make(chan struct{}), cancel: cancel}
				h.mu.Lock()
				if h.closed {
					h.mu.Unlock()
					cleanup()
					return nil, context.Canceled
				}
				h.filling = p
				h.mu.Unlock()
				go func() {
					defer func() {
						cleanup()
						h.mu.Lock()
						h.filling = nil
						close(p.done)
						h.mu.Unlock()
						<-h.build
					}()
					// Failed or timed-out snapshots are never cached. A client
					// following such a cursor gets the usual 409 refresh path.
					if err := v.finish(work, tx, h); err != nil {
						h.incomplete.Add(1)
					}
				}()
				return first, nil
			}
		}
	}
	defer cleanup()
	if err := v.finish(work, tx, h); err != nil {
		return nil, err
	}
	return v, nil
}

// Bound lookahead even on a multi-day continuous session. Descending time
// and ID order is stable for raw rows. For merged rows an older minute
// can still extend a session and reorder any tie at the page boundary.
func (v *historyView) preview(ctx context.Context, tx *sql.Tx, h *historyCache, limit int) (*historyView, error) {
	sqlLimit := limit*2 + 128
	if v.key.minBytes > 0 && v.key.gap > 0 {
		sqlLimit = limit*8 + 512
	}
	part, err := v.scanSegment(ctx, tx, h, "", "", sqlLimit)
	if err != nil {
		return nil, err
	}
	if v.key.minBytes > 0 && v.key.gap > 0 {
		gapSec := int64(v.key.gap) * 60
		kept := part.entries[:0]
		for _, row := range part.entries {
			if row.first-part.lastRead <= gapSec || row.rx+row.tx >= v.key.minBytes {
				kept = append(kept, row)
			}
		}
		part.entries = kept
	}
	if len(part.entries) <= limit {
		return nil, nil
	}
	if v.key.gap > 0 {
		boundIdx := limit - 1
		if v.key.minBytes > 0 {
			boundIdx = limit
		}
		last := part.entries[boundIdx].last
		for _, row := range part.entries {
			if row.last < last {
				break
			}
			if row.first-part.lastRead <= int64(v.key.gap)*60 {
				return nil, nil
			}
		}
	}
	prefix := *v
	prefix.recent = part.entries
	prefix.partial = true
	return &prefix, nil
}

func (v *historyView) loadStatelessPreview(ctx context.Context, db *sql.DB, h *historyCache, limit int) (*historyView, error) {
	tx, err := db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()
	if err := v.metadata(ctx, tx); err != nil {
		return nil, err
	}
	if v.page.TotalStored <= 4096 {
		return nil, nil
	}
	first, err := v.preview(ctx, tx, h, limit)
	if err != nil || first == nil {
		return nil, err
	}
	if v.includeSummary {
		sum, err := v.queryRollupSummaryTx(ctx, tx)
		if err != nil {
			return nil, err
		}
		first.page.Summary = sum
	}
	// Mark stateless so NextBefore uses timestamp cursor instead of an unstored v1.<id>.
	first.id = ""
	return first, nil
}
