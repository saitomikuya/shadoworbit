package store

import (
	"context"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"time"

	"snell-panel/internal/protocol"
)

// Sample timestamps are precise to seconds. Creation and manual reset markers
// have finer precision, so keep usage within that same second.
func sampleCutoff(t time.Time) string {
	return FormatSQLiteTime(t.Truncate(time.Second).Add(time.Second - time.Nanosecond))
}

// ApplyReportedMetrics uses the collection time for ledger entries and the
// server time for heartbeats. A legacy file has no acquisition timestamp.
func (s *Store) ApplyReportedMetrics(ctx context.Context, nodeID int64, m protocol.AgentMetrics, tel *NodeTelemetryUpdate, received time.Time) (*TrafficApplyResult, error) {
	at := received
	if m.BatchSequence != 0 || m.BatchEpoch != "" {
		if _, err := hex.DecodeString(m.BatchEpoch); err != nil || len(m.BatchEpoch) != 32 || m.BatchSequence <= 0 {
			return nil, fmt.Errorf("%w: invalid meter sequence", ErrInvalidArgument)
		}
		if m.CapturedAt > 0 {
			at = time.Unix(m.CapturedAt, 0)
			if at.After(received.Add(2*time.Minute)) || at.Before(time.Unix(946684800, 0)) {
				return nil, fmt.Errorf("%w: meter clock out of bounds", ErrInvalidArgument)
			}
			if at.After(received) {
				at = received
			}
		}
	}
	if m.NicRxDelta > math.MaxInt64 || m.NicTxDelta > math.MaxInt64 || m.AdminSnellBytes > math.MaxInt64 {
		return nil, ErrInvalidArgument
	}
	return s.applyTrafficDeltas(ctx, nodeID, int64(m.NicRxDelta), int64(m.NicTxDelta), m.UserDeltas, int64(m.AdminSnellBytes), tel,
		at.In(time.Local).Format(time.DateOnly), at.UTC().Truncate(time.Minute).Format(time.RFC3339), at, &m)
}

// Only one batch can be in flight per epoch. A single durable high-water
// mark therefore covers arbitrarily long retry histories without a row per frame.
func acceptSequence(ctx context.Context, tx *sql.Tx, nodeID int64, epoch string, seq int64, now string) (bool, error) {
	var last int64
	err := tx.QueryRowContext(ctx, "SELECT sequence FROM meter_receipts WHERE node_id=? AND epoch=?", nodeID, epoch).Scan(&last)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return false, err
	}
	if seq <= last {
		return true, nil
	}
	if seq != last+1 {
		return false, fmt.Errorf("%w: nonconsecutive meter sequence", ErrInvalidArgument)
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO meter_receipts(node_id,epoch,sequence,updated_at) VALUES(?,?,?,?)
 ON CONFLICT(node_id,epoch) DO UPDATE SET sequence=excluded.sequence,updated_at=excluded.updated_at`, nodeID, epoch, seq, now)
	return false, err
}

// Short-lived daily credits protect usage collected after a reset boundary
// but committed before the scheduler's catch-up sweep, independent of log pruning.
func addCredits(ctx context.Context, tx *sql.Tx, nodeID, userID int64, day string, rx, up int64) error {
	_, err := tx.ExecContext(ctx, `INSERT INTO cycle_credits(node_id,user_id,day,rx,tx) VALUES(?,?,?,?,?)
 ON CONFLICT(user_id,node_id,day) DO UPDATE SET rx=rx+excluded.rx,tx=tx+excluded.tx`, nodeID, userID, day, rx, up)
	return mapSQLiteErr(err)
}
