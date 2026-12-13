package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"time"
)

// TrafficState is sufficient to discover transitions without loading the
// configurations, credentials, DNS settings or telemetry of every node.
type TrafficState struct {
	ID, RX, TX, Threshold int64
	Mode                  string
	Paused, Enabled       bool
}

func (s *Store) TrafficStates(ctx context.Context) ([]TrafficState, error) {
	rows, err := s.readDB().QueryContext(ctx, `SELECT id,cycle_rx_bytes,cycle_tx_bytes,traffic_threshold_bytes,
 traffic_count_mode,is_traffic_paused,enabled FROM nodes ORDER BY id`)
	if err != nil {
		return nil, mapSQLiteErr(err)
	}
	defer rows.Close()
	var out []TrafficState
	for rows.Next() {
		var n TrafficState
		if err := rows.Scan(&n.ID, &n.RX, &n.TX, &n.Threshold, &n.Mode, &n.Paused, &n.Enabled); err != nil {
			return nil, err
		}
		out = append(out, n)
	}
	return out, rows.Err()
}

// TransitionPause commits the decision and revision together. A concurrent
// traffic commit, manual edit or settlement requires a fresh decision.
func (s *Store) TransitionPause(ctx context.Context, n *Node, paused bool, reason string, online bool, lastSeen time.Time) error {
	status := "offline"
	var seen any
	if paused {
		status = "traffic_paused"
	} else if online {
		status = "online"
		if !lastSeen.IsZero() {
			seen = FormatSQLiteTime(lastSeen.UTC())
		}
	}
	res, err := s.db.ExecContext(ctx, `UPDATE nodes SET is_traffic_paused=?,status=?,paused_reason=?,
 last_seen_at=CASE WHEN ? IS NOT NULL AND (last_seen_at IS NULL OR last_seen_at<?) THEN ? ELSE last_seen_at END,
 config_revision=config_revision+1,updated_at=? WHERE id=? AND is_traffic_paused<>? AND config_revision=?
 AND cycle_rx_bytes=? AND cycle_tx_bytes=? AND traffic_threshold_bytes=? AND traffic_count_mode=?`,
		paused, status, reason, seen, seen, seen, FormatSQLiteTime(time.Now().UTC()), n.ID, paused, n.ConfigRevision, n.CycleRxBytes, n.CycleTxBytes, n.TrafficThresholdBytes, n.TrafficCountMode)
	if err != nil {
		return mapSQLiteErr(err)
	}
	count, err := res.RowsAffected()
	if err == nil && count == 0 {
		return ErrConflict
	}
	return err
}

// LifecycleUsers is read-only and deliberately omits credentials. nil IDs
// means the periodic reconciliation, an empty selection returns no users.
func (s *Store) LifecycleUsers(ctx context.Context, ids []int64) ([]User, error) {
	q := `SELECT id,username,enabled,expire_at,traffic_quota_bytes,used_up_bytes,used_down_bytes FROM users`
	var args []any
	if ids != nil {
		if len(ids) == 0 {
			return nil, nil
		}
		encoded, err := json.Marshal(ids)
		if err != nil {
			return nil, err
		}
		q += ` WHERE id IN (SELECT value FROM json_each(?))`
		args = append(args, string(encoded))
	}
	rows, err := s.readDB().QueryContext(ctx, q+" ORDER BY id", args...)
	if err != nil {
		return nil, mapSQLiteErr(err)
	}
	defer rows.Close()
	var users []User
	for rows.Next() {
		var u User
		var expiry sql.NullString
		if err := rows.Scan(&u.ID, &u.Username, &u.Enabled, &expiry, &u.TrafficQuotaBytes, &u.UsedUpBytes, &u.UsedDownBytes); err != nil {
			return nil, err
		}
		if u.ExpireAt, err = parseNullableTime(expiry); err != nil {
			return nil, err
		}
		users = append(users, u)
	}
	return users, rows.Err()
}

// BumpAuthorizedNodes deduplicates shared grants in SQLite. RETURNING in the
// same transaction keeps the dispatch list coupled to committed revisions.
func (s *Store) BumpAuthorizedNodes(ctx context.Context, userIDs []int64) ([]int64, error) {
	if len(userIDs) == 0 {
		return nil, nil
	}
	encoded, err := json.Marshal(userIDs)
	if err != nil {
		return nil, err
	}
	var nodes []int64
	err = s.withTx(ctx, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx, `UPDATE nodes SET config_revision=config_revision+1, updated_at=?
  WHERE id IN (SELECT node_id FROM user_node_access WHERE user_id IN (SELECT value FROM json_each(?))) RETURNING id`,
			FormatSQLiteTime(time.Now().UTC()), string(encoded))
		if err != nil {
			return mapSQLiteErr(err)
		}
		defer rows.Close()
		for rows.Next() {
			var id int64
			if err := rows.Scan(&id); err != nil {
				return err
			}
			nodes = append(nodes, id)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, err
	}
	return nodes, nil
}
