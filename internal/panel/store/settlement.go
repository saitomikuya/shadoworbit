package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"
)

// CycleCandidate is intentionally a narrow projection. Most sweeps have no
// settlements and need neither credentials nor per-entity database lookups.
type CycleCandidate struct {
	ID    int64
	Day   int
	User  bool
	Last  time.Time
	Month string
}

func (s *Store) CycleCandidates(ctx context.Context) ([]CycleCandidate, error) {
	rows, err := s.readDB().QueryContext(ctx, `
 SELECT n.id,n.billing_reset_day,0,n.last_reset_at,coalesce(s.value,'') FROM nodes n
 LEFT JOIN system_settings s ON s.key='last_node_reset_month:'||n.id
 UNION ALL
 SELECT u.id,u.billing_reset_day,1,u.last_reset_at,coalesce(s.value,'') FROM users u
 LEFT JOIN system_settings s ON s.key='last_user_reset_month:'||u.id WHERE u.billing_reset_day>0`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []CycleCandidate
	for rows.Next() {
		var c CycleCandidate
		var last sql.NullString
		if err := rows.Scan(&c.ID, &c.Day, &c.User, &last, &c.Month); err != nil {
			return nil, err
		}
		if last.Valid {
			c.Last, err = ParseSQLiteTime(last.String)
			if err != nil {
				return nil, err
			}
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

type Settlement struct {
	Changed   bool
	Recovered bool
	NodeName  string
}

// SettleCycle commits usage, the billing marker and any required config
// revision together. A concurrent manual reset or day change wins.
func (s *Store) SettleCycle(ctx context.Context, c CycleCandidate, boundary time.Time, online bool) (Settlement, error) {
	var result Settlement
	day, month := boundary.Format(time.DateOnly), boundary.Format("2006-01")
	table, key := "nodes", fmt.Sprintf("last_node_reset_month:%d", c.ID)
	if c.User {
		table = "users"
		key = fmt.Sprintf("last_user_reset_month:%d", c.ID)
	}
	now := FormatSQLiteTime(time.Now())
	stamp := FormatSQLiteTime(boundary)
	err := s.withTx(ctx, func(tx *sql.Tx) error {
		var marker string
		var last sql.NullString
		var resetDay int
		err := tx.QueryRowContext(ctx, `SELECT billing_reset_day,last_reset_at,coalesce((SELECT value FROM system_settings WHERE key=?),'') FROM `+table+` WHERE id=?`, key, c.ID).Scan(&resetDay, &last, &marker)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		if resetDay != c.Day || marker >= month {
			return nil
		}
		if !last.Valid || last.String < stamp {
			result.Changed = true
			if c.User {
				var previous bool
				if err := tx.QueryRowContext(ctx, `SELECT traffic_quota_bytes>0 AND used_up_bytes>=traffic_quota_bytes-used_down_bytes FROM users WHERE id=?`, c.ID).Scan(&previous); err != nil {
					return err
				}
				if _, err := tx.ExecContext(ctx, "DELETE FROM user_node_traffic WHERE user_id=?", c.ID); err != nil {
					return err
				}
				if _, err := tx.ExecContext(ctx, `INSERT INTO user_node_traffic(user_id,node_id,up_bytes,down_bytes,updated_at)
            SELECT user_id,node_id,SUM(tx),SUM(rx),? FROM cycle_credits WHERE user_id=? AND day>=? GROUP BY user_id,node_id`, now, c.ID, day); err != nil {
					return err
				}
				var exhausted bool
				if err := tx.QueryRowContext(ctx, `UPDATE users SET (used_up_bytes,used_down_bytes)=(
              SELECT coalesce(sum(up_bytes),0),coalesce(sum(down_bytes),0) FROM user_node_traffic WHERE user_id=?),
              last_reset_at=?,updated_at=? WHERE id=?
              RETURNING traffic_quota_bytes>0 AND used_up_bytes>=traffic_quota_bytes-used_down_bytes`, c.ID, stamp, now, c.ID).Scan(&exhausted); err != nil {
					return err
				}
				result.Recovered = previous && !exhausted
				if result.Recovered {
					if _, err := tx.ExecContext(ctx, "UPDATE nodes SET config_revision=config_revision+1 WHERE id IN (SELECT node_id FROM user_node_access WHERE user_id=?)", c.ID); err != nil {
						return err
					}
				}
			} else {
				n, err := scanNode(tx.QueryRowContext(ctx, "SELECT "+nodeColumns+" FROM nodes WHERE id=?", c.ID))
				if err != nil {
					return err
				}
				result.NodeName = n.Name
				var rx, up int64
				if err := tx.QueryRowContext(ctx, `SELECT coalesce(sum(rx),0),coalesce(sum(tx),0) FROM cycle_credits WHERE user_id=0 AND node_id=? AND day>=?`, c.ID, day).Scan(&rx, &up); err != nil {
					return err
				}
				stillPaused := n.IsTrafficPaused && n.TrafficThresholdBytes > 0 && CountedTraffic(rx, up, n.TrafficCountMode) >= n.TrafficThresholdBytes
				result.Recovered = n.IsTrafficPaused && !stillPaused
				if _, err := tx.ExecContext(ctx, `UPDATE nodes SET cycle_rx_bytes=?,cycle_tx_bytes=?,last_reset_at=?,updated_at=?,
          is_traffic_paused=?,paused_reason=CASE WHEN ? THEN paused_reason ELSE '' END,
          status=CASE WHEN ? THEN 'traffic_paused' WHEN ? THEN 'online' ELSE 'offline' END,
          config_revision=config_revision+? WHERE id=?`, rx, up, stamp, now, stillPaused, stillPaused, stillPaused, online, boolToInt(result.Recovered), c.ID); err != nil {
					return err
				}
			}
		}
		_, err = tx.ExecContext(ctx, `INSERT INTO system_settings(key,value,updated_at) VALUES(?,?,?)
       ON CONFLICT(key) DO UPDATE SET value=excluded.value,updated_at=excluded.updated_at`, key, month, now)
		return err
	})
	if err != nil {
		return Settlement{}, mapSQLiteErr(err)
	}
	return result, nil
}

// CalibrateCurrentCycle treats a manual measurement as authoritative up to
// the calibration time. Older delayed intervals still enter lifetime totals.
func (s *Store) CalibrateCurrentCycle(ctx context.Context, id, rx, tx int64, at time.Time) error {
	if rx < 0 || tx < 0 {
		return ErrInvalidArgument
	}
	stamp := FormatSQLiteTime(at)
	res, err := s.db.ExecContext(ctx, "UPDATE nodes SET cycle_rx_bytes=?,cycle_tx_bytes=?,last_reset_at=?,updated_at=? WHERE id=?", rx, tx, stamp, stamp, id)
	if err != nil {
		return mapSQLiteErr(err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}
