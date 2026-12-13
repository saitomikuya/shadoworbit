package store

import (
	"context"
	"database/sql"
	"time"
)

// Maintenance affects presentation and selected notifications only.
type Maintenance struct {
	Until      time.Time `json:"until"`
	Reason     string    `json:"reason"`
	MuteAlerts bool      `json:"mute_alerts"`
}

func (s *Store) SetMaintenance(ctx context.Context, nodeID int64, m Maintenance) error {
	if m.Until.IsZero() {
		_, err := s.db.ExecContext(ctx, "DELETE FROM node_maintenance WHERE node_id=?", nodeID)
		return mapSQLiteErr(err)
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO node_maintenance(node_id,until_utc,reason,mute_alerts) VALUES(?,?,?,?)
 ON CONFLICT(node_id) DO UPDATE SET until_utc=excluded.until_utc,reason=excluded.reason,mute_alerts=excluded.mute_alerts`,
		nodeID, FormatSQLiteTime(m.Until), m.Reason, m.MuteAlerts)
	return mapSQLiteErr(err)
}
func (s *Store) AlertsMuted(ctx context.Context, id int64, now time.Time) bool {
	var muted bool
	err := s.readDB().QueryRowContext(ctx, "SELECT mute_alerts FROM node_maintenance WHERE node_id=? AND until_utc>?", id, FormatSQLiteTime(now)).Scan(&muted)
	return err == nil && muted
}
func (s *Store) ListMaintenance(ctx context.Context, now time.Time) (map[int64]*Maintenance, error) {
	rows, err := s.readDB().QueryContext(ctx, `SELECT node_id,until_utc,reason,mute_alerts FROM node_maintenance WHERE until_utc>?`, FormatSQLiteTime(now))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make(map[int64]*Maintenance)
	for rows.Next() {
		var id int64
		var raw string
		var m Maintenance
		if err := rows.Scan(&id, &raw, &m.Reason, &m.MuteAlerts); err != nil {
			return nil, err
		}
		m.Until, err = ParseSQLiteTime(raw)
		if err != nil {
			return nil, err
		}
		out[id] = &m
	}
	return out, rows.Err()
}

type PublicInput struct {
	Node
	MaintenanceUntil, MaintenanceReason string
}

// PublicInputs reads a coherent and deliberately narrow projection. No
// passwords, tokens, endpoint addresses or user records leave SQLite.
func (s *Store) PublicInputs(ctx context.Context, now time.Time) (map[string]string, []PublicInput, error) {
	tx, err := s.readDB().BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return nil, nil, err
	}
	defer tx.Rollback()
	settings := make(map[string]string, 3)
	cfg, err := tx.QueryContext(ctx, `SELECT key,value FROM system_settings WHERE key IN ('site_title','announcement','public_percentage_only')`)
	if err != nil {
		return nil, nil, err
	}
	defer cfg.Close()
	for cfg.Next() {
		var k, v string
		if err := cfg.Scan(&k, &v); err != nil {
			return nil, nil, err
		}
		settings[k] = v
	}
	if err := cfg.Err(); err != nil {
		return nil, nil, err
	}
	rows, err := tx.QueryContext(ctx, `SELECT n.id,n.name,n.region_tag,n.sort_order,n.paused_reason,n.is_traffic_paused,n.billing_reset_day,
 n.traffic_count_mode,n.traffic_limit_bytes,n.traffic_threshold_bytes,n.cycle_rx_bytes,n.cycle_tx_bytes,n.total_rx_bytes,n.total_tx_bytes,
 n.cpu_percent,n.mem_used_bytes,n.mem_total_bytes,n.uptime_seconds,n.rx_bps,n.tx_bps,n.core_a_healthy,n.core_b_healthy,
 COALESCE(json_extract(n.snell_config,'$.enabled'),0),COALESCE(json_extract(n.ss_config,'$.enabled'),0),
 COALESCE(m.until_utc,''),COALESCE(m.reason,'')
 FROM nodes n LEFT JOIN node_maintenance m ON m.node_id=n.id AND m.until_utc>?
 WHERE n.enabled=1 ORDER BY n.sort_order,n.id`, FormatSQLiteTime(now))
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()
	var nodes []PublicInput
	for rows.Next() {
		var n PublicInput
		if err := rows.Scan(&n.ID, &n.Name, &n.RegionTag, &n.SortOrder, &n.PausedReason, &n.IsTrafficPaused, &n.BillingResetDay,
			&n.TrafficCountMode, &n.TrafficLimitBytes, &n.TrafficThresholdBytes, &n.CycleRxBytes, &n.CycleTxBytes, &n.TotalRxBytes, &n.TotalTxBytes,
			&n.CPUPercent, &n.MemUsedBytes, &n.MemTotalBytes, &n.UptimeSeconds, &n.RxBPS, &n.TxBPS, &n.CoreAHealthy, &n.CoreBHealthy,
			&n.SnellConfig.Enabled, &n.SSConfig.Enabled, &n.MaintenanceUntil, &n.MaintenanceReason); err != nil {
			return nil, nil, err
		}
		nodes = append(nodes, n)
	}
	if err := rows.Err(); err != nil {
		return nil, nil, err
	}
	return settings, nodes, tx.Commit()
}
