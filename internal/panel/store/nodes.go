package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"strings"
	"time"

	"snell-panel/internal/protocol"
)

const nodeColumns = `
id, name, region_tag, token_hash, public_ip, public_ipv6,
custom_entry_host, custom_entry_port,
ddns_enabled, ddns_zone_id, ddns_zone_name, ddns_domain, ddns_record_type, ddns_ttl,
ddns_last_synced_ipv4, ddns_last_synced_ipv6, ddns_last_sync_at, ddns_last_sync_error,
sort_order, enabled, status, paused_reason,
snell_config, ss_config, dns_unlock_enabled, dns_unlock_mode, dns_unlock_server, socks5_unlock_config, dns_rule_group_id, dns_extra_rules,
traffic_limit_bytes, traffic_threshold_bytes, traffic_count_mode, threshold_action, billing_reset_day,
cycle_rx_bytes, cycle_tx_bytes, total_rx_bytes, total_tx_bytes, last_reset_at, is_traffic_paused,
config_revision, reported_config_revision, reported_versions, agent_os, agent_arch, cpu_cores,
last_seen_at, cpu_percent, mem_used_bytes, mem_total_bytes, disk_used_percent, uptime_seconds,
rx_bps, tx_bps, core_a_healthy, core_b_healthy, created_at, updated_at`

func normalizeDDNSDomain(raw string) string {
	s := strings.TrimSpace(strings.ToLower(raw))
	return strings.TrimSuffix(s, ".")
}

func normalizeNodeDDNSFields(node *Node) error {
	node.DDNSZoneID = strings.TrimSpace(node.DDNSZoneID)
	node.DDNSZoneName = normalizeDDNSDomain(node.DDNSZoneName)
	node.DDNSDomain = normalizeDDNSDomain(node.DDNSDomain)
	node.DDNSRecordType = strings.ToLower(strings.TrimSpace(node.DDNSRecordType))
	if node.DDNSRecordType == "" {
		node.DDNSRecordType = protocol.DDNSRecordTypeA
	}
	if !protocol.IsValidDDNSRecordType(node.DDNSRecordType) {
		return fmt.Errorf("%w: invalid ddns_record_type %q", ErrInvalidArgument, node.DDNSRecordType)
	}
	if node.DDNSTTL == 0 {
		node.DDNSTTL = 60
	}
	if node.DDNSTTL < 1 || node.DDNSTTL > 86400 {
		return fmt.Errorf("%w: ddns_ttl must be between 1 and 86400", ErrInvalidArgument)
	}
	return nil
}

func checkDDNSDomainConflictTx(ctx context.Context, q queryRower, domain string, excludeNodeID int64) error {
	if domain == "" {
		return nil
	}
	var existingID int64
	var existingName string
	err := q.QueryRowContext(ctx, `SELECT id, name FROM nodes WHERE ddns_domain = ? AND id != ?`, domain, excludeNodeID).
		Scan(&existingID, &existingName)
	if err == nil {
		return fmt.Errorf("%w: 域名 %s 已被节点 %q 绑定", ErrConflict, domain, existingName)
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return mapSQLiteErr(err)
	}

	err = q.QueryRowContext(ctx, `SELECT id, name FROM lb_groups WHERE dns_domain = ?`, domain).
		Scan(&existingID, &existingName)
	if err == nil {
		return fmt.Errorf("%w: 域名 %s 已被负载均衡分组 %q 占用", ErrConflict, domain, existingName)
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return mapSQLiteErr(err)
	}
	return nil
}

type rowScanner interface {
	Scan(dest ...any) error
}

func scanNode(row rowScanner) (*Node, error) {
	var (
		n               Node
		ddnsEnabledInt  int
		ddnsLastSyncStr sql.NullString
		enabledInt      int
		dnsUnlockInt    int
		isPausedInt     int
		coreAInt        int
		coreBInt        int
		dnsGroupID      sql.NullInt64
		snellJSON       string
		ssJSON          string
		socks5JSON      string
		extraRulesJSON  string
		versionsJSON    string
		lastResetStr    sql.NullString
		lastSeenStr     sql.NullString
		createdAtStr    string
		updatedAtStr    string
	)

	err := row.Scan(
		&n.ID, &n.Name, &n.RegionTag, &n.TokenHash, &n.PublicIP, &n.PublicIPv6,
		&n.CustomEntryHost, &n.CustomEntryPort,
		&ddnsEnabledInt, &n.DDNSZoneID, &n.DDNSZoneName, &n.DDNSDomain, &n.DDNSRecordType, &n.DDNSTTL,
		&n.DDNSLastSyncedIPv4, &n.DDNSLastSyncedIPv6, &ddnsLastSyncStr, &n.DDNSLastSyncError,
		&n.SortOrder, &enabledInt, &n.Status, &n.PausedReason,
		&snellJSON, &ssJSON, &dnsUnlockInt, &n.DNSUnlockMode, &n.DNSUnlockServer, &socks5JSON, &dnsGroupID, &extraRulesJSON,
		&n.TrafficLimitBytes, &n.TrafficThresholdBytes, &n.TrafficCountMode, &n.ThresholdAction, &n.BillingResetDay,
		&n.CycleRxBytes, &n.CycleTxBytes, &n.TotalRxBytes, &n.TotalTxBytes, &lastResetStr, &isPausedInt,
		&n.ConfigRevision, &n.ReportedConfigRevision, &versionsJSON, &n.AgentOS, &n.AgentArch, &n.CPUCores,
		&lastSeenStr, &n.CPUPercent, &n.MemUsedBytes, &n.MemTotalBytes, &n.DiskUsedPercent, &n.UptimeSeconds,
		&n.RxBPS, &n.TxBPS, &coreAInt, &coreBInt, &createdAtStr, &updatedAtStr,
	)
	if err != nil {
		return nil, mapSQLiteErr(err)
	}

	n.DDNSEnabled = ddnsEnabledInt == 1
	n.Enabled = enabledInt == 1
	n.DNSUnlockEnabled = dnsUnlockInt == 1
	if n.DNSUnlockMode == "" {
		n.DNSUnlockMode = protocol.UnlockModeDNS
	}
	n.IsTrafficPaused = isPausedInt == 1
	n.CoreAHealthy = coreAInt == 1
	n.CoreBHealthy = coreBInt == 1

	if dnsGroupID.Valid {
		v := dnsGroupID.Int64
		n.DNSRuleGroupID = &v
	}

	if snellJSON != "" && snellJSON != "{}" {
		if err := json.Unmarshal([]byte(snellJSON), &n.SnellConfig); err != nil {
			return nil, fmt.Errorf("store: decode snell_config for node %d: %w", n.ID, err)
		}
	}
	if ssJSON != "" && ssJSON != "{}" {
		if err := json.Unmarshal([]byte(ssJSON), &n.SSConfig); err != nil {
			return nil, fmt.Errorf("store: decode ss_config for node %d: %w", n.ID, err)
		}
	}
	if socks5JSON != "" && socks5JSON != "{}" {
		if err := json.Unmarshal([]byte(socks5JSON), &n.Socks5UnlockConfig); err != nil {
			return nil, fmt.Errorf("store: decode socks5_unlock_config for node %d: %w", n.ID, err)
		}
	}
	if extraRulesJSON != "" {
		if err := json.Unmarshal([]byte(extraRulesJSON), &n.DNSExtraRules); err != nil {
			return nil, fmt.Errorf("store: decode dns_extra_rules for node %d: %w", n.ID, err)
		}
	}
	if n.DNSExtraRules == nil {
		n.DNSExtraRules = []string{}
	}
	if versionsJSON != "" && versionsJSON != "{}" {
		if err := json.Unmarshal([]byte(versionsJSON), &n.ReportedVersions); err != nil {
			return nil, fmt.Errorf("store: decode reported_versions for node %d: %w", n.ID, err)
		}
	}

	var errTime error
	if n.DDNSLastSyncAt, errTime = parseNullableTime(ddnsLastSyncStr); errTime != nil {
		return nil, errTime
	}
	if n.LastResetAt, errTime = parseNullableTime(lastResetStr); errTime != nil {
		return nil, errTime
	}
	if n.LastSeenAt, errTime = parseNullableTime(lastSeenStr); errTime != nil {
		return nil, errTime
	}
	if n.CreatedAt, errTime = ParseSQLiteTime(createdAtStr); errTime != nil {
		return nil, errTime
	}
	if n.UpdatedAt, errTime = ParseSQLiteTime(updatedAtStr); errTime != nil {
		return nil, errTime
	}
	return &n, nil
}

// CreateNode inserts a new node and populates its generated ID and timestamps.
func (s *Store) CreateNode(ctx context.Context, node *Node) error {
	return s.CreateProvisionedNode(ctx, node, NodeProvision{GrantMode: "none"})
}

type NodeProvision struct {
	GrantMode string
	UserIDs   []int64
	// Encryption binds the ciphertext to the newly inserted ID. This callback
	// must be local and must not try to reacquire the writer connection.
	EncryptToken func(id int64) (string, error)
}

// CreateProvisionedNode commits the node, encrypted install credential and
// access grants as one unit. A missing user invalidates the entire request.
func (s *Store) CreateProvisionedNode(ctx context.Context, node *Node, p NodeProvision) error {
	switch p.GrantMode {
	case "all", "none":
		if len(p.UserIDs) > 0 {
			return fmt.Errorf("%w: grant_user_ids requires selected mode", ErrInvalidArgument)
		}
	case "selected":
		if len(p.UserIDs) == 0 {
			return fmt.Errorf("%w: select at least one user", ErrInvalidArgument)
		}
	default:
		return fmt.Errorf("%w: invalid grant_mode", ErrInvalidArgument)
	}
	if node != nil && !node.SSConfig.Enabled && p.GrantMode != "none" {
		return fmt.Errorf("%w: grants require SS2022", ErrInvalidArgument)
	}

	if node == nil {
		return fmt.Errorf("%w: nil node", ErrInvalidArgument)
	}
	if node.Name == "" || node.TokenHash == "" {
		return fmt.Errorf("%w: node name and token_hash are required", ErrInvalidArgument)
	}
	if node.Status == "" {
		node.Status = protocol.NodeStatusOffline
	}
	if node.TrafficCountMode == "" {
		node.TrafficCountMode = protocol.TrafficCountBoth
	}
	if node.ThresholdAction == "" {
		node.ThresholdAction = protocol.ThresholdActionStopAll
	}
	if node.BillingResetDay == 0 {
		node.BillingResetDay = 1
	}
	if node.BillingResetDay < 1 || node.BillingResetDay > 31 {
		return fmt.Errorf("%w: billing_reset_day must be between 1 and 31", ErrInvalidArgument)
	}
	if node.ConfigRevision <= 0 {
		node.ConfigRevision = 1
	}
	if node.DNSUnlockMode == "" {
		node.DNSUnlockMode = protocol.UnlockModeDNS
	}
	if !protocol.IsValidUnlockMode(node.DNSUnlockMode) {
		return fmt.Errorf("%w: invalid dns_unlock_mode %q", ErrInvalidArgument, node.DNSUnlockMode)
	}
	if node.DNSExtraRules == nil {
		node.DNSExtraRules = []string{}
	}
	if err := normalizeNodeDDNSFields(node); err != nil {
		return err
	}

	now := time.Now().UTC()
	if node.LastResetAt == nil {
		t := now
		node.LastResetAt = &t
	}
	node.CreatedAt = now
	node.UpdatedAt = now

	snellBytes, err := json.Marshal(node.SnellConfig)
	if err != nil {
		return fmt.Errorf("store: marshal snell_config: %w", err)
	}
	// Strip transient users slice before persisting node ss_config.
	ssToStore := node.SSConfig
	ssToStore.Users = nil
	ssBytes, err := json.Marshal(ssToStore)
	if err != nil {
		return fmt.Errorf("store: marshal ss_config: %w", err)
	}
	socks5Bytes, err := json.Marshal(node.Socks5UnlockConfig)
	if err != nil {
		return fmt.Errorf("store: marshal socks5_unlock_config: %w", err)
	}
	extraRulesBytes, err := json.Marshal(node.DNSExtraRules)
	if err != nil {
		return fmt.Errorf("store: marshal dns_extra_rules: %w", err)
	}
	versionsBytes, err := json.Marshal(node.ReportedVersions)
	if err != nil {
		return fmt.Errorf("store: marshal reported_versions: %w", err)
	}

	var dnsGroupArg sql.NullInt64
	if node.DNSRuleGroupID != nil {
		dnsGroupArg = sql.NullInt64{Int64: *node.DNSRuleGroupID, Valid: true}
	}

	return s.withTx(ctx, func(tx *sql.Tx) error {
		if err := checkDDNSDomainConflictTx(ctx, tx, node.DDNSDomain, 0); err != nil {
			return err
		}
		res, err := tx.ExecContext(ctx, `
INSERT INTO nodes (
    name, region_tag, token_hash, public_ip, public_ipv6,
    custom_entry_host, custom_entry_port,
    ddns_enabled, ddns_zone_id, ddns_zone_name, ddns_domain, ddns_record_type, ddns_ttl,
    ddns_last_synced_ipv4, ddns_last_synced_ipv6, ddns_last_sync_at, ddns_last_sync_error,
    sort_order, enabled, status, paused_reason,
    snell_config, ss_config, dns_unlock_enabled, dns_unlock_mode, dns_unlock_server, socks5_unlock_config, dns_rule_group_id, dns_extra_rules,
    traffic_limit_bytes, traffic_threshold_bytes, traffic_count_mode, threshold_action, billing_reset_day,
    cycle_rx_bytes, cycle_tx_bytes, total_rx_bytes, total_tx_bytes, last_reset_at, is_traffic_paused,
    config_revision, reported_config_revision, reported_versions, agent_os, agent_arch, cpu_cores,
    last_seen_at, cpu_percent, mem_used_bytes, mem_total_bytes, disk_used_percent, uptime_seconds,
    rx_bps, tx_bps, core_a_healthy, core_b_healthy, created_at, updated_at
) VALUES (
    ?, ?, ?, ?, ?,
    ?, ?,
    ?, ?, ?, ?, ?, ?,
    ?, ?, ?, ?,
    ?, ?, ?, ?,
    ?, ?, ?, ?, ?, ?, ?, ?,
    ?, ?, ?, ?, ?,
    ?, ?, ?, ?, ?, ?,
    ?, ?, ?, ?, ?, ?,
    ?, ?, ?, ?, ?, ?,
    ?, ?, ?, ?, ?, ?
)`,
			node.Name, node.RegionTag, node.TokenHash, node.PublicIP, node.PublicIPv6,
			node.CustomEntryHost, node.CustomEntryPort,
			boolToInt(node.DDNSEnabled), node.DDNSZoneID, node.DDNSZoneName, node.DDNSDomain, node.DDNSRecordType, node.DDNSTTL,
			node.DDNSLastSyncedIPv4, node.DDNSLastSyncedIPv6, formatNullableTime(node.DDNSLastSyncAt), node.DDNSLastSyncError,
			node.SortOrder, boolToInt(node.Enabled), node.Status, node.PausedReason,
			string(snellBytes), string(ssBytes), boolToInt(node.DNSUnlockEnabled), node.DNSUnlockMode, node.DNSUnlockServer, string(socks5Bytes), dnsGroupArg, string(extraRulesBytes),
			node.TrafficLimitBytes, node.TrafficThresholdBytes, node.TrafficCountMode, node.ThresholdAction, node.BillingResetDay,
			node.CycleRxBytes, node.CycleTxBytes, node.TotalRxBytes, node.TotalTxBytes, formatNullableTime(node.LastResetAt), boolToInt(node.IsTrafficPaused),
			node.ConfigRevision, node.ReportedConfigRevision, string(versionsBytes), node.AgentOS, node.AgentArch, node.CPUCores,
			formatNullableTime(node.LastSeenAt), node.CPUPercent, node.MemUsedBytes, node.MemTotalBytes, node.DiskUsedPercent, node.UptimeSeconds,
			node.RxBPS, node.TxBPS, boolToInt(node.CoreAHealthy), boolToInt(node.CoreBHealthy), FormatSQLiteTime(node.CreatedAt), FormatSQLiteTime(node.UpdatedAt),
		)
		if err != nil {
			return mapSQLiteErr(err)
		}
		id, err := res.LastInsertId()
		if err != nil {
			return fmt.Errorf("store: node LastInsertId: %w", err)
		}
		if p.EncryptToken != nil {
			enc, e := p.EncryptToken(id)
			if e != nil {
				return fmt.Errorf("seal install credential: %w", e)
			}
			if enc == "" {
				return fmt.Errorf("%w: missing encrypted token", ErrInvalidArgument)
			}
			if _, e := tx.ExecContext(ctx, `INSERT INTO system_settings(key,value,updated_at) VALUES(?,?,?)`, fmt.Sprintf("node_token_enc:%d", id), enc, FormatSQLiteTime(now)); e != nil {
				return mapSQLiteErr(e)
			}
		}
		switch p.GrantMode {
		case "all":
			if _, e := tx.ExecContext(ctx, `INSERT INTO user_node_access(user_id,node_id,created_at) SELECT id,?,? FROM users`, id, FormatSQLiteTime(now)); e != nil {
				return mapSQLiteErr(e)
			}
		case "selected":
			seen := make(map[int64]bool)
			for _, userID := range p.UserIDs {
				if userID <= 0 || seen[userID] {
					return fmt.Errorf("%w: invalid or duplicate grant_user_ids", ErrInvalidArgument)
				}
				seen[userID] = true
				if _, e := tx.ExecContext(ctx, `INSERT INTO user_node_access(user_id,node_id,created_at) VALUES(?,?,?)`, userID, id, FormatSQLiteTime(now)); e != nil {
					return mapSQLiteErr(e)
				}
			}
		}
		node.ID = id
		return nil
	})
}

// GetNodeByID fetches a node by primary key.
func (s *Store) GetNodeByID(ctx context.Context, id int64) (*Node, error) {
	row := s.readDB().QueryRowContext(ctx, `SELECT `+nodeColumns+` FROM nodes WHERE id = ?`, id)
	return scanNode(row)
}

// GetNodeByTokenHash fetches a node by its SHA-256 token hash.
func (s *Store) GetNodeByTokenHash(ctx context.Context, tokenHash string) (*Node, error) {
	if tokenHash == "" {
		return nil, ErrNotFound
	}
	row := s.readDB().QueryRowContext(ctx, `SELECT `+nodeColumns+` FROM nodes WHERE token_hash = ?`, tokenHash)
	return scanNode(row)
}

// ListNodes returns all nodes ordered by sort_order ASC, id ASC.
func (s *Store) ListNodes(ctx context.Context) ([]Node, error) {
	rows, err := s.readDB().QueryContext(ctx, `SELECT `+nodeColumns+` FROM nodes ORDER BY sort_order ASC, id ASC`)
	if err != nil {
		return nil, mapSQLiteErr(err)
	}
	defer rows.Close()

	var out []Node
	for rows.Next() {
		n, err := scanNode(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *n)
	}
	if err := rows.Err(); err != nil {
		return nil, mapSQLiteErr(err)
	}
	return out, nil
}

type queryRower interface {
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

// UpdateNode updates configuration and metadata fields of a node while preserving
// runtime telemetry and cycle traffic counters.
func (s *Store) UpdateNode(ctx context.Context, node *Node) error {
	defer s.history.invalidate()
	return updateNodeWithQuerier(ctx, s.db, node)
}

// UpdateNodeTx atomically loads a node by id inside a transaction, applies fn to
// produce the updated node state, persists it via the transaction handle, and
// returns the committed node row.
func (s *Store) UpdateNodeTx(ctx context.Context, id int64, fn func(existing *Node) (*Node, error)) (*Node, error) {
	defer s.history.invalidate()
	if id <= 0 {
		return nil, fmt.Errorf("%w: invalid node id", ErrInvalidArgument)
	}
	if fn == nil {
		return nil, fmt.Errorf("%w: nil update callback", ErrInvalidArgument)
	}

	var committed *Node
	err := s.withTx(ctx, func(tx *sql.Tx) error {
		existing, err := scanNode(tx.QueryRowContext(ctx, `SELECT `+nodeColumns+` FROM nodes WHERE id = ?`, id))
		if err != nil {
			return err
		}

		updated, err := fn(existing)
		if err != nil {
			return err
		}
		if updated == nil {
			return fmt.Errorf("%w: invalid node", ErrInvalidArgument)
		}
		updated.ID = id
		if err := updateNodeWithQuerier(ctx, tx, updated); err != nil {
			return err
		}

		committed, err = scanNode(tx.QueryRowContext(ctx, `SELECT `+nodeColumns+` FROM nodes WHERE id = ?`, id))
		return err
	})
	if err != nil {
		return nil, err
	}
	return committed, nil
}

func updateNodeWithQuerier(ctx context.Context, q queryRower, node *Node) error {
	if node == nil || node.ID <= 0 {
		return fmt.Errorf("%w: invalid node", ErrInvalidArgument)
	}
	if node.Name == "" {
		return fmt.Errorf("%w: node name cannot be empty", ErrInvalidArgument)
	}
	if node.BillingResetDay < 1 || node.BillingResetDay > 31 {
		return fmt.Errorf("%w: billing_reset_day must be between 1 and 31", ErrInvalidArgument)
	}
	if node.DNSUnlockMode == "" {
		node.DNSUnlockMode = protocol.UnlockModeDNS
	}
	if !protocol.IsValidUnlockMode(node.DNSUnlockMode) {
		return fmt.Errorf("%w: invalid dns_unlock_mode %q", ErrInvalidArgument, node.DNSUnlockMode)
	}
	if node.DNSExtraRules == nil {
		node.DNSExtraRules = []string{}
	}
	if err := normalizeNodeDDNSFields(node); err != nil {
		return err
	}
	if err := checkDDNSDomainConflictTx(ctx, q, node.DDNSDomain, node.ID); err != nil {
		return err
	}

	snellBytes, err := json.Marshal(node.SnellConfig)
	if err != nil {
		return fmt.Errorf("store: marshal snell_config: %w", err)
	}
	ssToStore := node.SSConfig
	ssToStore.Users = nil
	ssBytes, err := json.Marshal(ssToStore)
	if err != nil {
		return fmt.Errorf("store: marshal ss_config: %w", err)
	}
	socks5Bytes, err := json.Marshal(node.Socks5UnlockConfig)
	if err != nil {
		return fmt.Errorf("store: marshal socks5_unlock_config: %w", err)
	}
	extraRulesBytes, err := json.Marshal(node.DNSExtraRules)
	if err != nil {
		return fmt.Errorf("store: marshal dns_extra_rules: %w", err)
	}

	var dnsGroupArg sql.NullInt64
	if node.DNSRuleGroupID != nil {
		dnsGroupArg = sql.NullInt64{Int64: *node.DNSRuleGroupID, Valid: true}
	}

	now := time.Now().UTC()
	node.UpdatedAt = now
	ddnsEnabledInt := boolToInt(node.DDNSEnabled)

	var (
		keptIPv4, keptIPv6         string
		keptDDNSIPv4, keptDDNSIPv6 string
		keptDDNSSyncAt             sql.NullString
		keptDDNSSyncErr            string
	)
	err = q.QueryRowContext(ctx, `
UPDATE nodes SET
    name = ?,
    region_tag = ?,
    token_hash = COALESCE(NULLIF(?, ''), token_hash),
    public_ip = COALESCE(NULLIF(?, ''), public_ip),
    public_ipv6 = COALESCE(NULLIF(?, ''), public_ipv6),
    custom_entry_host = ?,
    custom_entry_port = ?,
    ddns_enabled = ?,
    ddns_zone_id = ?,
    ddns_zone_name = ?,
    ddns_domain = ?,
    ddns_record_type = ?,
    ddns_ttl = ?,
    ddns_last_synced_ipv4 = CASE
        WHEN ddns_zone_id != ? OR ddns_domain != ? OR ddns_record_type != ? OR ddns_ttl != ? THEN ''
        ELSE ddns_last_synced_ipv4
    END,
    ddns_last_synced_ipv6 = CASE
        WHEN ddns_zone_id != ? OR ddns_domain != ? OR ddns_record_type != ? OR ddns_ttl != ? THEN ''
        ELSE ddns_last_synced_ipv6
    END,
    ddns_last_sync_at = CASE
        WHEN ddns_zone_id != ? OR ddns_domain != ? OR ddns_record_type != ? OR ddns_ttl != ? THEN NULL
        ELSE ddns_last_sync_at
    END,
    ddns_last_sync_error = CASE
        WHEN ? = 0 OR ddns_zone_id != ? OR ddns_domain != ? OR ddns_record_type != ? OR ddns_ttl != ? THEN ''
        ELSE ddns_last_sync_error
    END,
    sort_order = ?,
    enabled = ?,
    snell_config = ?,
    ss_config = ?,
    dns_unlock_enabled = ?,
    dns_unlock_mode = ?,
    dns_unlock_server = ?,
    socks5_unlock_config = ?,
    dns_rule_group_id = ?,
    dns_extra_rules = ?,
    traffic_limit_bytes = ?,
    traffic_threshold_bytes = ?,
    traffic_count_mode = ?,
    threshold_action = ?,
    billing_reset_day = ?,
    config_revision = ?,
    updated_at = ?
WHERE id = ?
RETURNING public_ip, public_ipv6, ddns_last_synced_ipv4, ddns_last_synced_ipv6, ddns_last_sync_at, ddns_last_sync_error`,
		node.Name, node.RegionTag, node.TokenHash, node.PublicIP, node.PublicIPv6,
		node.CustomEntryHost, node.CustomEntryPort,
		ddnsEnabledInt, node.DDNSZoneID, node.DDNSZoneName, node.DDNSDomain, node.DDNSRecordType, node.DDNSTTL,
		node.DDNSZoneID, node.DDNSDomain, node.DDNSRecordType, node.DDNSTTL,
		node.DDNSZoneID, node.DDNSDomain, node.DDNSRecordType, node.DDNSTTL,
		node.DDNSZoneID, node.DDNSDomain, node.DDNSRecordType, node.DDNSTTL,
		ddnsEnabledInt, node.DDNSZoneID, node.DDNSDomain, node.DDNSRecordType, node.DDNSTTL,
		node.SortOrder, boolToInt(node.Enabled),
		string(snellBytes), string(ssBytes), boolToInt(node.DNSUnlockEnabled), node.DNSUnlockMode, node.DNSUnlockServer, string(socks5Bytes), dnsGroupArg, string(extraRulesBytes),
		node.TrafficLimitBytes, node.TrafficThresholdBytes, node.TrafficCountMode, node.ThresholdAction, node.BillingResetDay,
		node.ConfigRevision, FormatSQLiteTime(now), node.ID,
	).Scan(&keptIPv4, &keptIPv6, &keptDDNSIPv4, &keptDDNSIPv6, &keptDDNSSyncAt, &keptDDNSSyncErr)
	if err != nil {
		return mapSQLiteErr(err)
	}
	node.PublicIP = keptIPv4
	node.PublicIPv6 = keptIPv6
	node.DDNSLastSyncedIPv4 = keptDDNSIPv4
	node.DDNSLastSyncedIPv6 = keptDDNSIPv6
	node.DDNSLastSyncError = keptDDNSSyncErr
	parsedSyncAt, errTime := parseNullableTime(keptDDNSSyncAt)
	if errTime != nil {
		return errTime
	}
	node.DDNSLastSyncAt = parsedSyncAt
	return nil
}

// UpdateNodeDDNSSyncState updates DDNS synchronization status fields for a node without bumping config_revision.
func (s *Store) UpdateNodeDDNSSyncState(ctx context.Context, id int64, st NodeDDNSSyncState) error {
	if id <= 0 {
		return fmt.Errorf("%w: invalid node id", ErrInvalidArgument)
	}
	now := FormatSQLiteTime(time.Now().UTC())
	guard := st.Expected
	if guard == nil {
		guard = &Node{}
	}
	res, err := s.db.ExecContext(ctx, `
UPDATE nodes SET
    ddns_last_synced_ipv4 = ?,
    ddns_last_synced_ipv6 = ?,
    ddns_last_sync_at = ?,
    ddns_last_sync_error = ?,
    updated_at = ?
WHERE id = ? AND (? OR (ddns_zone_id=? AND ddns_domain=? AND ddns_record_type=? AND ddns_ttl=? AND ddns_enabled=?))`,
		st.LastSyncedIPv4,
		st.LastSyncedIPv6,
		formatNullableTime(st.LastSyncAt),
		st.LastSyncError,
		now,
		id, st.Expected == nil, guard.DDNSZoneID, guard.DDNSDomain, guard.DDNSRecordType, guard.DDNSTTL, guard.DDNSEnabled,
	)
	if err != nil {
		return mapSQLiteErr(err)
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if affected == 0 {
		return ErrNotFound
	}
	return nil
}

// DeleteNode deletes a node, its daily traffic logs, and per-node system_settings atomically.
func (s *Store) DeleteNode(ctx context.Context, id int64) error {
	defer s.history.invalidate()
	return s.withTx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `DELETE FROM traffic_logs_daily WHERE target_type = 'node' AND target_id = ?`, id); err != nil {
			return mapSQLiteErr(err)
		}
		if _, err := tx.ExecContext(ctx,
			`DELETE FROM system_settings WHERE key IN (?, ?)`,
			fmt.Sprintf("node_token_enc:%d", id),
			fmt.Sprintf("last_node_reset_month:%d", id),
		); err != nil {
			return mapSQLiteErr(err)
		}
		res, err := tx.ExecContext(ctx, `DELETE FROM nodes WHERE id = ?`, id)
		if err != nil {
			return mapSQLiteErr(err)
		}
		affected, err := res.RowsAffected()
		if err != nil {
			return err
		}
		if affected == 0 {
			return ErrNotFound
		}
		return nil
	})
}

// ReorderNodes sets sort_order = index for each node ID in orderedIDs.
func (s *Store) ReorderNodes(ctx context.Context, orderedIDs []int64) error {
	now := FormatSQLiteTime(time.Now().UTC())
	return s.withTx(ctx, func(tx *sql.Tx) error {
		stmt, err := tx.PrepareContext(ctx, `UPDATE nodes SET sort_order = ?, updated_at = ? WHERE id = ?`)
		if err != nil {
			return mapSQLiteErr(err)
		}
		defer stmt.Close()

		for idx, id := range orderedIDs {
			res, err := stmt.ExecContext(ctx, idx, now, id)
			if err != nil {
				return mapSQLiteErr(err)
			}
			affected, err := res.RowsAffected()
			if err != nil {
				return err
			}
			if affected == 0 {
				return ErrNotFound
			}
		}
		return nil
	})
}

// UpdateNodeTelemetry updates live metrics reported by the agent.
func (s *Store) UpdateNodeTelemetry(ctx context.Context, id int64, upd NodeTelemetryUpdate) error {
	lastSeen := upd.LastSeenAt
	if lastSeen.IsZero() {
		lastSeen = time.Now().UTC()
	}
	now := FormatSQLiteTime(time.Now().UTC())
	res, err := s.db.ExecContext(ctx, `
UPDATE nodes SET
    public_ip = CASE WHEN ? != '' THEN ? ELSE public_ip END,
    public_ipv6 = CASE WHEN ? != '' THEN ? ELSE public_ipv6 END,
    cpu_percent = ?,
    mem_used_bytes = ?,
    mem_total_bytes = ?,
    disk_used_percent = ?,
    uptime_seconds = ?,
    rx_bps = ?,
    tx_bps = ?,
    core_a_healthy = ?,
    core_b_healthy = ?,
    last_seen_at = ?,
    status = CASE WHEN is_traffic_paused = 1 THEN 'traffic_paused' ELSE 'online' END,
    updated_at = ?
WHERE id = ?`,
		upd.PublicIP, upd.PublicIP,
		upd.PublicIPv6, upd.PublicIPv6,
		upd.CPUPercent, upd.MemUsedBytes, upd.MemTotalBytes,
		upd.DiskUsedPercent, upd.UptimeSeconds, upd.RxBPS, upd.TxBPS,
		boolToInt(upd.CoreAHealthy), boolToInt(upd.CoreBHealthy),
		FormatSQLiteTime(lastSeen), now, id,
	)
	if err != nil {
		return mapSQLiteErr(err)
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if affected == 0 {
		return ErrNotFound
	}
	return nil
}

// UpdateNodeVersions updates agent OS/arch/cores, installed kernel versions, and reported config revision.
func (s *Store) UpdateNodeVersions(ctx context.Context, id int64, versions protocol.AgentVersions, agentOS, agentArch string, cpuCores int, reportedRev int64) error {
	versionsBytes, err := json.Marshal(versions)
	if err != nil {
		return fmt.Errorf("store: marshal reported_versions: %w", err)
	}
	now := FormatSQLiteTime(time.Now().UTC())
	res, err := s.db.ExecContext(ctx, `
UPDATE nodes SET
    reported_versions = ?,
    agent_os = ?,
    agent_arch = ?,
    cpu_cores = ?,
    reported_config_revision = ?,
    updated_at = ?
WHERE id = ?`,
		string(versionsBytes), agentOS, agentArch, cpuCores, reportedRev, now, id,
	)
	if err != nil {
		return mapSQLiteErr(err)
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if affected == 0 {
		return ErrNotFound
	}
	return nil
}

// UpdateNodeReportedRevision records the latest config revision confirmed by the agent.
func (s *Store) UpdateNodeReportedRevision(ctx context.Context, id int64, reportedRev int64) error {
	now := FormatSQLiteTime(time.Now().UTC())
	res, err := s.db.ExecContext(ctx, `
UPDATE nodes SET reported_config_revision = ?, updated_at = ? WHERE id = ?`,
		reportedRev, now, id,
	)
	if err != nil {
		return mapSQLiteErr(err)
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if affected == 0 {
		return ErrNotFound
	}
	return nil
}

// UpdateNodePublicIPs updates non-empty public IPv4/IPv6 addresses reported by the node agent.
func (s *Store) UpdateNodePublicIPs(ctx context.Context, id int64, ipv4, ipv6 string) error {
	if id <= 0 {
		return fmt.Errorf("%w: invalid node id", ErrInvalidArgument)
	}
	now := FormatSQLiteTime(time.Now().UTC())
	res, err := s.db.ExecContext(ctx, `
UPDATE nodes SET
    public_ip = CASE WHEN ? != '' THEN ? ELSE public_ip END,
    public_ipv6 = CASE WHEN ? != '' THEN ? ELSE public_ipv6 END,
    updated_at = ?
WHERE id = ?`,
		ipv4, ipv4, ipv6, ipv6, now, id,
	)
	if err != nil {
		return mapSQLiteErr(err)
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if affected == 0 {
		return ErrNotFound
	}
	return nil
}

// SetNodeConnectionStatus marks a node online or offline without overwriting traffic_paused state.
// When online is true and lastSeenAt is non-zero (or defaults to now UTC), last_seen_at is updated.
func (s *Store) SetNodeConnectionStatus(ctx context.Context, id int64, online bool, lastSeenAt time.Time) error {
	if id <= 0 {
		return fmt.Errorf("%w: invalid node id", ErrInvalidArgument)
	}
	now := time.Now().UTC()
	nowStr := FormatSQLiteTime(now)
	var (
		res sql.Result
		err error
	)
	if online {
		if lastSeenAt.IsZero() {
			lastSeenAt = now
		}
		res, err = s.db.ExecContext(ctx, `
UPDATE nodes SET
    last_seen_at = ?,
    status = CASE WHEN is_traffic_paused = 1 THEN 'traffic_paused' ELSE 'online' END,
    updated_at = ?
WHERE id = ?`,
			FormatSQLiteTime(lastSeenAt), nowStr, id,
		)
	} else {
		res, err = s.db.ExecContext(ctx, `
UPDATE nodes SET
    status = CASE WHEN is_traffic_paused = 1 THEN 'traffic_paused' ELSE 'offline' END,
    updated_at = ?
WHERE id = ?`,
			nowStr, id,
		)
	}
	if err != nil {
		return mapSQLiteErr(err)
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if affected == 0 {
		return ErrNotFound
	}
	return nil
}

// UpdateNodeStatus updates the node status and paused_reason.
func (s *Store) UpdateNodeStatus(ctx context.Context, id int64, status, pausedReason string) error {
	if !protocol.IsValidNodeStatus(status) {
		return fmt.Errorf("%w: invalid node status %q", ErrInvalidArgument, status)
	}
	now := FormatSQLiteTime(time.Now().UTC())
	res, err := s.db.ExecContext(ctx, `
UPDATE nodes SET status = ?, paused_reason = ?, updated_at = ? WHERE id = ?`,
		status, pausedReason, now, id,
	)
	if err != nil {
		return mapSQLiteErr(err)
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if affected == 0 {
		return ErrNotFound
	}
	return nil
}

// AddNodeTrafficDelta atomically adds rxDelta and txDelta to a node's cycle counters
// and returns the updated node row.
func (s *Store) AddNodeTrafficDelta(ctx context.Context, id int64, rxDelta, txDelta int64) (*Node, error) {
	if rxDelta < 0 || txDelta < 0 {
		return nil, fmt.Errorf("%w: traffic deltas must be non-negative", ErrInvalidArgument)
	}
	var updated *Node
	now := FormatSQLiteTime(time.Now().UTC())
	err := s.withTx(ctx, func(tx *sql.Tx) error {
		var curRx, curTx, curTotalRx, curTotalTx int64
		err := tx.QueryRowContext(ctx, `SELECT cycle_rx_bytes, cycle_tx_bytes, total_rx_bytes, total_tx_bytes FROM nodes WHERE id = ?`, id).Scan(&curRx, &curTx, &curTotalRx, &curTotalTx)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return mapSQLiteErr(err)
		}
		if curRx > math.MaxInt64-rxDelta || curTx > math.MaxInt64-txDelta ||
			curTotalRx > math.MaxInt64-rxDelta || curTotalTx > math.MaxInt64-txDelta {
			return fmt.Errorf("%w: node traffic counter overflow", ErrInvalidArgument)
		}

		if _, err := tx.ExecContext(ctx, `
UPDATE nodes SET
    cycle_rx_bytes = cycle_rx_bytes + ?,
    cycle_tx_bytes = cycle_tx_bytes + ?,
    total_rx_bytes = total_rx_bytes + ?,
    total_tx_bytes = total_tx_bytes + ?,
    updated_at = ?
WHERE id = ?`,
			rxDelta, txDelta, rxDelta, txDelta, now, id,
		); err != nil {
			return mapSQLiteErr(err)
		}
		updated, err = scanNode(tx.QueryRowContext(ctx, `SELECT `+nodeColumns+` FROM nodes WHERE id = ?`, id))
		return err
	})
	if err != nil {
		return nil, err
	}
	return updated, nil
}

// ResetNodeCycleTraffic zeroes cycle traffic counters, clears traffic pause state,
// and updates last_reset_at.
func (s *Store) ResetNodeCycleTraffic(ctx context.Context, id int64, resetAt time.Time) error {
	if resetAt.IsZero() {
		resetAt = time.Now().UTC()
	}
	now := time.Now().UTC()
	recentCutoff := FormatSQLiteTime(now.Add(-2 * time.Minute))

	res, err := s.db.ExecContext(ctx, `
UPDATE nodes SET
    cycle_rx_bytes = 0,
    cycle_tx_bytes = 0,
    is_traffic_paused = 0,
    paused_reason = '',
    config_revision = CASE WHEN is_traffic_paused = 1 THEN config_revision + 1 ELSE config_revision END,
    status = CASE
        WHEN status = 'traffic_paused' THEN
            CASE WHEN last_seen_at IS NOT NULL AND last_seen_at >= ? THEN 'online' ELSE 'offline' END
        ELSE status
    END,
    last_reset_at = ?,
    updated_at = ?
WHERE id = ?`,
		recentCutoff, FormatSQLiteTime(resetAt), FormatSQLiteTime(now), id,
	)
	if err != nil {
		return mapSQLiteErr(err)
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if affected == 0 {
		return ErrNotFound
	}
	return nil
}

// CalibrateNodeTraffic sets cycle_rx_bytes and cycle_tx_bytes explicitly.
func (s *Store) CalibrateNodeTraffic(ctx context.Context, id int64, rxBytes, txBytes int64) error {
	if rxBytes < 0 || txBytes < 0 {
		return fmt.Errorf("%w: calibrated traffic bytes must be non-negative", ErrInvalidArgument)
	}
	now := FormatSQLiteTime(time.Now().UTC())
	res, err := s.db.ExecContext(ctx, `
UPDATE nodes SET cycle_rx_bytes = ?, cycle_tx_bytes = ?, updated_at = ? WHERE id = ?`,
		rxBytes, txBytes, now, id,
	)
	if err != nil {
		return mapSQLiteErr(err)
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if affected == 0 {
		return ErrNotFound
	}
	return nil
}

// SetNodeTrafficPaused toggles a node's traffic_paused state and reason.
func (s *Store) SetNodeTrafficPaused(ctx context.Context, id int64, paused bool, reason string) error {
	now := time.Now().UTC()
	nowStr := FormatSQLiteTime(now)
	if paused {
		res, err := s.db.ExecContext(ctx, `
UPDATE nodes SET
    is_traffic_paused = 1,
    status = 'traffic_paused',
    paused_reason = ?,
    updated_at = ?
WHERE id = ?`,
			reason, nowStr, id,
		)
		if err != nil {
			return mapSQLiteErr(err)
		}
		affected, err := res.RowsAffected()
		if err != nil {
			return err
		}
		if affected == 0 {
			return ErrNotFound
		}
		return nil
	}

	recentCutoff := FormatSQLiteTime(now.Add(-2 * time.Minute))
	res, err := s.db.ExecContext(ctx, `
UPDATE nodes SET
    is_traffic_paused = 0,
    paused_reason = '',
    config_revision = CASE WHEN is_traffic_paused = 1 THEN config_revision + 1 ELSE config_revision END,
    status = CASE
        WHEN status = 'traffic_paused' THEN
            CASE WHEN last_seen_at IS NOT NULL AND last_seen_at >= ? THEN 'online' ELSE 'offline' END
        ELSE status
    END,
    updated_at = ?
WHERE id = ?`,
		recentCutoff, nowStr, id,
	)
	if err != nil {
		return mapSQLiteErr(err)
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if affected == 0 {
		return ErrNotFound
	}
	return nil
}

// IncrementNodeConfigRevision bumps a node's config_revision by 1 and returns the new revision.
func (s *Store) IncrementNodeConfigRevision(ctx context.Context, id int64) (int64, error) {
	var rev int64
	now := FormatSQLiteTime(time.Now().UTC())
	err := s.withTx(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `
UPDATE nodes SET config_revision = config_revision + 1, updated_at = ? WHERE id = ?`,
			now, id,
		)
		if err != nil {
			return mapSQLiteErr(err)
		}
		affected, err := res.RowsAffected()
		if err != nil {
			return err
		}
		if affected == 0 {
			return ErrNotFound
		}
		return mapSQLiteErr(tx.QueryRowContext(ctx, `SELECT config_revision FROM nodes WHERE id = ?`, id).Scan(&rev))
	})
	return rev, err
}

// IncrementConfigRevisionByUser bumps config_revision on all nodes authorized for userID.
func (s *Store) IncrementConfigRevisionByUser(ctx context.Context, userID int64) ([]int64, error) {
	var nodeIDs []int64
	now := FormatSQLiteTime(time.Now().UTC())
	err := s.withTx(ctx, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx, `SELECT node_id FROM user_node_access WHERE user_id = ? ORDER BY node_id ASC`, userID)
		if err != nil {
			return mapSQLiteErr(err)
		}
		for rows.Next() {
			var nid int64
			if err := rows.Scan(&nid); err != nil {
				_ = rows.Close()
				return mapSQLiteErr(err)
			}
			nodeIDs = append(nodeIDs, nid)
		}
		if err := rows.Err(); err != nil {
			_ = rows.Close()
			return mapSQLiteErr(err)
		}
		_ = rows.Close()

		if len(nodeIDs) == 0 {
			return nil
		}
		if _, err := tx.ExecContext(ctx, `
UPDATE nodes SET config_revision = config_revision + 1, updated_at = ?
WHERE id IN (SELECT node_id FROM user_node_access WHERE user_id = ?)`,
			now, userID,
		); err != nil {
			return mapSQLiteErr(err)
		}
		return nil
	})
	return nodeIDs, err
}

// IncrementConfigRevisionByDNSGroup bumps config_revision on all nodes linked to groupID.
func (s *Store) IncrementConfigRevisionByDNSGroup(ctx context.Context, groupID int64) ([]int64, error) {
	var nodeIDs []int64
	now := FormatSQLiteTime(time.Now().UTC())
	err := s.withTx(ctx, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx, `SELECT id FROM nodes WHERE dns_rule_group_id = ? ORDER BY id ASC`, groupID)
		if err != nil {
			return mapSQLiteErr(err)
		}
		for rows.Next() {
			var nid int64
			if err := rows.Scan(&nid); err != nil {
				_ = rows.Close()
				return mapSQLiteErr(err)
			}
			nodeIDs = append(nodeIDs, nid)
		}
		if err := rows.Err(); err != nil {
			_ = rows.Close()
			return mapSQLiteErr(err)
		}
		_ = rows.Close()

		if len(nodeIDs) == 0 {
			return nil
		}
		if _, err := tx.ExecContext(ctx, `
UPDATE nodes SET config_revision = config_revision + 1, updated_at = ?
WHERE dns_rule_group_id = ?`,
			now, groupID,
		); err != nil {
			return mapSQLiteErr(err)
		}
		return nil
	})
	return nodeIDs, err
}

// BumpNodesConfigRevision increments config_revision by 1 for all specified positive node IDs.
func (s *Store) BumpNodesConfigRevision(ctx context.Context, nodeIDs []int64) error {
	seen := make(map[int64]struct{}, len(nodeIDs))
	unique := make([]int64, 0, len(nodeIDs))
	for _, id := range nodeIDs {
		if id <= 0 {
			continue
		}
		if _, ok := seen[id]; ok {
			continue
		}
		seen[id] = struct{}{}
		unique = append(unique, id)
	}
	if len(unique) == 0 {
		return nil
	}

	now := FormatSQLiteTime(time.Now().UTC())
	return s.withTx(ctx, func(tx *sql.Tx) error {
		stmt, err := tx.PrepareContext(ctx, `UPDATE nodes SET config_revision = config_revision + 1, updated_at = ? WHERE id = ?`)
		if err != nil {
			return mapSQLiteErr(err)
		}
		defer stmt.Close()

		for _, id := range unique {
			if _, err := stmt.ExecContext(ctx, now, id); err != nil {
				return mapSQLiteErr(err)
			}
		}
		return nil
	})
}
