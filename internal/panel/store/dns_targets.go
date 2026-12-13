package store

import "context"

// DNSRouting supplies only the IDs needed by the background reconciler.
// A zero node ID is used for enabled groups without any members.
type DNSRouting struct {
	NodeID, GroupID int64
	DDNS            bool
}

func (s *Store) DNSRouting(ctx context.Context) ([]DNSRouting, error) {
	rows, err := s.readDB().QueryContext(ctx, `
SELECT n.id,coalesce(g.id,0),n.ddns_enabled AND n.enabled
FROM nodes n
LEFT JOIN lb_group_members m ON m.node_id=n.id
LEFT JOIN lb_groups g ON g.id=m.group_id AND g.enabled
UNION ALL
SELECT 0,g.id,0 FROM lb_groups g WHERE g.enabled
AND NOT EXISTS(SELECT 1 FROM lb_group_members m WHERE m.group_id=g.id)`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []DNSRouting
	for rows.Next() {
		var r DNSRouting
		if err := rows.Scan(&r.NodeID, &r.GroupID, &r.DDNS); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// LBDecisionNodes never reads protocol keys or unrelated nodes.
func (s *Store) LBDecisionNodes(ctx context.Context, group int64) ([]Node, error) {
	rows, err := s.readDB().QueryContext(ctx, `
SELECT n.id,n.name,n.enabled,n.status,n.public_ip,n.is_traffic_paused,n.threshold_action,
 n.core_a_healthy,n.core_b_healthy,n.traffic_limit_bytes,n.traffic_threshold_bytes,
 n.cycle_rx_bytes,n.cycle_tx_bytes,n.traffic_count_mode
FROM nodes n JOIN lb_group_members m ON m.node_id=n.id
WHERE m.group_id=? ORDER BY m.priority,n.id`, group)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Node
	for rows.Next() {
		var n Node
		if err := rows.Scan(&n.ID, &n.Name, &n.Enabled, &n.Status, &n.PublicIP, &n.IsTrafficPaused, &n.ThresholdAction,
			&n.CoreAHealthy, &n.CoreBHealthy, &n.TrafficLimitBytes, &n.TrafficThresholdBytes,
			&n.CycleRxBytes, &n.CycleTxBytes, &n.TrafficCountMode); err != nil {
			return nil, err
		}
		out = append(out, n)
	}
	return out, rows.Err()
}

type PreviousDNS struct {
	Zone      string `json:"zone"`
	Domain    string `json:"domain"`
	Kind      string `json:"kind"`
	Addresses string `json:"addresses"`
	ChangedAt string `json:"changed_at"`
}

// ListPreviousDNS returns at most five old bindings for each object. These
// are informational only: they are never fed back to the reconciler.
func (s *Store) ListPreviousDNS(ctx context.Context, scope string) (map[int64][]PreviousDNS, error) {
	rows, err := s.readDB().QueryContext(ctx, `SELECT target_id,zone,domain,kind,addresses,changed_at FROM dns_changes WHERE scope=? ORDER BY target_id, id DESC`, scope)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make(map[int64][]PreviousDNS)
	for rows.Next() {
		var id int64
		var v PreviousDNS
		if err := rows.Scan(&id, &v.Zone, &v.Domain, &v.Kind, &v.Addresses, &v.ChangedAt); err != nil {
			return nil, err
		}
		out[id] = append(out[id], v)
	}
	return out, rows.Err()
}
