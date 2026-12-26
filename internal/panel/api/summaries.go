package api

import (
	"context"
	"net/http"
	"snell-panel/internal/panel/auth"
	"snell-panel/internal/panel/scheduler"
	"snell-panel/internal/panel/store"
	"snell-panel/internal/panel/sub"
	"snell-panel/internal/protocol"
	"time"
)

// List-specific allowlists keep the wire format used to configure agents
// intact. No protocol credential or embedded user is copied to a preview.
type snellPreview struct {
	Enabled         bool   `json:"enabled"`
	Version         string `json:"version"`
	PublicPort      int    `json:"public_port"`
	InnerPort       int    `json:"inner_port"`
	Obfs            string `json:"obfs"`
	TFO             bool   `json:"tfo"`
	DNSIPPreference string `json:"dns_ip_preference"`
	STLSSNI         string `json:"stls_sni"`
}

func previewSnellConfig(v protocol.SnellConfig) snellPreview {
	return snellPreview{Enabled: v.Enabled, Version: v.Version, PublicPort: v.PublicPort, InnerPort: v.InnerPort, Obfs: v.Obfs, TFO: v.TFO, DNSIPPreference: v.DNSIPPreference, STLSSNI: v.STLSSNI}
}

type ssPreview struct {
	Enabled bool   `json:"enabled"`
	TCPPort int    `json:"tcp_port"`
	UDPPort int    `json:"udp_port"`
	Cipher  string `json:"cipher"`
	STLSSNI string `json:"stls_sni"`
	TFO     bool   `json:"tfo"`
}

func previewSSConfig(v protocol.SSConfig) ssPreview {
	return ssPreview{Enabled: v.Enabled, TCPPort: v.TCPPort, UDPPort: v.UDPPort, Cipher: v.Cipher, STLSSNI: v.STLSSNI, TFO: v.TFO}
}

type socks5UnlockPreview struct {
	Server string `json:"server"`
	Port   int    `json:"port"`
}

func previewSocks5UnlockConfig(v protocol.Socks5UnlockConfig) socks5UnlockPreview {
	return socks5UnlockPreview{Server: v.Server, Port: v.Port}
}

type nodeSummary struct {
	nodeDTO
	SnellConfig        snellPreview        `json:"snell_config"`
	SSConfig           ssPreview           `json:"ss_config"`
	Socks5UnlockConfig socks5UnlockPreview `json:"socks5_unlock_config"`
}

func summarizeNode(v nodeDTO) nodeSummary {
	return nodeSummary{
		nodeDTO:            v,
		SnellConfig:        previewSnellConfig(v.SnellConfig),
		SSConfig:           previewSSConfig(v.SSConfig),
		Socks5UnlockConfig: previewSocks5UnlockConfig(v.Socks5UnlockConfig),
	}
}

type groupSummary struct {
	lbGroupDTO
	SnellConfig        snellPreview        `json:"snell_config"`
	SSConfig           ssPreview           `json:"ss_config"`
	Socks5UnlockConfig socks5UnlockPreview `json:"socks5_unlock_config"`
}

func summarizeGroup(v lbGroupDTO) groupSummary {
	return groupSummary{
		lbGroupDTO:         v,
		SnellConfig:        previewSnellConfig(v.SnellConfig),
		SSConfig:           previewSSConfig(v.SSConfig),
		Socks5UnlockConfig: previewSocks5UnlockConfig(v.Socks5UnlockConfig),
	}
}

type userSummary struct {
	userDTO
	Usable     bool     `json:"usable"`
	Reasons    []string `json:"reasons"`
	NextReset  string   `json:"next_reset,omitempty"`
	RouteCount int      `json:"route_count"`
}

func (s *server) listUserSummaries(ctx context.Context, nodes []store.Node, now time.Time) ([]userSummary, error) {
	users, err := s.store.ListUsers(ctx)
	if err != nil {
		return nil, err
	}
	access, err := s.store.ListAllUserNodeAccess(ctx)
	if err != nil {
		return nil, err
	}
	groups, err := s.store.ListLBGroups(ctx)
	if err != nil {
		return nil, err
	}
	byID := make(map[int64]store.Node, len(nodes))
	for _, node := range nodes {
		byID[node.ID] = node
	}
	var nextResetCache [32]string
	for day := 1; day <= 31; day++ {
		if next := scheduler.NextBoundary(now, day); !next.IsZero() {
			nextResetCache[day] = next.Format(time.DateOnly)
		}
	}
	out := make([]userSummary, 0, len(users))
	for _, u := range users {
		ids := access[u.ID]
		summary := userSummary{Reasons: u.AccessRestrictions(now), RouteCount: sub.EntryCount(byID, ids, groups, &u)}
		if summary.RouteCount == 0 {
			summary.Reasons = append(summary.Reasons, "no_entry")
		}
		summary.Usable = len(summary.Reasons) == 0
		if summary.Reasons == nil {
			summary.Reasons = []string{}
		}
		if u.BillingResetDay >= 1 && u.BillingResetDay <= 31 {
			summary.NextReset = nextResetCache[u.BillingResetDay]
		}
		u.SubToken, u.SSUPSK16, u.SSUPSK32, u.STLSPassword = "", "", "", ""
		summary.userDTO = toUserDTO(u, ids)
		out = append(out, summary)
	}
	return out, nil
}

type overviewNode struct {
	MetricsReady bool               `json:"metrics_ready"`
	Maintenance  *store.Maintenance `json:"maintenance,omitempty"`
	ID           int64              `json:"id"`
	Name         string             `json:"name"`
	Region       string             `json:"region_tag"`
	Arch         string             `json:"agent_arch"`
	Status       string             `json:"status"`
	Enabled      bool               `json:"enabled"`
	Snell        bool               `json:"snell_enabled"`
	SS           bool               `json:"ss_enabled"`
	CoreA        bool               `json:"core_a_healthy"`
	CoreB        bool               `json:"core_b_healthy"`
	RX           uint64             `json:"rx_bps"`
	TX           uint64             `json:"tx_bps"`
	CycleRX      int64              `json:"cycle_rx_bytes"`
	CycleTX      int64              `json:"cycle_tx_bytes"`
	Revision     int64              `json:"config_revision"`
	Reported     int64              `json:"reported_config_revision"`
}

func (s *server) handleOverview(w http.ResponseWriter, r *http.Request, _ *auth.AdminClaims) {
	ctx := r.Context()
	nodes, err := s.store.ListNodes(ctx)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to read dashboard")
		return
	}
	maint, err := s.store.ListMaintenance(ctx, time.Now())
	if err != nil {
		writeError(w, 500, "failed to read maintenance")
		return
	}
	summaries := make([]overviewNode, 0, len(nodes))
	var pending int64
	for _, n := range nodes {
		v := s.toNodeDTO(n, "")
		pending += int64(v.PendingBatches)
		summaries = append(summaries, overviewNode{MetricsReady: v.MetricsReady, Maintenance: maint[v.ID], ID: v.ID, Name: v.Name, Region: v.RegionTag, Arch: v.AgentArch, Status: v.Status, Enabled: v.Enabled, Snell: v.SnellConfig.Enabled, SS: v.SSConfig.Enabled, CoreA: v.CoreAHealthy, CoreB: v.CoreBHealthy, RX: v.RxBPS, TX: v.TxBPS, CycleRX: v.CycleRxBytes, CycleTX: v.CycleTxBytes, Revision: v.ConfigRevision, Reported: v.ReportedConfigRevision})
	}
	result := map[string]any{"nodes": summaries, "database": s.store.DBTimings(), "scheduler": s.sched.Diagnostics(), "pending_batches": pending}
	if users, err := s.listUserSummaries(ctx, nodes, time.Now()); err == nil {
		usable := 0
		var used uint64
		for _, u := range users {
			if u.Usable {
				usable++
			}
			used += uint64(u.UsedUpBytes) + uint64(u.UsedDownBytes)
		}
		result["users"] = map[string]any{"total": len(users), "usable": usable, "used_bytes": used}
	}
	var total, enabled int
	if err := s.store.DB().QueryRowContext(ctx, "SELECT COUNT(*),COALESCE(SUM(enabled),0) FROM webhook_channels").Scan(&total, &enabled); err == nil {
		result["webhooks"] = map[string]int{"total": total, "enabled": enabled}
	}
	writeJSON(w, http.StatusOK, result)
}
