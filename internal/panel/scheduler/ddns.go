package scheduler

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"

	"snell-panel/internal/panel/dnsprovider"
	"snell-panel/internal/panel/store"
	"snell-panel/internal/panel/webhook"
	"snell-panel/internal/protocol"
)

// DDNSEvalOptions configures one per-node DDNS evaluation pass.
type DDNSEvalOptions struct {
	ForceSync bool
	Trigger   string
}

// SweepNodeDDNS evaluates all enabled nodes with DDNS enabled.
func (s *Scheduler) SweepNodeDDNS(ctx context.Context) error {
	if s.store == nil {
		return errors.New("scheduler: nil store")
	}
	if ctx == nil {
		ctx = context.Background()
	}

	nodes, err := s.store.ListNodes(ctx)
	if err != nil {
		return err
	}
	for _, n := range nodes {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if !n.DDNSEnabled || !n.Enabled {
			continue
		}
		if _, err := s.EvaluateNodeDDNS(ctx, n.ID, DDNSEvalOptions{Trigger: "sweep"}); err != nil && !errors.Is(err, store.ErrNotFound) {
			s.logger.Warn("scheduler: evaluate node ddns failed", "node_id", n.ID, "err", err)
		}
	}
	return nil
}

// EvaluateNodeDDNS evaluates and synchronizes the DDNS A/AAAA records for nodeID.
func (s *Scheduler) EvaluateNodeDDNS(ctx context.Context, nodeID int64, opts DDNSEvalOptions) (*store.Node, error) {
	if s.store == nil {
		return nil, errors.New("scheduler: nil store")
	}
	if nodeID <= 0 {
		return nil, fmt.Errorf("%w: invalid node id %d", ErrInvalidArgument, nodeID)
	}
	if ctx == nil {
		ctx = context.Background()
	}

	mu := s.ddnsLock(nodeID)
	mu.Lock()
	defer mu.Unlock()

	n, err := s.store.GetNodeByID(ctx, nodeID)
	if err != nil {
		return nil, err
	}
	if !n.DDNSEnabled {
		if opts.ForceSync {
			return n, fmt.Errorf("%w: 该节点未启用 DDNS", ErrInvalidArgument)
		}
		return n, nil
	}

	online := n.Status == protocol.NodeStatusOnline
	if s.hub != nil {
		online = s.hub.IsOnline(n.ID)
		if online {
			if tel, ok := s.hub.GetTelemetry(n.ID); ok {
				if tel.PublicIPv4 != "" {
					n.PublicIP = tel.PublicIPv4
				}
				if tel.PublicIPv6 != "" {
					n.PublicIPv6 = tel.PublicIPv6
				}
			}
		}
	}

	if !opts.ForceSync && !n.Enabled {
		return n, nil
	}
	isAdminTrigger := opts.Trigger == "node_create" || opts.Trigger == "node_update"
	if !opts.ForceSync && !online {
		if !isAdminTrigger {
			return n, nil
		}
		if strings.TrimSpace(n.PublicIP) == "" && strings.TrimSpace(n.PublicIPv6) == "" {
			return n, nil
		}
	}

	if strings.TrimSpace(n.DDNSZoneID) == "" {
		return s.recordNodeDDNSError(ctx, n, "未选择华为云 DNS Zone", opts.ForceSync)
	}
	if strings.TrimSpace(n.DDNSDomain) == "" {
		return s.recordNodeDDNSError(ctx, n, "未配置 DDNS 域名", opts.ForceSync)
	}

	v4, validV4 := canonicalIPv4(n.PublicIP)
	v6, validV6 := canonicalIPv6(n.PublicIPv6)

	recType := strings.ToLower(strings.TrimSpace(n.DDNSRecordType))
	if recType == "" {
		recType = protocol.DDNSRecordTypeA
	}
	wantV4 := recType == protocol.DDNSRecordTypeA || recType == protocol.DDNSRecordTypeDual
	wantV6 := recType == protocol.DDNSRecordTypeAAAA || recType == protocol.DDNSRecordTypeDual

	switch recType {
	case protocol.DDNSRecordTypeA:
		if !validV4 {
			return s.recordNodeDDNSError(ctx, n, "节点暂无有效公网 IPv4 地址", opts.ForceSync)
		}
	case protocol.DDNSRecordTypeAAAA:
		if !validV6 {
			return s.recordNodeDDNSError(ctx, n, "节点暂无有效公网 IPv6 地址", opts.ForceSync)
		}
	case protocol.DDNSRecordTypeDual:
		if !validV4 && !validV6 {
			return s.recordNodeDDNSError(ctx, n, "节点暂无有效公网 IPv4 和 IPv6 地址", opts.ForceSync)
		}
	default:
		return s.recordNodeDDNSError(ctx, n, fmt.Sprintf("不支持的 DDNS 记录类型: %s", recType), opts.ForceSync)
	}

	verify := opts.ForceSync || needsDNSCheck(n.DDNSLastSyncAt, s.now(), opts.Trigger)
	v4Synced := !wantV4 || !validV4 || n.DDNSLastSyncedIPv4 == v4
	v6Synced := !wantV6 || !validV6 || n.DDNSLastSyncedIPv6 == v6
	if !verify && n.DDNSLastSyncError == "" && n.DDNSLastSyncAt != nil && v4Synced && v6Synced {
		return n, nil
	}

	prov, err := s.NewHuaweiCloudDNSProvider(ctx, "", "", "")
	if err != nil {
		return s.recordNodeDDNSError(ctx, n, err.Error(), opts.ForceSync)
	}

	ttl := n.DDNSTTL
	if ttl <= 0 {
		ttl = 60
	}

	nowUTC := s.now().UTC()
	s.checkDNS(dnsTarget{n.ID, false}, opts.Trigger)
	nextV4 := n.DDNSLastSyncedIPv4
	nextV6 := n.DDNSLastSyncedIPv6
	var syncErrs []string
	var changes []string
	anySucceeded := false

	if wantV4 && validV4 && (verify || n.DDNSLastSyncError != "" || n.DDNSLastSyncAt == nil || n.DDNSLastSyncedIPv4 != v4) {
		if _, syncErr := prov.SyncRecords(ctx, n.DDNSZoneID, n.DDNSDomain, "A", ttl, false, []dnsprovider.DesiredRecord{{IP: v4}}); syncErr != nil {
			syncErrs = append(syncErrs, "A 记录同步失败: "+syncErr.Error())
		} else {
			anySucceeded = true
			if n.DDNSLastSyncedIPv4 != v4 {
				changes = append(changes, fmt.Sprintf("IPv4(A): %s → %s", emptyOrLabel(n.DDNSLastSyncedIPv4, "初始"), v4))
			}
			nextV4 = v4
		}
	}

	if wantV6 && validV6 && (verify || n.DDNSLastSyncError != "" || n.DDNSLastSyncAt == nil || n.DDNSLastSyncedIPv6 != v6) {
		if _, syncErr := prov.SyncRecords(ctx, n.DDNSZoneID, n.DDNSDomain, "AAAA", ttl, false, []dnsprovider.DesiredRecord{{IP: v6}}); syncErr != nil {
			syncErrs = append(syncErrs, "AAAA 记录同步失败: "+syncErr.Error())
		} else {
			anySucceeded = true
			if n.DDNSLastSyncedIPv6 != v6 {
				changes = append(changes, fmt.Sprintf("IPv6(AAAA): %s → %s", emptyOrLabel(n.DDNSLastSyncedIPv6, "初始"), v6))
			}
			nextV6 = v6
		}
	}

	if len(syncErrs) > 0 {
		errMsg := strings.Join(syncErrs, "; ")
		lastSyncAt := n.DDNSLastSyncAt
		if anySucceeded {
			lastSyncAt = &nowUTC
		}
		if updErr := s.store.UpdateNodeDDNSSyncState(ctx, n.ID, store.NodeDDNSSyncState{
			Expected:       n,
			LastSyncedIPv4: nextV4,
			LastSyncedIPv6: nextV6,
			LastSyncAt:     lastSyncAt,
			LastSyncError:  errMsg,
		}); updErr != nil {
			return nil, updErr
		}
		if n.DDNSLastSyncError == "" {
			s.notify(ctx, webhook.AlertEvent{
				Type:       webhook.EventNodeDDNSFailed,
				Severity:   webhook.SeverityWarning,
				TargetType: webhook.TargetTypeNode,
				TargetID:   n.ID,
				TargetName: n.Name,
				Title:      fmt.Sprintf("节点 DDNS 同步失败：%s", n.Name),
				Message:    fmt.Sprintf("节点 %s 绑定域名 %s 同步失败：%s", n.Name, n.DDNSDomain, errMsg),
				Detail:     errMsg,
				Resolved:   false,
				Timestamp:  nowUTC,
			})
		}
		updated, err := s.store.GetNodeByID(ctx, n.ID)
		if err != nil {
			return nil, err
		}
		if opts.ForceSync {
			return updated, errors.New(errMsg)
		}
		return updated, nil
	}

	if updErr := s.store.UpdateNodeDDNSSyncState(ctx, n.ID, store.NodeDDNSSyncState{
		Expected:       n,
		LastSyncedIPv4: nextV4,
		LastSyncedIPv6: nextV6,
		LastSyncAt:     &nowUTC,
		LastSyncError:  "",
	}); updErr != nil {
		return nil, updErr
	}
	s.clearDNSRetry(dnsTarget{n.ID, false}, opts.Trigger)

	if n.DDNSLastSyncError != "" {
		s.notify(ctx, webhook.AlertEvent{
			Type:       webhook.EventNodeDDNSFailed,
			Severity:   webhook.SeverityInfo,
			TargetType: webhook.TargetTypeNode,
			TargetID:   n.ID,
			TargetName: n.Name,
			Title:      fmt.Sprintf("节点 DDNS 同步恢复：%s", n.Name),
			Message:    fmt.Sprintf("节点 %s 绑定域名 %s 已恢复正常解析", n.Name, n.DDNSDomain),
			Resolved:   true,
			Timestamp:  nowUTC,
		})
	}
	if len(changes) > 0 {
		s.notify(ctx, webhook.AlertEvent{
			Type:       webhook.EventNodeDDNSUpdated,
			Severity:   webhook.SeverityInfo,
			TargetType: webhook.TargetTypeNode,
			TargetID:   n.ID,
			TargetName: n.Name,
			Title:      fmt.Sprintf("节点 DDNS 解析更新：%s", n.Name),
			Message:    fmt.Sprintf("节点 %s (%s) 解析已更新：%s", n.Name, n.DDNSDomain, strings.Join(changes, "；")),
			Resolved:   true,
			Timestamp:  nowUTC,
		})
	}

	return s.store.GetNodeByID(ctx, n.ID)
}

func (s *Scheduler) recordNodeDDNSError(ctx context.Context, n *store.Node, errMsg string, forceReturn bool) (*store.Node, error) {
	nowUTC := s.now().UTC()
	if updErr := s.store.UpdateNodeDDNSSyncState(ctx, n.ID, store.NodeDDNSSyncState{
		Expected:       n,
		LastSyncedIPv4: n.DDNSLastSyncedIPv4,
		LastSyncedIPv6: n.DDNSLastSyncedIPv6,
		LastSyncAt:     n.DDNSLastSyncAt,
		LastSyncError:  errMsg,
	}); updErr != nil {
		return nil, updErr
	}
	if n.DDNSLastSyncError == "" {
		s.notify(ctx, webhook.AlertEvent{
			Type:       webhook.EventNodeDDNSFailed,
			Severity:   webhook.SeverityWarning,
			TargetType: webhook.TargetTypeNode,
			TargetID:   n.ID,
			TargetName: n.Name,
			Title:      fmt.Sprintf("节点 DDNS 同步失败：%s", n.Name),
			Message:    fmt.Sprintf("节点 %s 绑定域名 %s 同步失败：%s", n.Name, n.DDNSDomain, errMsg),
			Detail:     errMsg,
			Resolved:   false,
			Timestamp:  nowUTC,
		})
	}
	updated, err := s.store.GetNodeByID(ctx, n.ID)
	if err != nil {
		return nil, err
	}
	if forceReturn {
		return updated, errors.New(errMsg)
	}
	return updated, nil
}

func canonicalIPv4(raw string) (string, bool) {
	parsed := net.ParseIP(strings.TrimSpace(raw))
	if parsed == nil {
		return "", false
	}
	v4 := parsed.To4()
	if v4 == nil {
		return "", false
	}
	return v4.String(), true
}

func canonicalIPv6(raw string) (string, bool) {
	parsed := net.ParseIP(strings.TrimSpace(raw))
	if parsed == nil || parsed.To4() != nil {
		return "", false
	}
	return parsed.String(), true
}

func emptyOrLabel(val, fallback string) string {
	if strings.TrimSpace(val) == "" {
		return fallback
	}
	return val
}
