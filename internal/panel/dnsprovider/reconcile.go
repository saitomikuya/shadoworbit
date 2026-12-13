package dnsprovider

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strings"
)

// Only the records created by this application on the default line can
// be changed. Untagged records are never silently adopted, even if the
// current address happens to match.
func (c *HuaweiCloudClient) managed(ctx context.Context, zone, name, kind string) ([]RecordSet, error) {
	sets, err := c.ListRecordSets(ctx, zone, name, kind)
	if err != nil {
		return nil, err
	}
	owned := sets[:0]
	for _, set := range sets {
		if set.Line != "" && set.Line != "default" && set.Line != huaweiDefaultLine {
			continue
		}
		if set.ID == "" || set.Description != huaweiRecordDesc {
			return nil, fmt.Errorf("域名 %s 的 %s 默认线路存在未托管记录，已保留，请先核对归属", name, kind)
		}
		if set.Status != "" && !strings.EqualFold(set.Status, "ACTIVE") {
			return nil, errors.New("DNS 记录状态待确认，稍后重新核对")
		}
		owned = append(owned, set)
	}
	return owned, nil
}

func normalizedTargets(desired []DesiredRecord, kind string, weighted bool) ([]DesiredRecord, error) {
	if !weighted && len(desired) != 1 {
		return nil, errors.New("单地址记录仅允许一个目标")
	}
	seen := make(map[string]bool)
	out := make([]DesiredRecord, 0, len(desired))
	for _, d := range desired {
		addr, err := netip.ParseAddr(strings.TrimSpace(d.IP))
		if err != nil || addr.Zone() != "" || addr.Is4In6() || (kind == "A") != addr.Is4() {
			return nil, fmt.Errorf("%s 记录的地址格式不正确", kind)
		}
		d.IP = addr.String()
		if seen[d.IP] {
			return nil, errors.New("多个成员使用相同的解析地址，无法分配权重")
		}
		seen[d.IP] = true
		if weighted {
			d.Weight = min(1000, max(1, d.Weight))
		} else {
			d.Weight = 0
		}
		out = append(out, d)
	}
	return out, nil
}

// Match by IP, independent of the record order returned by the cloud.
func compareRecords(have []RecordSet, want []DesiredRecord, ttl int, weighted bool) ([]SyncedRecord, bool) {
	if len(have) != len(want) {
		return nil, false
	}
	byIP := make(map[string]RecordSet, len(have))
	for _, rs := range have {
		if len(rs.Records) != 1 || rs.TTL != ttl || weighted != (rs.Weight != nil) {
			return nil, false
		}
		ip, err := netip.ParseAddr(rs.Records[0])
		if err != nil {
			return nil, false
		}
		byIP[ip.String()] = rs
	}
	out := make([]SyncedRecord, 0, len(want))
	for _, d := range want {
		rs, ok := byIP[d.IP]
		if !ok || (weighted && *rs.Weight != d.Weight) {
			return nil, false
		}
		out = append(out, SyncedRecord{IP: d.IP, Weight: d.Weight, RecordSetID: rs.ID})
	}
	return out, true
}

func (c *HuaweiCloudClient) reconcile(ctx context.Context, zone, name, kind string, ttl int, weighted bool, desired []DesiredRecord) ([]SyncedRecord, error) {
	want, err := normalizedTargets(desired, kind, weighted)
	if err != nil {
		return nil, err
	}
	have, err := c.managed(ctx, zone, name, kind)
	if err != nil {
		return nil, err
	}
	if result, ok := compareRecords(have, want, ttl, weighted); ok {
		return result, nil
	}
	var oldMode, removed, obsolete []RecordSet
	available := make(map[string]RecordSet)
	for _, rs := range have {
		if (rs.Weight != nil) != weighted {
			oldMode = append(oldMode, rs)
			continue
		}
		if len(rs.Records) != 1 && weighted {
			return nil, errors.New("现有权重记录包含多地址，请核对")
		}
		key := ""
		if weighted {
			key = rs.Records[0]
		}
		if _, ok := available[key]; ok {
			obsolete = append(obsolete, rs)
			continue
		}
		available[key] = rs
	}
	// Normal and weighted default lines are mutually exclusive. On a
	// failed conversion, restore removed records if no replacement exists.
	restore := func(cause error) error {
		if len(removed) == 0 || ctx.Err() != nil {
			return cause
		}
		current, readErr := c.managed(ctx, zone, name, kind)
		if readErr != nil {
			return errors.Join(cause, readErr)
		}
		for _, rs := range current {
			if (rs.Weight != nil) == weighted {
				return cause
			}
		}
		for _, rs := range removed {
			if _, rollbackErr := c.createRecordSet(ctx, zone, name, kind, rs.TTL, rs.Records, rs.Weight); rollbackErr != nil {
				return errors.Join(cause, fmt.Errorf("恢复旧解析失败: %w", rollbackErr))
			}
		}
		return cause
	}
	for _, rs := range oldMode {
		if err := c.deleteRecordSet(ctx, zone, rs.ID); err != nil {
			return nil, restore(err)
		}
		removed = append(removed, rs)
	}
	for _, d := range want {
		var weight *int
		key := ""
		if weighted {
			weight = &d.Weight
			key = d.IP
		}
		if cur, ok := available[key]; ok {
			delete(available, key)
			if _, same := compareRecords([]RecordSet{cur}, []DesiredRecord{d}, ttl, weighted); same {
				continue
			}
			_, err = c.updateRecordSet(ctx, zone, cur.ID, name, kind, ttl, []string{d.IP}, weight)
		} else {
			_, err = c.createRecordSet(ctx, zone, name, kind, ttl, []string{d.IP}, weight)
		}
		if err != nil {
			return nil, restore(err)
		}
	}
	// Keep working routes during address replacement. Remove obsolete
	// managed lines only after all required creates and updates succeeded.
	for _, rs := range available {
		obsolete = append(obsolete, rs)
	}
	for _, rs := range obsolete {
		if err := c.deleteRecordSet(ctx, zone, rs.ID); err != nil {
			return nil, err
		}
	}
	have, err = c.managed(ctx, zone, name, kind)
	if err != nil {
		return nil, err
	}
	result, ok := compareRecords(have, want, ttl, weighted)
	if !ok {
		return nil, errors.New("DNS 写入后回读的地址、类型、TTL 或权重不匹配")
	}
	return result, nil
}
