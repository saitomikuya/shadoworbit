package dnsprovider

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"time"
)

var errRecordPending = errors.New("DNS 记录状态待确认，稍后重新核对")

func isPendingStatus(status string) bool {
	return strings.HasPrefix(strings.ToUpper(strings.TrimSpace(status)), "PENDING")
}

// Huawei Cloud DNS v2.1 assigns weight=1 by default when creating a single
// recordset on default_view without an explicit weight, whereas legacy v2
// recordsets (or test doubles) may leave weight unset (nil). Note weight=0
// means disabled/secondary on Huawei Cloud and must not be accepted as active.
func isSingleRecordWeight(w *int) bool {
	return w == nil || *w == 1
}

func canonicalRecordIP(raw string) (string, bool) {
	addr, err := netip.ParseAddr(strings.TrimSpace(raw))
	if err != nil || addr.Zone() != "" || addr.Is4In6() {
		return "", false
	}
	return addr.String(), true
}

func hasCloudStatus(sets []RecordSet) bool {
	for _, rs := range sets {
		if strings.TrimSpace(rs.Status) != "" {
			return true
		}
	}
	return false
}

func sleepContext(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return ctx.Err()
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// Only the records created by this application on the default line can
// be changed. Untagged records are never silently adopted, even if the
// current address happens to match.
func (c *HuaweiCloudClient) managedOnce(ctx context.Context, zone, name, kind string) ([]RecordSet, error) {
	sets, err := c.ListRecordSets(ctx, zone, name, kind)
	if err != nil {
		return nil, err
	}
	owned := sets[:0]
	pending := false
	for _, set := range sets {
		if set.Line != "" && set.Line != "default" && set.Line != huaweiDefaultLine {
			continue
		}
		if set.ID == "" || set.Description != huaweiRecordDesc {
			return nil, fmt.Errorf("域名 %s 的 %s 默认线路存在未托管记录，已保留，请先核对归属", name, kind)
		}
		status := strings.TrimSpace(set.Status)
		if status != "" && !strings.EqualFold(status, "ACTIVE") {
			if isPendingStatus(status) {
				pending = true
				continue
			}
			return nil, fmt.Errorf("DNS 记录状态异常 (%s)，请先在云解析控制台核对", status)
		}
		owned = append(owned, set)
	}
	if pending {
		return nil, errRecordPending
	}
	return owned, nil
}

func (c *HuaweiCloudClient) managed(ctx context.Context, zone, name, kind string) ([]RecordSet, error) {
	owned, err := c.managedOnce(ctx, zone, name, kind)
	if !errors.Is(err, errRecordPending) {
		return owned, err
	}
	for _, delay := range c.pollDelays {
		if sleepErr := sleepContext(ctx, delay); sleepErr != nil {
			return nil, errRecordPending
		}
		owned, err = c.managedOnce(ctx, zone, name, kind)
		if !errors.Is(err, errRecordPending) {
			return owned, err
		}
	}
	return nil, errRecordPending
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
		if len(rs.Records) != 1 || rs.TTL != ttl {
			return nil, false
		}
		if weighted {
			if rs.Weight == nil {
				return nil, false
			}
		} else if !isSingleRecordWeight(rs.Weight) {
			return nil, false
		}
		ip, ok := canonicalRecordIP(rs.Records[0])
		if !ok {
			return nil, false
		}
		byIP[ip] = rs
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
		// Weightless legacy v2 records cannot coexist with weighted v2.1
		// recordsets on default_view and must be removed before creating
		// weighted peers. Records that already carry a v2.1 weight (such as
		// Huawei Cloud's default weight=1) can always be updated in place.
		if weighted && rs.Weight == nil {
			oldMode = append(oldMode, rs)
			continue
		}
		if len(rs.Records) != 1 && weighted {
			return nil, errors.New("现有权重记录包含多地址，请核对")
		}
		recIP := ""
		if len(rs.Records) == 1 {
			if parsed, ok := canonicalRecordIP(rs.Records[0]); ok {
				recIP = parsed
			} else {
				recIP = strings.TrimSpace(rs.Records[0])
			}
		}
		key := ""
		if weighted {
			key = recIP
		}
		if prev, ok := available[key]; ok {
			// When collapsing multiple weighted records into one single-IP
			// record, prefer retaining the recordset that already points at
			// the desired target IP to avoid an unnecessary address rewrite.
			if !weighted && recIP == want[0].IP {
				prevIP, _ := canonicalRecordIP(firstRecord(prev.Records))
				if prevIP != want[0].IP {
					obsolete = append(obsolete, prev)
					available[key] = rs
					continue
				}
			}
			obsolete = append(obsolete, rs)
			continue
		}
		available[key] = rs
	}
	// Normal and weighted default lines are mutually exclusive when weightless
	// records exist. On a failed conversion, restore removed records if no
	// replacement exists.
	restore := func(cause error) error {
		if len(removed) == 0 || ctx.Err() != nil {
			return cause
		}
		current, readErr := c.managed(ctx, zone, name, kind)
		if readErr != nil {
			return errors.Join(cause, readErr)
		}
		if len(current) > 0 {
			return cause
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
	// Wait for asynchronous PENDING_DELETE on oldMode records to settle before
	// creating weighted recordsets on the same default_view line.
	if len(removed) > 0 {
		if _, err := c.managed(ctx, zone, name, kind); err != nil {
			return nil, restore(err)
		}
	}
	for _, d := range want {
		var weight *int
		key := ""
		if weighted {
			w := d.Weight
			weight = &w
			key = d.IP
		}
		if cur, ok := available[key]; ok {
			delete(available, key)
			if _, same := compareRecords([]RecordSet{cur}, []DesiredRecord{d}, ttl, weighted); same {
				continue
			}
			updateWeight := weight
			if !weighted && cur.Weight != nil {
				one := 1
				updateWeight = &one
			}
			_, err = c.updateRecordSet(ctx, zone, cur.ID, name, kind, ttl, []string{d.IP}, updateWeight)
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
	if !ok && hasCloudStatus(have) {
		// Absorb brief read-after-write eventual consistency on cloud GETs.
		limit := min(2, len(c.pollDelays))
		for i := 0; i < limit && !ok; i++ {
			if sleepErr := sleepContext(ctx, c.pollDelays[i]); sleepErr != nil {
				break
			}
			have, err = c.managed(ctx, zone, name, kind)
			if err != nil {
				return nil, err
			}
			result, ok = compareRecords(have, want, ttl, weighted)
		}
	}
	if !ok {
		return nil, errors.New("DNS 写入后回读的地址、类型、TTL 或权重不匹配")
	}
	return result, nil
}

func firstRecord(records []string) string {
	if len(records) == 0 {
		return ""
	}
	return records[0]
}
