package dnsprovider

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestReconcileOwnershipDriftAndReadback(t *testing.T) {
	var mu sync.Mutex
	managed := RecordSet{ID: "ours", Name: "edge.example.invalid.", Line: huaweiDefaultLine, Type: "A", Description: huaweiRecordDesc, TTL: 60, Records: []string{"192.0.2.1"}}
	other := managed
	other.ID = "manual"
	other.Description = "other operator"
	other.Line = "private-line"
	count := 0
	ignoreWrites := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		switch r.Method {
		case http.MethodGet:
			_ = json.NewEncoder(w).Encode(map[string]any{"recordsets": []RecordSet{managed, other}})
		case http.MethodPut:
			count++
			if !strings.HasSuffix(r.URL.Path, "/ours") {
				t.Error("unowned record modified")
			}
			var edit RecordSet
			if err := json.NewDecoder(r.Body).Decode(&edit); err != nil {
				t.Error(err)
			}
			if !ignoreWrites {
				managed.TTL = edit.TTL
				managed.Records = edit.Records
			}
			_ = json.NewEncoder(w).Encode(managed)
		default:
			t.Errorf("unexpected method %s", r.Method)
			w.WriteHeader(400)
		}
	}))
	defer srv.Close()
	cl, err := NewHuaweiCloudClient(srv.URL, "local", "local")
	if err != nil {
		t.Fatal(err)
	}
	run := func() error {
		_, err := cl.SyncARecords(t.Context(), "zone", managed.Name, 120, false, []DesiredRecord{{IP: "192.0.2.5"}})
		return err
	}
	if err := run(); err != nil {
		t.Fatal(err)
	}
	if err := run(); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	if count != 1 || managed.TTL != 120 || managed.Records[0] != "192.0.2.5" {
		t.Errorf("bad update %#v count=%d", managed, count)
	}
	managed.Records = []string{"192.0.2.99"} // Simulate a manual change after the last known sync.
	ignoreWrites = true
	mu.Unlock()
	if err := run(); err == nil {
		t.Fatal("stale readback was accepted as synchronized")
	}
	mu.Lock()
	ignoreWrites = false
	mu.Unlock()
	if err := run(); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	other.Line = huaweiDefaultLine
	managed.TTL = 50
	mu.Unlock()
	if err := run(); err == nil || !strings.Contains(err.Error(), "未托管") {
		t.Fatalf("no ownership conflict: %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if count != 3 || managed.TTL != 50 {
		t.Fatalf("wrote despite unowned default line: %d", count)
	}
}

func TestReconcileInvalidAddressDoesNotWrite(t *testing.T) {
	cases := [][]DesiredRecord{{{IP: "192.0.2.3"}}, {{IP: "invalid"}}, {{IP: "::1"}, {IP: "0:0:0:0:0:0:0:1"}}}
	for _, d := range cases {
		if _, err := normalizedTargets(d, "AAAA", true); err == nil {
			t.Fatalf("unexpected valid target %v", d)
		}
	}
}

func TestReconcileHuaweiCloudDefaultWeightOneAndPendingSettlement(t *testing.T) {
	var mu sync.Mutex
	type cloudItem struct {
		RecordSet
		pendingReads int
		deleting     bool
	}
	records := map[string]*cloudItem{}
	seq := 0
	var methods []string

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		methods = append(methods, r.Method)

		switch {
		case r.Method == http.MethodGet:
			wantType := r.URL.Query().Get("type")
			out := make([]RecordSet, 0, len(records))
			for id, item := range records {
				if wantType != "" && item.Type != wantType {
					continue
				}
				cp := item.RecordSet
				if item.pendingReads > 0 {
					item.pendingReads--
					if item.pendingReads == 0 {
						if item.deleting {
							delete(records, id)
						} else {
							item.Status = "ACTIVE"
						}
					}
				}
				out = append(out, cp)
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"recordsets": out})

		case r.Method == http.MethodPost:
			var req recordSetMutateBody
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				t.Fatal(err)
			}
			for _, existing := range records {
				if existing.Type == req.Type && existing.deleting {
					http.Error(w, `{"error_code":"DNS.0312","error_msg":"record pending delete"}`, http.StatusConflict)
					return
				}
			}
			seq++
			id := "hw-" + strconv.Itoa(seq)
			wVal := 1
			if req.Weight != nil {
				wVal = *req.Weight
			}
			rs := RecordSet{
				ID:          id,
				Name:        req.Name,
				Description: req.Description,
				Type:        req.Type,
				TTL:         req.TTL,
				Records:     req.Records,
				Line:        req.Line,
				Weight:      &wVal,
				Status:      "PENDING_CREATE",
			}
			records[id] = &cloudItem{RecordSet: rs, pendingReads: 2}
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(rs)

		case r.Method == http.MethodPut:
			id := r.URL.Path[strings.LastIndex(r.URL.Path, "/")+1:]
			item, ok := records[id]
			if !ok {
				http.NotFound(w, r)
				return
			}
			var req recordSetMutateBody
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				t.Fatal(err)
			}
			item.TTL = req.TTL
			item.Records = req.Records
			if req.Weight != nil {
				wVal := *req.Weight
				item.Weight = &wVal
			}
			item.Status = "PENDING_UPDATE"
			item.pendingReads = 1
			_ = json.NewEncoder(w).Encode(item.RecordSet)

		case r.Method == http.MethodDelete:
			id := r.URL.Path[strings.LastIndex(r.URL.Path, "/")+1:]
			if item, ok := records[id]; ok {
				item.Status = "PENDING_DELETE"
				item.deleting = true
				item.pendingReads = 1
			}
			w.WriteHeader(http.StatusAccepted)

		default:
			t.Fatalf("unexpected %s", r.Method)
		}
	}))
	defer srv.Close()

	cl, err := NewHuaweiCloudClient(srv.URL, "ak", "sk", WithPollDelays([]time.Duration{
		time.Millisecond, time.Millisecond, time.Millisecond,
	}))
	if err != nil {
		t.Fatal(err)
	}

	// 1. Create AAAA record with TTL=1; Huawei Cloud assigns weight=1 and PENDING_CREATE -> ACTIVE.
	res, err := cl.SyncRecords(t.Context(), "z1", "azurehk.node.moestar.org", "AAAA", 1, false, []DesiredRecord{{IP: "2603:1040:0200:0000:0000:0000:0000:0021"}})
	if err != nil {
		t.Fatalf("create AAAA failed: %v", err)
	}
	if len(res) != 1 || res[0].IP != "2603:1040:200::21" {
		t.Fatalf("unexpected synced AAAA: %+v", res)
	}
	origID := res[0].RecordSetID

	// 2. Re-syncing the exact same address with cloud weight=1 must be a pure single-GET no-op.
	methods = nil
	res, err = cl.SyncRecords(t.Context(), "z1", "azurehk.node.moestar.org", "AAAA", 1, false, []DesiredRecord{{IP: "2603:1040:200::21"}})
	if err != nil {
		t.Fatalf("steady-state re-sync failed: %v", err)
	}
	if len(methods) != 1 || methods[0] != http.MethodGet || res[0].RecordSetID != origID {
		t.Fatalf("expected 1 GET no-op preserving ID %s, got methods=%v res=%+v", origID, methods, res)
	}

	// 3. Updating IP updates in place via PUT (no DELETE+POST gap).
	methods = nil
	res, err = cl.SyncRecords(t.Context(), "z1", "azurehk.node.moestar.org", "AAAA", 1, false, []DesiredRecord{{IP: "2603:1040:200::99"}})
	if err != nil {
		t.Fatalf("in-place IPv6 update failed: %v", err)
	}
	for _, m := range methods {
		if m == http.MethodDelete || m == http.MethodPost {
			t.Fatalf("expected in-place PUT without DELETE/POST, got methods=%v", methods)
		}
	}
	if res[0].RecordSetID != origID {
		t.Fatalf("expected recordset ID %s preserved, got %s", origID, res[0].RecordSetID)
	}

	// 4. Transition A records between weighted_multi and single-IP keeps matching target IP in place.
	wRes, err := cl.SyncARecords(t.Context(), "z1", "aliyunhk.node.moestar.org", 1, true, []DesiredRecord{
		{IP: "8.210.32.123", Weight: 55},
		{IP: "8.218.42.177", Weight: 45},
	})
	if err != nil || len(wRes) != 2 {
		t.Fatalf("weighted create failed: res=%+v err=%v", wRes, err)
	}
	zfbID := wRes[1].RecordSetID

	sRes, err := cl.SyncARecords(t.Context(), "z1", "aliyunhk.node.moestar.org", 1, false, []DesiredRecord{{IP: "8.218.42.177"}})
	if err != nil {
		t.Fatalf("collapse weighted -> single failed: %v", err)
	}
	if len(sRes) != 1 || sRes[0].RecordSetID != zfbID {
		t.Fatalf("expected matching target recordset %s retained, got %+v", zfbID, sRes)
	}

	// 5. Weight=0 (disabled secondary on Huawei Cloud) must be repaired to weight=1.
	mu.Lock()
	zero := 0
	records[zfbID].Weight = &zero
	mu.Unlock()
	if _, err := cl.SyncARecords(t.Context(), "z1", "aliyunhk.node.moestar.org", 1, false, []DesiredRecord{{IP: "8.218.42.177"}}); err != nil {
		t.Fatalf("repair weight=0 failed: %v", err)
	}
	mu.Lock()
	repairedWeight := *records[zfbID].Weight
	records[zfbID].Status = "DISABLE"
	mu.Unlock()
	if repairedWeight != 1 {
		t.Fatalf("expected repaired weight=1, got %d", repairedWeight)
	}

	// 6. Terminal abnormal status (DISABLE) surfaces explicit status error immediately.
	if _, err := cl.SyncARecords(t.Context(), "z1", "aliyunhk.node.moestar.org", 1, false, []DesiredRecord{{IP: "8.218.42.177"}}); err == nil || !strings.Contains(err.Error(), "DISABLE") {
		t.Fatalf("expected DISABLE status error, got %v", err)
	}
}
