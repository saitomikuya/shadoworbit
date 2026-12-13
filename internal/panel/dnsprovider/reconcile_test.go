package dnsprovider

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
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
