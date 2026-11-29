package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"snell-panel/internal/panel/dnsprovider"
	"snell-panel/internal/panel/scheduler"
)

func TestAPINodeDDNSCRUDConflictAndManualSync(t *testing.T) {
	h, token, st, prov := newLBAPITestEnv(t)
	prov.zones = []dnsprovider.Zone{{ID: "z1", Name: "example.com"}}
	if err := st.SetSetting(t.Context(), scheduler.SettingHuaweiCloudDNSAK, "test-ak"); err != nil {
		t.Fatal(err)
	}
	if err := st.SetSetting(t.Context(), scheduler.SettingHuaweiCloudDNSSK, "test-sk"); err != nil {
		t.Fatal(err)
	}

	// 1. Create node with DDNS enabled and public_ip set -> auto-syncs A record.
	createBody := `{
		"name": "DDNS-Node-1",
		"public_ip": "1.2.3.4",
		"ddns_enabled": true,
		"ddns_zone_id": "z1",
		"ddns_zone_name": "example.com",
		"ddns_domain": "N1.Example.COM.",
		"ddns_record_type": "a",
		"ddns_ttl": 120
	}`
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/api/v1/admin/nodes", strings.NewReader(createBody))
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("expected 201 create node, got %d: %s", rec.Code, rec.Body.String())
	}

	var n1 nodeDTO
	if err := json.Unmarshal(rec.Body.Bytes(), &n1); err != nil {
		t.Fatal(err)
	}
	if !n1.DDNSEnabled || n1.DDNSDomain != "n1.example.com" || n1.DDNSLastSyncedIPv4 != "1.2.3.4" || n1.DDNSLastSyncAt == nil {
		t.Fatalf("unexpected created DDNS state: %+v", n1)
	}

	// 2. Creating another node with the same DDNS domain returns 409 Conflict.
	conflictNodeBody := `{
		"name": "DDNS-Node-2",
		"ddns_enabled": true,
		"ddns_zone_id": "z1",
		"ddns_zone_name": "example.com",
		"ddns_domain": "n1.example.com",
		"ddns_record_type": "a"
	}`
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/api/v1/admin/nodes", strings.NewReader(conflictNodeBody))
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusConflict {
		t.Fatalf("expected 409 conflict for duplicate node DDNS domain, got %d: %s", rec.Code, rec.Body.String())
	}

	// 3. Creating an LB group with the same domain also returns 409 Conflict.
	conflictLBBody := `{
		"name": "Conflict-LB",
		"dns_zone_id": "z1",
		"dns_zone_name": "example.com",
		"dns_domain": "n1.example.com",
		"dns_ttl": 60,
		"strategy": "remaining_balance",
		"snell_config": {"enabled": true, "version": "v5", "public_port": 18443, "psk": "psk12345", "stls_password": "pwd", "stls_sni": "gateway.icloud.com"},
		"ss_config": {"enabled": false}
	}`
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/api/v1/admin/lb-groups", strings.NewReader(conflictLBBody))
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusConflict {
		t.Fatalf("expected 409 conflict when LB group domain collides with node DDNS, got %d: %s", rec.Code, rec.Body.String())
	}

	// 4. Create node with DDNS disabled -> manual sync returns 400.
	n2Body := `{"name": "Plain-Node", "ddns_enabled": false}`
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/api/v1/admin/nodes", strings.NewReader(n2Body))
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("expected 201 create plain node, got %d: %s", rec.Code, rec.Body.String())
	}
	var n2 nodeDTO
	if err := json.Unmarshal(rec.Body.Bytes(), &n2); err != nil {
		t.Fatal(err)
	}

	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/api/v1/admin/nodes/"+strconv.FormatInt(n2.ID, 10)+"/ddns/sync", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 when DDNS disabled on manual sync, got %d: %s", rec.Code, rec.Body.String())
	}

	// 5. Non-existent node manual sync -> 404.
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/api/v1/admin/nodes/99999/ddns/sync", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 on missing node manual sync, got %d: %s", rec.Code, rec.Body.String())
	}

	// 6. Update node 1 public_ip + trigger manual sync -> 200 with updated IP.
	updateBody := `{"public_ip": "5.6.7.8"}`
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPut, "/api/v1/admin/nodes/"+strconv.FormatInt(n1.ID, 10), strings.NewReader(updateBody))
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 update node, got %d: %s", rec.Code, rec.Body.String())
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &n1); err != nil {
		t.Fatal(err)
	}
	if n1.DDNSLastSyncedIPv4 != "5.6.7.8" {
		t.Fatalf("expected DDNSLastSyncedIPv4 updated to 5.6.7.8 on PUT, got %q", n1.DDNSLastSyncedIPv4)
	}

	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/api/v1/admin/nodes/"+strconv.FormatInt(n1.ID, 10)+"/ddns/sync", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 manual ddns sync, got %d: %s", rec.Code, rec.Body.String())
	}

	// 7. Create LB group with distinct domain, then try updating node 2 to use that LB group's domain -> 409.
	lbBody := `{
		"name": "Edge-LB",
		"dns_zone_id": "z1",
		"dns_zone_name": "example.com",
		"dns_domain": "lb.example.com",
		"dns_ttl": 60,
		"strategy": "remaining_balance",
		"snell_config": {"enabled": true, "version": "v5", "public_port": 18443, "psk": "psk12345", "stls_password": "pwd", "stls_sni": "gateway.icloud.com"},
		"ss_config": {"enabled": false}
	}`
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/api/v1/admin/lb-groups", strings.NewReader(lbBody))
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("expected 201 create lb group, got %d: %s", rec.Code, rec.Body.String())
	}

	conflictUpdateBody := `{
		"ddns_enabled": true,
		"ddns_zone_id": "z1",
		"ddns_zone_name": "example.com",
		"ddns_domain": "lb.example.com"
	}`
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPut, "/api/v1/admin/nodes/"+strconv.FormatInt(n2.ID, 10), strings.NewReader(conflictUpdateBody))
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusConflict {
		t.Fatalf("expected 409 conflict when node DDNS collides with LB group, got %d: %s", rec.Code, rec.Body.String())
	}
}

func TestAPINodeDDNS_BadGatewayWhenAKSKMissing(t *testing.T) {
	h, token, _, _ := newLBAPITestEnv(t)
	createBody := `{
		"name": "No-AK-Node",
		"public_ip": "1.2.3.4",
		"ddns_enabled": true,
		"ddns_zone_id": "z1",
		"ddns_zone_name": "example.com",
		"ddns_domain": "noak.example.com",
		"ddns_record_type": "a"
	}`
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/api/v1/admin/nodes", strings.NewReader(createBody))
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("expected 201 create node even when DNS AK/SK missing, got %d: %s", rec.Code, rec.Body.String())
	}
	var created nodeDTO
	if err := json.Unmarshal(rec.Body.Bytes(), &created); err != nil {
		t.Fatal(err)
	}
	if created.DDNSLastSyncError == "" {
		t.Fatal("expected DDNSLastSyncError populated when AK/SK missing")
	}

	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/api/v1/admin/nodes/"+strconv.FormatInt(created.ID, 10)+"/ddns/sync", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadGateway {
		t.Fatalf("expected 502 on manual sync with missing AK/SK, got %d: %s", rec.Code, rec.Body.String())
	}
}
