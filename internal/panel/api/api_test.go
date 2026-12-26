package api_test

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"testing/fstest"
	"time"

	"github.com/coder/websocket"

	"snell-panel/internal/panel/api"
	"snell-panel/internal/panel/auth"
	"snell-panel/internal/panel/hub"
	"snell-panel/internal/panel/scheduler"
	"snell-panel/internal/panel/store"
	"snell-panel/internal/panel/sub"
	"snell-panel/internal/panel/webhook"
	"snell-panel/internal/protocol"
)

type testEnv struct {
	t      *testing.T
	store  *store.Store
	auth   *auth.Service
	wh     *webhook.Engine
	sub    *sub.Renderer
	hub    *hub.Hub
	sched  *scheduler.Scheduler
	srv    *httptest.Server
	client *http.Client
	jwt    string
}

func newTestEnv(t *testing.T, staticFS fs.FS, githubURL string) *testEnv {
	t.Helper()
	ctx := context.Background()

	st, err := store.Open(ctx, ":memory:")
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	if err := st.SeedDefaults(ctx, store.SeedConfig{
		AdminInitialPass: "testpass123",
		JWTSecret:        "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
	}); err != nil {
		t.Fatalf("SeedDefaults: %v", err)
	}

	authSvc, err := auth.NewService(ctx, st, auth.Config{BcryptCost: 4})
	if err != nil {
		t.Fatalf("auth.NewService: %v", err)
	}

	wh := webhook.NewEngine(st, nil)
	t.Cleanup(wh.Close)

	subRenderer := sub.NewRenderer(st)

	h := hub.NewHub(st, wh, hub.WithPublicDebounce(10*time.Millisecond))
	t.Cleanup(func() { _ = h.Close() })

	var schedOpts []scheduler.Option
	if githubURL != "" {
		schedOpts = append(schedOpts, scheduler.WithGitHubAPIBaseURL(githubURL))
	}
	sched := scheduler.NewScheduler(st, h, wh, schedOpts...)
	sched.WireHub()

	handler := api.NewServer(api.Dependencies{
		Store:     st,
		Auth:      authSvc,
		Hub:       h,
		Sub:       subRenderer,
		Scheduler: sched,
		Webhook:   wh,
		StaticFS:  staticFS,
	})

	srv := httptest.NewServer(handler)
	t.Cleanup(srv.Close)

	env := &testEnv{
		t:      t,
		store:  st,
		auth:   authSvc,
		wh:     wh,
		sub:    subRenderer,
		hub:    h,
		sched:  sched,
		srv:    srv,
		client: srv.Client(),
	}
	env.jwt = env.mustLogin("admin", "testpass123")
	return env
}

func (e *testEnv) do(method, path, bearer string, body any) (int, http.Header, []byte) {
	e.t.Helper()
	var r io.Reader
	if body != nil {
		switch v := body.(type) {
		case []byte:
			r = bytes.NewReader(v)
		case string:
			r = strings.NewReader(v)
		default:
			b, err := json.Marshal(v)
			if err != nil {
				e.t.Fatalf("marshal body: %v", err)
			}
			r = bytes.NewReader(b)
		}
	}
	req, err := http.NewRequest(method, e.srv.URL+path, r)
	if err != nil {
		e.t.Fatalf("NewRequest: %v", err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	resp, err := e.client.Do(req)
	if err != nil {
		e.t.Fatalf("%s %s failed: %v", method, path, err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		e.t.Fatalf("read body: %v", err)
	}
	return resp.StatusCode, resp.Header, raw
}

func (e *testEnv) mustLogin(_, password string) string {
	e.t.Helper()
	st, _, raw := e.do(http.MethodPost, "/api/v1/auth/login", "", map[string]string{
		"password": password,
	})
	if st != http.StatusOK {
		e.t.Fatalf("login failed: status=%d body=%s", st, string(raw))
	}
	var out struct {
		Token string `json:"token"`
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		e.t.Fatalf("unmarshal login: %v", err)
	}
	return out.Token
}

func (e *testEnv) dialAgent(nodeToken string) *websocket.Conn {
	e.t.Helper()
	wsURL := "ws" + strings.TrimPrefix(e.srv.URL, "http") + "/api/v1/agent/ws"
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, _, err := websocket.Dial(ctx, wsURL, &websocket.DialOptions{
		HTTPHeader: http.Header{"Authorization": []string{"Bearer " + nodeToken}},
	})
	if err != nil {
		e.t.Fatalf("dial agent ws: %v", err)
	}
	e.t.Cleanup(func() { _ = conn.CloseNow() })
	return conn
}

func readEnv(t *testing.T, conn *websocket.Conn) protocol.Envelope {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, data, err := conn.Read(ctx)
	if err != nil {
		t.Fatalf("ws read: %v", err)
	}
	var env protocol.Envelope
	if err := json.Unmarshal(data, &env); err != nil {
		t.Fatalf("unmarshal envelope: %v", err)
	}
	return env
}

func TestHealthAndAuth(t *testing.T) {
	env := newTestEnv(t, nil, "")

	st, hdr, raw := env.do(http.MethodGet, "/healthz", "", nil)
	if st != http.StatusOK || !strings.Contains(hdr.Get("Content-Type"), "application/json") {
		t.Fatalf("unexpected /healthz: st=%d ct=%s body=%s", st, hdr.Get("Content-Type"), string(raw))
	}
	if !strings.Contains(string(raw), `"status":"ok"`) {
		t.Fatalf("unexpected healthz body: %s", string(raw))
	}

	// Malformed JSON -> 400
	st, _, _ = env.do(http.MethodPost, "/api/v1/auth/login", "", "{bad")
	if st != http.StatusBadRequest {
		t.Fatalf("expected 400 on malformed JSON, got %d", st)
	}

	// Wrong credentials -> 401
	st, _, _ = env.do(http.MethodPost, "/api/v1/auth/login", "", map[string]string{"password": "wrong"})
	if st != http.StatusUnauthorized {
		t.Fatalf("expected 401 on wrong password, got %d", st)
	}
	st, _, _ = env.do(http.MethodPost, "/api/v1/auth/login", "", map[string]string{"password": ""})
	if st != http.StatusUnauthorized {
		t.Fatalf("expected 401 on empty password, got %d", st)
	}

	// Valid /auth/me
	st, _, raw = env.do(http.MethodGet, "/api/v1/auth/me", env.jwt, nil)
	if st != http.StatusOK || !strings.Contains(string(raw), `"authenticated":true`) {
		t.Fatalf("unexpected /auth/me: st=%d body=%s", st, string(raw))
	}

	// Unauthorized cases -> 401
	for _, badJWT := range []string{"", "not-a-jwt", env.jwt + "tampered", "eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJ1c2VybmFtZSI6ImFkbWluIn0."} {
		st, _, _ = env.do(http.MethodGet, "/api/v1/auth/me", badJWT, nil)
		if st != http.StatusUnauthorized {
			t.Fatalf("expected 401 for bad jwt %q, got %d", badJWT, st)
		}
		st, _, _ = env.do(http.MethodGet, "/api/v1/admin/nodes", badJWT, nil)
		if st != http.StatusUnauthorized {
			t.Fatalf("expected 401 on admin route for bad jwt %q, got %d", badJWT, st)
		}
	}

	// Password change: wrong old -> 401; empty/too-long new -> 400; valid -> 200
	st, _, _ = env.do(http.MethodPut, "/api/v1/auth/password", env.jwt, map[string]string{
		"old_password": "wrong",
		"new_password": "newpass123",
	})
	if st != http.StatusUnauthorized {
		t.Fatalf("expected 401 on wrong old password, got %d", st)
	}

	st, _, _ = env.do(http.MethodPut, "/api/v1/auth/password", env.jwt, map[string]string{
		"old_password": "testpass123",
		"new_password": strings.Repeat("a", 73),
	})
	if st != http.StatusBadRequest {
		t.Fatalf("expected 400 on >72 byte password, got %d", st)
	}

	st, _, _ = env.do(http.MethodPut, "/api/v1/auth/password", env.jwt, map[string]string{
		"old_password": "testpass123",
		"new_password": "newpass123",
	})
	if st != http.StatusOK {
		t.Fatalf("expected 200 on password change, got %d", st)
	}

	st, _, _ = env.do(http.MethodPost, "/api/v1/auth/login", "", map[string]string{"password": "testpass123"})
	if st != http.StatusUnauthorized {
		t.Fatalf("expected old password rejected after change, got %d", st)
	}
	_ = env.mustLogin("admin", "newpass123")
}

func TestPublicEndpointsAndRedaction(t *testing.T) {
	env := newTestEnv(t, nil, "")

	// Empty nodes must be [] not null
	st, _, raw := env.do(http.MethodGet, "/api/v1/public/status", "", nil)
	if st != http.StatusOK {
		t.Fatalf("public status failed: %d %s", st, string(raw))
	}
	if !strings.Contains(string(raw), `"nodes":[]`) {
		t.Fatalf("expected empty nodes array [], got %s", string(raw))
	}

	// Method checks -> 405
	for _, m := range []string{http.MethodPost, http.MethodPut, http.MethodDelete, http.MethodPatch} {
		st, _, _ = env.do(m, "/api/v1/public/status", "", nil)
		if st != http.StatusMethodNotAllowed {
			t.Fatalf("%s /api/v1/public/status expected 405, got %d", m, st)
		}
		st, _, _ = env.do(m, "/api/v1/public/ws", "", nil)
		if st != http.StatusMethodNotAllowed {
			t.Fatalf("%s /api/v1/public/ws expected 405, got %d", m, st)
		}
	}

	// Create node with sensitive fields and verify redaction in public status & WS
	st, _, raw = env.do(http.MethodPost, "/api/v1/admin/nodes", env.jwt, map[string]any{
		"name":              "PublicTest",
		"region_tag":        "JP",
		"public_ip":         "203.0.113.55",
		"custom_entry_host": "secret.example.com",
		"custom_entry_port": 443,
		"enabled":           true,
		"snell_config":      protocol.SnellConfig{Enabled: true, Version: "v5", PublicPort: 2443, InnerPort: 31001, PSK: "supersecretpsk", STLSPassword: "test-only-stls", STLSSNI: "example.invalid"},
	})
	if st != http.StatusCreated {
		t.Fatalf("create node failed: %d %s", st, string(raw))
	}

	st, _, raw = env.do(http.MethodGet, "/api/v1/public/status", "", nil)
	if st != http.StatusOK {
		t.Fatalf("public status failed: %d", st)
	}
	for _, forbidden := range []string{"203.0.113.55", "secret.example.com", "supersecretpsk", "token_hash", "node_token", "snell_config", "ss_config"} {
		if strings.Contains(string(raw), forbidden) {
			t.Fatalf("public status leaked forbidden data %q: %s", forbidden, string(raw))
		}
	}

	// Public WS receives snapshot
	wsURL := "ws" + strings.TrimPrefix(env.srv.URL, "http") + "/api/v1/public/ws"
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, _, err := websocket.Dial(ctx, wsURL, nil)
	if err != nil {
		t.Fatalf("dial public ws: %v", err)
	}
	defer conn.CloseNow()
	_, msg, err := conn.Read(ctx)
	if err != nil {
		t.Fatalf("read public ws: %v", err)
	}
	var snap protocol.PublicStatusSnapshot
	if err := json.Unmarshal(msg, &snap); err != nil {
		t.Fatalf("unmarshal public ws snapshot: %v", err)
	}
	if len(snap.Nodes) != 1 || snap.Nodes[0].Name != "PublicTest" {
		t.Fatalf("unexpected public ws nodes: %+v", snap.Nodes)
	}
}

func TestNodesCRUDValidationActionsAndSync(t *testing.T) {
	var whMu sync.Mutex
	var whBodies []string
	whSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		whMu.Lock()
		whBodies = append(whBodies, string(b))
		whMu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer whSrv.Close()

	env := newTestEnv(t, nil, "")

	// Register webhook for traffic_recovered verification
	st, _, raw := env.do(http.MethodPost, "/api/v1/admin/webhooks", env.jwt, map[string]any{
		"name":              "Hook",
		"provider":          "custom",
		"url":               whSrv.URL,
		"subscribed_events": []string{"*"},
		"enabled":           true,
	})
	if st != http.StatusCreated {
		t.Fatalf("create webhook failed: %d %s", st, string(raw))
	}

	// Reject explicit billing_reset_day=0 on node create
	st, _, _ = env.do(http.MethodPost, "/api/v1/admin/nodes", env.jwt, map[string]any{
		"name":              "BadZeroDay",
		"billing_reset_day": 0,
	})
	if st != http.StatusBadRequest {
		t.Fatalf("expected 400 for explicit billing_reset_day=0 on node create, got %d", st)
	}

	// Create valid node (omitting billing_reset_day defaults to 1)
	st, _, raw = env.do(http.MethodPost, "/api/v1/admin/nodes", env.jwt, map[string]any{
		"name":                    "Node-1",
		"public_ip":               "198.51.100.10",
		"traffic_limit_bytes":     1000,
		"traffic_threshold_bytes": 500,
		"snell_config":            protocol.SnellConfig{Enabled: true, Version: "v5", PublicPort: 2443, InnerPort: 31001, PSK: "psk1", STLSPassword: "test-only-stls", STLSSNI: "example.invalid"},
		"ss_config":               protocol.SSConfig{Enabled: true, TCPPort: 3443, UDPPort: 3443, Cipher: protocol.CipherAES128GCM, IPSK: "AAAAAAAAAAAAAAAAAAAAAA==", STLSSNI: "example.invalid"},
	})
	if st != http.StatusCreated {
		t.Fatalf("create node 1 failed: %d %s", st, string(raw))
	}
	var created1 struct {
		ID              int64  `json:"id"`
		NodeToken       string `json:"node_token"`
		BillingResetDay int    `json:"billing_reset_day"`
		ConfigRevision  int64  `json:"config_revision"`
	}
	if err := json.Unmarshal(raw, &created1); err != nil {
		t.Fatal(err)
	}
	if created1.NodeToken == "" || created1.BillingResetDay != 1 {
		t.Fatalf("unexpected created node: %+v", created1)
	}

	// GET node must redact node_token & token_hash
	st, _, raw = env.do(http.MethodGet, "/api/v1/admin/nodes/1", env.jwt, nil)
	if st != http.StatusOK || strings.Contains(string(raw), created1.NodeToken) || strings.Contains(string(raw), "token_hash") {
		t.Fatalf("GET node leaked token or failed: st=%d body=%s", st, string(raw))
	}

	// install-cmd returns token, one_click_cmd, docker_run, docker_compose with default /home/node-agent
	st, _, raw = env.do(http.MethodGet, "/api/v1/admin/nodes/1/install-cmd", env.jwt, nil)
	if st != http.StatusOK {
		t.Fatalf("install-cmd failed: %d %s", st, string(raw))
	}
	for _, want := range []string{created1.NodeToken, "PANEL_URL", "NODE_TOKEN", "TZ=Asia/Shanghai", "network_mode: host", "node-agent", "/home/node-agent:/var/lib/node-agent", "one_click_cmd", "/home/node-agent/docker-compose.yml", "max-size", "max-file", "json-file"} {
		if !strings.Contains(string(raw), want) {
			t.Fatalf("install-cmd missing %q: %s", want, string(raw))
		}
	}
	for _, banned := range []string{"snell-agent", "/var/lib/snell-panel-agent"} {
		if strings.Contains(string(raw), banned) {
			t.Fatalf("install-cmd must not contain %q: %s", banned, string(raw))
		}
	}

	// Custom install_dir support and validation
	st, _, raw = env.do(http.MethodGet, "/api/v1/admin/nodes/1/install-cmd?install_dir=/opt/custom-agent", env.jwt, nil)
	if st != http.StatusOK || !strings.Contains(string(raw), "/opt/custom-agent:/var/lib/node-agent") || !strings.Contains(string(raw), "/opt/custom-agent/docker-compose.yml") {
		t.Fatalf("custom install_dir unexpected: st=%d body=%s", st, string(raw))
	}
	if st, _, _ = env.do(http.MethodGet, "/api/v1/admin/nodes/1/install-cmd?install_dir=relative/path", env.jwt, nil); st != http.StatusBadRequest {
		t.Fatalf("expected 400 for relative install_dir, got %d", st)
	}
	if st, _, _ = env.do(http.MethodGet, "/api/v1/admin/nodes/1/install-cmd?install_dir=/home/a%20b", env.jwt, nil); st != http.StatusBadRequest {
		t.Fatalf("expected 400 for install_dir with space, got %d", st)
	}

	// Offline sync returns 200 offline (not 5xx)
	st, _, raw = env.do(http.MethodPost, "/api/v1/admin/nodes/1/sync", env.jwt, nil)
	if st != http.StatusOK || !strings.Contains(string(raw), `"synced":false`) {
		t.Fatalf("offline sync unexpected: st=%d body=%s", st, string(raw))
	}

	// Offline service-ctl returns 409 Conflict
	st, _, _ = env.do(http.MethodPost, "/api/v1/admin/nodes/1/service-ctl", env.jwt, map[string]string{"action": "restart_all"})
	if st != http.StatusConflict {
		t.Fatalf("offline service-ctl expected 409, got %d", st)
	}

	// Connect agent WS and read initial config_sync
	conn := env.dialAgent(created1.NodeToken)
	initEnv := readEnv(t, conn)
	if initEnv.Type != protocol.MsgTypeServerConfigSync {
		t.Fatalf("expected initial server.config_sync, got %s", initEnv.Type)
	}

	// Send agent.hello and agent.metrics, verify telemetry overlay on GET /nodes/1
	helloBytes, _ := json.Marshal(protocol.Envelope{
		Type:    protocol.MsgTypeAgentHello,
		ReqID:   "h1",
		Payload: json.RawMessage(`{"os":"linux","arch":"amd64","cpu_cores":4,"config_revision":2}`),
	})
	_ = conn.Write(context.Background(), websocket.MessageText, helloBytes)

	metricsBytes, _ := json.Marshal(protocol.Envelope{
		Type:    protocol.MsgTypeAgentMetrics,
		ReqID:   "m1",
		Payload: json.RawMessage(`{"ts":1700000000,"cpu_percent":42.5,"rx_bps":1234,"tx_bps":5678,"health":{"snell":true,"shadow_tls":true,"sing_box":true}}`),
	})
	_ = conn.Write(context.Background(), websocket.MessageText, metricsBytes)

	deadline := time.Now().Add(2 * time.Second)
	for {
		_, _, raw = env.do(http.MethodGet, "/api/v1/admin/nodes/1", env.jwt, nil)
		if strings.Contains(string(raw), `"cpu_percent":42.5`) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("telemetry overlay did not appear: %s", string(raw))
		}
		time.Sleep(20 * time.Millisecond)
	}

	// Update node: reject billing_reset_day=0; valid update preserves public_ip and bumps config_revision
	st, _, _ = env.do(http.MethodPut, "/api/v1/admin/nodes/1", env.jwt, map[string]any{"name": "Node-1", "billing_reset_day": 0})
	if st != http.StatusBadRequest {
		t.Fatalf("expected 400 on UpdateNode billing_reset_day=0, got %d", st)
	}
	st, _, raw = env.do(http.MethodPut, "/api/v1/admin/nodes/1", env.jwt, map[string]any{"name": "Node-1-Renamed"})
	if st != http.StatusOK || !strings.Contains(string(raw), `"public_ip":"198.51.100.10"`) {
		t.Fatalf("update node failed or lost public_ip: st=%d body=%s", st, string(raw))
	}
	syncEnv := readEnv(t, conn)
	if syncEnv.Type != protocol.MsgTypeServerConfigSync {
		t.Fatalf("expected server.config_sync after update, got %s", syncEnv.Type)
	}

	// Online service-ctl
	st, _, _ = env.do(http.MethodPost, "/api/v1/admin/nodes/1/service-ctl", env.jwt, map[string]string{"action": "restart_singbox"})
	if st != http.StatusOK {
		t.Fatalf("online service-ctl expected 200, got %d", st)
	}
	ctlEnv := readEnv(t, conn)
	if ctlEnv.Type != protocol.MsgTypeServerServiceCtl {
		t.Fatalf("expected server.service_ctl, got %s", ctlEnv.Type)
	}

	// Calibrate traffic above threshold -> pauses node & pushes sync
	st, _, _ = env.do(http.MethodPost, "/api/v1/admin/nodes/1/calibrate-traffic", env.jwt, map[string]int64{
		"cycle_rx_bytes": -1,
		"cycle_tx_bytes": 0,
	})
	if st != http.StatusBadRequest {
		t.Fatalf("expected 400 on negative calibrate-traffic, got %d", st)
	}
	st, _, raw = env.do(http.MethodPost, "/api/v1/admin/nodes/1/calibrate-traffic", env.jwt, map[string]int64{
		"cycle_rx_bytes": 400,
		"cycle_tx_bytes": 200,
	})
	if st != http.StatusOK || !strings.Contains(string(raw), `"is_traffic_paused":true`) {
		t.Fatalf("expected node paused after calibrate-traffic >= threshold: st=%d body=%s", st, string(raw))
	}
	_ = readEnv(t, conn) // sync for pause

	// Reset traffic on paused node -> clears pause, syncs node, fires traffic_recovered webhook
	st, _, raw = env.do(http.MethodPost, "/api/v1/admin/nodes/1/reset-traffic", env.jwt, nil)
	if st != http.StatusOK || !strings.Contains(string(raw), `"is_traffic_paused":false`) || !strings.Contains(string(raw), `"status":"online"`) {
		t.Fatalf("reset-traffic unexpected: st=%d body=%s", st, string(raw))
	}
	_ = readEnv(t, conn) // sync for recovery
	env.wh.Wait()
	whMu.Lock()
	joined := strings.Join(whBodies, "\n")
	whMu.Unlock()
	if !strings.Contains(joined, `"type":"traffic_recovered"`) || !strings.Contains(joined, `"resolved":true`) {
		t.Fatalf("expected resolved traffic_recovered webhook, got %s", joined)
	}

	// Reorder nodes via both PUT and POST
	st, _, raw = env.do(http.MethodPost, "/api/v1/admin/nodes", env.jwt, map[string]any{"name": "Node-2"})
	if st != http.StatusCreated {
		t.Fatalf("create node 2 failed: %d", st)
	}
	st, _, _ = env.do(http.MethodPut, "/api/v1/admin/nodes/reorder", env.jwt, map[string]any{"ids": []int64{2, 1}})
	if st != http.StatusOK {
		t.Fatalf("PUT reorder failed: %d", st)
	}
	st, _, _ = env.do(http.MethodPost, "/api/v1/admin/nodes/reorder", env.jwt, map[string]any{"node_ids": []int64{1, 2}})
	if st != http.StatusOK {
		t.Fatalf("POST reorder failed: %d", st)
	}
	st, _, _ = env.do(http.MethodPost, "/api/v1/admin/nodes/reorder", env.jwt, map[string]any{"ids": []int64{1, 999}})
	if st != http.StatusNotFound {
		t.Fatalf("reorder with missing ID expected 404, got %d", st)
	}

	// Delete node
	st, _, _ = env.do(http.MethodDelete, "/api/v1/admin/nodes/2", env.jwt, nil)
	if st != http.StatusOK {
		t.Fatalf("delete node 2 failed: %d", st)
	}
	st, _, _ = env.do(http.MethodGet, "/api/v1/admin/nodes/2", env.jwt, nil)
	if st != http.StatusNotFound {
		t.Fatalf("expected 404 for deleted node, got %d", st)
	}
}

func TestUsersLifecycleAccessAndResetKeys(t *testing.T) {
	env := newTestEnv(t, nil, "")

	// Create 2 nodes and connect agent 1
	st, _, raw1 := env.do(http.MethodPost, "/api/v1/admin/nodes", env.jwt, map[string]any{
		"name":      "U-Node-1",
		"ss_config": protocol.SSConfig{Enabled: true, TCPPort: 3443, UDPPort: 3443, Cipher: protocol.CipherAES128GCM, IPSK: "AAAAAAAAAAAAAAAAAAAAAA==", STLSSNI: "example.invalid"},
	})
	if st != http.StatusCreated {
		t.Fatalf("create node 1: %d %s", st, string(raw1))
	}
	var n1 struct {
		ID        int64  `json:"id"`
		NodeToken string `json:"node_token"`
	}
	_ = json.Unmarshal(raw1, &n1)
	conn1 := env.dialAgent(n1.NodeToken)
	_ = readEnv(t, conn1)

	st, _, _ = env.do(http.MethodPost, "/api/v1/admin/nodes", env.jwt, map[string]any{"name": "U-Node-2"})
	if st != http.StatusCreated {
		t.Fatalf("create node 2: %d", st)
	}

	// Create user with billing_reset_day=0 (valid for users!) and invalid node FK rollback
	st, _, _ = env.do(http.MethodPost, "/api/v1/admin/users", env.jwt, map[string]any{
		"username": "badfk",
		"node_ids": []int64{9999},
	})
	if st != http.StatusBadRequest {
		t.Fatalf("expected 400 on invalid node_id FK, got %d", st)
	}
	// Ensure badfk was rolled back
	st, _, rawUsers := env.do(http.MethodGet, "/api/v1/admin/users", env.jwt, nil)
	if st != http.StatusOK || strings.Contains(string(rawUsers), "badfk") {
		t.Fatalf("orphan user leaked after FK failure: %s", string(rawUsers))
	}

	st, _, rawU := env.do(http.MethodPost, "/api/v1/admin/users", env.jwt, map[string]any{
		"username":            "alice",
		"billing_reset_day":   0,
		"traffic_quota_bytes": 1000,
		"expire_at":           "2030-01-02T15:04:05+08:00",
		"node_ids":            []int64{n1.ID},
	})
	if st != http.StatusCreated {
		t.Fatalf("create alice failed: %d %s", st, string(rawU))
	}
	var u1 struct {
		ID           int64   `json:"id"`
		SubToken     string  `json:"sub_token"`
		SSUPSK16     string  `json:"ss_upsk_16"`
		SSUPSK32     string  `json:"ss_upsk_32"`
		STLSPassword string  `json:"stls_password"`
		ExpireAt     *string `json:"expire_at"`
	}
	_ = json.Unmarshal(rawU, &u1)
	if u1.ExpireAt == nil || !strings.HasSuffix(*u1.ExpireAt, "Z") {
		t.Fatalf("expected UTC expire_at, got %v", u1.ExpireAt)
	}
	_ = readEnv(t, conn1) // sync from create user

	// Duplicate username -> 409
	st, _, _ = env.do(http.MethodPost, "/api/v1/admin/users", env.jwt, map[string]any{"username": "alice"})
	if st != http.StatusConflict {
		t.Fatalf("expected 409 on duplicate username, got %d", st)
	}

	// reset-keys with empty body: rotates 3 keys, keeps sub_token
	st, _, rawRK := env.do(http.MethodPost, fmt.Sprintf("/api/v1/admin/users/%d/reset-keys", u1.ID), env.jwt, nil)
	if st != http.StatusOK {
		t.Fatalf("reset-keys empty failed: %d %s", st, string(rawRK))
	}
	var u2 struct {
		SubToken     string `json:"sub_token"`
		SSUPSK16     string `json:"ss_upsk_16"`
		SSUPSK32     string `json:"ss_upsk_32"`
		STLSPassword string `json:"stls_password"`
	}
	_ = json.Unmarshal(rawRK, &u2)
	if u2.SubToken != u1.SubToken || u2.SSUPSK16 == u1.SSUPSK16 || u2.SSUPSK32 == u1.SSUPSK32 || u2.STLSPassword == u1.STLSPassword {
		t.Fatalf("expected only 3 keys rotated when reset_sub_token is false: before=%+v after=%+v", u1, u2)
	}
	_ = readEnv(t, conn1)

	// reset-keys with reset_sub_token=true: rotates ONLY sub_token (preserves proxy keys)
	st, _, rawRK2 := env.do(http.MethodPost, fmt.Sprintf("/api/v1/admin/users/%d/reset-keys", u1.ID), env.jwt, map[string]bool{"reset_sub_token": true})
	if st != http.StatusOK {
		t.Fatalf("reset-keys with reset_sub_token=true failed: %d", st)
	}
	var u3 struct {
		SubToken     string `json:"sub_token"`
		SSUPSK16     string `json:"ss_upsk_16"`
		SSUPSK32     string `json:"ss_upsk_32"`
		STLSPassword string `json:"stls_password"`
	}
	_ = json.Unmarshal(rawRK2, &u3)
	if u3.SubToken == u2.SubToken || u3.SSUPSK16 != u2.SSUPSK16 || u3.SSUPSK32 != u2.SSUPSK32 || u3.STLSPassword != u2.STLSPassword {
		t.Fatalf("expected only sub_token rotated when only reset_sub_token=true")
	}

	// reset-keys with all 3 flags true: rotates ALL 4 credentials
	st, _, rawRK3 := env.do(http.MethodPost, fmt.Sprintf("/api/v1/admin/users/%d/reset-keys", u1.ID), env.jwt, map[string]bool{
		"reset_sub_token":     true,
		"reset_upsk":          true,
		"reset_stls_password": true,
	})
	if st != http.StatusOK {
		t.Fatalf("reset-keys with all flags true failed: %d", st)
	}
	var u4 struct {
		SubToken     string `json:"sub_token"`
		SSUPSK16     string `json:"ss_upsk_16"`
		SSUPSK32     string `json:"ss_upsk_32"`
		STLSPassword string `json:"stls_password"`
	}
	_ = json.Unmarshal(rawRK3, &u4)
	if u4.SubToken == u3.SubToken || u4.SSUPSK16 == u3.SSUPSK16 || u4.SSUPSK32 == u3.SSUPSK32 || u4.STLSPassword == u3.STLSPassword {
		t.Fatalf("expected all 4 credentials rotated when all flags are true")
	}
	_ = readEnv(t, conn1)

	// Update user: omit expire_at (keep), then clear with null
	st, _, rawUpd := env.do(http.MethodPut, fmt.Sprintf("/api/v1/admin/users/%d", u1.ID), env.jwt, map[string]any{"enabled": true})
	if st != http.StatusOK || !strings.Contains(string(rawUpd), `"expire_at":"2030-01-02T07:04:05Z"`) {
		t.Fatalf("expected omitted expire_at preserved, got st=%d body=%s", st, string(rawUpd))
	}
	_ = readEnv(t, conn1)

	st, _, rawUpd2 := env.do(http.MethodPut, fmt.Sprintf("/api/v1/admin/users/%d", u1.ID), env.jwt, map[string]any{"expire_at": nil})
	if st != http.StatusOK || !strings.Contains(string(rawUpd2), `"expire_at":null`) {
		t.Fatalf("expected null expire_at cleared, got st=%d body=%s", st, string(rawUpd2))
	}
	_ = readEnv(t, conn1)

	// Revoke node 1 via PUT /users/{id}/nodes -> node 1 MUST receive config_sync without alice
	st, _, _ = env.do(http.MethodPut, fmt.Sprintf("/api/v1/admin/users/%d/nodes", u1.ID), env.jwt, map[string]any{"node_ids": []int64{2}})
	if st != http.StatusOK {
		t.Fatalf("PUT /users/{id}/nodes failed: %d", st)
	}
	revokeSync := readEnv(t, conn1)
	var syncPayload protocol.ServerConfigSync
	_ = revokeSync.DecodePayload(&syncPayload)
	if len(syncPayload.SS.Users) != 0 {
		t.Fatalf("expected node 1 to drop alice after revoke, got %+v", syncPayload.SS.Users)
	}

	// Clearing user nodes with [] must return {"node_ids":[]} rather than {"node_ids":null}
	st, _, rawCleared := env.do(http.MethodPut, fmt.Sprintf("/api/v1/admin/users/%d/nodes", u1.ID), env.jwt, map[string]any{"node_ids": []int64{}})
	if st != http.StatusOK {
		t.Fatalf("PUT /users/{id}/nodes [] failed: %d body=%s", st, string(rawCleared))
	}
	if !strings.Contains(string(rawCleared), `"node_ids":[]`) || strings.Contains(string(rawCleared), `"node_ids":null`) {
		t.Fatalf("expected PUT /users/{id}/nodes [] to return node_ids:[], got %s", string(rawCleared))
	}
	st, _, rawGetEmpty := env.do(http.MethodGet, fmt.Sprintf("/api/v1/admin/users/%d/nodes", u1.ID), env.jwt, nil)
	if st != http.StatusOK || !strings.Contains(string(rawGetEmpty), `"node_ids":[]`) || strings.Contains(string(rawGetEmpty), `"node_ids":null`) {
		t.Fatalf("expected GET /users/{id}/nodes to return node_ids:[], got st=%d body=%s", st, string(rawGetEmpty))
	}

	// Re-grant node 1, then delete user -> node 1 drops alice
	st, _, _ = env.do(http.MethodPut, fmt.Sprintf("/api/v1/admin/users/%d/nodes", u1.ID), env.jwt, map[string]any{"node_ids": []int64{1}})
	if st != http.StatusOK {
		t.Fatalf("re-grant failed: %d", st)
	}
	_ = readEnv(t, conn1)

	st, _, _ = env.do(http.MethodDelete, fmt.Sprintf("/api/v1/admin/users/%d", u1.ID), env.jwt, nil)
	if st != http.StatusOK {
		t.Fatalf("delete user failed: %d", st)
	}
	delSync := readEnv(t, conn1)
	_ = delSync.DecodePayload(&syncPayload)
	if len(syncPayload.SS.Users) != 0 {
		t.Fatalf("expected node 1 to drop deleted user, got %+v", syncPayload.SS.Users)
	}
}

func TestSubscriptionsAndForbiddenHeaders(t *testing.T) {
	env := newTestEnv(t, nil, "")

	// Create node supporting both Snell and SS2022
	st, _, rawN := env.do(http.MethodPost, "/api/v1/admin/nodes", env.jwt, map[string]any{
		"name":      "SubNode",
		"public_ip": "198.51.100.20",
		"snell_config": protocol.SnellConfig{
			Enabled: true, Version: "v5", PublicPort: 2443, InnerPort: 31001, PSK: "snellpsk", STLSPassword: "stlspwd", STLSSNI: "gateway.icloud.com",
		},
		"ss_config": protocol.SSConfig{
			Enabled: true, TCPPort: 3443, UDPPort: 3444, Cipher: protocol.CipherAES128GCM, IPSK: "AAAAAAAAAAAAAAAAAAAAAA==", STLSSNI: "swscan.apple.com",
		},
	})
	if st != http.StatusCreated {
		t.Fatalf("create node: %d %s", st, string(rawN))
	}

	// Create user with exhausted quota (used >= quota)
	st, _, rawU := env.do(http.MethodPost, "/api/v1/admin/users", env.jwt, map[string]any{
		"username":            "bob",
		"traffic_quota_bytes": 1000,
		"node_ids":            []int64{1},
	})
	if st != http.StatusCreated {
		t.Fatalf("create user: %d %s", st, string(rawU))
	}
	var user struct {
		ID       int64  `json:"id"`
		SubToken string `json:"sub_token"`
	}
	_ = json.Unmarshal(rawU, &user)

	// Explicit detail request for the subscription.
	st, _, rawS := env.do(http.MethodGet, "/api/v1/admin/settings/subscription", env.jwt, nil)
	if st != http.StatusOK {
		t.Fatalf("get settings: %d", st)
	}
	var settings struct {
		AdminSubToken string `json:"admin_sub_token"`
	}
	_ = json.Unmarshal(rawS, &settings)

	for _, endpoint := range []string{"users", "nodes", "settings"} {
		st, h, b := env.do(http.MethodGet, "/api/v1/admin/"+endpoint, env.jwt, nil)
		if st != 200 || h.Get("Cache-Control") != "private, no-store" {
			t.Fatalf("expected private list %s", endpoint)
		}
		for _, value := range []string{user.SubToken, settings.AdminSubToken, "snellpsk", "stlspwd", "AAAAAAAAAAAAAAAAAAAAAA==", `"ss_upsk_16"`, `"ss_upsk_32"`} {
			if value != "" && strings.Contains(string(b), value) {
				t.Fatalf("credential in %s list", endpoint)
			}
		}
	}
	// Admin sub valid (legacy & named .conf alias routes)
	st, hdrAdmin, rawSub := env.do(http.MethodGet, "/s/admin/"+settings.AdminSubToken+"?mode=full", "", nil)
	if st != http.StatusOK || !strings.HasPrefix(string(rawSub), "#!MANAGED-CONFIG ") || !strings.Contains(string(rawSub), "/ShadowOrbit.conf ") || !strings.Contains(string(rawSub), "snell, 198.51.100.20, 2443") {
		t.Fatalf("unexpected admin sub: st=%d body=%s", st, string(rawSub))
	}
	if cd := hdrAdmin.Get("Content-Disposition"); !strings.Contains(cd, `filename="ShadowOrbit.conf"`) {
		t.Fatalf("expected Content-Disposition with ShadowOrbit.conf on admin sub, got %q", cd)
	}
	stAlias, hdrAlias, rawAlias := env.do(http.MethodGet, "/s/admin/"+settings.AdminSubToken+"/ShadowOrbit.conf?mode=full", "", nil)
	if stAlias != http.StatusOK || !strings.HasPrefix(string(rawAlias), "#!MANAGED-CONFIG ") || !strings.Contains(hdrAlias.Get("Content-Disposition"), `filename="ShadowOrbit.conf"`) {
		t.Fatalf("unexpected admin named alias sub: st=%d cd=%q", stAlias, hdrAlias.Get("Content-Disposition"))
	}
	for _, h := range []http.Header{hdrAdmin, hdrAlias} {
		if h.Get("Cache-Control") != "private, no-store" {
			t.Fatal("cacheable admin subscription")
		}
	}
	// Invalid tpl -> 400; missing tpl -> 404; user token on admin track -> 401
	st, _, _ = env.do(http.MethodGet, "/s/admin/"+settings.AdminSubToken+"?tpl=abc", "", nil)
	if st != http.StatusBadRequest {
		t.Fatalf("expected 400 on invalid tpl, got %d", st)
	}
	st, _, _ = env.do(http.MethodGet, "/s/admin/"+settings.AdminSubToken+"?tpl=9999", "", nil)
	if st != http.StatusNotFound {
		t.Fatalf("expected 404 on missing tpl, got %d", st)
	}
	st, _, _ = env.do(http.MethodGet, "/s/admin/"+user.SubToken, "", nil)
	if st != http.StatusUnauthorized {
		t.Fatalf("expected 401 for user token on admin track, got %d", st)
	}

	// User sub valid (Mihomo & Surge named alias route)
	st, hdr, rawUserSub := env.do(http.MethodGet, "/s/u/"+user.SubToken+"?target=mihomo", "", nil)
	if st != http.StatusOK || !strings.Contains(hdr.Get("Subscription-Userinfo"), "total=1000") || hdr.Get("Profile-Update-Interval") != "12" || !strings.Contains(hdr.Get("Content-Disposition"), `filename="ShadowOrbit.yaml"`) {
		t.Fatalf("unexpected user sub: st=%d hdr=%v body=%s", st, hdr, string(rawUserSub))
	}
	stUSurge, hdrUSurge, rawUSurge := env.do(http.MethodGet, "/s/u/"+user.SubToken+"/ShadowOrbit.conf?target=surge&mode=full", "", nil)
	if stUSurge != http.StatusOK || !strings.Contains(string(rawUSurge), "/ShadowOrbit.conf?target=surge ") || !strings.Contains(hdrUSurge.Get("Content-Disposition"), `filename="ShadowOrbit.conf"`) {
		t.Fatalf("unexpected user surge named alias: st=%d cd=%q body=%s", stUSurge, hdrUSurge.Get("Content-Disposition"), string(rawUSurge))
	}

	for _, target := range []string{"mihomo", "surge", "shadowrocket", "sing-box", "clash", "unsupported"} {
		_, h, _ := env.do(http.MethodGet, "/s/u/"+user.SubToken+"?target="+target, "", nil)
		if h.Get("Cache-Control") != "private, no-store" {
			t.Fatal("cacheable user subscription")
		}
	}
	// Exhaust quota -> 403 MUST still include Subscription-Userinfo & Profile-Update-Interval!
	if _, err := env.store.AddUserTrafficDelta(context.Background(), user.ID, 600, 500); err != nil {
		t.Fatal(err)
	}
	st, hdr, _ = env.do(http.MethodGet, "/s/u/"+user.SubToken+"?target=mihomo", "", nil)
	if st != http.StatusForbidden {
		t.Fatalf("expected 403 for exhausted user, got %d", st)
	}
	if !strings.Contains(hdr.Get("Subscription-Userinfo"), "upload=600; download=500; total=1000;") || hdr.Get("Profile-Update-Interval") != "12" {
		t.Fatalf("expected Subscription-Userinfo headers even on 403, got %v", hdr)
	}

	// Reset user traffic -> 200 again
	st, _, _ = env.do(http.MethodPost, "/api/v1/admin/users/1/reset-traffic", env.jwt, nil)
	if st != http.StatusOK {
		t.Fatalf("reset user traffic: %d", st)
	}
	st, _, _ = env.do(http.MethodGet, "/s/u/"+user.SubToken+"?target=mihomo", "", nil)
	if st != http.StatusOK {
		t.Fatalf("expected 200 after user traffic reset, got %d", st)
	}
}

func TestDNSRulesTemplatesKernelsWebhooksTrafficSettings(t *testing.T) {
	ghFail := false
	ghSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if ghFail {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		if strings.Contains(r.URL.Path, "SagerNet/sing-box") {
			_, _ = w.Write([]byte(`[{"tag_name":"v1.11.0","name":"v1.11.0","published_at":"2026-01-01T00:00:00Z","assets":[{"name":"sing-box-1.11.0-linux-amd64.tar.gz","browser_download_url":"https://example.com/sing-box-amd64.tar.gz","size":100}]}]`))
			return
		}
		_, _ = w.Write([]byte(`[{"tag_name":"v0.2.29","name":"v0.2.29","published_at":"2026-01-01T00:00:00Z","assets":[{"name":"shadow-tls-x86_64-unknown-linux-musl","browser_download_url":"https://example.com/shadow-tls-amd64","size":50}]}]`))
	}))
	defer ghSrv.Close()

	env := newTestEnv(t, nil, ghSrv.URL)

	// DNS Rule Group + node link + PUT/DELETE sync
	st, _, rawGrp := env.do(http.MethodPost, "/api/v1/admin/dns-rules", env.jwt, map[string]any{
		"name":  "Streaming",
		"rules": []string{"netflix.com"},
	})
	if st != http.StatusCreated {
		t.Fatalf("create dns group: %d %s", st, string(rawGrp))
	}
	var createdGrp struct {
		ID int64 `json:"id"`
	}
	if err := json.Unmarshal(rawGrp, &createdGrp); err != nil {
		t.Fatalf("unmarshal dns group: %v", err)
	}
	st, _, rawNode := env.do(http.MethodPost, "/api/v1/admin/nodes", env.jwt, map[string]any{
		"name":               "DNSNode",
		"dns_unlock_enabled": true,
		"dns_rule_group_id":  createdGrp.ID,
	})
	if st != http.StatusCreated {
		t.Fatalf("create node: %d %s", st, string(rawNode))
	}
	var node struct {
		ID        int64  `json:"id"`
		NodeToken string `json:"node_token"`
	}
	_ = json.Unmarshal(rawNode, &node)
	conn := env.dialAgent(node.NodeToken)
	_ = readEnv(t, conn)

	st, _, _ = env.do(http.MethodPut, fmt.Sprintf("/api/v1/admin/dns-rules/%d", createdGrp.ID), env.jwt, map[string]any{
		"name":  "Streaming",
		"rules": []string{"netflix.com", "disneyplus.com"},
	})
	if st != http.StatusOK {
		t.Fatalf("update dns group: %d", st)
	}
	_ = readEnv(t, conn)
	st, _, _ = env.do(http.MethodDelete, fmt.Sprintf("/api/v1/admin/dns-rules/%d", createdGrp.ID), env.jwt, nil)
	if st != http.StatusOK {
		t.Fatalf("delete dns group: %d", st)
	}
	_ = readEnv(t, conn)

	// Templates CRUD
	st, _, _ = env.do(http.MethodPost, "/api/v1/admin/templates", env.jwt, map[string]any{
		"name":        "BadTpl",
		"client_type": "invalid",
	})
	if st != http.StatusBadRequest {
		t.Fatalf("expected 400 on invalid client_type, got %d", st)
	}
	st, _, rawTpl := env.do(http.MethodPost, "/api/v1/admin/templates", env.jwt, map[string]any{
		"name":        "CustomMihomo",
		"client_type": "mihomo_user",
		"content":     "proxies:\n{{PROXIES}}\n",
		"is_default":  false,
	})
	if st != http.StatusCreated {
		t.Fatalf("create template: %d %s", st, string(rawTpl))
	}

	// Kernels
	st, _, _ = env.do(http.MethodPost, "/api/v1/admin/kernels/sync", env.jwt, nil)
	if st != http.StatusOK {
		t.Fatalf("kernel sync: %d", st)
	}
	ghFail = true
	st, _, _ = env.do(http.MethodPost, "/api/v1/admin/kernels/sync", env.jwt, nil)
	if st != http.StatusBadGateway {
		t.Fatalf("expected 502 on upstream failure, got %d", st)
	}
	st, _, _ = env.do(http.MethodPost, "/api/v1/admin/kernels/snell-versions", env.jwt, map[string]any{
		"version": "v5.0.2",
		"urls":    map[string]string{"amd64": "https://example.com/snell-amd64.zip"},
	})
	if st != http.StatusCreated {
		t.Fatalf("add snell version: %d", st)
	}
	st, _, _ = env.do(http.MethodDelete, "/api/v1/admin/kernels/snell-versions/v5.0.2", env.jwt, nil)
	if st != http.StatusOK {
		t.Fatalf("delete snell version: %d", st)
	}

	// Empty download_url with missing catalog match -> 400!
	st, _, rawKU := env.do(http.MethodPost, "/api/v1/admin/kernels/update", env.jwt, map[string]any{
		"node_ids":     []int64{node.ID},
		"kernel":       "sing-box",
		"version":      "1.99.99",
		"download_url": "",
	})
	if st != http.StatusBadRequest {
		t.Fatalf("expected 400 for unresolvable empty download_url, got %d body=%s", st, string(rawKU))
	}

	// Webhooks validation & test
	st, _, _ = env.do(http.MethodPost, "/api/v1/admin/webhooks", env.jwt, map[string]any{
		"name":     "BadHost",
		"provider": "custom",
		"url":      "https://example.com/hook",
		"secret":   `{"headers":{"Host":"evil.com"}}`,
	})
	if st != http.StatusBadRequest {
		t.Fatalf("expected 400 for forbidden Host header, got %d", st)
	}

	// Daily traffic DTO fields
	if err := env.store.UpsertAddDailyTraffic(context.Background(), "node", node.ID, "2026-11-23", 100, 200); err != nil {
		t.Fatal(err)
	}
	st, _, rawDaily := env.do(http.MethodGet, "/api/v1/admin/traffic/daily?target_type=node&target_id=1", env.jwt, nil)
	if st != http.StatusOK || !strings.Contains(string(rawDaily), `"node_id":1`) || !strings.Contains(string(rawDaily), `"date":"2026-11-23"`) || !strings.Contains(string(rawDaily), `"log_date":"2026-11-23"`) {
		t.Fatalf("unexpected daily traffic response: st=%d body=%s", st, string(rawDaily))
	}

	// Settings filtering, mapping, validation, and DNS sync
	st, _, rawSet := env.do(http.MethodGet, "/api/v1/admin/settings", env.jwt, nil)
	if st != http.StatusOK {
		t.Fatalf("get settings: %d", st)
	}
	for _, secretKey := range []string{"admin_password_hash", "jwt_secret", "node_token_enc", "kernel_versions_cache", "custom_snell_versions"} {
		if strings.Contains(string(rawSet), secretKey) {
			t.Fatalf("settings leaked internal key %q: %s", secretKey, string(rawSet))
		}
	}
	st, _, _ = env.do(http.MethodPut, "/api/v1/admin/settings", env.jwt, map[string]any{"jwt_secret": "hacked"})
	if st != http.StatusBadRequest {
		t.Fatalf("expected 400 writing internal key jwt_secret, got %d", st)
	}
	st, _, _ = env.do(http.MethodPut, "/api/v1/admin/settings", env.jwt, map[string]any{"offline_timeout_seconds": 0})
	if st != http.StatusBadRequest {
		t.Fatalf("expected 400 on offline_timeout_seconds=0, got %d", st)
	}
	st, _, rawSetUpd := env.do(http.MethodPut, "/api/v1/admin/settings", env.jwt, map[string]any{
		"percentage_only":        true,
		"default_local_dns_port": "15354",
		"default_upstream_dns":   "8.8.8.8:53",
	})
	if st != http.StatusOK || !strings.Contains(string(rawSetUpd), `"percentage_only":true`) || !strings.Contains(string(rawSetUpd), `"default_local_dns_port":15354`) {
		t.Fatalf("settings update unexpected: st=%d body=%s", st, string(rawSetUpd))
	}
	// Connected node should receive config_sync with new DNS defaults
	dnsSyncEnv := readEnv(t, conn)
	var dnsSync protocol.ServerConfigSync
	_ = dnsSyncEnv.DecodePayload(&dnsSync)
	if dnsSync.DNS.LocalPort != 15354 || dnsSync.DNS.UpstreamDNS != "8.8.8.8:53" {
		t.Fatalf("expected updated DNS defaults synced to node, got %+v", dnsSync.DNS)
	}
}

func TestStaticFSAndSPAFallback(t *testing.T) {
	staticFS := fstest.MapFS{
		"index.html":       {Data: []byte("<!doctype html><html><body>SPA</body></html>")},
		"assets/app.js":    {Data: []byte("console.log('ok');")},
		"assets/style.css": {Data: []byte("body{}")},
		"favicon.ico":      {Data: []byte("ico")},
	}
	env := newTestEnv(t, staticFS, "")

	for _, p := range []string{"/", "/admin", "/admin/", "/admin/nodes"} {
		st, hdr, raw := env.do(http.MethodGet, p, "", nil)
		if st != http.StatusOK || !strings.Contains(hdr.Get("Content-Type"), "text/html") || !strings.Contains(string(raw), "SPA") {
			t.Fatalf("SPA route %s unexpected: st=%d hdr=%v body=%s", p, st, hdr, string(raw))
		}
		if strings.Contains(strings.ToLower(hdr.Get("Cache-Control")), "immutable") {
			t.Fatalf("index.html must not have immutable cache-control: %s", hdr.Get("Cache-Control"))
		}
	}

	st, _, _ := env.do(http.MethodPost, "/", "", nil)
	if st != http.StatusMethodNotAllowed {
		t.Fatalf("POST / expected 405, got %d", st)
	}

	st, hdr, _ := env.do(http.MethodGet, "/assets/app.js", "", nil)
	if st != http.StatusOK || !strings.Contains(hdr.Get("Cache-Control"), "immutable") {
		t.Fatalf("/assets/app.js unexpected: st=%d hdr=%v", st, hdr)
	}

	// Missing asset -> 404, NOT SPA HTML
	st, _, raw := env.do(http.MethodGet, "/assets/missing.js", "", nil)
	if st != http.StatusNotFound || strings.Contains(string(raw), "SPA") {
		t.Fatalf("missing asset expected 404 non-HTML, got st=%d body=%s", st, string(raw))
	}

	// Unmatched /api/* -> 404 JSON, NOT SPA HTML
	st, hdr, raw = env.do(http.MethodGet, "/api/v1/unknown", "", nil)
	if st != http.StatusNotFound || !strings.Contains(hdr.Get("Content-Type"), "application/json") || strings.Contains(string(raw), "SPA") {
		t.Fatalf("unmatched /api/ expected 404 JSON, got st=%d ct=%s body=%s", st, hdr.Get("Content-Type"), string(raw))
	}

	// Unmatched /s/* -> 404, NOT SPA HTML
	st, _, raw = env.do(http.MethodGet, "/s/unknown", "", nil)
	if st != http.StatusNotFound || strings.Contains(string(raw), "SPA") {
		t.Fatalf("unmatched /s/ expected 404 non-HTML, got st=%d body=%s", st, string(raw))
	}

	// Traversal -> non-200, never leaks files
	st, _, raw = env.do(http.MethodGet, "/assets/../../go.mod", "", nil)
	if st == http.StatusOK || strings.Contains(string(raw), "snell-panel") {
		t.Fatalf("traversal leaked or returned 200: st=%d body=%s", st, string(raw))
	}
}

func TestSettingsUpdateBroadcastsPublicWS(t *testing.T) {
	env := newTestEnv(t, nil, "")

	st, _, rawN := env.do(http.MethodPost, "/api/v1/admin/nodes", env.jwt, map[string]any{
		"name":         "BroadcastNode",
		"region_tag":   "SG",
		"public_ip":    "203.0.113.88",
		"enabled":      true,
		"snell_config": protocol.SnellConfig{Enabled: true, Version: "v5", PublicPort: 2443, InnerPort: 31001, PSK: "secret-ws-psk", STLSPassword: "test-only-stls", STLSSNI: "example.invalid"},
	})
	if st != http.StatusCreated {
		t.Fatalf("create node failed: %d %s", st, string(rawN))
	}

	wsURL := "ws" + strings.TrimPrefix(env.srv.URL, "http") + "/api/v1/public/ws"
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, _, err := websocket.Dial(ctx, wsURL, nil)
	if err != nil {
		t.Fatalf("dial public ws: %v", err)
	}
	defer conn.CloseNow()

	// Drain initial snapshot frame
	_, initMsg, err := conn.Read(ctx)
	if err != nil {
		t.Fatalf("read initial public ws frame: %v", err)
	}
	var initSnap protocol.PublicStatusSnapshot
	if err := json.Unmarshal(initMsg, &initSnap); err != nil {
		t.Fatalf("unmarshal initial snapshot: %v", err)
	}
	if initSnap.PercentageOnly {
		t.Fatalf("expected initial percentage_only=false, got true")
	}

	// Update public-facing settings via PUT /api/v1/admin/settings
	st, _, rawUpd := env.do(http.MethodPut, "/api/v1/admin/settings", env.jwt, map[string]any{
		"site_title":      "Live Updated Panel",
		"announcement":    "Maintenance at 04:00 UTC",
		"percentage_only": true,
	})
	if st != http.StatusOK {
		t.Fatalf("PUT /settings failed: %d %s", st, string(rawUpd))
	}

	// A pending node broadcast may already be in the socket. Check privacy
	// on every frame, then wait for the exact committed settings.
	awaitSettings := func(announcement string, percentage bool) {
		t.Helper()
		readCtx, cancelRead := context.WithTimeout(ctx, 2*time.Second)
		defer cancelRead()
		var snap protocol.PublicStatusSnapshot
		for {
			_, msg, err := conn.Read(readCtx)
			if err != nil {
				t.Fatalf("reading settings broadcast: %v, last title %q", err, snap.SiteTitle)
			}
			for _, forbidden := range []string{"203.0.113.88", "secret-ws-psk", "jwt_secret", "admin_sub_token"} {
				if strings.Contains(string(msg), forbidden) {
					t.Fatal("forbidden field in public settings broadcast")
				}
			}
			snap = protocol.PublicStatusSnapshot{}
			if err := json.Unmarshal(msg, &snap); err != nil {
				t.Fatal(err)
			}
			if snap.SiteTitle == "Live Updated Panel" && snap.Announcement == announcement && snap.PercentageOnly == percentage {
				return
			}
		}
	}
	awaitSettings("Maintenance at 04:00 UTC", true)

	// Update via public_percentage_only=false and clear announcement
	st, _, rawUpd2 := env.do(http.MethodPut, "/api/v1/admin/settings", env.jwt, map[string]any{
		"announcement":           "",
		"public_percentage_only": false,
	})
	if st != http.StatusOK {
		t.Fatalf("second PUT /settings failed: %d %s", st, string(rawUpd2))
	}

	awaitSettings("", false)
}

func TestTier5_AdminCRUDAndCoverageEndpoints(t *testing.T) {
	env := newTestEnv(t, nil, "")

	// 1. Create a node with valid SS2022 config + DNS rule group, then hit ListNodes.
	st, _, rawG := env.do(http.MethodPost, "/api/v1/admin/dns-rules", env.jwt, map[string]any{
		"name":  "JP-DNS",
		"rules": []string{"DOMAIN-SUFFIX,jp,direct"},
	})
	if st != http.StatusCreated {
		t.Fatalf("create dns-rules failed: %d %s", st, string(rawG))
	}
	var dnsGroup struct {
		ID   int64  `json:"id"`
		Name string `json:"name"`
	}
	if err := json.Unmarshal(rawG, &dnsGroup); err != nil {
		t.Fatal(err)
	}

	st, _, rawListG := env.do(http.MethodGet, "/api/v1/admin/dns-rules", env.jwt, nil)
	if st != http.StatusOK || !strings.Contains(string(rawListG), "JP-DNS") {
		t.Fatalf("GET /dns-rules failed: %d %s", st, string(rawListG))
	}
	st, _, rawGetG := env.do(http.MethodGet, fmt.Sprintf("/api/v1/admin/dns-rules/%d", dnsGroup.ID), env.jwt, nil)
	if st != http.StatusOK || !strings.Contains(string(rawGetG), "DOMAIN-SUFFIX,jp,direct") {
		t.Fatalf("GET /dns-rules/%d failed: %d %s", dnsGroup.ID, st, string(rawGetG))
	}
	st, _, _ = env.do(http.MethodGet, "/api/v1/admin/dns-rules/999999", env.jwt, nil)
	if st != http.StatusNotFound {
		t.Fatalf("expected 404 for missing dns rule group, got %d", st)
	}

	st, _, rawNode := env.do(http.MethodPost, "/api/v1/admin/nodes", env.jwt, map[string]any{
		"name":              "T5-Node",
		"entry_ip":          "198.51.100.11",
		"billing_reset_day": 15,
		"dns_rule_group_id": dnsGroup.ID,
		"snell_config": protocol.SnellConfig{
			Enabled:    true,
			Version:    "v5",
			PublicPort: 2443,
			InnerPort:  31001,
			PSK:        "snell-psk-1", STLSPassword: "test-only-stls", STLSSNI: "example.invalid"},
		"ss_config": protocol.SSConfig{
			Enabled: true,
			TCPPort: 25443,
			UDPPort: 25443,
			Cipher:  "2022-blake3-aes-128-gcm",
			IPSK:    "Q0FOQVJZX1NTX0lQU0tfMQ==", STLSSNI: "example.invalid"},
	})
	if st != http.StatusCreated {
		t.Fatalf("create node failed: %d %s", st, string(rawNode))
	}
	var nodeResp struct {
		ID            int64  `json:"id"`
		Name          string `json:"name"`
		DNSRuleGroup  *int64 `json:"dns_rule_group_id"`
		ReportedToken string `json:"node_token"`
	}
	if err := json.Unmarshal(rawNode, &nodeResp); err != nil {
		t.Fatal(err)
	}

	// optionalInt64.UnmarshalJSON: null clears dns_rule_group_id; string fails 400.
	st, _, rawBadClear := env.do(http.MethodPut, fmt.Sprintf("/api/v1/admin/nodes/%d", nodeResp.ID), env.jwt, map[string]any{
		"dns_rule_group_id": "not-an-int",
	})
	if st != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid dns_rule_group_id string, got %d %s", st, string(rawBadClear))
	}
	st, _, rawClear := env.do(http.MethodPut, fmt.Sprintf("/api/v1/admin/nodes/%d", nodeResp.ID), env.jwt, map[string]any{
		"dns_rule_group_id": nil,
	})
	if st != http.StatusOK {
		t.Fatalf("expected 200 clearing dns_rule_group_id with null, got %d %s", st, string(rawClear))
	}

	st, _, rawListN := env.do(http.MethodGet, "/api/v1/admin/nodes", env.jwt, nil)
	if st != http.StatusOK || !strings.Contains(string(rawListN), "T5-Node") {
		t.Fatalf("GET /admin/nodes failed: %d %s", st, string(rawListN))
	}

	// Delete DNS rule group works cleanly after unlinking node.
	st, _, rawDelG := env.do(http.MethodDelete, fmt.Sprintf("/api/v1/admin/dns-rules/%d", dnsGroup.ID), env.jwt, nil)
	if st != http.StatusOK && st != http.StatusNoContent {
		t.Fatalf("DELETE /dns-rules failed: %d %s", st, string(rawDelG))
	}

	// 2. User CRUD: GetUser (found & 404), optionalTime.UnmarshalJSON (valid, null, invalid).
	st, _, rawU := env.do(http.MethodPost, "/api/v1/admin/users", env.jwt, map[string]any{
		"username":            "tier5user",
		"traffic_quota_bytes": 1000000,
		"node_ids":            []int64{nodeResp.ID},
	})
	if st != http.StatusCreated {
		t.Fatalf("create user failed: %d %s", st, string(rawU))
	}
	var userResp struct {
		ID int64 `json:"id"`
	}
	if err := json.Unmarshal(rawU, &userResp); err != nil {
		t.Fatal(err)
	}

	st, _, rawGetU := env.do(http.MethodGet, fmt.Sprintf("/api/v1/admin/users/%d", userResp.ID), env.jwt, nil)
	if st != http.StatusOK || !strings.Contains(string(rawGetU), "tier5user") {
		t.Fatalf("GET /admin/users/%d failed: %d %s", userResp.ID, st, string(rawGetU))
	}
	st, _, _ = env.do(http.MethodGet, "/api/v1/admin/users/999999", env.jwt, nil)
	if st != http.StatusNotFound {
		t.Fatalf("expected 404 for missing user, got %d", st)
	}
	st, _, rawBadExp := env.do(http.MethodPut, fmt.Sprintf("/api/v1/admin/users/%d", userResp.ID), env.jwt, map[string]any{
		"expire_at": "invalid-rfc3339",
	})
	if st != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid expire_at, got %d %s", st, string(rawBadExp))
	}
	st, _, rawSetExp := env.do(http.MethodPut, fmt.Sprintf("/api/v1/admin/users/%d", userResp.ID), env.jwt, map[string]any{
		"expire_at": "2030-01-01T00:00:00Z",
	})
	if st != http.StatusOK || !strings.Contains(string(rawSetExp), "2030-01-01T00:00:00Z") {
		t.Fatalf("expected 200 setting expire_at, got %d %s", st, string(rawSetExp))
	}
	st, _, rawClrExp := env.do(http.MethodPut, fmt.Sprintf("/api/v1/admin/users/%d", userResp.ID), env.jwt, map[string]any{
		"expire_at": nil,
	})
	if st != http.StatusOK || !strings.Contains(string(rawClrExp), `"expire_at":null`) {
		t.Fatalf("expected 200 clearing expire_at with null, got %d %s", st, string(rawClrExp))
	}

	// 3. Templates CRUD (List, Get, Update, Delete, 404).
	st, _, rawTpl := env.do(http.MethodPost, "/api/v1/admin/templates", env.jwt, map[string]any{
		"name":        "T5-Template",
		"client_type": protocol.ClientTypeMihomoUser,
		"content":     "proxies:\n  {{PROXY_NAMES}}",
	})
	if st != http.StatusCreated {
		t.Fatalf("create template failed: %d %s", st, string(rawTpl))
	}
	var tplResp struct {
		ID int64 `json:"id"`
	}
	if err := json.Unmarshal(rawTpl, &tplResp); err != nil {
		t.Fatal(err)
	}
	st, _, rawListTpl := env.do(http.MethodGet, "/api/v1/admin/templates", env.jwt, nil)
	if st != http.StatusOK || !strings.Contains(string(rawListTpl), "T5-Template") {
		t.Fatalf("GET /templates failed: %d %s", st, string(rawListTpl))
	}
	st, _, rawGetTpl := env.do(http.MethodGet, fmt.Sprintf("/api/v1/admin/templates/%d", tplResp.ID), env.jwt, nil)
	if st != http.StatusOK || !strings.Contains(string(rawGetTpl), "T5-Template") {
		t.Fatalf("GET /templates/%d failed: %d %s", tplResp.ID, st, string(rawGetTpl))
	}
	st, _, rawUpdTpl := env.do(http.MethodPut, fmt.Sprintf("/api/v1/admin/templates/%d", tplResp.ID), env.jwt, map[string]any{
		"name":        "T5-Template-Renamed",
		"client_type": protocol.ClientTypeMihomoUser,
		"content":     "proxies:\n  [{{PROXY_NAMES}}]",
	})
	if st != http.StatusOK || !strings.Contains(string(rawUpdTpl), "T5-Template-Renamed") {
		t.Fatalf("PUT /templates/%d failed: %d %s", tplResp.ID, st, string(rawUpdTpl))
	}
	st, _, _ = env.do(http.MethodDelete, fmt.Sprintf("/api/v1/admin/templates/%d", tplResp.ID), env.jwt, nil)
	if st != http.StatusOK && st != http.StatusNoContent {
		t.Fatalf("DELETE /templates/%d failed: %d", st, st)
	}
	st, _, _ = env.do(http.MethodGet, fmt.Sprintf("/api/v1/admin/templates/%d", tplResp.ID), env.jwt, nil)
	if st != http.StatusNotFound {
		t.Fatalf("expected 404 after deleting template, got %d", st)
	}

	// 4. Kernels list & snell-versions list.
	st, _, _ = env.do(http.MethodGet, "/api/v1/admin/kernels", env.jwt, nil)
	if st != http.StatusOK {
		t.Fatalf("GET /kernels failed: %d", st)
	}
	st, _, rawSV := env.do(http.MethodGet, "/api/v1/admin/kernels/snell-versions", env.jwt, nil)
	if st != http.StatusOK || !strings.Contains(string(rawSV), "v5") {
		t.Fatalf("GET /kernels/snell-versions failed: %d %s", st, string(rawSV))
	}

	// 5. Bug BUG-B1: Settings defaults include alert_user_expired=true & alert_user_quota_exhausted=true.
	st, _, rawSet := env.do(http.MethodGet, "/api/v1/admin/settings", env.jwt, nil)
	if st != http.StatusOK {
		t.Fatalf("GET /settings failed: %d %s", st, string(rawSet))
	}
	var settingsResp struct {
		AlertUserExpired        bool `json:"alert_user_expired"`
		AlertUserQuotaExhausted bool `json:"alert_user_quota_exhausted"`
	}
	if err := json.Unmarshal(rawSet, &settingsResp); err != nil {
		t.Fatal(err)
	}
	if !settingsResp.AlertUserExpired || !settingsResp.AlertUserQuotaExhausted {
		t.Fatalf("expected alert_user_expired & alert_user_quota_exhausted default true, got %+v", settingsResp)
	}

	// 6. Webhooks CRUD + Test + provider switch clears stale custom_template.
	whHits := 0
	whSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		whHits++
		w.WriteHeader(http.StatusOK)
	}))
	defer whSrv.Close()

	st, _, rawWH := env.do(http.MethodPost, "/api/v1/admin/webhooks", env.jwt, map[string]any{
		"name":              "Custom-Hook",
		"provider":          "custom",
		"url":               whSrv.URL,
		"subscribed_events": []string{"*"},
		"enabled":           true,
		"custom_template":   `{"target": {{jsonQuote .TargetName}}, "msg": {{jsonQuote .Message}}}`,
	})
	if st != http.StatusCreated {
		t.Fatalf("create custom webhook failed: %d %s", st, string(rawWH))
	}
	var whResp struct {
		ID             int64  `json:"id"`
		Provider       string `json:"provider"`
		CustomTemplate string `json:"custom_template"`
	}
	if err := json.Unmarshal(rawWH, &whResp); err != nil {
		t.Fatal(err)
	}
	if whResp.CustomTemplate == "" {
		t.Fatalf("expected custom_template populated on create, got empty")
	}

	st, _, rawListWH := env.do(http.MethodGet, "/api/v1/admin/webhooks", env.jwt, nil)
	if st != http.StatusOK || !strings.Contains(string(rawListWH), "Custom-Hook") {
		t.Fatalf("GET /webhooks failed: %d %s", st, string(rawListWH))
	}
	st, _, rawGetWH := env.do(http.MethodGet, fmt.Sprintf("/api/v1/admin/webhooks/%d", whResp.ID), env.jwt, nil)
	if st != http.StatusOK || !strings.Contains(string(rawGetWH), "Custom-Hook") {
		t.Fatalf("GET /webhooks/%d failed: %d %s", whResp.ID, st, string(rawGetWH))
	}
	st, _, rawTestWH := env.do(http.MethodPost, fmt.Sprintf("/api/v1/admin/webhooks/%d/test", whResp.ID), env.jwt, nil)
	if st != http.StatusOK || whHits != 1 {
		t.Fatalf("POST /webhooks/%d/test failed: status=%d hits=%d body=%s", whResp.ID, st, whHits, string(rawTestWH))
	}

	// Switch provider custom -> feishu: custom_template must be cleared and not resurrected on switch back.
	st, _, rawSw1 := env.do(http.MethodPut, fmt.Sprintf("/api/v1/admin/webhooks/%d", whResp.ID), env.jwt, map[string]any{
		"name":              "Custom-Hook",
		"provider":          "feishu",
		"url":               whSrv.URL,
		"subscribed_events": []string{"*"},
		"enabled":           true,
	})
	if st != http.StatusOK {
		t.Fatalf("switch webhook to feishu failed: %d %s", st, string(rawSw1))
	}
	var sw1 struct {
		Provider       string `json:"provider"`
		CustomTemplate string `json:"custom_template"`
	}
	if err := json.Unmarshal(rawSw1, &sw1); err != nil {
		t.Fatal(err)
	}
	if sw1.Provider != "feishu" || sw1.CustomTemplate != "" {
		t.Fatalf("expected custom_template cleared on feishu switch, got %+v", sw1)
	}
	st, _, rawSw2 := env.do(http.MethodPut, fmt.Sprintf("/api/v1/admin/webhooks/%d", whResp.ID), env.jwt, map[string]any{
		"name":              "Custom-Hook",
		"provider":          "custom",
		"url":               whSrv.URL,
		"subscribed_events": []string{"*"},
		"enabled":           true,
	})
	if st != http.StatusOK {
		t.Fatalf("switch webhook back to custom failed: %d %s", st, string(rawSw2))
	}
	var sw2 struct {
		CustomTemplate string `json:"custom_template"`
	}
	if err := json.Unmarshal(rawSw2, &sw2); err != nil {
		t.Fatal(err)
	}
	if sw2.CustomTemplate != "" {
		t.Fatalf("expected stale custom_template NOT resurrected when switching back to custom, got %q", sw2.CustomTemplate)
	}

	st, _, _ = env.do(http.MethodDelete, fmt.Sprintf("/api/v1/admin/webhooks/%d", whResp.ID), env.jwt, nil)
	if st != http.StatusOK && st != http.StatusNoContent {
		t.Fatalf("DELETE /webhooks/%d failed: %d", whResp.ID, st)
	}

	// 7. Daily traffic endpoint validation & date boundary branches.
	if err := env.store.UpsertAddDailyTraffic(context.Background(), "node", nodeResp.ID, "2026-11-20", 123, 456); err != nil {
		t.Fatal(err)
	}
	st, _, _ = env.do(http.MethodGet, "/api/v1/admin/traffic/daily?target_id=abc", env.jwt, nil)
	if st != http.StatusBadRequest {
		t.Fatalf("expected 400 for non-numeric target_id, got %d", st)
	}
	st, _, _ = env.do(http.MethodGet, "/api/v1/admin/traffic/daily?target_id=-5", env.jwt, nil)
	if st != http.StatusBadRequest {
		t.Fatalf("expected 400 for negative target_id, got %d", st)
	}
	st, _, rawOut := env.do(http.MethodGet, "/api/v1/admin/traffic/daily?from_date=2099-01-01", env.jwt, nil)
	if st != http.StatusOK || strings.TrimSpace(string(rawOut)) != "[]" {
		t.Fatalf("expected empty 200 [] for out-of-range from_date, got %d %s", st, string(rawOut))
	}
	st, _, rawIn := env.do(http.MethodGet, fmt.Sprintf("/api/v1/admin/traffic/daily?target_type=node&target_id=%d&from=2026-11-20&to=2026-11-20", nodeResp.ID), env.jwt, nil)
	if st != http.StatusOK || !strings.Contains(string(rawIn), `"rx_bytes":123`) {
		t.Fatalf("expected matching daily traffic row for boundary date, got %d %s", st, string(rawIn))
	}
}

func TestTier5_BugB5_SS2022ValidationRejectsBadCipherAndIPSK(t *testing.T) {
	env := newTestEnv(t, nil, "")

	cases := []struct {
		name string
		ss   protocol.SSConfig
	}{
		{
			name: "empty cipher",
			ss: protocol.SSConfig{
				Enabled: true, TCPPort: 25001, UDPPort: 25001,
				Cipher: "", IPSK: "Q0FOQVJZX1NTX0lQU0tfMQ==", STLSSNI: "example.invalid"},
		},
		{
			name: "unsupported cipher",
			ss: protocol.SSConfig{
				Enabled: true, TCPPort: 25002, UDPPort: 25002,
				Cipher: "aes-256-gcm", IPSK: "Q0FOQVJZX1NTX0lQU0tfMQ==", STLSSNI: "example.invalid"},
		},
		{
			name: "non-base64 ipsk",
			ss: protocol.SSConfig{
				Enabled: true, TCPPort: 25003, UDPPort: 25003,
				Cipher: "2022-blake3-aes-128-gcm", IPSK: "not-base64-ipsk", STLSSNI: "example.invalid"},
		},
		{
			name: "16B ipsk for aes-256-gcm",
			ss: protocol.SSConfig{
				Enabled: true, TCPPort: 25004, UDPPort: 25004,
				Cipher: "2022-blake3-aes-256-gcm", IPSK: "Q0FOQVJZX1NTX0lQU0tfMQ==", STLSSNI: "example.invalid"},
		},
		{
			name: "32B ipsk for aes-128-gcm",
			ss: protocol.SSConfig{
				Enabled: true, TCPPort: 25005, UDPPort: 25005,
				Cipher: "2022-blake3-aes-128-gcm", IPSK: "Q0FOQVJZX0YxNV9TU19JUFNLXzMyQllURVNfMDAwMDE=", STLSSNI: "example.invalid"},
		},
	}

	for _, tc := range cases {
		st, _, raw := env.do(http.MethodPost, "/api/v1/admin/nodes", env.jwt, map[string]any{
			"name":              "bad-" + tc.name,
			"entry_ip":          "198.51.100.55",
			"billing_reset_day": 1,
			"ss_config":         tc.ss,
		})
		if st != http.StatusBadRequest {
			t.Fatalf("%s: expected 400 on POST node, got %d %s", tc.name, st, string(raw))
		}
	}

	// Create valid node, then verify PUT rejects bad SS2022 key too.
	st, _, rawOK := env.do(http.MethodPost, "/api/v1/admin/nodes", env.jwt, map[string]any{
		"name":              "valid-ss",
		"entry_ip":          "198.51.100.56",
		"billing_reset_day": 1,
		"ss_config": protocol.SSConfig{
			Enabled: true, TCPPort: 25010, UDPPort: 25010,
			Cipher: "2022-blake3-aes-256-gcm",
			IPSK:   "Q0FOQVJZX0YxNV9TU19JUFNLXzMyQllURVNfMDAwMDE=", STLSSNI: "example.invalid"},
	})
	if st != http.StatusCreated {
		t.Fatalf("expected 201 for valid 32B SS2022 node, got %d %s", st, string(rawOK))
	}
	var created struct {
		ID int64 `json:"id"`
	}
	if err := json.Unmarshal(rawOK, &created); err != nil {
		t.Fatal(err)
	}
	st, _, rawPutBad := env.do(http.MethodPut, fmt.Sprintf("/api/v1/admin/nodes/%d", created.ID), env.jwt, map[string]any{
		"ss_config": protocol.SSConfig{
			Enabled: true, TCPPort: 25010, UDPPort: 25010,
			Cipher: "2022-blake3-aes-256-gcm",
			IPSK:   "wrong-length-or-not-base64", STLSSNI: "example.invalid"},
	})
	if st != http.StatusBadRequest {
		t.Fatalf("expected 400 on PUT invalid SS2022 iPSK, got %d %s", st, string(rawPutBad))
	}
}

func TestTier5_BugB7_CustomWebhookTemplateRejectsUnescapedJSONInterpolation(t *testing.T) {
	env := newTestEnv(t, nil, "")

	badTemplates := []string{
		`{"target": "{{.TargetName}}"}`,
		`{"title": "{{.Title}}"}`,
		`{"msg": "{{.Message}}"}`,
		`{"detail": "{{.Detail}}"}`,
	}
	for _, tpl := range badTemplates {
		st, _, raw := env.do(http.MethodPost, "/api/v1/admin/webhooks", env.jwt, map[string]any{
			"name":              "Bad-Tpl",
			"provider":          "custom",
			"url":               "https://example.com/hook",
			"subscribed_events": []string{"*"},
			"enabled":           true,
			"custom_template":   tpl,
		})
		if st != http.StatusBadRequest {
			t.Fatalf("expected 400 for unescaped template %s, got %d %s", tpl, st, string(raw))
		}
		if !strings.Contains(string(raw), "jsonEscape") {
			t.Fatalf("expected jsonEscape hint in error for %s, got %s", tpl, string(raw))
		}
	}

	// Proper escaping with jsonEscape / jsonQuote must be accepted.
	st, _, rawGood := env.do(http.MethodPost, "/api/v1/admin/webhooks", env.jwt, map[string]any{
		"name":              "Good-Tpl",
		"provider":          "custom",
		"url":               "https://example.com/hook",
		"subscribed_events": []string{"*"},
		"enabled":           true,
		"custom_template":   `{"target":"{{jsonEscape .TargetName}}","title":{{jsonQuote .Title}},"msg":"{{jsonEscape .Message}}","detail":{{jsonQuote .Detail}}}`,
	})
	if st != http.StatusCreated {
		t.Fatalf("expected 201 for properly escaped custom template, got %d %s", st, string(rawGood))
	}
}

func TestTier5_BugB4_DeleteNodeEvictsActiveAgentWS(t *testing.T) {
	env := newTestEnv(t, nil, "")

	st, _, rawN := env.do(http.MethodPost, "/api/v1/admin/nodes", env.jwt, map[string]any{
		"name":              "Evict-Node",
		"entry_ip":          "198.51.100.77",
		"billing_reset_day": 1,
		"snell_config": protocol.SnellConfig{
			Enabled: true, Version: "v5", PublicPort: 2443, InnerPort: 31001, PSK: "evict-psk", STLSPassword: "test-only-stls", STLSSNI: "example.invalid"},
	})
	if st != http.StatusCreated {
		t.Fatalf("create node failed: %d %s", st, string(rawN))
	}
	var node struct {
		ID        int64  `json:"id"`
		NodeToken string `json:"node_token"`
	}
	if err := json.Unmarshal(rawN, &node); err != nil {
		t.Fatal(err)
	}

	wsURL := "ws" + strings.TrimPrefix(env.srv.URL, "http") + "/api/v1/agent/ws"
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, _, err := websocket.Dial(ctx, wsURL, &websocket.DialOptions{
		HTTPHeader: http.Header{"Authorization": []string{"Bearer " + node.NodeToken}},
	})
	if err != nil {
		t.Fatalf("dial agent ws: %v", err)
	}
	defer conn.CloseNow()

	// Wait until hub registers the online session.
	deadline := time.Now().Add(2 * time.Second)
	for !env.hub.IsOnline(node.ID) && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if !env.hub.IsOnline(node.ID) {
		t.Fatal("expected node to register online on hub")
	}

	// Read initial sync frame so connection setup finishes before deletion.
	if _, _, err := conn.Read(ctx); err != nil {
		t.Fatalf("read initial sync frame: %v", err)
	}

	// Read frames until deletion closes the WS.
	closedCh := make(chan error, 1)
	go func() {
		for {
			_, _, rerr := conn.Read(ctx)
			if rerr != nil {
				closedCh <- rerr
				return
			}
		}
	}()

	st, _, rawDel := env.do(http.MethodDelete, fmt.Sprintf("/api/v1/admin/nodes/%d", node.ID), env.jwt, nil)
	if st != http.StatusOK && st != http.StatusNoContent {
		t.Fatalf("DELETE /admin/nodes/%d failed: %d %s", node.ID, st, string(rawDel))
	}

	if env.hub.IsOnline(node.ID) {
		t.Fatalf("expected node %d to be immediately evicted from hub after DELETE", node.ID)
	}
	select {
	case rerr := <-closedCh:
		if rerr == nil {
			t.Fatal("expected non-nil read error after eviction")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for deleted node WS connection to close")
	}
}

func TestTier5_BugB8_UpdateUserConflictDoesNotMutateNodeAccess(t *testing.T) {
	env := newTestEnv(t, nil, "")

	createNode := func(name string, port int) (int64, string) {
		t.Helper()
		st, _, raw := env.do(http.MethodPost, "/api/v1/admin/nodes", env.jwt, map[string]any{
			"name":              name,
			"entry_ip":          "198.51.100.88",
			"billing_reset_day": 1,
			"ss_config": protocol.SSConfig{
				Enabled: true, TCPPort: port, UDPPort: port,
				Cipher: "2022-blake3-aes-128-gcm",
				IPSK:   "Q0FOQVJZX1NTX0lQU0tfMQ==", STLSSNI: "example.invalid"},
		})
		if st != http.StatusCreated {
			t.Fatalf("create node %s: %d %s", name, st, string(raw))
		}
		var resp struct {
			ID        int64  `json:"id"`
			NodeToken string `json:"node_token"`
		}
		if err := json.Unmarshal(raw, &resp); err != nil {
			t.Fatal(err)
		}
		return resp.ID, resp.NodeToken
	}

	n1ID, n1Tok := createNode("B8-Node-1", 26001)
	n2ID, n2Tok := createNode("B8-Node-2", 26002)

	conn1 := env.dialAgent(n1Tok)
	conn2 := env.dialAgent(n2Tok)
	_ = readEnv(t, conn1) // initial sync on connect
	_ = readEnv(t, conn2) // initial sync on connect

	createUser := func(username string, quota int64, nodeIDs []int64) int64 {
		t.Helper()
		st, _, raw := env.do(http.MethodPost, "/api/v1/admin/users", env.jwt, map[string]any{
			"username":            username,
			"traffic_quota_bytes": quota,
			"node_ids":            nodeIDs,
		})
		if st != http.StatusCreated {
			t.Fatalf("create user %s: %d %s", username, st, string(raw))
		}
		var u struct {
			ID int64 `json:"id"`
		}
		if err := json.Unmarshal(raw, &u); err != nil {
			t.Fatal(err)
		}
		return u.ID
	}

	_ = createUser("alice", 1024, []int64{n1ID})
	_ = readEnv(t, conn1) // config_sync after alice created
	bobID := createUser("bob", 2048, []int64{n1ID})
	_ = readEnv(t, conn1) // config_sync after bob created

	// Continuous readers on conn1/conn2 to verify no spurious config_sync on failed PUTs.
	readCh := func(conn *websocket.Conn) <-chan protocol.Envelope {
		ch := make(chan protocol.Envelope, 8)
		go func() {
			for {
				_, data, err := conn.Read(context.Background())
				if err != nil {
					return
				}
				var envMsg protocol.Envelope
				if err := json.Unmarshal(data, &envMsg); err == nil {
					ch <- envMsg
				}
			}
		}()
		return ch
	}
	ch1 := readCh(conn1)
	ch2 := readCh(conn2)

	n1Before, err := env.store.GetNodeByID(context.Background(), n1ID)
	if err != nil {
		t.Fatal(err)
	}
	n2Before, err := env.store.GetNodeByID(context.Background(), n2ID)
	if err != nil {
		t.Fatal(err)
	}

	// 1. Conflicting username + modified node_ids -> 409 Conflict, node access must NOT change.
	st, _, rawConflict := env.do(http.MethodPut, fmt.Sprintf("/api/v1/admin/users/%d", bobID), env.jwt, map[string]any{
		"username": "alice",
		"node_ids": []int64{n2ID},
	})
	if st != http.StatusConflict {
		t.Fatalf("expected 409 Conflict on duplicate username, got %d %s", st, string(rawConflict))
	}

	st, _, rawNodes := env.do(http.MethodGet, fmt.Sprintf("/api/v1/admin/users/%d/nodes", bobID), env.jwt, nil)
	if st != http.StatusOK {
		t.Fatalf("GET /admin/users/%d/nodes failed: %d %s", bobID, st, string(rawNodes))
	}
	var nodesResp struct {
		NodeIDs []int64 `json:"node_ids"`
	}
	if err := json.Unmarshal(rawNodes, &nodesResp); err != nil {
		t.Fatal(err)
	}
	if len(nodesResp.NodeIDs) != 1 || nodesResp.NodeIDs[0] != n1ID {
		t.Fatalf("expected bob node_ids preserved as [%d] after 409 conflict, got %v", n1ID, nodesResp.NodeIDs)
	}

	// 2. Invalid node_id FK + modified user fields -> 400 Bad Request, user fields AND node_ids preserved.
	st, _, rawFK := env.do(http.MethodPut, fmt.Sprintf("/api/v1/admin/users/%d", bobID), env.jwt, map[string]any{
		"username":            "bob-should-rollback",
		"traffic_quota_bytes": 99999,
		"node_ids":            []int64{999999},
	})
	if st != http.StatusBadRequest {
		t.Fatalf("expected 400 on invalid node_ids FK, got %d %s", st, string(rawFK))
	}
	st, _, rawBob := env.do(http.MethodGet, fmt.Sprintf("/api/v1/admin/users/%d", bobID), env.jwt, nil)
	if st != http.StatusOK {
		t.Fatalf("GET /admin/users/%d failed: %d %s", bobID, st, string(rawBob))
	}
	var bobResp struct {
		Username          string  `json:"username"`
		TrafficQuotaBytes int64   `json:"traffic_quota_bytes"`
		NodeIDs           []int64 `json:"node_ids"`
	}
	if err := json.Unmarshal(rawBob, &bobResp); err != nil {
		t.Fatal(err)
	}
	if bobResp.Username != "bob" || bobResp.TrafficQuotaBytes != 2048 || len(bobResp.NodeIDs) != 1 || bobResp.NodeIDs[0] != n1ID {
		t.Fatalf("expected bob fully intact after FK rollback, got %+v", bobResp)
	}

	// Neither node's config_revision should bump and neither WS should receive config_sync.
	n1AfterFail, _ := env.store.GetNodeByID(context.Background(), n1ID)
	n2AfterFail, _ := env.store.GetNodeByID(context.Background(), n2ID)
	if n1AfterFail.ConfigRevision != n1Before.ConfigRevision || n2AfterFail.ConfigRevision != n2Before.ConfigRevision {
		t.Fatalf("expected config_revision unchanged on rejected PUTs: n1 %d->%d n2 %d->%d",
			n1Before.ConfigRevision, n1AfterFail.ConfigRevision, n2Before.ConfigRevision, n2AfterFail.ConfigRevision)
	}
	select {
	case msg := <-ch1:
		t.Fatalf("unexpected WS frame on node 1 after rejected PUT: %+v", msg)
	case msg := <-ch2:
		t.Fatalf("unexpected WS frame on node 2 after rejected PUT: %+v", msg)
	case <-time.After(100 * time.Millisecond):
	}

	// 3. Valid PUT updates username + node_ids atomically and syncs both old (n1) and new (n2) nodes.
	st, _, rawOK := env.do(http.MethodPut, fmt.Sprintf("/api/v1/admin/users/%d", bobID), env.jwt, map[string]any{
		"username": "bob-v2",
		"node_ids": []int64{n2ID},
	})
	if st != http.StatusOK {
		t.Fatalf("expected 200 on valid PUT, got %d %s", st, string(rawOK))
	}
	if err := json.Unmarshal(rawOK, &bobResp); err != nil {
		t.Fatal(err)
	}
	if bobResp.Username != "bob-v2" || len(bobResp.NodeIDs) != 1 || bobResp.NodeIDs[0] != n2ID {
		t.Fatalf("unexpected updated bob DTO: %+v", bobResp)
	}

	n1AfterOK, _ := env.store.GetNodeByID(context.Background(), n1ID)
	n2AfterOK, _ := env.store.GetNodeByID(context.Background(), n2ID)
	if n1AfterOK.ConfigRevision != n1Before.ConfigRevision+1 || n2AfterOK.ConfigRevision != n2Before.ConfigRevision+1 {
		t.Fatalf("expected config_revision incremented on both n1 and n2: n1 %d->%d n2 %d->%d",
			n1Before.ConfigRevision, n1AfterOK.ConfigRevision, n2Before.ConfigRevision, n2AfterOK.ConfigRevision)
	}

	var sync1, sync2 protocol.ServerConfigSync
	select {
	case msg := <-ch1:
		if err := msg.DecodePayload(&sync1); err != nil {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for config_sync on node 1")
	}
	select {
	case msg := <-ch2:
		if err := msg.DecodePayload(&sync2); err != nil {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for config_sync on node 2")
	}
	if len(sync1.SS.Users) != 1 || sync1.SS.Users[0].Username != "alice" {
		t.Fatalf("expected node 1 to only have alice after move, got %+v", sync1.SS.Users)
	}
	if len(sync2.SS.Users) != 1 || sync2.SS.Users[0].Username != "bob-v2" {
		t.Fatalf("expected node 2 to have bob-v2 after move, got %+v", sync2.SS.Users)
	}
}

func TestUserTrafficBreakdownAndServerChanWebhookAPI(t *testing.T) {
	ctx := context.Background()
	env := newTestEnv(t, nil, "")

	n1 := &store.Node{Name: "Node-Small", RegionTag: "HK", TokenHash: "h_bk_1", Enabled: true, Status: protocol.NodeStatusOnline}
	n2 := &store.Node{Name: "Node-Large", RegionTag: "SG", TokenHash: "h_bk_2", Enabled: true, Status: protocol.NodeStatusOnline}
	if err := env.store.CreateNode(ctx, n1); err != nil {
		t.Fatal(err)
	}
	if err := env.store.CreateNode(ctx, n2); err != nil {
		t.Fatal(err)
	}
	u := &store.User{
		Username:        "alice_bk",
		Enabled:         true,
		SubToken:        "sub_bk_1",
		SSUPSK16:        "AAAAAAAAAAAAAAAAAAAAAA==",
		SSUPSK32:        "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
		STLSPassword:    "pw",
		BillingResetDay: 1,
	}
	if err := env.store.CreateUser(ctx, u); err != nil {
		t.Fatal(err)
	}

	if _, err := env.store.ApplyTrafficDeltas(ctx, n1.ID, 100, 200, []protocol.UserTrafficDelta{
		{UserID: u.ID, UpBytes: 300, DownBytes: 700},
	}, "2026-11-24"); err != nil {
		t.Fatal(err)
	}
	if _, err := env.store.ApplyTrafficDeltas(ctx, n2.ID, 500, 600, []protocol.UserTrafficDelta{
		{UserID: u.ID, UpBytes: 2000, DownBytes: 8000},
	}, "2026-11-24"); err != nil {
		t.Fatal(err)
	}

	st, _, rawBk := env.do(http.MethodGet, fmt.Sprintf("/api/v1/admin/users/%d/traffic-breakdown", u.ID), env.jwt, nil)
	if st != http.StatusOK {
		t.Fatalf("GET traffic-breakdown failed: %d %s", st, string(rawBk))
	}
	var bkResp struct {
		UserID     int64                        `json:"user_id"`
		Username   string                       `json:"username"`
		TotalBytes int64                        `json:"total_bytes"`
		Items      []store.UserNodeTrafficEntry `json:"items"`
	}
	if err := json.Unmarshal(rawBk, &bkResp); err != nil {
		t.Fatal(err)
	}
	if bkResp.UserID != u.ID || bkResp.Username != "alice_bk" || bkResp.TotalBytes != 11000 {
		t.Fatalf("unexpected breakdown header: %+v", bkResp)
	}
	if len(bkResp.Items) != 2 || bkResp.Items[0].NodeID != n2.ID || bkResp.Items[0].TotalBytes != 10000 ||
		bkResp.Items[1].NodeID != n1.ID || bkResp.Items[1].TotalBytes != 1000 {
		t.Fatalf("expected descending per-node breakdown [Node-Large(10000), Node-Small(1000)], got %+v", bkResp.Items)
	}

	// Reset clears user breakdown too.
	st, _, _ = env.do(http.MethodPost, fmt.Sprintf("/api/v1/admin/users/%d/reset-traffic", u.ID), env.jwt, nil)
	if st != http.StatusOK {
		t.Fatalf("reset traffic failed: %d", st)
	}
	st, _, rawBkAfter := env.do(http.MethodGet, fmt.Sprintf("/api/v1/admin/users/%d/traffic-breakdown", u.ID), env.jwt, nil)
	if st != http.StatusOK {
		t.Fatalf("GET breakdown after reset failed: %d", st)
	}
	if err := json.Unmarshal(rawBkAfter, &bkResp); err != nil {
		t.Fatal(err)
	}
	if len(bkResp.Items) != 0 {
		t.Fatalf("expected empty breakdown after reset, got %+v", bkResp.Items)
	}

	// ServerChan webhook creation via API
	st, _, rawWh := env.do(http.MethodPost, "/api/v1/admin/webhooks", env.jwt, map[string]any{
		"name":              "ServerChanAlert",
		"provider":          "serverchan",
		"url":               "https://sctapi.ftqq.com/SCT123.send",
		"secret":            "ShadowOrbit",
		"subscribed_events": []string{"*"},
		"enabled":           true,
	})
	if st != http.StatusCreated {
		t.Fatalf("create serverchan webhook failed: %d %s", st, string(rawWh))
	}
}

func TestTrafficLogsAndDockerImageSettingsAPI(t *testing.T) {
	env := newTestEnv(t, nil, "")
	ctx := context.Background()

	// Seed defaults verification via GET /api/v1/admin/settings
	st, _, rawSet := env.do(http.MethodGet, "/api/v1/admin/settings", env.jwt, nil)
	if st != http.StatusOK {
		t.Fatalf("GET settings: %d %s", st, string(rawSet))
	}
	var setDTO struct {
		AgentDockerImage     string `json:"agent_docker_image"`
		GitHubProxy          string `json:"github_proxy"`
		TrafficLogMaxEntries int    `json:"traffic_log_max_entries"`
	}
	if err := json.Unmarshal(rawSet, &setDTO); err != nil {
		t.Fatal(err)
	}
	if setDTO.AgentDockerImage != "saitomikuya/shadoworbit-agent:v1.4.0" || setDTO.GitHubProxy != "" || setDTO.TrafficLogMaxEntries != 10000 {
		t.Fatalf("unexpected default docker/log settings: %+v", setDTO)
	}

	// Reject invalid docker image / github_proxy / log cap
	st, _, _ = env.do(http.MethodPut, "/api/v1/admin/settings", env.jwt, map[string]any{"agent_docker_image": "bad image; rm -rf /"})
	if st != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid agent_docker_image, got %d", st)
	}
	st, _, _ = env.do(http.MethodPut, "/api/v1/admin/settings", env.jwt, map[string]any{"github_proxy": "ftp://bad-proxy.example.com"})
	if st != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid github_proxy, got %d", st)
	}
	st, _, rawProxyUpd := env.do(http.MethodPut, "/api/v1/admin/settings", env.jwt, map[string]any{"github_proxy": "https://ghfast.top/"})
	if st != http.StatusOK || !strings.Contains(string(rawProxyUpd), `"github_proxy":"https://ghfast.top/"`) {
		t.Fatalf("expected valid github_proxy update, got st=%d body=%s", st, string(rawProxyUpd))
	}
	st, _, _ = env.do(http.MethodPut, "/api/v1/admin/settings", env.jwt, map[string]any{"traffic_log_max_entries": 50})
	if st != http.StatusBadRequest {
		t.Fatalf("expected 400 for traffic_log_max_entries=50, got %d", st)
	}

	// Update custom agent_docker_image and verify reflected in node install-cmd
	customImage := "registry.example.com/saitomikuya/shadoworbit-agent:v2"
	st, _, rawUpd := env.do(http.MethodPut, "/api/v1/admin/settings", env.jwt, map[string]any{
		"agent_docker_image": customImage,
	})
	if st != http.StatusOK || !strings.Contains(string(rawUpd), customImage) {
		t.Fatalf("PUT agent_docker_image failed: %d %s", st, string(rawUpd))
	}

	st, _, rawNode := env.do(http.MethodPost, "/api/v1/admin/nodes", env.jwt, map[string]any{"name": "Docker-Node", "region_tag": "SG", "enabled": true})
	if st != http.StatusCreated {
		t.Fatalf("create node failed: %d %s", st, string(rawNode))
	}
	var createdNode struct {
		ID int64 `json:"id"`
	}
	_ = json.Unmarshal(rawNode, &createdNode)

	st, _, rawCmd := env.do(http.MethodGet, fmt.Sprintf("/api/v1/admin/nodes/%d/install-cmd", createdNode.ID), env.jwt, nil)
	if st != http.StatusOK || !strings.Contains(string(rawCmd), customImage) {
		t.Fatalf("install-cmd did not reflect custom docker image: %d %s", st, string(rawCmd))
	}

	// Populate per-minute traffic logs across 2 nodes and verify /api/v1/admin/traffic/logs + pruning on limit lower
	st, _, rawNode2 := env.do(http.MethodPost, "/api/v1/admin/nodes", env.jwt, map[string]any{"name": "Log-Node-B", "region_tag": "JP", "enabled": true})
	if st != http.StatusCreated {
		t.Fatalf("create node2 failed: %d %s", st, string(rawNode2))
	}
	var node2 struct {
		ID int64 `json:"id"`
	}
	_ = json.Unmarshal(rawNode2, &node2)

	u := &store.User{
		Username:        "alice_logs",
		Enabled:         true,
		SubToken:        "sub_logs_1",
		SSUPSK16:        "AAAAAAAAAAAAAAAAAAAAAA==",
		SSUPSK32:        "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
		STLSPassword:    "pw",
		BillingResetDay: 1,
	}
	if err := env.store.CreateUser(ctx, u); err != nil {
		t.Fatal(err)
	}

	for m := 0; m < 105; m++ {
		ts := time.Date(2026, 11, 24, 10, 0, 0, 0, time.UTC).Add(time.Duration(m) * time.Minute)
		targetNID := createdNode.ID
		if m%2 == 1 {
			targetNID = node2.ID
		}
		if _, err := env.store.ApplyTrafficDeltasAt(ctx, targetNID, 10, 20, []protocol.UserTrafficDelta{
			{UserID: u.ID, UpBytes: 100, DownBytes: 200},
		}, ts); err != nil {
			t.Fatal(err)
		}
	}

	st, _, rawLogs := env.do(http.MethodGet, fmt.Sprintf("/api/v1/admin/traffic/logs?node_id=%d", node2.ID), env.jwt, nil)
	if st != http.StatusOK {
		t.Fatalf("GET traffic/logs failed: %d %s", st, string(rawLogs))
	}
	var logsResp struct {
		Items       []store.TrafficUsageLog `json:"items"`
		MaxEntries  int                     `json:"max_entries"`
		TotalStored int64                   `json:"total_stored"`
	}
	if err := json.Unmarshal(rawLogs, &logsResp); err != nil {
		t.Fatal(err)
	}
	if logsResp.TotalStored != 105 || logsResp.MaxEntries != 10000 || len(logsResp.Items) == 0 {
		t.Fatalf("unexpected traffic logs response: total=%d max=%d len=%d", logsResp.TotalStored, logsResp.MaxEntries, len(logsResp.Items))
	}
	for _, item := range logsResp.Items {
		if item.NodeID != node2.ID || item.NodeName != "Log-Node-B" || item.Username != "alice_logs" {
			t.Fatalf("unexpected item in node2 filter: %+v", item)
		}
	}

	// Lower limit to 100 and verify immediate pruning on settings update
	st, _, _ = env.do(http.MethodPut, "/api/v1/admin/settings", env.jwt, map[string]any{"traffic_log_max_entries": 100})
	if st != http.StatusOK {
		t.Fatalf("PUT traffic_log_max_entries=100 failed: %d", st)
	}
	st, _, rawLogsAfter := env.do(http.MethodGet, "/api/v1/admin/traffic/logs?limit=10", env.jwt, nil)
	if st != http.StatusOK {
		t.Fatalf("GET traffic/logs after prune failed: %d", st)
	}
	_ = json.Unmarshal(rawLogsAfter, &logsResp)
	if logsResp.TotalStored != 100 || logsResp.MaxEntries != 100 || len(logsResp.Items) != 10 {
		t.Fatalf("expected total_stored=100, max=100, len=10 after prune, got %+v", logsResp)
	}

	// Admin Snell traffic API & reset
	tsAdmin := time.Date(2026, 11, 24, 12, 0, 5, 0, time.UTC)
	if err := env.store.RecordAdminSnellTraffic(ctx, node2.ID, 65536, tsAdmin); err != nil {
		t.Fatal(err)
	}
	st, _, rawAdminTraffic := env.do(http.MethodGet, "/api/v1/admin/admin-traffic", env.jwt, nil)
	if st != http.StatusOK {
		t.Fatalf("GET admin-traffic failed: %d %s", st, string(rawAdminTraffic))
	}
	var adminTrafficResp struct {
		Username   string                        `json:"username"`
		TotalBytes int64                         `json:"total_bytes"`
		Items      []store.AdminNodeTrafficEntry `json:"items"`
	}
	if err := json.Unmarshal(rawAdminTraffic, &adminTrafficResp); err != nil {
		t.Fatal(err)
	}
	if adminTrafficResp.Username != "admin" || adminTrafficResp.TotalBytes != 65536 ||
		len(adminTrafficResp.Items) != 1 || adminTrafficResp.Items[0].NodeID != node2.ID {
		t.Fatalf("unexpected GET admin-traffic response: %+v", adminTrafficResp)
	}

	st, _, _ = env.do(http.MethodPost, "/api/v1/admin/admin-traffic/reset", env.jwt, nil)
	if st != http.StatusOK {
		t.Fatalf("POST admin-traffic/reset failed: %d", st)
	}
	st, _, rawAdminReset := env.do(http.MethodGet, "/api/v1/admin/admin-traffic", env.jwt, nil)
	if st != http.StatusOK {
		t.Fatal(st)
	}
	_ = json.Unmarshal(rawAdminReset, &adminTrafficResp)
	if adminTrafficResp.TotalBytes != 0 || len(adminTrafficResp.Items) != 0 {
		t.Fatalf("expected admin traffic 0 after reset, got %+v", adminTrafficResp)
	}

	// Verify user_id filtering (including user_id=0 for Admin Snell) and merge=true session merging
	tsMergeBase := time.Date(2026, 11, 25, 14, 0, 0, 0, time.UTC)
	for _, m := range []int{0, 2, 4} {
		if _, err := env.store.ApplyTrafficDeltasAt(ctx, createdNode.ID, 1, 1, []protocol.UserTrafficDelta{
			{UserID: u.ID, UpBytes: 50, DownBytes: 150},
		}, tsMergeBase.Add(time.Duration(m)*time.Minute)); err != nil {
			t.Fatal(err)
		}
	}
	if err := env.store.RecordAdminSnellTraffic(ctx, createdNode.ID, 4096, tsMergeBase.Add(1*time.Minute)); err != nil {
		t.Fatal(err)
	}

	st, _, rawUserMerged := env.do(http.MethodGet, fmt.Sprintf("/api/v1/admin/traffic/logs?node_id=%d&user_id=%d&merge=true&from=%s&to=%s",
		createdNode.ID, u.ID, url.QueryEscape("2026-11-25T14:00:00Z"), url.QueryEscape("2026-11-25T14:10:00Z")), env.jwt, nil)
	if st != http.StatusOK {
		t.Fatalf("GET merged traffic/logs failed: %d %s", st, string(rawUserMerged))
	}
	_ = json.Unmarshal(rawUserMerged, &logsResp)
	if len(logsResp.Items) != 1 || logsResp.Items[0].StartTime != "2026-11-25T14:00:00Z" ||
		logsResp.Items[0].EndTime != "2026-11-25T14:04:00Z" || logsResp.Items[0].RxBytes != 450 || logsResp.Items[0].TxBytes != 150 {
		t.Fatalf("unexpected merged user logs response: %+v", logsResp.Items)
	}

	st, _, rawAdminLogs := env.do(http.MethodGet, fmt.Sprintf("/api/v1/admin/traffic/logs?node_id=%d&user_id=0&merge=true&from=%s&to=%s",
		createdNode.ID, url.QueryEscape("2026-11-25T14:00:00Z"), url.QueryEscape("2026-11-25T14:10:00Z")), env.jwt, nil)
	if st != http.StatusOK {
		t.Fatalf("GET admin user_id=0 traffic/logs failed: %d %s", st, string(rawAdminLogs))
	}
	_ = json.Unmarshal(rawAdminLogs, &logsResp)
	if len(logsResp.Items) != 1 || logsResp.Items[0].UserID != 0 || logsResp.Items[0].RxBytes != 4096 {
		t.Fatalf("unexpected admin user_id=0 filtered logs: %+v", logsResp.Items)
	}

	// Reject invalid user_id / merge query params
	if st, _, _ = env.do(http.MethodGet, "/api/v1/admin/traffic/logs?user_id=-1", env.jwt, nil); st != http.StatusBadRequest {
		t.Fatalf("expected 400 on negative user_id, got %d", st)
	}
	if st, _, _ = env.do(http.MethodGet, "/api/v1/admin/traffic/logs?merge=invalid", env.jwt, nil); st != http.StatusBadRequest {
		t.Fatalf("expected 400 on invalid merge, got %d", st)
	}
}

func TestDefaultTFOAndAutoGrantNewSSNodeToExistingUsers(t *testing.T) {
	env := newTestEnv(t, nil, "")

	// 1. Create an existing user first (with no nodes initially).
	st, _, rawU := env.do(http.MethodPost, "/api/v1/admin/users", env.jwt, map[string]any{
		"username": "existing_sub_user",
	})
	if st != http.StatusCreated {
		t.Fatalf("create user failed: %d %s", st, string(rawU))
	}
	var existingUser struct {
		ID       int64  `json:"id"`
		SubToken string `json:"sub_token"`
	}
	_ = json.Unmarshal(rawU, &existingUser)

	// 2. Create a new node omitting tfo on both snell_config and ss_config -> both must default to true.
	//    Since ss_config.enabled == true, existing_sub_user must automatically receive access to it.
	st, _, rawN1 := env.do(http.MethodPost, "/api/v1/admin/nodes", env.jwt, map[string]any{
		"name":      "AutoGrant-DefaultTFO",
		"public_ip": "198.51.100.88",
		"snell_config": map[string]any{
			"enabled":       true,
			"version":       "v5",
			"public_port":   18443,
			"inner_port":    18444,
			"psk":           "snellpsk123",
			"obfs":          "off",
			"stls_password": "stlspwd123",
			"stls_sni":      "gateway.icloud.com",
		},
		"ss_config": map[string]any{
			"enabled":  true,
			"tcp_port": 28443,
			"udp_port": 28444,
			"cipher":   protocol.CipherAES128GCM,
			"ipsk":     "AAAAAAAAAAAAAAAAAAAAAA==",
			"stls_sni": "swdist.apple.com",
		},
	})
	if st != http.StatusCreated {
		t.Fatalf("create node 1 failed: %d %s", st, string(rawN1))
	}
	var n1 struct {
		ID          int64                `json:"id"`
		NodeToken   string               `json:"node_token"`
		SnellConfig protocol.SnellConfig `json:"snell_config"`
		SSConfig    protocol.SSConfig    `json:"ss_config"`
	}
	if err := json.Unmarshal(rawN1, &n1); err != nil {
		t.Fatal(err)
	}
	if !n1.SnellConfig.TFO || !n1.SSConfig.TFO {
		t.Fatalf("expected snell_config.tfo and ss_config.tfo to default true, got snell=%v ss=%v", n1.SnellConfig.TFO, n1.SSConfig.TFO)
	}

	// Verify existing user now has n1.ID in GET /api/v1/admin/users and in /s/u/<token>
	st, _, rawUsers := env.do(http.MethodGet, "/api/v1/admin/users", env.jwt, nil)
	if st != http.StatusOK {
		t.Fatalf("list users failed: %d %s", st, string(rawUsers))
	}
	var listedUsers []struct {
		ID      int64   `json:"id"`
		NodeIDs []int64 `json:"node_ids"`
	}
	if err := json.Unmarshal(rawUsers, &listedUsers); err != nil {
		t.Fatal(err)
	}
	if len(listedUsers) != 1 || len(listedUsers[0].NodeIDs) != 1 || listedUsers[0].NodeIDs[0] != n1.ID {
		t.Fatalf("expected existing user to auto-receive node %d, got %+v", n1.ID, listedUsers)
	}

	st, _, rawSub := env.do(http.MethodGet, "/s/u/"+existingUser.SubToken+"?target=surge&mode=proxy", "", nil)
	if st != http.StatusOK || !strings.Contains(string(rawSub), "AutoGrant-DefaultTFO = ss,") || !strings.Contains(string(rawSub), "tfo=true") {
		t.Fatalf("expected existing user subscription to include new SS node with tfo=true, got %d %s", st, string(rawSub))
	}

	// 3. Connect agent 1, verify initial config_sync has ss.tfo=true, then toggle ss_config.tfo=false via PUT
	//    and confirm both config_sync and /s/u/<token> reflect tfo=false.
	conn1 := env.dialAgent(n1.NodeToken)
	sync1Env := readEnv(t, conn1)
	var sync1 protocol.ServerConfigSync
	if err := sync1Env.DecodePayload(&sync1); err != nil {
		t.Fatal(err)
	}
	if !sync1.Snell.TFO || !sync1.SS.TFO || len(sync1.SS.Users) != 1 {
		t.Fatalf("unexpected initial sync payload: snell.tfo=%v ss.tfo=%v users=%d", sync1.Snell.TFO, sync1.SS.TFO, len(sync1.SS.Users))
	}

	n1.SSConfig.TFO = false
	st, _, rawUpd := env.do(http.MethodPut, fmt.Sprintf("/api/v1/admin/nodes/%d", n1.ID), env.jwt, map[string]any{
		"ss_config": n1.SSConfig,
	})
	if st != http.StatusOK {
		t.Fatalf("update node ss_config.tfo=false failed: %d %s", st, string(rawUpd))
	}
	sync2Env := readEnv(t, conn1)
	var sync2 protocol.ServerConfigSync
	if err := sync2Env.DecodePayload(&sync2); err != nil {
		t.Fatal(err)
	}
	if sync2.SS.TFO {
		t.Fatalf("expected synced ss.tfo=false after PUT, got true")
	}
	st, _, rawSubOff := env.do(http.MethodGet, "/s/u/"+existingUser.SubToken+"?target=surge&mode=proxy", "", nil)
	if st != http.StatusOK || !strings.Contains(string(rawSubOff), "tfo=false") {
		t.Fatalf("expected surge user sub to reflect tfo=false after toggle, got %d %s", st, string(rawSubOff))
	}

	// 4. Create a second node with explicit tfo=false and ss_config.enabled=false:
	//    explicit false must be honored, and existing user must NOT be auto-granted node 2.
	st, _, rawN2 := env.do(http.MethodPost, "/api/v1/admin/nodes", env.jwt, map[string]any{
		"name":      "SnellOnly-ExplicitTFOFalse",
		"public_ip": "198.51.100.99",
		"snell_config": map[string]any{
			"public_port": 8443, "psk": "test-psk", "stls_password": "test-secret", "stls_sni": "example.invalid",
			"enabled": true,
			"tfo":     false,
		},
		"ss_config": map[string]any{
			"enabled": false,
			"tfo":     false,
		},
	})
	if st != http.StatusCreated {
		t.Fatalf("create node 2 failed: %d %s", st, string(rawN2))
	}
	var n2 struct {
		ID          int64                `json:"id"`
		SnellConfig protocol.SnellConfig `json:"snell_config"`
		SSConfig    protocol.SSConfig    `json:"ss_config"`
	}
	_ = json.Unmarshal(rawN2, &n2)
	if n2.SnellConfig.TFO || n2.SSConfig.TFO {
		t.Fatalf("expected explicit tfo=false to be preserved, got snell=%v ss=%v", n2.SnellConfig.TFO, n2.SSConfig.TFO)
	}
	st, _, rawUsers2 := env.do(http.MethodGet, "/api/v1/admin/users", env.jwt, nil)
	if st != http.StatusOK {
		t.Fatal(st)
	}
	_ = json.Unmarshal(rawUsers2, &listedUsers)
	if len(listedUsers) != 1 || len(listedUsers[0].NodeIDs) != 1 || listedUsers[0].NodeIDs[0] != n1.ID {
		t.Fatalf("expected SS-disabled node %d NOT to be auto-granted to existing user, got %+v", n2.ID, listedUsers)
	}
}

func TestNodePartialUpdateValidationAndGrantContract(t *testing.T) {
	env := newTestEnv(t, nil, "")

	// Create user first.
	st, _, rawUser := env.do(http.MethodPost, "/api/v1/admin/users", env.jwt, map[string]any{
		"username": "partial-put-user",
		"enabled":  true,
	})
	if st != http.StatusCreated {
		t.Fatalf("create user failed: %d %s", st, string(rawUser))
	}
	var usr struct {
		ID int64 `json:"id"`
	}
	_ = json.Unmarshal(rawUser, &usr)

	// 1. Create node with both Snell and SS enabled (TFO defaults to true).
	ipsk, _ := auth.GenerateIPSKForCipher(protocol.CipherAES128GCM)
	st, _, rawNode := env.do(http.MethodPost, "/api/v1/admin/nodes", env.jwt, map[string]any{
		"name":      "PartialNode",
		"public_ip": "198.51.100.77",
		"snell_config": map[string]any{
			"enabled":           true,
			"version":           "v5",
			"public_port":       20001,
			"inner_port":        31001,
			"psk":               "snell-valid-psk",
			"dns_ip_preference": "prefer-ipv4",
			"stls_password":     "stls-pass",
			"stls_sni":          "gateway.icloud.com",
		},
		"ss_config": map[string]any{
			"enabled":  true,
			"tcp_port": 20002,
			"udp_port": 20001, // UDP == Snell.PublicPort is allowed
			"cipher":   protocol.CipherAES128GCM,
			"ipsk":     ipsk,
			"stls_sni": "swscan.apple.com",
		},
	})
	if st != http.StatusCreated {
		t.Fatalf("create node failed: %d %s", st, string(rawNode))
	}
	var created struct {
		ID          int64                `json:"id"`
		SnellConfig protocol.SnellConfig `json:"snell_config"`
		SSConfig    protocol.SSConfig    `json:"ss_config"`
	}
	_ = json.Unmarshal(rawNode, &created)
	if !created.SnellConfig.TFO || !created.SSConfig.TFO {
		t.Fatalf("expected default TFO=true, got snell=%v ss=%v", created.SnellConfig.TFO, created.SSConfig.TFO)
	}

	// 2. Partial PUT updating only snell_config.stls_sni and ss_config.stls_sni must NOT zero TFO, Enabled, ports, or keys.
	st, _, rawUpdated := env.do(http.MethodPut, fmt.Sprintf("/api/v1/admin/nodes/%d", created.ID), env.jwt, map[string]any{
		"snell_config": map[string]any{
			"stls_sni": "itunes.apple.com:443",
		},
		"ss_config": map[string]any{
			"stls_sni": "amp-api.podcasts.apple.com",
		},
	})
	if st != http.StatusOK {
		t.Fatalf("partial PUT failed: %d %s", st, string(rawUpdated))
	}
	var updated struct {
		SnellConfig protocol.SnellConfig `json:"snell_config"`
		SSConfig    protocol.SSConfig    `json:"ss_config"`
	}
	_ = json.Unmarshal(rawUpdated, &updated)
	if !updated.SnellConfig.Enabled || !updated.SnellConfig.TFO || updated.SnellConfig.PublicPort != 20001 ||
		updated.SnellConfig.PSK != "snell-valid-psk" || updated.SnellConfig.STLSSNI != "itunes.apple.com:443" {
		t.Fatalf("partial PUT mutated/zeroed omitted snell_config fields: %+v", updated.SnellConfig)
	}
	if !updated.SSConfig.Enabled || !updated.SSConfig.TFO || updated.SSConfig.TCPPort != 20002 ||
		updated.SSConfig.IPSK != ipsk || updated.SSConfig.STLSSNI != "amp-api.podcasts.apple.com" {
		t.Fatalf("partial PUT mutated/zeroed omitted ss_config fields: %+v", updated.SSConfig)
	}

	// 3. Revoke user's access, toggle SS off -> on via PUT; PUT must NOT re-grant revoked user.
	st, _, _ = env.do(http.MethodPut, fmt.Sprintf("/api/v1/admin/users/%d/nodes", usr.ID), env.jwt, map[string]any{
		"node_ids": []int64{},
	})
	if st != http.StatusOK {
		t.Fatalf("revoke user nodes failed: %d", st)
	}
	st, _, _ = env.do(http.MethodPut, fmt.Sprintf("/api/v1/admin/nodes/%d", created.ID), env.jwt, map[string]any{
		"ss_config": map[string]any{"enabled": false},
	})
	if st != http.StatusOK {
		t.Fatalf("toggle SS off failed: %d", st)
	}
	st, _, _ = env.do(http.MethodPut, fmt.Sprintf("/api/v1/admin/nodes/%d", created.ID), env.jwt, map[string]any{
		"ss_config": map[string]any{"enabled": true},
	})
	if st != http.StatusOK {
		t.Fatalf("toggle SS on failed: %d", st)
	}
	st, _, rawUserGet := env.do(http.MethodGet, fmt.Sprintf("/api/v1/admin/users/%d", usr.ID), env.jwt, nil)
	if st != http.StatusOK {
		t.Fatalf("get user failed: %d", st)
	}
	var gotUser struct {
		NodeIDs []int64 `json:"node_ids"`
	}
	_ = json.Unmarshal(rawUserGet, &gotUser)
	if len(gotUser.NodeIDs) != 0 {
		t.Fatalf("PUT SS off->on should not re-grant revoked user, got node_ids=%v", gotUser.NodeIDs)
	}

	// 4. Validation rejections (non-empty bad fields and TCP port collisions).
	badUpdates := []struct {
		name string
		body map[string]any
	}{
		{"bad_dns_ip_pref", map[string]any{"snell_config": map[string]any{"dns_ip_preference": "ipv6-only"}}},
		{"psk_with_space", map[string]any{"snell_config": map[string]any{"psk": "bad psk"}}},
		{"psk_with_semicolon", map[string]any{"snell_config": map[string]any{"psk": "bad;psk"}}},
		{"stls_pwd_control_char", map[string]any{"snell_config": map[string]any{"stls_password": "bad\npass"}}},
		{"bad_snell_sni", map[string]any{"snell_config": map[string]any{"stls_sni": "[not.an.ip]:443"}}},
		{"bad_ss_sni", map[string]any{"ss_config": map[string]any{"stls_sni": "bad sni"}}},
		{"ss_sni_trailing_lf", map[string]any{"ss_config": map[string]any{"stls_sni": "example.com\n"}}},
		{"ss_sni_leading_lf", map[string]any{"ss_config": map[string]any{"stls_sni": "\nexample.com"}}},
		{"ss_sni_crlf", map[string]any{"ss_config": map[string]any{"stls_sni": "example.com\r\n"}}},
		{"ss_sni_tab", map[string]any{"ss_config": map[string]any{"stls_sni": "example.com\t"}}},
		{"ss_sni_nbsp", map[string]any{"ss_config": map[string]any{"stls_sni": "example.com\u00a0foo"}}},
		{"ss_sni_comma_eq", map[string]any{"ss_config": map[string]any{"stls_sni": "example.com,tfo=false"}}},
		{"ss_sni_slash", map[string]any{"ss_config": map[string]any{"stls_sni": "example.com/path"}}},
		{"snell_sni_trailing_lf", map[string]any{"snell_config": map[string]any{"stls_sni": "example.com\n"}}},
		{"snell_sni_leading_space", map[string]any{"snell_config": map[string]any{"stls_sni": " example.com"}}},
		{"snell_sni_sub_delims", map[string]any{"snell_config": map[string]any{"stls_sni": "example.com;foo#bar?baz@qux\\z"}}},
		{"snell_public_eq_inner", map[string]any{"snell_config": map[string]any{"inner_port": 20001}}},
		{"ss_tcp_eq_snell_public", map[string]any{"ss_config": map[string]any{"tcp_port": 20001}}},
		{"ss_tcp_eq_snell_inner", map[string]any{"ss_config": map[string]any{"tcp_port": 31001}}},
	}
	for _, tc := range badUpdates {
		st, _, rawErr := env.do(http.MethodPut, fmt.Sprintf("/api/v1/admin/nodes/%d", created.ID), env.jwt, tc.body)
		if st != http.StatusBadRequest {
			t.Fatalf("%s: expected 400 Bad Request, got %d (%s)", tc.name, st, string(rawErr))
		}
	}

	// POST creation also rejects untrimmed/control/delimiter stls_sni values.
	for _, badSNI := range []string{"example.com\n", "\nexample.com", "example.com,tfo=false", "example.com/path"} {
		st, _, rawErr := env.do(http.MethodPost, "/api/v1/admin/nodes", env.jwt, map[string]any{
			"name":      "BadSNICreate",
			"public_ip": "198.51.100.78",
			"ss_config": map[string]any{
				"enabled":  true,
				"tcp_port": 20012,
				"udp_port": 20012,
				"cipher":   protocol.CipherAES128GCM,
				"ipsk":     ipsk,
				"stls_sni": badSNI,
			},
		})
		if st != http.StatusBadRequest {
			t.Fatalf("POST stls_sni=%q: expected 400 Bad Request, got %d (%s)", badSNI, st, string(rawErr))
		}
	}

	// Valid SNIs (domain, domain:port, bracketed IPv6, bracketed IPv6:port) succeed on PUT.
	for _, validSNI := range []string{"example.com", "example.com:8443", "[::1]", "[2001:db8::1]:8443"} {
		st, _, rawOK := env.do(http.MethodPut, fmt.Sprintf("/api/v1/admin/nodes/%d", created.ID), env.jwt, map[string]any{
			"snell_config": map[string]any{"stls_sni": validSNI},
			"ss_config":    map[string]any{"stls_sni": validSNI},
		})
		if st != http.StatusOK {
			t.Fatalf("valid stls_sni=%q: expected 200 OK, got %d (%s)", validSNI, st, string(rawOK))
		}
		var okNode struct {
			SnellConfig protocol.SnellConfig `json:"snell_config"`
			SSConfig    protocol.SSConfig    `json:"ss_config"`
		}
		_ = json.Unmarshal(rawOK, &okNode)
		if okNode.SnellConfig.STLSSNI != validSNI || okNode.SSConfig.STLSSNI != validSNI {
			t.Fatalf("valid stls_sni=%q not preserved: snell=%q ss=%q", validSNI, okNode.SnellConfig.STLSSNI, okNode.SSConfig.STLSSNI)
		}
	}
}

func TestConcurrentSameNodeDisjointPartialPuts(t *testing.T) {
	env := newTestEnv(t, nil, "")

	ipsk, err := auth.GenerateIPSKForCipher(protocol.CipherAES128GCM)
	if err != nil {
		t.Fatal(err)
	}
	st, _, rawNode := env.do(http.MethodPost, "/api/v1/admin/nodes", env.jwt, map[string]any{
		"name":      "ConcurrentPartialNode",
		"public_ip": "198.51.100.88",
		"snell_config": map[string]any{
			"enabled":       true,
			"version":       "v5",
			"public_port":   21001,
			"inner_port":    32001,
			"psk":           "concurrent-psk",
			"stls_password": "fixture-only",
			"tfo":           true,
			"stls_sni":      "init-snell.example.com",
		},
		"ss_config": map[string]any{
			"enabled":  true,
			"tcp_port": 21002,
			"udp_port": 21002,
			"cipher":   protocol.CipherAES128GCM,
			"ipsk":     ipsk,
			"tfo":      false,
			"stls_sni": "init-ss.example.com",
		},
	})
	if st != http.StatusCreated {
		t.Fatalf("create node failed: %d %s", st, string(rawNode))
	}
	var created struct {
		ID             int64  `json:"id"`
		NodeToken      string `json:"node_token"`
		ConfigRevision int64  `json:"config_revision"`
	}
	if err := json.Unmarshal(rawNode, &created); err != nil {
		t.Fatal(err)
	}

	conn := env.dialAgent(created.NodeToken)
	initEnv := readEnv(t, conn)
	if initEnv.Type != protocol.MsgTypeServerConfigSync {
		t.Fatalf("expected initial server.config_sync, got %s", initEnv.Type)
	}

	type putResult struct {
		status int
		body   []byte
		rev    int64
	}

	prevRev := created.ConfigRevision
	seenRevs := map[int64]struct{}{prevRev: {}}
	const rounds = 25

	for r := 0; r < rounds; r++ {
		wantSnell := fmt.Sprintf("snell-r%02d.example.com", r)
		wantSS := fmt.Sprintf("ss-r%02d.example.com", r)

		barrier := make(chan struct{})
		var wg sync.WaitGroup
		wg.Add(2)

		var res1, res2 putResult
		go func() {
			defer wg.Done()
			<-barrier
			st, _, raw := env.do(http.MethodPut, fmt.Sprintf("/api/v1/admin/nodes/%d", created.ID), env.jwt, map[string]any{
				"snell_config": map[string]any{"stls_sni": wantSnell},
			})
			var dto struct {
				ConfigRevision int64 `json:"config_revision"`
			}
			_ = json.Unmarshal(raw, &dto)
			res1 = putResult{status: st, body: raw, rev: dto.ConfigRevision}
		}()

		go func() {
			defer wg.Done()
			<-barrier
			st, _, raw := env.do(http.MethodPut, fmt.Sprintf("/api/v1/admin/nodes/%d", created.ID), env.jwt, map[string]any{
				"ss_config": map[string]any{"stls_sni": wantSS},
			})
			var dto struct {
				ConfigRevision int64 `json:"config_revision"`
			}
			_ = json.Unmarshal(raw, &dto)
			res2 = putResult{status: st, body: raw, rev: dto.ConfigRevision}
		}()

		close(barrier)
		wg.Wait()

		if res1.status != http.StatusOK || res2.status != http.StatusOK {
			t.Fatalf("round %d PUT status mismatch: r1=%d (%s), r2=%d (%s)", r, res1.status, string(res1.body), res2.status, string(res2.body))
		}
		if res1.rev == res2.rev {
			t.Fatalf("round %d duplicate ConfigRevision in responses: %d", r, res1.rev)
		}
		if _, dup := seenRevs[res1.rev]; dup {
			t.Fatalf("round %d res1 reused ConfigRevision %d", r, res1.rev)
		}
		if _, dup := seenRevs[res2.rev]; dup {
			t.Fatalf("round %d res2 reused ConfigRevision %d", r, res2.rev)
		}
		seenRevs[res1.rev] = struct{}{}
		seenRevs[res2.rev] = struct{}{}

		expectedMin, expectedMax := prevRev+1, prevRev+2
		gotMin, gotMax := min(res1.rev, res2.rev), max(res1.rev, res2.rev)
		if gotMin != expectedMin || gotMax != expectedMax {
			t.Fatalf("round %d expected revisions {%d, %d}, got {%d, %d}", r, expectedMin, expectedMax, gotMin, gotMax)
		}
		prevRev = expectedMax

		stGet, _, rawGet := env.do(http.MethodGet, fmt.Sprintf("/api/v1/admin/nodes/%d", created.ID), env.jwt, nil)
		if stGet != http.StatusOK {
			t.Fatalf("round %d GET node failed: %d %s", r, stGet, string(rawGet))
		}
		var got struct {
			ConfigRevision int64                `json:"config_revision"`
			SnellConfig    protocol.SnellConfig `json:"snell_config"`
			SSConfig       protocol.SSConfig    `json:"ss_config"`
		}
		if err := json.Unmarshal(rawGet, &got); err != nil {
			t.Fatal(err)
		}
		if got.SnellConfig.STLSSNI != wantSnell || got.SSConfig.STLSSNI != wantSS {
			t.Fatalf("round %d lost partial update: snell.stls_sni=%q (want %q), ss.stls_sni=%q (want %q)",
				r, got.SnellConfig.STLSSNI, wantSnell, got.SSConfig.STLSSNI, wantSS)
		}
		if !got.SnellConfig.TFO || got.SSConfig.TFO || !got.SnellConfig.Enabled || !got.SSConfig.Enabled || got.SnellConfig.PSK != "concurrent-psk" {
			t.Fatalf("round %d clobbered omitted fields: snell=%+v ss=%+v", r, got.SnellConfig, got.SSConfig)
		}
		if got.ConfigRevision != prevRev {
			t.Fatalf("round %d expected ConfigRevision=%d, got %d", r, prevRev, got.ConfigRevision)
		}
	}

	// Concurrent partial PUT + POST .../sync must also never collide or clobber ConfigRevision.
	const syncRounds = 10
	for r := 0; r < syncRounds; r++ {
		wantSnell := fmt.Sprintf("snell-sync-%02d.example.com", r)
		barrier := make(chan struct{})
		var wg sync.WaitGroup
		wg.Add(2)

		var putRev, syncRev int64
		var putStatus, syncStatus int

		go func() {
			defer wg.Done()
			<-barrier
			st, _, raw := env.do(http.MethodPut, fmt.Sprintf("/api/v1/admin/nodes/%d", created.ID), env.jwt, map[string]any{
				"snell_config": map[string]any{"stls_sni": wantSnell},
			})
			putStatus = st
			var dto struct {
				ConfigRevision int64 `json:"config_revision"`
			}
			_ = json.Unmarshal(raw, &dto)
			putRev = dto.ConfigRevision
		}()

		go func() {
			defer wg.Done()
			<-barrier
			st, _, raw := env.do(http.MethodPost, fmt.Sprintf("/api/v1/admin/nodes/%d/sync", created.ID), env.jwt, nil)
			syncStatus = st
			var dto struct {
				ConfigRevision int64 `json:"config_revision"`
			}
			_ = json.Unmarshal(raw, &dto)
			syncRev = dto.ConfigRevision
		}()

		close(barrier)
		wg.Wait()

		if putStatus != http.StatusOK || syncStatus != http.StatusOK {
			t.Fatalf("sync round %d unexpected status put=%d sync=%d", r, putStatus, syncStatus)
		}
		if putRev == syncRev || min(putRev, syncRev) != prevRev+1 || max(putRev, syncRev) != prevRev+2 {
			t.Fatalf("sync round %d expected {%d, %d}, got put=%d sync=%d", r, prevRev+1, prevRev+2, putRev, syncRev)
		}
		prevRev += 2
	}

	// Drain agent WebSocket frames: revisions must never regress and final frame must match latest committed state.
	var lastSync protocol.ServerConfigSync
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		rctx, rcancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
		_, data, readErr := conn.Read(rctx)
		rcancel()
		if readErr != nil {
			if lastSync.ConfigRevision == prevRev {
				break
			}
			t.Fatalf("waiting for final config_sync rev=%d (last=%d): %v", prevRev, lastSync.ConfigRevision, readErr)
		}
		var envMsg protocol.Envelope
		if err := json.Unmarshal(data, &envMsg); err != nil {
			t.Fatal(err)
		}
		if envMsg.Type != protocol.MsgTypeServerConfigSync {
			continue
		}
		var syncPayload protocol.ServerConfigSync
		if err := envMsg.DecodePayload(&syncPayload); err != nil {
			t.Fatal(err)
		}
		if syncPayload.ConfigRevision < lastSync.ConfigRevision {
			t.Fatalf("agent received regressive config_revision %d after %d", syncPayload.ConfigRevision, lastSync.ConfigRevision)
		}
		lastSync = syncPayload
		if lastSync.ConfigRevision == prevRev {
			break
		}
	}

	wantFinalSnell := fmt.Sprintf("snell-sync-%02d.example.com", syncRounds-1)
	wantFinalSS := fmt.Sprintf("ss-r%02d.example.com", rounds-1)
	if lastSync.ConfigRevision != prevRev || lastSync.Snell.STLSSNI != wantFinalSnell || lastSync.SS.STLSSNI != wantFinalSS {
		t.Fatalf("agent final config_sync mismatch: rev=%d (want %d) snell=%q (want %q) ss=%q (want %q)",
			lastSync.ConfigRevision, prevRev, lastSync.Snell.STLSSNI, wantFinalSnell, lastSync.SS.STLSSNI, wantFinalSS)
	}
}

func TestTrafficLogsPaginationSummaryAndGzip(t *testing.T) {
	env := newTestEnv(t, nil, "")
	ctx := context.Background()

	st, _, rawN := env.do(http.MethodPost, "/api/v1/admin/nodes", env.jwt, map[string]any{
		"name":       "SumNode",
		"region_tag": "HK",
		"enabled":    true,
	})
	if st != http.StatusCreated {
		t.Fatalf("create node: %d %s", st, string(rawN))
	}
	var node struct {
		ID int64 `json:"id"`
	}
	_ = json.Unmarshal(rawN, &node)

	u := &store.User{
		Username:        "sum_user",
		Enabled:         true,
		SubToken:        "sub_sum_1",
		SSUPSK16:        "AAAAAAAAAAAAAAAAAAAAAA==",
		SSUPSK32:        "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
		STLSPassword:    "pw",
		BillingResetDay: 1,
	}
	if err := env.store.CreateUser(ctx, u); err != nil {
		t.Fatal(err)
	}

	base := time.Date(2026, 11, 20, 10, 0, 0, 0, time.UTC)
	for i := 0; i < 6; i++ {
		// 6 separate sessions spaced 20m apart so merge=true yields 6 items.
		ts := base.Add(time.Duration(i*20) * time.Minute)
		if _, err := env.store.ApplyTrafficDeltasAt(ctx, node.ID, 100, 50, []protocol.UserTrafficDelta{
			{UserID: u.ID, UpBytes: 100, DownBytes: 200},
		}, ts); err != nil {
			t.Fatal(err)
		}
	}
	if err := env.store.RecordAdminSnellTraffic(ctx, node.ID, 1000, base.Add(5*time.Minute)); err != nil {
		t.Fatal(err)
	}

	// Page 1 (limit=4, merge=true) -> has_more=true, next_before set
	st, _, rawP1 := env.do(http.MethodGet, "/api/v1/admin/traffic/logs?limit=4&merge=true", env.jwt, nil)
	if st != http.StatusOK {
		t.Fatalf("page 1 failed: %d %s", st, string(rawP1))
	}
	var page1 struct {
		Items      []store.TrafficUsageLog `json:"items"`
		HasMore    bool                    `json:"has_more"`
		NextBefore string                  `json:"next_before"`
	}
	if err := json.Unmarshal(rawP1, &page1); err != nil {
		t.Fatal(err)
	}
	if len(page1.Items) != 4 || !page1.HasMore || page1.NextBefore == "" {
		t.Fatalf("unexpected page1: len=%d hasMore=%v nextBefore=%q", len(page1.Items), page1.HasMore, page1.NextBefore)
	}

	// Page 2 with before=next_before -> remaining 3 items, has_more=false
	st, _, rawP2 := env.do(http.MethodGet, "/api/v1/admin/traffic/logs?limit=4&merge=true&before="+url.QueryEscape(page1.NextBefore), env.jwt, nil)
	if st != http.StatusOK {
		t.Fatalf("page 2 failed: %d %s", st, string(rawP2))
	}
	var page2 struct {
		Items   []store.TrafficUsageLog `json:"items"`
		HasMore bool                    `json:"has_more"`
	}
	if err := json.Unmarshal(rawP2, &page2); err != nil {
		t.Fatal(err)
	}
	if len(page2.Items) != 3 || page2.HasMore {
		t.Fatalf("unexpected page2: len=%d hasMore=%v", len(page2.Items), page2.HasMore)
	}

	// Summary endpoint (<= 48h -> granularity=hour)
	fromQ := url.QueryEscape(base.Add(-1 * time.Hour).Format(time.RFC3339))
	toQ := url.QueryEscape(base.Add(4 * time.Hour).Format(time.RFC3339))
	st, _, rawSum := env.do(http.MethodGet, fmt.Sprintf("/api/v1/admin/traffic/summary?from=%s&to=%s", fromQ, toQ), env.jwt, nil)
	if st != http.StatusOK {
		t.Fatalf("summary failed: %d %s", st, string(rawSum))
	}
	var sumResp store.TrafficUsageSummary
	if err := json.Unmarshal(rawSum, &sumResp); err != nil {
		t.Fatal(err)
	}
	if sumResp.Granularity != "hour" || sumResp.TotalRxBytes != 6*200+1000 || sumResp.TotalTxBytes != 6*100 || len(sumResp.TopNodes) != 1 || len(sumResp.TopUsers) != 2 {
		t.Fatalf("unexpected summary: %+v", sumResp)
	}

	// Gzip compression check using explicit Accept-Encoding header (Transport disables auto-decompress when set manually)
	req, err := http.NewRequest(http.MethodGet, env.srv.URL+"/api/v1/admin/traffic/summary?from="+fromQ+"&to="+toQ, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+env.jwt)
	req.Header.Set("Accept-Encoding", "gzip")
	gzClient := &http.Client{Transport: &http.Transport{DisableCompression: true}}
	resp, err := gzClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.Header.Get("Content-Encoding") != "gzip" {
		t.Fatalf("expected Content-Encoding: gzip, got %q", resp.Header.Get("Content-Encoding"))
	}
	gr, err := gzip.NewReader(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	defer gr.Close()
	decoded, err := io.ReadAll(gr)
	if err != nil {
		t.Fatal(err)
	}
	var gzSum store.TrafficUsageSummary
	if err := json.Unmarshal(decoded, &gzSum); err != nil || gzSum.TotalBytes != sumResp.TotalBytes {
		t.Fatalf("gzipped body mismatch: err=%v total=%d", err, gzSum.TotalBytes)
	}
}

func TestSessionCookiesAndPasswordRevocation(t *testing.T) {
	e := newTestEnv(t, nil, "")
	request := func(method, path, body string, cookie *http.Cookie, cross bool, code int) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequest(method, "https://panel.example/api/v1/auth/"+path, strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Origin", "https://panel.example")
		r.Header.Set("X-ShadowOrbit-Request", "1")
		if cross {
			r.Header.Set("Origin", "https://other.example")
		}
		if cookie != nil {
			r.AddCookie(cookie)
		}
		w := httptest.NewRecorder()
		e.srv.Config.Handler.ServeHTTP(w, r)
		if w.Code != code || w.Header().Get("Cache-Control") != "private, no-store" {
			t.Fatalf("%s: got %d expected %d", path, w.Code, code)
		}
		return w
	}
	const login = `{"password":"testpass123"}`
	request("POST", "login", login, nil, true, 403)
	ok := request("POST", "login", login, nil, false, 200)
	if strings.Contains(ok.Body.String(), "token") {
		t.Fatal("login exposed cookie contents")
	}
	cookie := ok.Result().Cookies()[0]
	if !cookie.Secure || !cookie.HttpOnly || cookie.SameSite != http.SameSiteStrictMode {
		t.Fatal("unprotected cookie")
	}
	request("GET", "me", "", cookie, false, 200)
	request("GET", "me", "", cookie, true, 403)
	bad := request("PUT", "password", `{"old_password":"wrong","new_password":"nextpass"}`, cookie, false, 401)
	if !strings.Contains(bad.Body.String(), "invalid_current_password") {
		t.Fatal("ambiguous password error")
	}
	request("GET", "me", "", cookie, false, 200)
	request("PUT", "password", `{"old_password":"testpass123","new_password":"nextpass"}`, cookie, false, 200)
	request("GET", "me", "", cookie, false, 401)
	if st, _, _ := e.do(http.MethodGet, "/api/v1/auth/me", e.jwt, nil); st != 401 {
		t.Fatal("old API JWT not revoked")
	}
	w := request("POST", "logout", "", cookie, false, 204)
	if w.Result().Cookies()[0].MaxAge != -1 {
		t.Fatal("did not clear cookie")
	}
}

func TestServiceDraftAndRequiredFields(t *testing.T) {
	e := newTestEnv(t, nil, "")
	sn := map[string]any{"enabled": true, "version": "v5", "public_port": 40001, "psk": "fixture-psk", "stls_sni": "example.invalid"}
	body := map[string]any{"name": "incomplete", "snell_config": sn}
	st, _, out := e.do("POST", "/api/v1/admin/nodes", e.jwt, body)
	if st != 400 || !bytes.Contains(out, []byte("stls_password")) {
		t.Fatalf("missing field was not rejected: %d", st)
	}
	body["enabled"] = false
	st, _, out = e.do("POST", "/api/v1/admin/nodes", e.jwt, body)
	if st != 201 {
		t.Fatalf("draft: %d", st)
	}
	var data struct {
		ID int64 `json:"id"`
	}
	if err := json.Unmarshal(out, &data); err != nil {
		t.Fatal(err)
	}
	path := fmt.Sprintf("/api/v1/admin/nodes/%d", data.ID)
	st, _, _ = e.do("PUT", path, e.jwt, map[string]bool{"enabled": true})
	if st != 400 {
		t.Fatal("incomplete draft enabled")
	}
	st, _, _ = e.do("PUT", path, e.jwt, map[string]any{"enabled": true, "snell_config": map[string]string{"stls_password": "test"}})
	if st != 200 {
		t.Fatalf("completed draft: %d", st)
	}
}

func TestAccessReasonsAgreeWithCompilerAndSubscription(t *testing.T) {
	e := newTestEnv(t, nil, "")
	ctx := t.Context()
	key := "AAAAAAAAAAAAAAAAAAAAAA=="
	n := store.Node{Name: "route", PublicIP: "192.0.2.1", TokenHash: "fake", Enabled: true, SSConfig: protocol.SSConfig{
		Enabled: true, TCPPort: 5011, UDPPort: 5011, Cipher: protocol.CipherAES128GCM, IPSK: key, STLSSNI: "example.invalid",
	}}
	if err := e.store.CreateNode(ctx, &n); err != nil {
		t.Fatal(err)
	}
	u := store.User{Username: "fixture", Enabled: true, SubToken: "synthetic-user-token", SSUPSK16: key, SSUPSK32: "unused", STLSPassword: "test", TrafficQuotaBytes: 100, BillingResetDay: 31}
	if _, err := e.store.CreateUserWithNodes(ctx, &u, []int64{n.ID}); err != nil {
		t.Fatal(err)
	}
	check := func(reasons string) {
		t.Helper()
		st, _, body := e.do("GET", "/api/v1/admin/users", e.jwt, nil)
		var rows []struct {
			Usable    bool     `json:"usable"`
			Reasons   []string `json:"reasons"`
			NextReset string   `json:"next_reset"`
		}
		if st != 200 || json.Unmarshal(body, &rows) != nil || len(rows) != 1 || strings.Join(rows[0].Reasons, ",") != reasons || rows[0].NextReset == "" || rows[0].Usable != (reasons == "") {
			t.Fatalf("status mismatch: %d %+v", st, rows)
		}
		cfg, err := e.hub.BuildConfigSync(ctx, n.ID)
		if err != nil || (len(cfg.SS.Users) == 1) != (reasons == "") {
			t.Fatalf("config mismatch %v", err)
		}
		st, _, payload := e.do("GET", "/s/u/"+u.SubToken+"?target=mihomo", "", nil)
		if (st == 200 && bytes.Contains(payload, []byte(n.PublicIP))) != (reasons == "") {
			t.Fatalf("subscription mismatch %d", st)
		}
		st, _, dashboard := e.do("GET", "/api/v1/admin/overview", e.jwt, nil)
		var v struct{ Users struct{ Usable int } }
		if st != 200 || json.Unmarshal(dashboard, &v) != nil || (v.Users.Usable == 1) != (reasons == "") {
			t.Fatalf("overview mismatch %d", st)
		}
		for _, secret := range []string{n.PublicIP, u.SubToken, key, "ss_config", "snell_config", u.Username} {
			if bytes.Contains(dashboard, []byte(secret)) {
				t.Fatal("overview exposed details")
			}
		}
	}
	check("")
	if _, err := e.store.AddUserTrafficDelta(ctx, u.ID, 55, 45); err != nil {
		t.Fatal(err)
	}
	check("quota")
	u.Enabled = false
	expired := time.Now().Add(-time.Minute)
	u.ExpireAt = &expired
	if err := e.store.UpdateUser(ctx, &u); err != nil {
		t.Fatal(err)
	}
	check("disabled,expired,quota")
	if err := e.store.ResetUserTraffic(ctx, u.ID, time.Now()); err != nil {
		t.Fatal(err)
	}
	check("disabled,expired")
	u.Enabled = true
	u.ExpireAt = nil
	if err := e.store.UpdateUser(ctx, &u); err != nil {
		t.Fatal(err)
	}
	check("")
	if err := e.store.SetUserNodes(ctx, u.ID, []int64{}); err != nil {
		t.Fatal(err)
	}
	check("no_entry")
}

func TestPublicETagMaintenanceAndThresholdPrivacy(t *testing.T) {
	e := newTestEnv(t, nil, "")
	st, _, _ := e.do("POST", "/api/v1/admin/nodes", e.jwt, map[string]any{
		"name": "test", "traffic_threshold_bytes": 75000, "enabled": true,
	})
	if st != 201 {
		t.Fatal(st)
	}
	get := func(etag string, want int) (string, protocol.PublicStatusSnapshot) {
		t.Helper()
		r := httptest.NewRequest("GET", "/api/v1/public/status", nil)
		r.Header.Set("If-None-Match", etag)
		w := httptest.NewRecorder()
		e.srv.Config.Handler.ServeHTTP(w, r)
		var snap protocol.PublicStatusSnapshot
		if w.Code != want || w.Header().Get("ETag") == "" {
			t.Fatalf("missing or invalid ETag: %d", w.Code)
		}
		if want == 200 {
			if json.Unmarshal(w.Body.Bytes(), &snap) != nil || len(snap.Nodes) != 1 || snap.Epoch == "" || snap.Revision == 0 {
				t.Fatal("missing versioned view")
			}
		} else if w.Body.Len() != 0 {
			t.Fatal("304 contained data")
		}
		return w.Header().Get("ETag"), snap
	}
	tag, prev := get("", 200)
	get(tag, 304)
	if prev.Nodes[0].LimitType != "threshold" || prev.Nodes[0].TrafficPercent != 0 {
		t.Fatal("zero threshold usage was misclassified")
	}
	st, _, _ = e.do("PUT", "/api/v1/admin/nodes/1/maintenance", e.jwt, map[string]any{
		"until": time.Now().Add(time.Hour), "reason": "升级", "mute_alerts": true,
	})
	if st != 200 || !e.store.AlertsMuted(t.Context(), 1, time.Now()) || e.store.AlertsMuted(t.Context(), 1, time.Now().Add(2*time.Hour)) {
		t.Fatal("maintenance mute expiry")
	}
	old, snap := get(tag, 200)
	if snap.Epoch != prev.Epoch || snap.Revision <= prev.Revision || snap.Nodes[0].MaintenanceReason != "升级" || snap.Nodes[0].MaintenanceUntil == "" {
		t.Fatal("missing maintenance update")
	}
	st, _, _ = e.do("PUT", "/api/v1/admin/settings", e.jwt, map[string]bool{"percentage_only": true})
	if st != 200 {
		t.Fatal(st)
	}
	tag, snap = get(old, 200)
	if !snap.PercentageOnly || snap.Nodes[0].TrafficLimitBytes != 0 || snap.Nodes[0].LimitType != "threshold" {
		t.Fatal("stale privacy")
	}
	st, _, _ = e.do("PUT", "/api/v1/admin/nodes/1/maintenance", e.jwt, map[string]bool{"clear": true})
	if st != 200 {
		t.Fatal(st)
	}
	_, snap = get(tag, 200)
	if snap.Nodes[0].MaintenanceReason != "" || snap.Nodes[0].MaintenanceUntil != "" {
		t.Fatal("stale maintenance")
	}
}

func TestNodeSocks5UnlockAPIValidationAndListRedaction(t *testing.T) {
	e := newTestEnv(t, nil, "")

	// Invalid cases: missing server, invalid port, password without username, invalid mode.
	for _, tc := range []struct {
		name string
		body map[string]any
	}{
		{
			name: "missing server",
			body: map[string]any{
				"name": "BadS5-1", "dns_unlock_enabled": true, "dns_unlock_mode": "socks5",
				"socks5_unlock_config": map[string]any{"server": "", "port": 1080},
			},
		},
		{
			name: "invalid port",
			body: map[string]any{
				"name": "BadS5-2", "dns_unlock_enabled": true, "dns_unlock_mode": "socks5",
				"socks5_unlock_config": map[string]any{"server": "10.0.0.1", "port": 0},
			},
		},
		{
			name: "password without username",
			body: map[string]any{
				"name": "BadS5-3", "dns_unlock_enabled": true, "dns_unlock_mode": "socks5",
				"socks5_unlock_config": map[string]any{"server": "10.0.0.1", "port": 1080, "password": "secret"},
			},
		},
		{
			name: "invalid mode",
			body: map[string]any{
				"name": "BadS5-4", "dns_unlock_enabled": true, "dns_unlock_mode": "http",
			},
		},
	} {
		st, _, raw := e.do(http.MethodPost, "/api/v1/admin/nodes", e.jwt, tc.body)
		if st != http.StatusBadRequest {
			t.Fatalf("%s: expected 400, got %d body=%s", tc.name, st, string(raw))
		}
	}

	// Create valid SOCKS5 unlock node with credentials.
	st, _, rawCreate := e.do(http.MethodPost, "/api/v1/admin/nodes", e.jwt, map[string]any{
		"name":               "GoodS5",
		"dns_unlock_enabled": true,
		"dns_unlock_mode":    "socks5",
		"socks5_unlock_config": map[string]any{
			"server":   "[2001:db8::5]",
			"port":     1080,
			"username": "s5secretuser",
			"password": "s5secretpassword",
		},
		"dns_extra_rules": []string{"netflix.com"},
	})
	if st != http.StatusCreated {
		t.Fatalf("create valid socks5 node: %d %s", st, string(rawCreate))
	}
	var created struct {
		ID int64 `json:"id"`
	}
	if err := json.Unmarshal(rawCreate, &created); err != nil {
		t.Fatal(err)
	}

	// List summary redacts username & password while keeping server & port.
	st, _, rawList := e.do(http.MethodGet, "/api/v1/admin/nodes", e.jwt, nil)
	if st != http.StatusOK {
		t.Fatalf("list nodes: %d %s", st, string(rawList))
	}
	listStr := string(rawList)
	if strings.Contains(listStr, "s5secretuser") || strings.Contains(listStr, "s5secretpassword") {
		t.Fatalf("node list summary leaked SOCKS5 credentials: %s", listStr)
	}
	if !strings.Contains(listStr, "2001:db8::5") {
		t.Fatalf("node list summary missing normalized server: %s", listStr)
	}

	// Single node detail returns full SOCKS5 credentials for editing.
	st, _, rawDetail := e.do(http.MethodGet, fmt.Sprintf("/api/v1/admin/nodes/%d", created.ID), e.jwt, nil)
	if st != http.StatusOK {
		t.Fatalf("get node detail: %d %s", st, string(rawDetail))
	}
	type nodeUnlockResp struct {
		DNSUnlockMode      string                      `json:"dns_unlock_mode"`
		Socks5UnlockConfig protocol.Socks5UnlockConfig `json:"socks5_unlock_config"`
	}
	var detail nodeUnlockResp
	if err := json.Unmarshal(rawDetail, &detail); err != nil {
		t.Fatal(err)
	}
	if detail.DNSUnlockMode != protocol.UnlockModeSocks5 ||
		detail.Socks5UnlockConfig.Server != "2001:db8::5" ||
		detail.Socks5UnlockConfig.Port != 1080 ||
		detail.Socks5UnlockConfig.Username != "s5secretuser" ||
		detail.Socks5UnlockConfig.Password != "s5secretpassword" {
		t.Fatalf("unexpected node detail SOCKS5 config: %+v", detail)
	}

	// Partial update of SOCKS5 port preserves username/password.
	st, _, rawUpd := e.do(http.MethodPut, fmt.Sprintf("/api/v1/admin/nodes/%d", created.ID), e.jwt, map[string]any{
		"socks5_unlock_config": map[string]any{
			"port": 1081,
		},
	})
	if st != http.StatusOK {
		t.Fatalf("update node socks5 port: %d %s", st, string(rawUpd))
	}
	var updated nodeUnlockResp
	if err := json.Unmarshal(rawUpd, &updated); err != nil {
		t.Fatal(err)
	}
	if updated.Socks5UnlockConfig.Port != 1081 || updated.Socks5UnlockConfig.Username != "s5secretuser" || updated.Socks5UnlockConfig.Password != "s5secretpassword" {
		t.Fatalf("partial socks5 update did not preserve credentials: %+v", updated.Socks5UnlockConfig)
	}
}
