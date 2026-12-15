package protocol

import (
	"encoding/json"
	"math"
	"reflect"
	"strings"
	"testing"
)

func toJSONMap(t *testing.T, v any) map[string]any {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("marshal failed: %v", err)
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatalf("unmarshal to map failed: %v", err)
	}
	return m
}

func assertHasKeys(t *testing.T, m map[string]any, keys ...string) {
	t.Helper()
	for _, k := range keys {
		if _, ok := m[k]; !ok {
			t.Errorf("missing expected JSON key %q in %v", k, m)
		}
	}
	if len(m) != len(keys) {
		t.Errorf("unexpected JSON key count: got %d (%v), want %d (%v)", len(m), m, len(keys), keys)
	}
}

func TestMessageWireJSONKeys(t *testing.T) {
	helloMap := toJSONMap(t, AgentHello{
		Versions: AgentVersions{SingBox: "1", SnellServer: "2", ShadowTLS: "3"},
	})
	assertHasKeys(t, helloMap,
		"os", "arch", "cpu_cores", "total_ram_bytes",
		"public_ipv4", "public_ipv6", "versions", "config_revision",
	)
	versionsMap := helloMap["versions"].(map[string]any)
	assertHasKeys(t, versionsMap, "sing_box", "snell_server", "shadow_tls")

	metricsMap := toJSONMap(t, AgentMetrics{
		UserDeltas: []UserTrafficDelta{{Username: "u", UserID: 1, UpBytes: 2, DownBytes: 3}},
	})
	assertHasKeys(t, metricsMap,
		"ts", "cpu_percent", "mem_used_bytes", "mem_total_bytes",
		"disk_used_percent", "uptime_seconds", "rx_bps", "tx_bps",
		"nic_rx_delta", "nic_tx_delta", "user_deltas", "health",
	)
	healthMap := metricsMap["health"].(map[string]any)
	assertHasKeys(t, healthMap, "snell", "shadow_tls", "sing_box")
	userDeltaMap := metricsMap["user_deltas"].([]any)[0].(map[string]any)
	assertHasKeys(t, userDeltaMap, "username", "user_id", "up_bytes", "down_bytes")

	eventMap := toJSONMap(t, AgentEvent{})
	assertHasKeys(t, eventMap, "event", "config_revision", "kernel", "status", "version", "message", "detail")

	syncMap := toJSONMap(t, ServerConfigSync{
		SS: SSConfig{
			Users: []SSUserEntry{{UserID: 1}},
		},
		DNS: DNSConfig{
			Rules: []string{"abc.com"},
		},
	})
	assertHasKeys(t, syncMap, "config_revision", "snell", "ss", "dns")

	snellMap := syncMap["snell"].(map[string]any)
	assertHasKeys(t, snellMap,
		"enabled", "version", "public_port", "inner_port",
		"psk", "obfs", "tfo", "dns_ip_preference", "stls_password", "stls_sni",
	)

	ssMap := syncMap["ss"].(map[string]any)
	assertHasKeys(t, ssMap, "enabled", "tcp_port", "udp_port", "cipher", "ipsk", "stls_sni", "tfo", "users")
	ssUserMap := ssMap["users"].([]any)[0].(map[string]any)
	assertHasKeys(t, ssUserMap, "user_id", "username", "upsk", "stls_password")

	dnsMap := syncMap["dns"].(map[string]any)
	assertHasKeys(t, dnsMap, "unlock_enabled", "unlock_server", "rules", "upstream_dns", "local_port")

	socksSyncMap := toJSONMap(t, ServerConfigSync{
		DNS: DNSConfig{
			UnlockEnabled: true,
			UnlockMode:    UnlockModeSocks5,
			Socks5: Socks5UnlockConfig{
				Server:   "10.0.0.2",
				Port:     1080,
				Username: "u",
				Password: "p",
			},
			Rules: []string{"netflix.com"},
		},
	})
	socksDNSMap := socksSyncMap["dns"].(map[string]any)
	assertHasKeys(t, socksDNSMap, "unlock_enabled", "unlock_mode", "unlock_server", "socks5", "rules", "upstream_dns", "local_port")
	socks5Obj := socksDNSMap["socks5"].(map[string]any)
	assertHasKeys(t, socks5Obj, "server", "port", "username", "password")

	updateMap := toJSONMap(t, ServerKernelUpdate{})
	assertHasKeys(t, updateMap, "kernel", "version", "download_url", "sha256")

	ctlMap := toJSONMap(t, ServerServiceCtl{})
	assertHasKeys(t, ctlMap, "action")
}

func TestEmptySlicesSurviveRoundTrip(t *testing.T) {
	metrics := AgentMetrics{UserDeltas: []UserTrafficDelta{}}
	raw, err := MarshalEnvelope(MsgTypeAgentMetrics, "r1", metrics)
	if err != nil {
		t.Fatal(err)
	}
	env, err := ParseEnvelope(raw)
	if err != nil {
		t.Fatal(err)
	}
	var gotMetrics AgentMetrics
	if err := env.DecodePayload(&gotMetrics); err != nil {
		t.Fatal(err)
	}
	if gotMetrics.UserDeltas == nil || len(gotMetrics.UserDeltas) != 0 {
		t.Fatalf("expected non-nil empty UserDeltas, got %#v", gotMetrics.UserDeltas)
	}

	sync := ServerConfigSync{
		SS:  SSConfig{Users: []SSUserEntry{}},
		DNS: DNSConfig{Rules: []string{}},
	}
	raw, err = MarshalEnvelope(MsgTypeServerConfigSync, "r2", sync)
	if err != nil {
		t.Fatal(err)
	}
	env, err = ParseEnvelope(raw)
	if err != nil {
		t.Fatal(err)
	}
	var gotSync ServerConfigSync
	if err := env.DecodePayload(&gotSync); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(gotSync, sync) {
		t.Fatalf("empty slices round-trip mismatch: got %#v want %#v", gotSync, sync)
	}
}

func TestValidators(t *testing.T) {
	cases := []struct {
		name  string
		fn    func(string) bool
		valid []string
		bad   []string
	}{
		{
			name:  "NodeStatus",
			fn:    IsValidNodeStatus,
			valid: []string{NodeStatusOnline, NodeStatusOffline, NodeStatusTrafficPaused},
			bad:   []string{"", "paused", "ONLINE"},
		},
		{
			name:  "SnellVersion",
			fn:    IsValidSnellVersion,
			valid: []string{SnellVersionV4, SnellVersionV5},
			bad:   []string{"", "v3", "5"},
		},
		{
			name:  "SnellObfs",
			fn:    IsValidSnellObfs,
			valid: []string{SnellObfsOff, SnellObfsHTTP, SnellObfsTLS},
			bad:   []string{"", "none", "ws"},
		},
		{
			name:  "Cipher",
			fn:    IsValidCipher,
			valid: []string{CipherAES128GCM, CipherAES256GCM},
			bad:   []string{"", "aes-256-gcm", "2022-blake3-chacha20-poly1305"},
		},
		{
			name:  "TrafficCountMode",
			fn:    IsValidTrafficCountMode,
			valid: []string{TrafficCountBoth, TrafficCountTxOnly, TrafficCountRxOnly, TrafficCountMaxDir},
			bad:   []string{"", "rx", "sum"},
		},
		{
			name:  "ThresholdAction",
			fn:    IsValidThresholdAction,
			valid: []string{ThresholdActionStopAll, ThresholdActionStopSSOnly},
			bad:   []string{"", "warn", "stop"},
		},
		{
			name:  "Kernel",
			fn:    IsValidKernel,
			valid: []string{KernelSingBox, KernelSnellServer, KernelShadowTLS},
			bad:   []string{"", "xray", "snell"},
		},
		{
			name:  "ServiceAction",
			fn:    IsValidServiceAction,
			valid: []string{ServiceActionRestartSnell, ServiceActionRestartSingBox, ServiceActionRestartAll},
			bad:   []string{"", "stop", "restart"},
		},
		{
			name: "AgentEvent",
			fn:   IsValidAgentEvent,
			valid: []string{
				EventConfigApplied, EventConfigError, EventProcessCrashed,
				EventKernelUpdateProgress, EventKernelUpdateResult,
			},
			bad: []string{"", "unknown"},
		},
		{
			name:  "ClientType",
			fn:    IsValidClientType,
			valid: []string{ClientTypeSurgeAdmin, ClientTypeMihomoUser, ClientTypeSurgeUser},
			bad:   []string{"", "shadowrocket"},
		},
		{
			name:  "WebhookProvider",
			fn:    IsValidWebhookProvider,
			valid: []string{WebhookProviderFeishu, WebhookProviderDingTalk, WebhookProviderWeCom, WebhookProviderCustom},
			bad:   []string{"", "slack", "telegram"},
		},
		{
			name:  "UnlockMode",
			fn:    IsValidUnlockMode,
			valid: []string{UnlockModeDNS, UnlockModeSocks5},
			bad:   []string{"", "http", "SOCKS5"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			for _, v := range tc.valid {
				if !tc.fn(v) {
					t.Errorf("expected %q to be valid", v)
				}
			}
			for _, b := range tc.bad {
				if tc.fn(b) {
					t.Errorf("expected %q to be invalid", b)
				}
			}
		})
	}
}

func TestPublicNodeView_ZeroSecretLeakAndUnknownFields(t *testing.T) {
	allowedNodeKeys := map[string]bool{
		"id": true, "name": true, "region_tag": true, "sort_order": true,
		"status": true, "paused_reason": true, "billing_reset_day": true,
		"cpu_percent": true, "mem_used_bytes": true, "mem_total_bytes": true,
		"uptime_seconds": true, "rx_bps": true, "tx_bps": true,
		"total_rx_bytes": true, "total_tx_bytes": true,
		"traffic_used_bytes": true, "traffic_limit_bytes": true,
		"traffic_percent": true, "percentage_only": true,
		"core_a_healthy": true, "core_b_healthy": true,
		"metrics_ready": true, "core_a_enabled": true, "core_b_enabled": true, "limit_type": true, "maintenance_until": true, "maintenance_reason": true,
	}
	forbiddenSubstrings := []string{
		"psk", "ipsk", "upsk", "stls_password", "node_token",
		"token_hash", "public_ip", "custom_entry_host", "custom_entry_port",
		"dns_unlock_server", "snell_config", "ss_config",
	}

	snap := PublicStatusSnapshot{
		SiteTitle:      "Public Status",
		Announcement:   "Nominal",
		PercentageOnly: true,
		Nodes: []PublicNodeView{
			{
				ID:                42,
				Name:              "JP-Tokyo",
				RegionTag:         "JP",
				SortOrder:         1,
				Status:            NodeStatusOnline,
				PausedReason:      "",
				BillingResetDay:   15,
				CPUPercent:        12.5,
				MemUsedBytes:      math.MaxUint64 - 1,
				MemTotalBytes:     math.MaxUint64,
				UptimeSeconds:     999999,
				RxBPS:             1234567,
				TxBPS:             7654321,
				TrafficUsedBytes:  math.MaxInt64,
				TrafficLimitBytes: math.MaxInt64,
				TrafficPercent:    100.0,
				PercentageOnly:    true,
				CoreAHealthy:      true,
				CoreBHealthy:      false,
			},
		},
	}

	raw, err := json.Marshal(snap)
	if err != nil {
		t.Fatalf("marshal PublicStatusSnapshot: %v", err)
	}
	lowerRaw := strings.ToLower(string(raw))
	for _, bad := range forbiddenSubstrings {
		if strings.Contains(lowerRaw, `"`+bad+`"`) {
			t.Fatalf("PublicStatusSnapshot JSON contains forbidden key %q: %s", bad, string(raw))
		}
	}

	var decoded struct {
		SiteTitle      string           `json:"site_title"`
		Announcement   string           `json:"announcement"`
		PercentageOnly bool             `json:"percentage_only"`
		Nodes          []map[string]any `json:"nodes"`
	}
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatalf("unmarshal snapshot: %v", err)
	}
	if len(decoded.Nodes) != 1 {
		t.Fatalf("expected 1 node, got %d", len(decoded.Nodes))
	}
	for k := range decoded.Nodes[0] {
		if !allowedNodeKeys[k] {
			t.Fatalf("unexpected key %q in PublicNodeView JSON (outside allowlist)", k)
		}
	}

	// Unknown fields in PublicStatusSnapshot / ServerConfigSync / AgentMetrics must be tolerated cleanly,
	// and max uint64/int64 numeric boundaries must survive round-trip without overflow.
	withUnknown := `{"ts":9223372036854775807,"nic_rx_delta":18446744073709551615,"nic_tx_delta":18446744073709551614,"future_field":"ignored","user_deltas":[{"username":"u1","user_id":9223372036854775807,"up_bytes":18446744073709551615,"down_bytes":1,"extra":123}]}`
	var m AgentMetrics
	if err := json.Unmarshal([]byte(withUnknown), &m); err != nil {
		t.Fatalf("unmarshal AgentMetrics with unknown fields and uint64 max: %v", err)
	}
	if m.TS != math.MaxInt64 || m.NicRxDelta != math.MaxUint64 || m.NicTxDelta != math.MaxUint64-1 {
		t.Fatalf("numeric boundary mismatch: %+v", m)
	}
	if len(m.UserDeltas) != 1 || m.UserDeltas[0].UserID != math.MaxInt64 || m.UserDeltas[0].UpBytes != math.MaxUint64 {
		t.Fatalf("user delta numeric boundary mismatch: %+v", m.UserDeltas)
	}
}

func TestDNSConfigSocks5HelpersAndValidation(t *testing.T) {
	if mode := (DNSConfig{}).EffectiveUnlockMode(); mode != UnlockModeDNS {
		t.Fatalf("empty mode = %q, want %q", mode, UnlockModeDNS)
	}
	if mode := (DNSConfig{UnlockMode: " SOCKS5 "}).EffectiveUnlockMode(); mode != UnlockModeSocks5 {
		t.Fatalf("trimmed uppercase socks5 mode = %q, want %q", mode, UnlockModeSocks5)
	}
	if (DNSConfig{UnlockEnabled: false, UnlockMode: UnlockModeSocks5, Socks5: Socks5UnlockConfig{Server: "1.2.3.4", Port: 1080}}).IsSocks5UnlockActive() {
		t.Fatal("IsSocks5UnlockActive should be false when UnlockEnabled is false")
	}
	if (DNSConfig{UnlockEnabled: true, UnlockMode: UnlockModeDNS, Socks5: Socks5UnlockConfig{Server: "1.2.3.4", Port: 1080}}).IsSocks5UnlockActive() {
		t.Fatal("IsSocks5UnlockActive should be false in dns mode")
	}
	if (DNSConfig{UnlockEnabled: true, UnlockMode: UnlockModeSocks5, Socks5: Socks5UnlockConfig{Server: "1.2.3.4", Port: 0}}).IsSocks5UnlockActive() {
		t.Fatal("IsSocks5UnlockActive should be false with port 0")
	}
	if !(DNSConfig{UnlockEnabled: true, UnlockMode: UnlockModeSocks5, Socks5: Socks5UnlockConfig{Server: "1.2.3.4", Port: 1080}}).IsSocks5UnlockActive() {
		t.Fatal("IsSocks5UnlockActive should be true when enabled with valid server and port")
	}

	// Optional empty config succeeds.
	var empty Socks5UnlockConfig
	if err := NormalizeAndValidateSocks5Unlock(&empty, false); err != nil {
		t.Fatalf("optional empty config failed: %v", err)
	}

	// Bracketed IPv6 unwraps cleanly; hostnames and IPv4 normalize cleanly.
	ipv6 := Socks5UnlockConfig{Server: " [2001:db8::1] ", Port: 1080, Username: "u", Password: "p"}
	if err := NormalizeAndValidateSocks5Unlock(&ipv6, true); err != nil {
		t.Fatalf("valid bracketed IPv6 failed: %v", err)
	}
	if ipv6.Server != "2001:db8::1" {
		t.Fatalf("expected unwrapped IPv6 server, got %q", ipv6.Server)
	}

	for _, tc := range []struct {
		name string
		cfg  Socks5UnlockConfig
		req  bool
	}{
		{"missing server when required", Socks5UnlockConfig{Port: 1080}, true},
		{"missing port when required", Socks5UnlockConfig{Server: "1.2.3.4"}, true},
		{"port out of range", Socks5UnlockConfig{Server: "1.2.3.4", Port: 70000}, true},
		{"host with port", Socks5UnlockConfig{Server: "proxy.example.com:1080", Port: 1080}, true},
		{"host with spaces", Socks5UnlockConfig{Server: "proxy example.com", Port: 1080}, true},
		{"invalid bracketed host", Socks5UnlockConfig{Server: "[proxy.example.com]", Port: 1080}, true},
		{"password without username", Socks5UnlockConfig{Server: "1.2.3.4", Port: 1080, Password: "secret"}, true},
		{"username over 255 bytes", Socks5UnlockConfig{Server: "1.2.3.4", Port: 1080, Username: strings.Repeat("a", 256)}, true},
		{"password over 255 bytes", Socks5UnlockConfig{Server: "1.2.3.4", Port: 1080, Username: "u", Password: strings.Repeat("b", 256)}, true},
		{"control char in password", Socks5UnlockConfig{Server: "1.2.3.4", Port: 1080, Username: "u", Password: "p\n"}, true},
	} {
		c := tc.cfg
		if err := NormalizeAndValidateSocks5Unlock(&c, tc.req); err == nil {
			t.Errorf("%s: expected error, got nil", tc.name)
		}
	}

	// JSON round-trip preserves SOCKS5 fields.
	orig := ServerConfigSync{
		ConfigRevision: 7,
		DNS: DNSConfig{
			UnlockEnabled: true,
			UnlockMode:    UnlockModeSocks5,
			Socks5: Socks5UnlockConfig{
				Server:   "socks.example.com",
				Port:     1080,
				Username: "alice",
				Password: "secret",
			},
			Rules: []string{"netflix.com"},
		},
	}
	raw, err := MarshalEnvelope(MsgTypeServerConfigSync, "r-s5", orig)
	if err != nil {
		t.Fatal(err)
	}
	env, err := ParseEnvelope(raw)
	if err != nil {
		t.Fatal(err)
	}
	var got ServerConfigSync
	if err := env.DecodePayload(&got); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, orig) {
		t.Fatalf("SOCKS5 ServerConfigSync round-trip mismatch: got %#v want %#v", got, orig)
	}
}
