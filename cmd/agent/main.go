package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"runtime/debug"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"snell-panel/internal/agent/collector"
	"snell-panel/internal/agent/dnsproxy"
	"snell-panel/internal/agent/sniproxy"
	"snell-panel/internal/agent/supervisor"
	"snell-panel/internal/agent/updater"
	"snell-panel/internal/agent/wsclient"
	"snell-panel/internal/protocol"
)

var (
	version = "dev"
	commit  = "none"
	date    = "unknown"
)

// Config holds Node Agent runtime configuration.
type Config struct {
	SSInnerTCPPort          int
	PanelURL                string
	NodeToken               string
	DataDir                 string
	Iface                   string
	SnellBin                string
	ShadowTLSBin            string
	SingBoxBin              string
	SingBoxLogLevel         string
	LocalDNSPort            int
	StatsPort               int
	DNSCacheSize            int
	PublicIPRefreshInterval time.Duration
	GitHubProxy             string
	TLSSkipVerify           bool
	ShowVersion             bool
	HealthCheck             bool
	ProcNetDevPath          string
	ProcNetRoutePath        string
}

type runtimeOptions struct {
	DisableBinaryValidation bool
	PublicIPEndpointsV4     []string
	PublicIPEndpointsV6     []string
	MetricsInterval         time.Duration
	PublicIPRefreshInterval time.Duration
	BackoffBase             time.Duration
	BackoffMax              time.Duration
	PingInterval            time.Duration
	StartupGrace            time.Duration
}

// ParseConfig parses flags and environment variables for the Node Agent.
func ParseConfig(args []string, getenv func(string) string) (Config, error) {
	if getenv == nil {
		getenv = func(string) string { return "" }
	}
	envOrDefault := func(key, def string) string {
		if v := strings.TrimSpace(getenv(key)); v != "" {
			return v
		}
		return def
	}

	localDNSPort := 1053
	if v := strings.TrimSpace(getenv("LOCAL_DNS_PORT")); v != "" {
		p, err := strconv.Atoi(v)
		if err != nil {
			return Config{}, fmt.Errorf("invalid LOCAL_DNS_PORT %q: %w", v, err)
		}
		localDNSPort = p
	}

	statsPort := 10085
	if v := strings.TrimSpace(getenv("STATS_PORT")); v != "" {
		p, err := strconv.Atoi(v)
		if err != nil {
			return Config{}, fmt.Errorf("invalid STATS_PORT %q: %w", v, err)
		}
		statsPort = p
	}

	tlsSkipVerify := false
	if v := strings.TrimSpace(getenv("TLS_SKIP_VERIFY")); v != "" {
		b, err := strconv.ParseBool(v)
		if err != nil {
			return Config{}, fmt.Errorf("invalid TLS_SKIP_VERIFY %q: %w", v, err)
		}
		tlsSkipVerify = b
	}

	dnsCacheSize := dnsproxy.DefaultCacheMaxEntries
	if v := strings.TrimSpace(getenv("DNS_CACHE_SIZE")); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil {
			return Config{}, fmt.Errorf("invalid DNS_CACHE_SIZE %q: %w", v, err)
		}
		dnsCacheSize = n
	}

	publicIPRefreshRaw := envOrDefault("PUBLIC_IP_REFRESH_INTERVAL", "3m")

	cfg := Config{
		PanelURL:         strings.TrimSpace(getenv("PANEL_URL")),
		NodeToken:        strings.TrimSpace(getenv("NODE_TOKEN")),
		DataDir:          envOrDefault("DATA_DIR", "/var/lib/node-agent"),
		Iface:            strings.TrimSpace(getenv("IFACE")),
		SnellBin:         envOrDefault("SNELL_BIN", "snell-server"),
		ShadowTLSBin:     envOrDefault("SHADOW_TLS_BIN", "shadow-tls"),
		SingBoxBin:       envOrDefault("SING_BOX_BIN", "sing-box"),
		SingBoxLogLevel:  envOrDefault("SING_BOX_LOG_LEVEL", "warn"),
		LocalDNSPort:     localDNSPort,
		StatsPort:        statsPort,
		DNSCacheSize:     dnsCacheSize,
		GitHubProxy:      strings.TrimSpace(getenv("GITHUB_PROXY")),
		TLSSkipVerify:    tlsSkipVerify,
		ProcNetDevPath:   strings.TrimSpace(getenv("PROC_NET_DEV_PATH")),
		ProcNetRoutePath: strings.TrimSpace(getenv("PROC_NET_ROUTE_PATH")),
	}

	fs := flag.NewFlagSet("agent", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.StringVar(&cfg.PanelURL, "panel-url", cfg.PanelURL, "panel WebSocket/HTTP URL")
	fs.StringVar(&cfg.NodeToken, "token", cfg.NodeToken, "node authentication token")
	fs.StringVar(&cfg.DataDir, "data-dir", cfg.DataDir, "agent persistent state directory")
	fs.StringVar(&cfg.Iface, "iface", cfg.Iface, "primary network interface override")
	fs.StringVar(&cfg.SnellBin, "snell-bin", cfg.SnellBin, "snell-server binary path")
	fs.StringVar(&cfg.ShadowTLSBin, "shadow-tls-bin", cfg.ShadowTLSBin, "shadow-tls binary path")
	fs.StringVar(&cfg.SingBoxBin, "sing-box-bin", cfg.SingBoxBin, "sing-box binary path")
	fs.StringVar(&cfg.SingBoxLogLevel, "sing-box-log-level", cfg.SingBoxLogLevel, "sing-box log level (trace|debug|info|warn|error|fatal|panic)")
	fs.IntVar(&cfg.LocalDNSPort, "local-dns-port", cfg.LocalDNSPort, "loopback DNS dispatcher port")
	fs.IntVar(&cfg.SSInnerTCPPort, "ss-inner-tcp-port", 0, "loopback port for the private SS listener (0 = automatic)")
	fs.IntVar(&cfg.StatsPort, "stats-port", cfg.StatsPort, "sing-box V2Ray Stats gRPC port")
	fs.IntVar(&cfg.DNSCacheSize, "dns-cache-size", cfg.DNSCacheSize, "DNS proxy cache capacity (0 disables)")
	fs.StringVar(&publicIPRefreshRaw, "public-ip-refresh-interval", publicIPRefreshRaw, "background public IP refresh interval (e.g. 3m, off)")
	fs.StringVar(&cfg.GitHubProxy, "github-proxy", cfg.GitHubProxy, "optional GitHub mirror prefix for kernel downloads")
	fs.BoolVar(&cfg.TLSSkipVerify, "tls-skip-verify", cfg.TLSSkipVerify, "skip TLS certificate verification")
	fs.BoolVar(&cfg.ShowVersion, "version", false, "print version information and exit")
	fs.BoolVar(&cfg.HealthCheck, "healthcheck", false, "verify agent heartbeat health and exit")

	if err := fs.Parse(args); err != nil {
		return Config{}, fmt.Errorf("parse flags: %w", err)
	}
	if cfg.ShowVersion {
		return cfg, nil
	}
	if strings.TrimSpace(cfg.DataDir) == "" {
		return Config{}, errors.New("DATA_DIR cannot be empty")
	}
	if cfg.HealthCheck {
		return cfg, nil
	}

	if cfg.DNSCacheSize < 0 {
		return Config{}, fmt.Errorf("invalid dns-cache-size %d: must be >= 0", cfg.DNSCacheSize)
	}
	if err := validateSingBoxLogLevel(cfg.SingBoxLogLevel); err != nil {
		return Config{}, err
	}
	cfg.SingBoxLogLevel = strings.ToLower(strings.TrimSpace(cfg.SingBoxLogLevel))

	refreshInterval, err := parsePublicIPRefreshInterval(publicIPRefreshRaw)
	if err != nil {
		return Config{}, err
	}
	cfg.PublicIPRefreshInterval = refreshInterval

	if err := validateOptionalHTTPProxy(cfg.GitHubProxy); err != nil {
		return Config{}, err
	}
	cfg.GitHubProxy = strings.TrimSpace(cfg.GitHubProxy)

	normalizedURL, err := validatePanelURL(cfg.PanelURL)
	if err != nil {
		return Config{}, err
	}
	cfg.PanelURL = normalizedURL

	if strings.TrimSpace(cfg.NodeToken) == "" {
		return Config{}, errors.New("NODE_TOKEN cannot be empty")
	}
	if cfg.SSInnerTCPPort < 0 || cfg.SSInnerTCPPort > 65535 || cfg.SSInnerTCPPort != 0 && (cfg.SSInnerTCPPort == cfg.LocalDNSPort || cfg.SSInnerTCPPort == cfg.StatsPort) {
		return Config{}, errors.New("invalid or duplicate ss-inner-tcp-port")
	}
	if err := validateConfigPorts(cfg.LocalDNSPort, cfg.StatsPort); err != nil {
		return Config{}, err
	}

	return cfg, nil
}

func validateConfigPorts(localDNSPort, statsPort int) error {
	if localDNSPort < 1 || localDNSPort > 65535 {
		return fmt.Errorf("invalid local-dns-port %d: must be 1..65535", localDNSPort)
	}
	if statsPort < 1 || statsPort > 65535 {
		return fmt.Errorf("invalid stats-port %d: must be 1..65535", statsPort)
	}
	if localDNSPort == statsPort {
		return fmt.Errorf("local-dns-port (%d) cannot equal stats-port (%d)", localDNSPort, statsPort)
	}
	return nil
}

func validateSingBoxLogLevel(raw string) error {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "trace", "debug", "info", "warn", "error", "fatal", "panic":
		return nil
	default:
		return fmt.Errorf("invalid SING_BOX_LOG_LEVEL %q: must be trace, debug, info, warn, error, fatal, or panic", raw)
	}
}

func parsePublicIPRefreshInterval(raw string) (time.Duration, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return 3 * time.Minute, nil
	}
	switch strings.ToLower(trimmed) {
	case "off", "false", "0", "disable", "disabled":
		return -1, nil
	}
	d, err := time.ParseDuration(trimmed)
	if err != nil {
		return 0, fmt.Errorf("invalid PUBLIC_IP_REFRESH_INTERVAL %q: %w", raw, err)
	}
	if d <= 0 {
		return -1, nil
	}
	return d, nil
}

func validateOptionalHTTPProxy(raw string) error {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil
	}
	if strings.ContainsAny(trimmed, " \t\r\n\x00") {
		return fmt.Errorf("invalid GITHUB_PROXY %q: contains whitespace or control characters", raw)
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return fmt.Errorf("invalid GITHUB_PROXY %q: %w", raw, err)
	}
	scheme := strings.ToLower(u.Scheme)
	if (scheme != "http" && scheme != "https") || u.Host == "" {
		return fmt.Errorf("invalid GITHUB_PROXY %q: must be an http/https URL", raw)
	}
	return nil
}

const (
	heartbeatFilename = ".heartbeat"
	heartbeatInterval = 10 * time.Second
	heartbeatMaxAge   = 35 * time.Second
)

type agentHeartbeat struct {
	PID         int    `json:"pid"`
	TS          int64  `json:"ts"`
	Version     string `json:"version"`
	WSConnected bool   `json:"ws_connected"`
}

func writeHeartbeat(dataDir string, connected bool) error {
	if err := os.MkdirAll(dataDir, 0o750); err != nil {
		return err
	}
	payload, err := json.Marshal(agentHeartbeat{
		PID:         os.Getpid(),
		TS:          time.Now().UTC().Unix(),
		Version:     version,
		WSConnected: connected,
	})
	if err != nil {
		return err
	}
	tmpFile, err := os.CreateTemp(dataDir, ".heartbeat.tmp-*")
	if err != nil {
		return err
	}
	tmpPath := tmpFile.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()
	if _, err := tmpFile.Write(payload); err != nil {
		_ = tmpFile.Close()
		return err
	}
	if err := tmpFile.Chmod(0o640); err != nil {
		_ = tmpFile.Close()
		return err
	}
	if err := tmpFile.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, filepath.Join(dataDir, heartbeatFilename)); err != nil {
		return err
	}
	cleanup = false
	return nil
}

func checkHeartbeat(dataDir string, now time.Time, maxAge time.Duration) error {
	hbPath := filepath.Join(dataDir, heartbeatFilename)
	raw, err := os.ReadFile(hbPath)
	if err != nil {
		return fmt.Errorf("read heartbeat %s: %w", hbPath, err)
	}
	var hb agentHeartbeat
	if err := json.Unmarshal(raw, &hb); err != nil {
		return fmt.Errorf("parse heartbeat %s: %w", hbPath, err)
	}
	if hb.PID <= 0 {
		return fmt.Errorf("invalid heartbeat pid %d", hb.PID)
	}
	if hb.TS <= 0 {
		return errors.New("invalid heartbeat timestamp")
	}
	if maxAge > 0 {
		age := now.UTC().Sub(time.Unix(hb.TS, 0).UTC())
		if age > maxAge {
			return fmt.Errorf("heartbeat stale (%s old, max %s)", age.Round(time.Second), maxAge)
		}
	}
	if err := syscall.Kill(hb.PID, 0); err != nil && !errors.Is(err, syscall.EPERM) {
		return fmt.Errorf("agent process %d not alive: %w", hb.PID, err)
	}
	return nil
}

func checkHostTCPFastOpen(path string) (int, bool) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return 0, false
	}
	val, err := strconv.Atoi(strings.TrimSpace(string(raw)))
	if err != nil {
		return 0, false
	}
	return val, true
}

func validatePanelURL(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", errors.New("PANEL_URL cannot be empty")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return "", fmt.Errorf("invalid PANEL_URL: %w", err)
	}
	switch strings.ToLower(u.Scheme) {
	case "http":
		u.Scheme = "ws"
	case "https":
		u.Scheme = "wss"
	case "ws", "wss":
		u.Scheme = strings.ToLower(u.Scheme)
	default:
		return "", fmt.Errorf("unsupported PANEL_URL scheme %q: must be ws, wss, http, or https", u.Scheme)
	}
	host := u.Hostname()
	if host == "" {
		return "", errors.New("PANEL_URL must include hostname")
	}
	if !strings.HasPrefix(u.Host, "[") && strings.Count(u.Host, ":") > 1 {
		return "", errors.New("IPv6 PANEL_URL host must be enclosed in brackets")
	}
	if strings.HasPrefix(u.Host, "[") {
		if !strings.Contains(u.Host, "]") || net.ParseIP(host) == nil {
			return "", errors.New("PANEL_URL has invalid bracketed IPv6 host")
		}
	}
	if strings.HasSuffix(u.Host, ":") {
		return "", errors.New("PANEL_URL has empty port")
	}
	if p := u.Port(); p != "" {
		port, err := strconv.Atoi(p)
		if err != nil || port < 1 || port > 65535 {
			return "", fmt.Errorf("invalid PANEL_URL port %q: must be 1..65535", p)
		}
	}
	return u.String(), nil
}

func redactPanelURL(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return "<invalid-url>"
	}
	return u.Redacted()
}

// RedactToken masks a sensitive token while preserving safe diagnostic prefix/suffix characters.
func RedactToken(tok string) string {
	if tok == "" {
		return ""
	}
	const ndLivePrefix = "nd_live_"
	if strings.HasPrefix(tok, ndLivePrefix) {
		if len(tok) <= 16 {
			return "nd_live_***"
		}
		return ndLivePrefix + "***" + tok[len(tok)-4:]
	}
	if len(tok) <= 12 {
		return "***"
	}
	if len(tok) <= 16 {
		return tok[:2] + "***" + tok[len(tok)-2:]
	}
	return tok[:4] + "***" + tok[len(tok)-4:]
}

func supervisorEventHandler(emitEvent func(protocol.AgentEvent)) func(protocol.AgentEvent) {
	return func(ev protocol.AgentEvent) {
		// configCoordinator.Apply emits EventConfigApplied strictly after collector updates,
		// last_config.json persistence, and currentRevision commit complete.
		if ev.Event == protocol.EventConfigApplied {
			return
		}
		if emitEvent != nil {
			emitEvent(ev)
		}
	}
}

func run(ctx context.Context, cfg Config, stdout io.Writer) error {
	return runWithReady(ctx, cfg, stdout, nil)
}

func runWithReady(ctx context.Context, cfg Config, stdout io.Writer, ready chan<- struct{}) error {
	return runWithOptions(ctx, cfg, stdout, ready, runtimeOptions{})
}

func runWithOptions(
	ctx context.Context,
	cfg Config,
	stdout io.Writer,
	ready chan<- struct{},
	opts runtimeOptions,
) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if stdout == nil {
		stdout = io.Discard
	}
	if cfg.ShowVersion {
		_, err := fmt.Fprintf(stdout, "node-agent version=%s commit=%s date=%s\n", version, commit, date)
		return err
	}
	if strings.TrimSpace(cfg.DataDir) == "" {
		return errors.New("DATA_DIR cannot be empty")
	}
	if cfg.HealthCheck {
		if err := checkHeartbeat(cfg.DataDir, time.Now().UTC(), heartbeatMaxAge); err != nil {
			return err
		}
		_, err := fmt.Fprintln(stdout, "ok")
		return err
	}

	if err := validateSingBoxLogLevel(cfg.SingBoxLogLevel); err != nil {
		return err
	}
	if err := validateOptionalHTTPProxy(cfg.GitHubProxy); err != nil {
		return err
	}

	normalizedURL, err := validatePanelURL(cfg.PanelURL)
	if err != nil {
		return err
	}
	cfg.PanelURL = normalizedURL
	if strings.TrimSpace(cfg.NodeToken) == "" {
		return errors.New("NODE_TOKEN cannot be empty")
	}
	if err := validateConfigPorts(cfg.LocalDNSPort, cfg.StatsPort); err != nil {
		return err
	}

	tmpDir := filepath.Join(cfg.DataDir, "tmp")
	if err := os.MkdirAll(cfg.DataDir, 0o750); err != nil {
		return fmt.Errorf("create data dir: %w", err)
	}
	if err := os.MkdirAll(tmpDir, 0o750); err != nil {
		return fmt.Errorf("create tmp dir: %w", err)
	}

	logger := slog.New(slog.NewJSONHandler(stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))
	logger.Info("node agent initialized",
		"version", version,
		"panel_url", redactPanelURL(cfg.PanelURL),
		"node_token", RedactToken(cfg.NodeToken),
		"data_dir", cfg.DataDir,
		"iface", cfg.Iface,
		"local_dns_port", cfg.LocalDNSPort,
		"stats_port", cfg.StatsPort,
		"dns_cache_size", cfg.DNSCacheSize,
		"sing_box_log_level", cfg.SingBoxLogLevel,
	)

	if tfoVal, ok := checkHostTCPFastOpen("/proc/sys/net/ipv4/tcp_fastopen"); ok {
		logger.Info("checked host TCP Fast Open setting", "host_tcp_fastopen", tfoVal)
		if tfoVal&2 == 0 {
			logger.Warn("host kernel server-side TCP Fast Open is disabled; TFO config will not take effect until enabled",
				"host_tcp_fastopen", tfoVal,
				"hint", "sysctl -w net.ipv4.tcp_fastopen=3",
			)
		}
	}

	procNetDevPath := strings.TrimSpace(cfg.ProcNetDevPath)
	if procNetDevPath == "" {
		procNetDevPath = strings.TrimSpace(os.Getenv("PROC_NET_DEV_PATH"))
	}
	procNetRoutePath := strings.TrimSpace(cfg.ProcNetRoutePath)
	if procNetRoutePath == "" {
		procNetRoutePath = strings.TrimSpace(os.Getenv("PROC_NET_ROUTE_PATH"))
	}

	cachedCfg, hasCached := loadLastConfig(filepath.Join(cfg.DataDir, lastConfigFilename), logger)

	initialDNS := dnsproxy.DefaultConfig()
	initialDNS.ListenPort = cfg.LocalDNSPort
	initialDNS.CacheMaxEntries = cfg.DNSCacheSize
	dnsSrv, err := dnsproxy.New(initialDNS)
	if err != nil {
		return fmt.Errorf("init dnsproxy: %w", err)
	}
	if err := dnsSrv.Start(ctx); err != nil {
		return fmt.Errorf("start dnsproxy: %w", err)
	}
	dnsStopped := false
	defer func() {
		if !dnsStopped {
			sctx, scancel := context.WithTimeout(context.Background(), 5*time.Second)
			_ = dnsSrv.Stop(sctx)
			scancel()
		}
	}()

	var clientPtr atomic.Pointer[wsclient.Client]
	emitEvent := func(ev protocol.AgentEvent) {
		if cl := clientPtr.Load(); cl != nil {
			cl.SendEvent(ev)
		}
	}

	var col *collector.Collector
	var finalSampleFailed atomic.Bool
	sup, err := supervisor.New(supervisor.Options{
		SSInnerTCPPort:  cfg.SSInnerTCPPort,
		DataDir:         cfg.DataDir,
		SnellBin:        cfg.SnellBin,
		ShadowTLSBin:    cfg.ShadowTLSBin,
		SingBoxBin:      cfg.SingBoxBin,
		SingBoxLogLevel: cfg.SingBoxLogLevel,
		StatsPort:       cfg.StatsPort,
		LocalDNSPort:    cfg.LocalDNSPort,
		OnEvent:         supervisorEventHandler(emitEvent),
		BeforeSingBoxStop: func(ctx context.Context) {
			if col != nil {
				if e := col.FlushUserTraffic(ctx); e != nil {
					finalSampleFailed.Store(true)
					logger.Error("final user traffic sample failed; uncollected usage may be missing", "error", e)
					emitEvent(protocol.AgentEvent{Event: protocol.EventMeterError, Kernel: protocol.KernelSingBox, Status: protocol.EventStatusFailed, Message: "final usage sample failed"})
				}
			}
		},
		DisableBinaryValidation: opts.DisableBinaryValidation,
		StartupGrace:            opts.StartupGrace,
	})
	if err != nil {
		return fmt.Errorf("init supervisor: %w", err)
	}
	if err := sup.Start(ctx); err != nil {
		return fmt.Errorf("start supervisor: %w", err)
	}
	supStopped := false
	defer func() {
		if !supStopped {
			sctx, scancel := context.WithTimeout(context.Background(), 10*time.Second)
			_ = sup.Stop(sctx)
			scancel()
		}
	}()

	col, err = collector.New(collector.Options{
		DataDir:             cfg.DataDir,
		Interface:           cfg.Iface,
		StatsAddr:           fmt.Sprintf("127.0.0.1:%d", cfg.StatsPort),
		ProcNetDevPath:      procNetDevPath,
		ProcNetRoutePath:    procNetRoutePath,
		SnellPIDFunc:        func() int { return sup.KernelPID(protocol.KernelSnellServer) },
		StatsPIDFunc:        func() int { return sup.KernelPID(protocol.KernelSingBox) },
		MinuteBuckets:       true,
		PublicIPEndpointsV4: opts.PublicIPEndpointsV4,
		PublicIPEndpointsV6: opts.PublicIPEndpointsV6,
		Logger:              logger,
	})
	if err != nil {
		return fmt.Errorf("init collector: %w", err)
	}
	col.SetStatsEnabled(false)
	colStopped := false
	defer func() {
		if !colStopped {
			col.Stop()
		}
	}()

	coord := newConfigCoordinator(
		dnsSrv,
		sup,
		col,
		emitEvent,
		logger,
		initialDNS,
		cfg.LocalDNSPort,
		cfg.StatsPort,
		cfg.DataDir,
	)
	sniSrv := sniproxy.New(sniproxy.Options{Logger: logger})
	sniStopped := false
	defer func() {
		if !sniStopped {
			sctx, scancel := context.WithTimeout(context.Background(), 5*time.Second)
			_ = sniSrv.Stop(sctx)
			scancel()
		}
	}()
	coord.SetSNIProxy(sniSrv)

	// *supervisor.Supervisor directly satisfies updater.KernelController.
	var _ updater.KernelController = sup
	upd, err := updater.New(updater.Options{
		DataDir:          cfg.DataDir,
		Controller:       sup,
		GitHubProxy:      cfg.GitHubProxy,
		OnEvent:          emitEvent,
		AcquireApplyLock: coord.AcquireOpLock,
	})
	if err != nil {
		return fmt.Errorf("init updater: %w", err)
	}

	publicIPRefresh := cfg.PublicIPRefreshInterval
	if opts.PublicIPRefreshInterval != 0 {
		publicIPRefresh = opts.PublicIPRefreshInterval
	}
	if publicIPRefresh <= 0 {
		publicIPRefresh = -1
	}

	runMarker, interrupted, err := collector.BeginMeterRun(cfg.DataDir, time.Now())
	if err != nil {
		return fmt.Errorf("open meter status: %w", err)
	}

	wsClient, err := wsclient.New(wsclient.Options{
		PanelURL:                cfg.PanelURL,
		NodeToken:               cfg.NodeToken,
		TLSSkipVerify:           cfg.TLSSkipVerify,
		MetricsInterval:         opts.MetricsInterval,
		PublicIPRefreshInterval: publicIPRefresh,
		BackoffBase:             opts.BackoffBase,
		BackoffMax:              opts.BackoffMax,
		PingInterval:            opts.PingInterval,
		Logger:                  logger,
		BuildHello: func(hctx context.Context) protocol.AgentHello {
			osName, arch, cpuCores, totalRAM := col.HostInfo()
			var ipv4, ipv6 string
			var versions protocol.AgentVersions

			var wg sync.WaitGroup
			wg.Add(2)
			go func() {
				defer wg.Done()
				ipv4, ipv6 = col.DetectPublicIPs(hctx)
			}()
			go func() {
				defer wg.Done()
				versions = sup.Versions(hctx)
			}()
			wg.Wait()
			versions.Agent = version

			return protocol.AgentHello{
				VerifiedUpdates: true,
				OS:              osName,
				Arch:            arch,
				CPUCores:        cpuCores,
				TotalRAMBytes:   totalRAM,
				PublicIPv4:      ipv4,
				PublicIPv6:      ipv6,
				Versions:        versions,
				ConfigRevision:  coord.CurrentRevision(),
			}
		},
		InspectDNS:            dnsSrv.Inspect,
		RefreshPublicIP:       col.DetectPublicIPs,
		CurrentConfigRevision: coord.CurrentRevision,
		StageBatch: func(mctx context.Context, reliable bool) (protocol.AgentMetrics, func() error, error) {
			m, retire, err := col.StageBatch(mctx, sup.Health(), reliable)
			if reliable {
				m.MeterInterruptedAt = runMarker.Warning(time.Now())
			}
			return m, retire, err
		},
		StageMetrics: func(mctx context.Context) (protocol.AgentMetrics, func() error, error) {
			return col.StageMetrics(mctx, sup.Health())
		},
		OnConfigSync: func(cctx context.Context, syncCfg protocol.ServerConfigSync) {
			if err := coord.Apply(cctx, syncCfg, true); err != nil {
				logger.Warn("config_sync apply failed", "revision", syncCfg.ConfigRevision, "error", err)
			}
		},
		OnServiceCtl: func(sctx context.Context, cmd protocol.ServerServiceCtl) {
			unlock, err := coord.AcquireOpLock(sctx)
			if err != nil {
				logger.Warn("service_ctl cancelled while waiting for lock", "action", cmd.Action, "error", err)
				return
			}
			defer unlock()
			if err := sup.ServiceControl(sctx, cmd.Action); err != nil {
				logger.Warn("service_ctl failed", "action", cmd.Action, "error", err)
			}
		},
		OnKernelUpdate: func(uctx context.Context, req protocol.ServerKernelUpdate) {
			if err := upd.ApplyUpdate(uctx, req); err != nil {
				logger.Warn("kernel_update failed", "kernel", req.Kernel, "version", req.Version, "error", err)
			}
		},
	})
	if err != nil {
		return fmt.Errorf("init wsclient: %w", err)
	}
	clientPtr.Store(wsClient)
	if interrupted {
		logger.Warn("previous agent stopped without confirming the final meter sample", "stats_interval_seconds", 10)
		emitEvent(protocol.AgentEvent{Event: protocol.EventMeterError, Kernel: protocol.KernelSingBox, Status: protocol.EventStatusFailed, Message: "unclean shutdown"})
	}

	// Offline autonomy: apply cached last_config.json immediately before/independently of WS.
	if hasCached {
		if err := coord.Apply(ctx, cachedCfg, false); err != nil {
			logger.Warn("failed to apply cached last_config.json",
				"revision", cachedCfg.ConfigRevision,
				"error", err,
			)
		} else {
			logger.Info("applied cached last_config.json for offline autonomy",
				"revision", cachedCfg.ConfigRevision,
			)
		}
	}

	col.Start(ctx)

	wsDone := make(chan error, 1)
	go func() {
		wsDone <- wsClient.Run(ctx)
	}()

	_ = writeHeartbeat(cfg.DataDir, wsClient.Connected())
	hbDone := make(chan struct{})
	go func() {
		defer close(hbDone)
		ticker := time.NewTicker(heartbeatInterval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				_ = writeHeartbeat(cfg.DataDir, wsClient.Connected())
			}
		}
	}()

	if ready != nil {
		close(ready)
	}

	<-ctx.Done()
	logger.Info("node agent shutting down")
	<-hbDone
	_ = os.Remove(filepath.Join(cfg.DataDir, heartbeatFilename))

	// Clean reverse-order shutdown for tini: wsclient -> supervisor (final counters) -> collector -> dnsproxy.
	wsTimer := time.NewTimer(10 * time.Second)
	select {
	case wsErr := <-wsDone:
		wsTimer.Stop()
		if wsErr != nil {
			logger.Warn("wsclient exited with error", "error", wsErr)
		}
	case <-wsTimer.C:
		logger.Warn("timed out waiting for wsclient shutdown")
	}

	shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer shutdownCancel()

	if stopErr := sup.Stop(shutdownCtx); stopErr != nil {
		finalSampleFailed.Store(true)
		logger.Warn("supervisor shutdown error", "error", stopErr)
	}
	supStopped = true
	col.Stop()
	colStopped = true
	if err := col.FlushWAL(); err != nil {
		logger.Warn("pending traffic not flushed; keep meter warning", "error", err)
	} else if !finalSampleFailed.Load() {
		if err := runMarker.Finish(); err != nil {
			logger.Warn("could not close meter status", "error", err)
		}
	}

	if err := sniSrv.Stop(shutdownCtx); err != nil {
		logger.Warn("sniproxy shutdown error", "error", err)
	}
	sniStopped = true

	if err := dnsSrv.Stop(shutdownCtx); err != nil {
		logger.Warn("dnsproxy shutdown error", "error", err)
	}
	dnsStopped = true

	return nil
}

func main() {
	if strings.TrimSpace(os.Getenv("GOMEMLIMIT")) == "" {
		debug.SetMemoryLimit(64 << 20)
	}
	cfg, err := ParseConfig(os.Args[1:], os.Getenv)
	if err != nil {
		fmt.Fprintf(os.Stderr, "agent config error: %v\n", err)
		os.Exit(2)
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	if err := run(ctx, cfg, os.Stdout); err != nil {
		fmt.Fprintf(os.Stderr, "agent error: %v\n", err)
		os.Exit(1)
	}
}
