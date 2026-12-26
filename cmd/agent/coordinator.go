package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"snell-panel/internal/agent/dnsproxy"
	"snell-panel/internal/agent/sniproxy"
	"snell-panel/internal/protocol"
)

const lastConfigFilename = "last_config.json"

type ctxMutex struct {
	ch chan struct{}
}

func newCtxMutex() *ctxMutex {
	return &ctxMutex{ch: make(chan struct{}, 1)}
}

func (m *ctxMutex) Lock(ctx context.Context) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	select {
	case m.ch <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (m *ctxMutex) Unlock() {
	select {
	case <-m.ch:
	default:
		panic("ctxMutex: unlock of unlocked mutex")
	}
}

func (m *ctxMutex) Acquire(ctx context.Context) (func(), error) {
	if err := m.Lock(ctx); err != nil {
		return nil, err
	}
	var once sync.Once
	return func() {
		once.Do(m.Unlock)
	}, nil
}

type dnsManager interface {
	ApplyProtocolConfig(cfg protocol.DNSConfig) error
	UpdateConfig(cfg dnsproxy.Config) error
	Port() int
}

type supervisorManager interface {
	ApplyConfig(ctx context.Context, cfg protocol.ServerConfigSync) error
}

type collectorManager interface {
	SetActiveUsers(users []protocol.SSUserEntry)
	SetStatsEnabled(enabled bool)
}

type sniProxyManager interface {
	ApplyConfig(cfg sniproxy.Config) (bool, error)
	Active() bool
}

type configCoordinator struct {
	opLock            *ctxMutex
	mu                sync.Mutex
	dns               dnsManager
	sup               supervisorManager
	col               collectorManager
	sni               sniProxyManager
	emitEvent         func(protocol.AgentEvent)
	saveLastConfig    func(path string, cfg protocol.ServerConfigSync) error
	logger            *slog.Logger
	initialDNS        dnsproxy.Config
	configuredDNSPort int
	statsPort         int
	lastConfigPath    string

	hasPrev          bool
	prevEffectiveDNS protocol.DNSConfig
	prevSNICfg       sniproxy.Config
	currentRevision  atomic.Int64
}

func newConfigCoordinator(
	dns dnsManager,
	sup supervisorManager,
	col collectorManager,
	emitEvent func(protocol.AgentEvent),
	logger *slog.Logger,
	initialDNS dnsproxy.Config,
	configuredDNSPort int,
	statsPort int,
	dataDir string,
) *configCoordinator {
	clonedInitialDNS := cloneDNSProxyConfig(initialDNS)
	if clonedInitialDNS.ListenPort == 0 && dns != nil {
		if bound := dns.Port(); bound > 0 {
			clonedInitialDNS.ListenPort = bound
		}
	}
	return &configCoordinator{
		opLock:            newCtxMutex(),
		dns:               dns,
		sup:               sup,
		col:               col,
		emitEvent:         emitEvent,
		saveLastConfig:    saveLastConfigAtomic,
		logger:            logger,
		initialDNS:        clonedInitialDNS,
		configuredDNSPort: configuredDNSPort,
		statsPort:         statsPort,
		lastConfigPath:    filepath.Join(dataDir, lastConfigFilename),
	}
}

func (c *configCoordinator) SetSNIProxy(sni sniProxyManager) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.sni = sni
}

func (c *configCoordinator) CurrentRevision() int64 {
	return c.currentRevision.Load()
}

func (c *configCoordinator) AcquireOpLock(ctx context.Context) (func(), error) {
	return c.opLock.Acquire(ctx)
}

func (c *configCoordinator) emit(ev protocol.AgentEvent) {
	if c.emitEvent != nil {
		c.emitEvent(ev)
	}
}

func (c *configCoordinator) Apply(ctx context.Context, nextCfg protocol.ServerConfigSync, persist bool) error {
	if err := c.opLock.Lock(ctx); err != nil {
		return err
	}
	defer c.opLock.Unlock()

	c.mu.Lock()
	defer c.mu.Unlock()

	curRev := c.currentRevision.Load()
	if curRev > 0 {
		if nextCfg.ConfigRevision < curRev {
			c.logger.Info("ignoring stale server.config_sync",
				"incoming_revision", nextCfg.ConfigRevision,
				"current_revision", curRev,
			)
			return nil
		}
		if nextCfg.ConfigRevision == curRev {
			c.logger.Info("configuration already applied, skipping redundant restart",
				"config_revision", nextCfg.ConfigRevision,
			)
			c.emit(protocol.AgentEvent{
				Event:          protocol.EventConfigApplied,
				ConfigRevision: nextCfg.ConfigRevision,
				Status:         protocol.EventStatusSuccess,
				Message:        "configuration already applied",
			})
			return nil
		}
	}
	if nextCfg.ConfigRevision <= 0 {
		err := fmt.Errorf("invalid config_revision %d: must be > 0", nextCfg.ConfigRevision)
		c.emit(protocol.AgentEvent{
			Event:          protocol.EventConfigError,
			ConfigRevision: nextCfg.ConfigRevision,
			Status:         protocol.EventStatusFailed,
			Message:        "invalid config_revision",
			Detail:         err.Error(),
		})
		return err
	}

	effectiveDNS := cloneProtocolDNS(nextCfg.DNS)
	effectiveDNS.Revision = nextCfg.ConfigRevision
	if effectiveDNS.LocalPort == 0 && c.configuredDNSPort > 0 {
		effectiveDNS.LocalPort = c.configuredDNSPort
	}

	checkPort := effectiveDNS.LocalPort
	if checkPort == 0 {
		checkPort = c.dns.Port()
	}
	if checkPort == c.statsPort {
		err := fmt.Errorf("dns.local_port (%d) cannot equal stats_port (%d)", checkPort, c.statsPort)
		c.emit(protocol.AgentEvent{
			Event:          protocol.EventConfigError,
			ConfigRevision: nextCfg.ConfigRevision,
			Status:         protocol.EventStatusFailed,
			Message:        "dnsproxy port collides with stats_port",
			Detail:         err.Error(),
		})
		return err
	}

	wantSNIForPort := func(port int) bool {
		return c.sni != nil &&
			nextCfg.Snell.Enabled &&
			nextCfg.DNS.IsSocks5UnlockActive() &&
			port == 53 &&
			!portsConflictWithSNIProxy(nextCfg, c.statsPort) &&
			dnsproxy.ParseRules(nextCfg.DNS.Rules).Len() > 0
	}

	prevDNSPort := c.dns.Port()
	autoPreferPort53 := effectiveDNS.LocalPort != 53 &&
		wantSNIForPort(53) &&
		!portCollidesWithServices(nextCfg, c.statsPort, 53)
	if autoPreferPort53 {
		preferredDNS := cloneProtocolDNS(effectiveDNS)
		preferredDNS.LocalPort = 53
		if c.sni != nil && c.sni.Active() {
			preferredDNS.SyntheticIPv4 = "127.0.0.1"
		} else {
			preferredDNS.SyntheticIPv4 = ""
		}
		if err := c.dns.ApplyProtocolConfig(preferredDNS); err == nil {
			effectiveDNS = preferredDNS
		} else {
			c.logger.Warn("snell socks5 unlock preferred local dns port 53 unavailable; falling back to configured local_dns_port",
				"fallback_port", effectiveDNS.LocalPort,
				"error", err,
			)
			effectiveDNS.SyntheticIPv4 = ""
			if fbErr := c.dns.ApplyProtocolConfig(effectiveDNS); fbErr != nil {
				c.emit(protocol.AgentEvent{
					Event:          protocol.EventConfigError,
					ConfigRevision: nextCfg.ConfigRevision,
					Status:         protocol.EventStatusFailed,
					Message:        "dnsproxy config apply failed",
					Detail:         fbErr.Error(),
				})
				return fbErr
			}
		}
	} else {
		if c.sni != nil && c.sni.Active() && wantSNIForPort(checkPort) {
			effectiveDNS.SyntheticIPv4 = "127.0.0.1"
		} else {
			effectiveDNS.SyntheticIPv4 = ""
		}
		if err := c.dns.ApplyProtocolConfig(effectiveDNS); err != nil {
			c.emit(protocol.AgentEvent{
				Event:          protocol.EventConfigError,
				ConfigRevision: nextCfg.ConfigRevision,
				Status:         protocol.EventStatusFailed,
				Message:        "dnsproxy config apply failed",
				Detail:         err.Error(),
			})
			return err
		}
	}

	boundPort := c.dns.Port()
	if boundPort <= 0 {
		boundPort = effectiveDNS.LocalPort
	}
	effectiveDNS.LocalPort = boundPort
	if prevDNSPort > 0 && boundPort != prevDNSPort {
		c.logger.Info("reconciled local_dns_port",
			"previous_port", prevDNSPort,
			"effective_port", boundPort,
			"config_revision", nextCfg.ConfigRevision,
		)
	}

	supCfg := cloneServerConfigSync(nextCfg)
	supCfg.DNS.LocalPort = boundPort

	wantSNI := wantSNIForPort(boundPort)
	stoppedSNIForApply := false
	if c.sni != nil && c.sni.Active() && !wantSNI {
		_, _ = c.sni.ApplyConfig(sniproxy.Config{Enabled: false})
		stoppedSNIForApply = true
	}

	if err := c.sup.ApplyConfig(ctx, supCfg); err != nil {
		// supervisor.ApplyConfig already rolled back kernels and emitted config_error.
		if stoppedSNIForApply && c.prevSNICfg.Enabled {
			if _, rbErr := c.sni.ApplyConfig(c.prevSNICfg); rbErr != nil {
				c.logger.Error("failed to rollback sniproxy to previous config", "error", rbErr)
			}
		}
		if c.hasPrev {
			if rbErr := c.dns.ApplyProtocolConfig(c.prevEffectiveDNS); rbErr != nil {
				c.logger.Error("failed to rollback dnsproxy to previous config", "error", rbErr)
			}
		} else {
			if rbErr := c.dns.UpdateConfig(c.initialDNS); rbErr != nil {
				c.logger.Error("failed to rollback dnsproxy to initial config", "error", rbErr)
			}
		}
		return err
	}

	nextSNICfg := sniproxy.Config{Enabled: false}
	if c.sni != nil {
		candidateSNI := sniproxy.Config{
			Enabled: wantSNI,
			Socks5:  nextCfg.DNS.Socks5,
			Rules:   slices.Clone(nextCfg.DNS.Rules),
		}
		sniActive, sniErr := c.sni.ApplyConfig(candidateSNI)
		if sniErr != nil {
			c.logger.Warn("snell socks5 sni forwarder unavailable; sing-box socks5 routing remains active", "error", sniErr)
			sniActive = false
		} else if nextCfg.Snell.Enabled && nextCfg.DNS.IsSocks5UnlockActive() && !wantSNI {
			c.logger.Info("snell socks5 sni forwarder inactive",
				"dns_port", boundPort,
				"port_conflict_80_443", portsConflictWithSNIProxy(nextCfg, c.statsPort),
				"rule_count", dnsproxy.ParseRules(nextCfg.DNS.Rules).Len(),
			)
		}
		if sniActive {
			nextSNICfg = candidateSNI
		}
		desiredSynthetic := ""
		if sniActive {
			desiredSynthetic = "127.0.0.1"
		}
		if effectiveDNS.SyntheticIPv4 != desiredSynthetic {
			effectiveDNS.SyntheticIPv4 = desiredSynthetic
			if err := c.dns.ApplyProtocolConfig(effectiveDNS); err != nil {
				c.logger.Error("failed to update dnsproxy synthetic ipv4 state", "error", err)
				_, _ = c.sni.ApplyConfig(sniproxy.Config{Enabled: false})
				nextSNICfg = sniproxy.Config{Enabled: false}
				effectiveDNS.SyntheticIPv4 = ""
				_ = c.dns.ApplyProtocolConfig(effectiveDNS)
			}
		}
	}
	c.prevSNICfg = nextSNICfg

	c.col.SetActiveUsers(nextCfg.SS.Users)
	statsEnabled := nextCfg.SS.Enabled
	if capProvider, ok := c.sup.(interface{ SingBoxV2RayAPIEnabled() bool }); ok {
		statsEnabled = statsEnabled && capProvider.SingBoxV2RayAPIEnabled()
	}
	c.col.SetStatsEnabled(statsEnabled)

	effectiveDNS.LocalPort = boundPort
	c.prevEffectiveDNS = effectiveDNS
	c.hasPrev = true

	if persist {
		persistFn := c.saveLastConfig
		if persistFn == nil {
			persistFn = saveLastConfigAtomic
		}
		if err := persistFn(c.lastConfigPath, nextCfg); err != nil {
			c.logger.Error("failed to persist last_config.json", "path", c.lastConfigPath, "error", err)
			c.emit(protocol.AgentEvent{
				Event:          protocol.EventConfigError,
				ConfigRevision: nextCfg.ConfigRevision,
				Status:         protocol.EventStatusFailed,
				Message:        "failed to persist last_config.json",
				Detail:         err.Error(),
			})
			return fmt.Errorf("persist last_config.json: %w", err)
		}
	}

	c.currentRevision.Store(nextCfg.ConfigRevision)
	c.emit(protocol.AgentEvent{
		Event:          protocol.EventConfigApplied,
		ConfigRevision: nextCfg.ConfigRevision,
		Status:         protocol.EventStatusSuccess,
		Message:        "configuration applied",
	})
	return nil
}

func loadLastConfig(path string, logger *slog.Logger) (protocol.ServerConfigSync, bool) {
	data, err := os.ReadFile(path)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			logger.Warn("failed to read last_config.json, starting fresh", "path", path, "error", err)
		}
		return protocol.ServerConfigSync{}, false
	}

	quarantine := func(reason string, parseErr error) {
		corruptPath := fmt.Sprintf("%s.corrupt.%d", path, time.Now().UnixNano())
		if renErr := os.Rename(path, corruptPath); renErr != nil {
			logger.Warn("corrupt last_config.json could not be quarantined",
				"path", path,
				"reason", reason,
				"parse_error", parseErr,
				"rename_error", renErr,
			)
			return
		}
		logger.Warn("quarantined corrupt last_config.json",
			"corrupt_path", corruptPath,
			"reason", reason,
			"error", parseErr,
		)
	}

	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		quarantine("empty file", errors.New("empty config file"))
		return protocol.ServerConfigSync{}, false
	}
	if bytes.Equal(trimmed, []byte("null")) {
		quarantine("null JSON", errors.New("last_config.json contains JSON null"))
		return protocol.ServerConfigSync{}, false
	}

	var cfg protocol.ServerConfigSync
	if err := json.Unmarshal(trimmed, &cfg); err != nil {
		quarantine("invalid JSON", err)
		return protocol.ServerConfigSync{}, false
	}
	if cfg.ConfigRevision <= 0 {
		quarantine("invalid config_revision", fmt.Errorf("config_revision %d must be > 0", cfg.ConfigRevision))
		return protocol.ServerConfigSync{}, false
	}
	return cfg, true
}

func saveLastConfigAtomic(path string, cfg protocol.ServerConfigSync) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return err
	}
	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')

	tmp, err := os.CreateTemp(dir, lastConfigFilename+".tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := func() {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
	}

	if err := tmp.Chmod(0o600); err != nil {
		cleanup()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		cleanup()
		return err
	}
	if err := tmp.Sync(); err != nil {
		cleanup()
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	if dirFD, err := os.Open(dir); err == nil {
		_ = dirFD.Sync()
		_ = dirFD.Close()
	}
	return nil
}

func portCollidesWithServices(cfg protocol.ServerConfigSync, statsPort int, port int) bool {
	if port <= 0 {
		return false
	}
	if statsPort == port {
		return true
	}
	if cfg.Snell.Enabled && (cfg.Snell.PublicPort == port || cfg.Snell.InnerPort == port) {
		return true
	}
	if cfg.SS.Enabled && (cfg.SS.TCPPort == port || cfg.SS.UDPPort == port) {
		return true
	}
	return false
}

func portsConflictWithSNIProxy(cfg protocol.ServerConfigSync, statsPort int) bool {
	return portCollidesWithServices(cfg, statsPort, 80) || portCollidesWithServices(cfg, statsPort, 443)
}

func cloneDNSProxyConfig(cfg dnsproxy.Config) dnsproxy.Config {
	out := cfg
	out.Rules = slices.Clone(cfg.Rules)
	return out
}

func cloneProtocolDNS(cfg protocol.DNSConfig) protocol.DNSConfig {
	out := cfg
	out.Rules = slices.Clone(cfg.Rules)
	return out
}

func cloneServerConfigSync(cfg protocol.ServerConfigSync) protocol.ServerConfigSync {
	out := cfg
	out.SS.Users = slices.Clone(cfg.SS.Users)
	out.DNS.Rules = slices.Clone(cfg.DNS.Rules)
	return out
}
