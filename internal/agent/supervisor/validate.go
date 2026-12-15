package supervisor

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"snell-panel/internal/protocol"
)

func normalizeSTLSSNI(raw string) (string, int, string, error) { return protocol.NormalizeSTLSSNI(raw) }

type validationError struct {
	kernel string
	err    error
}

func (e *validationError) Error() string {
	return e.err.Error()
}

func (e *validationError) Unwrap() error {
	return e.err
}

func newValidationError(kernel string, format string, args ...any) error {
	return &validationError{
		kernel: kernel,
		err:    fmt.Errorf("%w: "+format, append([]any{ErrValidation}, args...)...),
	}
}

func validationErrKernel(err error) string {
	var ve *validationError
	if errors.As(err, &ve) {
		return ve.kernel
	}
	return ""
}

func validatePort(port int, name, kernel string) error {
	if port < 1 || port > 65535 {
		return newValidationError(kernel, "invalid %s %d: must be 1..65535", name, port)
	}
	return nil
}

func isLoopbackTCPPortFree(port int) bool {
	ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		return false
	}
	_ = ln.Close()
	return true
}

func pickFreeTCPPort(start int, used map[int]string) (int, error) {
	for p := start; p <= 65535; p++ {
		if _, busy := used[p]; !busy && isLoopbackTCPPortFree(p) {
			return p, nil
		}
	}
	for p := 1024; p < start; p++ {
		if _, busy := used[p]; !busy && isLoopbackTCPPortFree(p) {
			return p, nil
		}
	}
	return 0, errors.New("no available internal TCP port")
}

func validateAndResolve(cfg protocol.ServerConfigSync, opts Options, prevPorts resolvedPorts, hasPrev bool) (resolvedPorts, error) {
	if cfg.DNS.LocalPort < 0 || cfg.DNS.LocalPort > 65535 {
		return resolvedPorts{}, newValidationError("", "invalid dns.local_port %d: must be 0 or 1..65535", cfg.DNS.LocalPort)
	}
	effectiveDNSPort := opts.LocalDNSPort
	if cfg.DNS.LocalPort > 0 {
		effectiveDNSPort = cfg.DNS.LocalPort
	}
	if err := validatePort(effectiveDNSPort, "effective dns local_port", ""); err != nil {
		return resolvedPorts{}, err
	}
	if err := validatePort(opts.StatsPort, "stats_port", protocol.KernelSingBox); err != nil {
		return resolvedPorts{}, err
	}
	if effectiveDNSPort == opts.StatsPort {
		return resolvedPorts{}, newValidationError(protocol.KernelSingBox, "effective dns port (%d) cannot equal stats port (%d)", effectiveDNSPort, opts.StatsPort)
	}

	if err := protocol.ValidateServices(cfg.Snell, cfg.SS); err != nil {
		var ce *protocol.ConfigError
		if errors.As(err, &ce) {
			return resolvedPorts{}, newValidationError(ce.Kernel, "%v", err)
		}
		return resolvedPorts{}, err
	}
	if cfg.DNS.UnlockEnabled && cfg.DNS.EffectiveUnlockMode() == protocol.UnlockModeSocks5 {
		s5 := cfg.DNS.Socks5
		if err := protocol.NormalizeAndValidateSocks5Unlock(&s5, true); err != nil {
			return resolvedPorts{}, newValidationError(protocol.KernelSingBox, "%v", err)
		}
	}
	// Protocol-separated port collision matrix:
	// TCP listeners and UDP listeners are independent, so SS.TCPPort == SS.UDPPort is valid,
	// whereas SS.UDPPort == effectiveDNSPort (which binds both UDP and TCP) is rejected.
	tcpPorts := map[int]string{
		effectiveDNSPort: "dns.local_port",
		opts.StatsPort:   "stats_port",
	}
	udpPorts := map[int]string{
		effectiveDNSPort: "dns.local_port",
	}

	claimTCP := func(port int, owner, kernel string) error {
		if existing, exists := tcpPorts[port]; exists {
			return newValidationError(kernel, "TCP port collision on %d between %s and %s", port, existing, owner)
		}
		tcpPorts[port] = owner
		return nil
	}
	claimUDP := func(port int, owner, kernel string) error {
		if existing, exists := udpPorts[port]; exists {
			return newValidationError(kernel, "UDP port collision on %d between %s and %s", port, existing, owner)
		}
		udpPorts[port] = owner
		return nil
	}

	// Claim explicitly fixed ports first so auto-picked internal ports avoid them.
	if cfg.Snell.Enabled {
		if err := claimTCP(cfg.Snell.PublicPort, "snell.public_port", protocol.KernelShadowTLS); err != nil {
			return resolvedPorts{}, err
		}
		if cfg.Snell.InnerPort > 0 {
			if err := claimTCP(cfg.Snell.InnerPort, "snell.inner_port", protocol.KernelSnellServer); err != nil {
				return resolvedPorts{}, err
			}
		}
	}
	if cfg.SS.Enabled {
		if err := claimTCP(cfg.SS.TCPPort, "ss.tcp_port", protocol.KernelSingBox); err != nil {
			return resolvedPorts{}, err
		}
		if err := claimUDP(cfg.SS.UDPPort, "ss.udp_port", protocol.KernelSingBox); err != nil {
			return resolvedPorts{}, err
		}
		if opts.SSInnerTCPPort > 0 {
			if err := claimTCP(opts.SSInnerTCPPort, "ss.inner_tcp_port", protocol.KernelSingBox); err != nil {
				return resolvedPorts{}, err
			}
		}
	}

	res := resolvedPorts{
		EffectiveDNSPort: effectiveDNSPort,
		StatsPort:        opts.StatsPort,
	}

	if cfg.Snell.Enabled {
		if cfg.Snell.InnerPort > 0 {
			res.SnellInnerPort = cfg.Snell.InnerPort
		} else {
			start := defaultSnellInnerStart
			if hasPrev && prevPorts.SnellInnerPort > 0 {
				if _, busy := tcpPorts[prevPorts.SnellInnerPort]; !busy {
					res.SnellInnerPort = prevPorts.SnellInnerPort
				}
			}
			if res.SnellInnerPort == 0 {
				picked, err := pickFreeTCPPort(start, tcpPorts)
				if err != nil {
					return resolvedPorts{}, newValidationError(protocol.KernelSnellServer, "select snell inner port: %v", err)
				}
				res.SnellInnerPort = picked
			}
			tcpPorts[res.SnellInnerPort] = "snell.inner_port"
		}
	}

	if cfg.SS.Enabled {
		if opts.SSInnerTCPPort > 0 {
			res.SSInnerTCPPort = opts.SSInnerTCPPort
		} else {
			if hasPrev && prevPorts.SSInnerTCPPort > 0 {
				if _, busy := tcpPorts[prevPorts.SSInnerTCPPort]; !busy {
					res.SSInnerTCPPort = prevPorts.SSInnerTCPPort
				}
			}
			if res.SSInnerTCPPort == 0 {
				picked, err := pickFreeTCPPort(defaultSSInnerStart, tcpPorts)
				if err != nil {
					return resolvedPorts{}, newValidationError(protocol.KernelSingBox, "select ss inner tcp port: %v", err)
				}
				res.SSInnerTCPPort = picked
			}
			tcpPorts[res.SSInnerTCPPort] = "ss.inner_tcp_port"
		}
	}

	return res, nil
}

func checkExecutable(path string) error {
	info, err := os.Stat(path)
	if err != nil {
		return err
	}
	if info.IsDir() {
		return fmt.Errorf("%q is a directory", path)
	}
	if info.Mode().Perm()&0o111 == 0 {
		return fmt.Errorf("%q is not executable", path)
	}
	return nil
}

func (s *Supervisor) runStagedValidation(
	ctx context.Context,
	cfg protocol.ServerConfigSync,
	adminChanged bool,
	ssChanged bool,
	snellBytes []byte,
	singBoxBytes []byte,
) error {
	if s.opts.Validator == nil && s.opts.DisableBinaryValidation {
		return nil
	}

	stagingDir, err := os.MkdirTemp(s.configsDir, ".staging-*")
	if err != nil {
		return newValidationError("", "create staging dir: %v", err)
	}
	defer os.RemoveAll(stagingDir)

	var stagedSnellPath string
	if cfg.Snell.Enabled && adminChanged {
		stagedSnellPath = filepath.Join(stagingDir, "snell-server.conf")
		if err := atomicWriteFile(stagedSnellPath, snellBytes, 0o600); err != nil {
			return newValidationError(protocol.KernelSnellServer, "stage snell-server.conf: %v", err)
		}
	}

	var stagedSingBoxPath string
	if cfg.SS.Enabled && ssChanged {
		stagedSingBoxPath = filepath.Join(stagingDir, "sing-box.json")
		if err := atomicWriteFile(stagedSingBoxPath, singBoxBytes, 0o600); err != nil {
			return newValidationError(protocol.KernelSingBox, "stage sing-box.json: %v", err)
		}
	}

	if s.opts.Validator != nil {
		if stagedSnellPath != "" {
			if err := s.opts.Validator(ctx, protocol.KernelSnellServer, stagedSnellPath); err != nil {
				return newValidationError(protocol.KernelSnellServer, "custom validator failed: %v", err)
			}
		}
		if stagedSingBoxPath != "" {
			if err := s.opts.Validator(ctx, protocol.KernelSingBox, stagedSingBoxPath); err != nil {
				return newValidationError(protocol.KernelSingBox, "custom validator failed: %v", err)
			}
		}
		return nil
	}

	if cfg.Snell.Enabled && adminChanged {
		snellPath, err := s.BinaryPath(protocol.KernelSnellServer)
		if err != nil {
			return newValidationError(protocol.KernelSnellServer, "binary missing: %v", err)
		}
		if err := checkExecutable(snellPath); err != nil {
			return newValidationError(protocol.KernelSnellServer, "binary check failed: %v", err)
		}
		stlsPath, err := s.BinaryPath(protocol.KernelShadowTLS)
		if err != nil {
			return newValidationError(protocol.KernelShadowTLS, "binary missing: %v", err)
		}
		if err := checkExecutable(stlsPath); err != nil {
			return newValidationError(protocol.KernelShadowTLS, "binary check failed: %v", err)
		}
	}

	if cfg.SS.Enabled && ssChanged {
		sbPath, err := s.BinaryPath(protocol.KernelSingBox)
		if err != nil {
			return newValidationError(protocol.KernelSingBox, "binary missing: %v", err)
		}
		if err := checkExecutable(sbPath); err != nil {
			return newValidationError(protocol.KernelSingBox, "binary check failed: %v", err)
		}
		vctx, cancel := context.WithTimeout(ctx, defaultCheckTimeout)
		defer cancel()
		cmd := exec.CommandContext(vctx, sbPath, "check", "-c", stagedSingBoxPath)
		out, err := cmd.CombinedOutput()
		if err != nil {
			msg := strings.TrimSpace(string(out))
			if msg == "" {
				msg = err.Error()
			}
			return newValidationError(protocol.KernelSingBox, "sing-box check failed: %s", msg)
		}
	}

	return nil
}
