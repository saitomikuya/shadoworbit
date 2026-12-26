package supervisor

import (
	"context"
	"debug/elf"
	"debug/macho"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"

	"snell-panel/internal/agent/collector"
	"snell-panel/internal/kernelmeta"
	"snell-panel/internal/protocol"
)

func (s *Supervisor) CheckUpdateSource(req protocol.ServerKernelUpdate) error {
	if strings.TrimSpace(req.Version) == "" {
		return errors.New("missing target version")
	}
	if req.Arch != "" && req.Arch != runtime.GOARCH {
		return errors.New("target CPU architecture mismatch")
	}
	return kernelmeta.VerifySource(req.DownloadURL, req.SHA256)
}

// CheckExecutable runs before any version command, including on a host
// configured to transparently emulate foreign Linux architectures.
func (s *Supervisor) CheckExecutable(path string) error {
	return checkExecutableArch(path, runtime.GOOS, runtime.GOARCH)
}

func checkExecutableArch(path, osName, arch string) error {
	mismatch := errors.New("kernel must be a native executable matching this OS and CPU")
	if osName == "darwin" {
		f, err := macho.Open(path)
		if err != nil {
			return mismatch
		}
		defer f.Close()
		if f.Type == macho.TypeExec && ((arch == "arm64" && f.Cpu == macho.CpuArm64) || (arch == "amd64" && f.Cpu == macho.CpuAmd64)) {
			return nil
		}
		return mismatch
	}
	if osName != "linux" {
		return mismatch
	}
	f, err := elf.Open(path)
	if err != nil {
		return mismatch
	}
	defer f.Close()
	if (f.Type != elf.ET_EXEC && f.Type != elf.ET_DYN) || f.Class != elf.ELFCLASS64 || f.Data != elf.ELFDATA2LSB {
		return mismatch
	}
	if (arch == "amd64" && f.Machine == elf.EM_X86_64) || (arch == "arm64" && f.Machine == elf.EM_AARCH64) {
		return nil
	}
	return mismatch
}

func hasStatsBuildTag(out string) bool {
	for _, line := range strings.Split(out, "\n") {
		if strings.HasPrefix(strings.ToLower(strings.TrimSpace(line)), "tags:") {
			return parseSingBoxHasV2RayAPI(line)
		}
	}
	return false
}

// CheckStagedConfig holds the caller's apply lock, so the config validated
// here is the one that will actually be used for the restart.
func (s *Supervisor) CheckStagedConfig(ctx context.Context, req protocol.ServerKernelUpdate, path, version string) error {
	wanted := strings.TrimPrefix(strings.TrimSpace(req.Version), "v")
	gotVer := strings.TrimPrefix(strings.TrimSpace(version), "v")
	if wanted == "" || (gotVer != wanted && !(req.Kernel == protocol.KernelSnellServer && strings.EqualFold(gotVer, "unknown"))) {
		return errors.New("probed version does not match the requested version")
	}
	s.mu.RLock()
	cfg, ports, active := cloneConfig(s.activeConfig), s.activePorts, s.hasActiveConfig
	s.mu.RUnlock()
	if active {
		if _, err := validateAndResolve(cfg, s.opts, ports, true); err != nil {
			return errors.New("active service configuration failed validation")
		}
	}
	if req.Kernel != protocol.KernelSingBox {
		return nil
	}
	out, err := s.probeSingBoxVersionOutput(ctx, path)
	if err != nil || !hasStatsBuildTag(out) {
		return errors.New("candidate build lacks verified with_v2ray_api support")
	}
	if !active || !cfg.SS.Enabled {
		return nil
	}
	buf, err := renderSingBoxJSONForSync(cfg, ports.EffectiveDNSPort, ports.StatsPort, ports.SSInnerTCPPort, parseSingBoxVersionGTE112(firstNonEmptyLine(out)), true, s.opts.SingBoxLogLevel)
	if err != nil {
		return errors.New("candidate configuration render failed")
	}
	dir, err := os.MkdirTemp(filepath.Dir(s.singBoxCfg), ".check-")
	if err != nil {
		return errors.New("cannot prepare candidate config")
	}
	defer os.RemoveAll(dir)
	file := filepath.Join(dir, "sing-box.json")
	if err := os.WriteFile(file, buf, 0600); err != nil {
		return errors.New("cannot write candidate config")
	}
	cmd := exec.CommandContext(ctx, path, "check", "-c", file)
	cmd.Dir = dir
	if err := cmd.Run(); err != nil {
		return errors.New("candidate rejected current configuration")
	}
	return ctx.Err()
}

func (s *Supervisor) CheckUpdatedKernel(ctx context.Context, kernel string) error {
	if kernel != protocol.KernelSingBox {
		return nil
	}
	s.mu.RLock()
	port, stats := s.activePorts.StatsPort, s.activeSingBoxV2RayAPI
	s.mu.RUnlock()
	if !stats || collector.ProbeStats(ctx, port) != nil {
		return errors.New("replacement failed the non-resetting user statistics RPC")
	}
	return nil
}
