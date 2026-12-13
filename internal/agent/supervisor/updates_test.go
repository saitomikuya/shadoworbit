package supervisor

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"snell-panel/internal/protocol"
)

func TestCandidateRejectsWrongCPUVersionAndMissingTag(t *testing.T) {
	if runtime.GOOS != "darwin" && runtime.GOOS != "linux" {
		t.Skip("native test requires Linux or macOS")
	}
	s := new(Supervisor)
	path, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	if err = s.CheckExecutable(path); err != nil {
		t.Fatal(err)
	}
	wrong := "amd64"
	if runtime.GOARCH == wrong {
		wrong = "arm64"
	}
	if checkExecutableArch(path, runtime.GOOS, wrong) == nil {
		t.Fatal("accepted wrong architecture")
	}
	req := protocol.ServerKernelUpdate{Kernel: protocol.KernelSingBox, Version: "1.14.4", DownloadURL: "https://example.test/fixture"}
	if s.CheckUpdateSource(req) == nil {
		t.Fatal("accepted missing digest")
	}
	req.SHA256 = strings.Repeat("a", 64)
	req.Arch = wrong
	if s.CheckUpdateSource(req) == nil {
		t.Fatal("accepted wrong requested architecture")
	}
	if err := s.CheckStagedConfig(context.Background(), req, path, "1.14.5"); err == nil {
		t.Fatal("accepted wrong version")
	}
	for _, out := range []string{"", "sing-box 1.14.4", "Tags: with_utls", "Tags: with_v2ray_api_missing"} {
		if hasStatsBuildTag(out) {
			t.Errorf("accepted unverified tag %q", out)
		}
	}
	if !hasStatsBuildTag("sing-box version 1.14.4\nTags: with_utls,with_v2ray_api") {
		t.Fatal("missed explicit build tag")
	}
	// Exercise the parser independently from the native file check.
	script := filepath.Join(t.TempDir(), "candidate")
	if err := os.WriteFile(script, []byte("#!/bin/sh\necho 'sing-box version 1.14.4'\necho 'Tags: with_utls'\n"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := s.CheckStagedConfig(context.Background(), req, script, "1.14.4"); err == nil || !strings.Contains(err.Error(), "with_v2ray_api") {
		t.Fatalf("missing stats tag: %v", err)
	}
	if err := s.CheckExecutable(script); err == nil {
		t.Fatal("accepted a script as native code")
	}
	if err := os.WriteFile(script, []byte("#!/bin/sh\nexec sleep 5\n"), 0700); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	start := time.Now()
	if _, err := s.ProbeVersion(ctx, req.Kernel, script); err == nil || time.Since(start) > 2*time.Second {
		t.Fatalf("probe deadline: %v", err)
	}
}
