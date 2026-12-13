//go:build e2e

package e2e_test

import (
	"io"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

func TestReleaseFixtureConcurrentRead(t *testing.T) {
	if root := os.Getenv("SHADOWORBIT_LOCAL_FIXTURE"); root != "" {
		if !strings.HasPrefix(root, "http://127.0.0.1:") {
			t.Fatal("loopback expected")
		}
		c := http.Client{Timeout: 3 * time.Second}
		r, e := c.Get(root + "/repos/fixture/pkg/releases")
		if e != nil {
			t.Fatal(e)
		}
		io.Copy(io.Discard, r.Body)
		r.Body.Close()
		if r.StatusCode != 200 {
			t.Fatalf("unexpected status %d", r.StatusCode)
		}
		return
	}
	for i := 0; i < 5; i++ {
		s := StartMockGitHubServer(t, MockGitHubOptions{Releases: []MockGitHubRelease{{Owner: "fixture", Repo: "pkg", TagName: "v1", Assets: []MockGitHubAsset{{Name: "test", Payload: []byte("local")}}}}})
		c := exec.Command(os.Args[0], "-test.run", "^TestReleaseFixtureConcurrentRead$")
		c.Env = append(os.Environ(), "SHADOWORBIT_LOCAL_FIXTURE="+s.URL(), "GORACE=atexit_sleep_ms=0")
		if data, err := c.CombinedOutput(); err != nil {
			t.Fatalf("local reader: %v %s", err, data)
		}
	}
}
