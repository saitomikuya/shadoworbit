//go:build e2e

package e2e_test

import (
	"context"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestBackupWhileOnlineRestorePermissionsAndMetering(t *testing.T) {
	env := NewTestEnv(t)
	src := StartPanel(env, PanelConfig{})
	client := src.NewClient()
	jwt := client.MustLogin(t, "admin", fixtureAdminPass)
	enabled := true
	n := t3_mustCreateNode(t, client, jwt, CreateNodeReq{Name: "restore-node", Enabled: &enabled})
	u := t3_mustCreateUser(t, client, jwt, CreateUserReq{Username: "restore-user", Enabled: &enabled, NodeIDs: []int64{n.ID}})
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	conn := f13_dialAgentHelloAndSync(t, ctx, client, jwt, n.ID, n.EffectiveToken(), "amd64")
	sample := []UserTrafficDeltaDTO{{Username: u.Username, UserID: u.ID, UpBytes: 117, DownBytes: 229}}
	f11_sendMetricsAndDrain(t, ctx, conn, 4096, 2048, sample)
	matches := func(c *PanelClient, token string, m int64) bool {
		_, user, _, err := c.GetUser(token, u.ID)
		if err != nil || user.SubToken != u.SubToken || user.SubToken == "" || len(user.NodeIDs) != 1 || user.NodeIDs[0] != n.ID || user.UsedUpBytes != 117*m || user.UsedDownBytes != 229*m {
			return false
		}
		_, node, _, err := c.GetNode(token, n.ID)
		return err == nil && node.CycleRxBytes == 4096*m && node.CycleTxBytes == 2048*m
	}
	t3_waitUntil(t, 5*time.Second, "committed source usage and grants", func() bool { return matches(client, jwt, 1) })
	run := func(args ...string) string {
		t.Helper()
		out, err := exec.CommandContext(ctx, BuildPanelBinary(t), args...).CombinedOutput()
		if err != nil {
			t.Fatalf("backup CLI %s: %v %s", args[0], err, out)
		}
		return strings.TrimSpace(string(out))
	}
	path := func(name string) string { return filepath.Join(env.RootDir, name) }
	key, file, restored := path("key"), path("panel.age"), path("restore.db")
	pub := run("-backup-keygen", key)
	manifest := run("-backup", file, "-age-recipient", pub, "-db", src.DBPath)
	if run("-verify-backup", file, "-age-identity", key) != manifest {
		t.Fatal("verification mismatch")
	}
	f11_sendMetricsAndDrain(t, ctx, conn, 4096, 2048, sample)
	t3_waitUntil(t, 5*time.Second, "new usage retained in live database", func() bool { return matches(client, jwt, 2) })
	_ = conn.CloseNow()
	if run("-restore", file, "-age-identity", key, "-db", restored) != manifest {
		t.Fatal("restore mismatch")
	}
	dst := StartPanel(NewTestEnv(t), PanelConfig{DBPath: restored, AdminPass: "not-used-on-restore"})
	c2 := dst.NewClient()
	jwt2 := c2.MustLogin(t, "admin", fixtureAdminPass)
	if !matches(c2, jwt2, 1) {
		t.Fatal("permissions, subscription or accounting changed in restored copy")
	}
	if !matches(client, jwt, 2) {
		t.Fatal("live usage overwritten")
	}
	conn2 := f13_dialAgentHelloAndSync(t, ctx, c2, jwt2, n.ID, n.EffectiveToken(), "amd64")
	f11_sendMetricsAndDrain(t, ctx, conn2, 4096, 2048, sample)
	t3_waitUntil(t, 5*time.Second, "restored agent continued metering", func() bool { return matches(c2, jwt2, 2) })
}
