package backup

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"testing"

	"snell-panel/internal/panel/store"
)

func TestEncryptedSnapshotCapturesWALAndNeverOverwrites(t *testing.T) {
	dir := t.TempDir()
	name := func(p string) string { return filepath.Join(dir, p) }
	ctx := context.Background()
	st, err := store.Open(ctx, name("source #1.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err := st.SeedDefaults(ctx, store.SeedConfig{AdminInitialPass: "fixture-login-123"}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.DB().Exec("PRAGMA wal_autocheckpoint=0"); err != nil {
		t.Fatal(err)
	}
	const canary = "backup-only-test-value"
	if err := st.SetSetting(ctx, "receipt_fixture", canary); err != nil {
		t.Fatal(err)
	}
	key := name("identity")
	pub, err := Keygen(key)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Keygen(key); err == nil {
		t.Fatal("overwrote key")
	}
	snap := name("panel.age")
	m, err := Create(ctx, name("source #1.db"), snap, pub, "v-test", "abc")
	if err != nil {
		t.Fatal(err)
	}
	if m.Schema != store.LatestSchema() || m.Digest == "" {
		t.Fatal("missing metadata")
	}
	for _, file := range []string{key, snap} {
		info, err := os.Stat(file)
		if err != nil || info.Mode().Perm() != 0600 {
			t.Fatal("file not private")
		}
	}
	data, err := os.ReadFile(snap)
	if err != nil || bytes.Contains(data, []byte(canary)) || !bytes.HasPrefix(data, []byte("age-encryption.org/v1")) {
		t.Fatal("backup not encrypted")
	}
	if err := st.SetSetting(ctx, "receipt_fixture", "newer"); err != nil {
		t.Fatal(err)
	}
	if _, err := Create(ctx, name("source #1.db"), snap, pub, "new", "wrong"); err == nil {
		t.Fatal("overwrote snapshot")
	}
	if _, err := Keygen(name("other")); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(ctx, snap, name("other"), name("wrong.db")); err == nil {
		t.Fatal("accepted wrong private key")
	}
	for i, raw := range [][]byte{data[:len(data)-1], append(bytes.Clone(data), 1), bytes.Clone(data)} {
		if i == 2 {
			raw[len(raw)/2] ^= 1
		}
		if err := os.WriteFile(name("tampered"), raw, 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := Open(ctx, name("tampered"), key, name("wrong.db")); err == nil {
			t.Fatal("accepted damaged archive")
		}
	}
	if _, err := os.Stat(name("wrong.db")); !os.IsNotExist(err) {
		t.Fatal("damaged backup published")
	}
	if _, err := Open(ctx, snap, key, name("source #1.db")); err == nil {
		t.Fatal("replaced active DB")
	}
	if err := os.WriteFile(name("blocked.db-wal"), []byte("test"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(ctx, snap, key, name("blocked.db")); err == nil {
		t.Fatal("ignored WAL sidecar")
	}
	if got, err := Open(ctx, snap, key, ""); err != nil || m != got {
		t.Fatalf("verify failed: %v", err)
	}
	if _, err := Open(ctx, snap, key, name("new.db")); err != nil {
		t.Fatal(err)
	}
	restored, err := store.Open(ctx, name("new.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer restored.Close()
	if v, err := restored.GetSetting(ctx, "receipt_fixture"); err != nil || v != canary {
		t.Fatal("missing WAL data")
	}
	if v, err := st.GetSetting(ctx, "receipt_fixture"); err != nil || v != "newer" {
		t.Fatal("altered live data")
	}
}
