// Package backup creates encrypted online SQLite snapshots. It never opens a
// Store: neither backup nor verification may run application migrations.
package backup

import (
	"archive/tar"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"filippo.io/age"
	"snell-panel/internal/panel/store"
)

type Manifest struct {
	Format  int       `json:"format"`
	Created time.Time `json:"created_utc"`
	Version string    `json:"version"`
	Commit  string    `json:"commit"`
	Schema  int       `json:"schema"`
	Bytes   int64     `json:"bytes"`
	Digest  string    `json:"sha256"`
}

func Keygen(path string) (string, error) {
	key, err := age.GenerateX25519Identity()
	if err != nil {
		return "", err
	}
	public := key.Recipient().String()
	err = createPrivate(path, func(out io.Writer) error {
		_, err := fmt.Fprintf(out, "# public key: %s\n%s\n", public, key.String())
		return err
	})
	return public, err
}

// Atomic link is a no-replace operation on the same filesystem. A write
// failure cannot leave a partial backup, or truncate an existing key.
func createPrivate(path string, write func(io.Writer) error) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".shadoworbit-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	defer f.Close()
	if err := write(f); err != nil {
		return err
	}
	if err := f.Sync(); err != nil {
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return publish(f.Name(), path)
}

func publish(src, dst string) error {
	if err := os.Link(src, dst); err != nil {
		return fmt.Errorf("publish without overwriting: %w", err)
	}
	d, err := os.Open(filepath.Dir(dst))
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

func openReadOnly(path string, immutable bool) (*sql.DB, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	info, err := os.Stat(abs)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() == 0 {
		return nil, errors.New("expected a non-empty SQLite database file")
	}
	u := url.URL{Scheme: "file", Path: filepath.ToSlash(abs), RawQuery: "mode=ro&_pragma=busy_timeout(5000)"}
	if immutable {
		u.RawQuery += "&immutable=1"
	}
	db, err := sql.Open("sqlite", u.String())
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	return db, nil
}

func validate(ctx context.Context, path string) (int, error) {
	db, err := openReadOnly(path, true)
	if err != nil {
		return 0, err
	}
	defer db.Close()
	var integrity string
	if err := db.QueryRowContext(ctx, "PRAGMA integrity_check").Scan(&integrity); err != nil || integrity != "ok" {
		return 0, errors.New("SQLite integrity check failed")
	}
	var failures, version, count, settings int
	if err := db.QueryRowContext(ctx, "SELECT COUNT(*) FROM pragma_foreign_key_check").Scan(&failures); err != nil || failures != 0 {
		return 0, errors.New("SQLite foreign key check failed")
	}
	if err := db.QueryRowContext(ctx, "SELECT MAX(version),COUNT(*) FROM schema_migrations WHERE version>0").Scan(&version, &count); err != nil || count != version || version < 1 || version > store.LatestSchema() {
		return 0, errors.New("unexpected or unsupported database schema")
	}
	if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM system_settings WHERE key IN ('admin_password_hash','jwt_secret') AND length(value)>0`).Scan(&settings); err != nil || settings != 2 {
		return 0, errors.New("required authentication settings missing")
	}
	return version, nil
}

func Create(ctx context.Context, dbPath, dest, public, version, commit string) (Manifest, error) {
	var result Manifest
	recipient, err := age.ParseX25519Recipient(strings.TrimSpace(public))
	if err != nil {
		return result, errors.New("valid age public recipient required")
	}
	db, err := openReadOnly(dbPath, false)
	if err != nil {
		return result, err
	}
	defer db.Close()
	dir, err := os.MkdirTemp(filepath.Dir(dest), ".snapshot-*")
	if err != nil {
		return result, err
	}
	defer os.RemoveAll(dir)
	snapshot := filepath.Join(dir, "panel.db")
	// Let SQLite include committed WAL frames in a single consistent view.
	if _, err := db.ExecContext(ctx, "VACUUM INTO ?", snapshot); err != nil {
		return result, fmt.Errorf("snapshot: %w", err)
	}
	if err := os.Chmod(snapshot, 0600); err != nil {
		return result, err
	}
	schema, err := validate(ctx, snapshot)
	if err != nil {
		return result, err
	}
	file, err := os.Open(snapshot)
	if err != nil {
		return result, err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return result, err
	}
	result = Manifest{Format: 1, Created: time.Now().UTC(), Version: version, Commit: commit, Schema: schema, Bytes: info.Size()}
	err = createPrivate(dest, func(out io.Writer) error {
		enc, err := age.Encrypt(out, recipient)
		if err != nil {
			return err
		}
		archive := tar.NewWriter(enc)
		if err := archive.WriteHeader(&tar.Header{Name: "panel.db", Size: result.Bytes, Mode: 0600}); err != nil {
			return err
		}
		h := sha256.New()
		if _, err := io.Copy(io.MultiWriter(archive, h), cancelReader{ctx, file}); err != nil {
			return err
		}
		result.Digest = hex.EncodeToString(h.Sum(nil))
		body, err := json.Marshal(result)
		if err != nil {
			return err
		}
		if err := archive.WriteHeader(&tar.Header{Name: "manifest.json", Size: int64(len(body)), Mode: 0600}); err != nil {
			return err
		}
		if _, err := archive.Write(body); err != nil {
			return err
		}
		if err := archive.Close(); err != nil {
			return err
		}
		return enc.Close()
	})
	return result, err
}

type cancelReader struct {
	ctx context.Context
	r   io.Reader
}

func (c cancelReader) Read(p []byte) (int, error) {
	if err := c.ctx.Err(); err != nil {
		return 0, err
	}
	return c.r.Read(p)
}
