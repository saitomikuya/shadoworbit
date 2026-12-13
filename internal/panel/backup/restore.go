package backup

import (
	"archive/tar"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"

	"filippo.io/age"
)

// Open validates the entire authenticated stream. An empty dest verifies only.
// The only file ever activated is a checked, private database in a new path.
func Open(ctx context.Context, archive, key, dest string) (Manifest, error) {
	var m Manifest
	keyFile, err := os.Open(key)
	if err != nil {
		return m, err
	}
	defer keyFile.Close()
	keys, err := age.ParseIdentities(io.LimitReader(keyFile, 64<<10))
	if err != nil || len(keys) == 0 {
		return m, errors.New("invalid age identity file")
	}
	src, err := os.Open(archive)
	if err != nil {
		return m, err
	}
	defer src.Close()
	reader, err := age.Decrypt(cancelReader{ctx, src}, keys...)
	if err != nil {
		return m, errors.New("cannot decrypt backup with supplied identity")
	}
	parent := ""
	if dest != "" {
		if err := checkUnused(dest); err != nil {
			return m, err
		}
		parent = filepath.Dir(dest)
	}
	dir, err := os.MkdirTemp(parent, ".restore-*")
	if err != nil {
		return m, err
	}
	defer os.RemoveAll(dir)
	path := filepath.Join(dir, "panel.db")
	tr := tar.NewReader(reader)
	hdr, err := tr.Next()
	if err != nil || hdr.Typeflag != tar.TypeReg || hdr.Name != "panel.db" || hdr.Size <= 0 {
		return m, errors.New("missing SQLite payload")
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return m, err
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(f, h), tr)
	if err != nil || n != hdr.Size {
		return m, errors.New("incomplete or corrupt SQLite payload")
	}
	if err := f.Sync(); err != nil {
		return m, err
	}
	if err := f.Close(); err != nil {
		return m, err
	}
	hdr, err = tr.Next()
	if err != nil || hdr.Typeflag != tar.TypeReg || hdr.Name != "manifest.json" || hdr.Size > 16384 {
		return m, errors.New("missing backup manifest")
	}
	body, err := io.ReadAll(tr)
	if err != nil || json.Unmarshal(body, &m) != nil || m.Format != 1 || m.Created.IsZero() || m.Bytes != n || m.Digest != hex.EncodeToString(h.Sum(nil)) {
		return Manifest{}, errors.New("backup failed manifest verification")
	}
	if _, err = tr.Next(); err != io.EOF {
		return Manifest{}, errors.New("unexpected archive content")
	}
	// A tar EOF is not an age EOF. Consume the final authenticated frame.
	if extra, err := io.Copy(io.Discard, reader); err != nil || extra != 0 {
		return Manifest{}, errors.New("backup authentication failed")
	}
	schema, err := validate(ctx, path)
	if err != nil {
		return Manifest{}, err
	}
	if schema != m.Schema {
		return Manifest{}, errors.New("inconsistent schema version")
	}
	if dest != "" {
		if err := checkUnused(dest); err != nil {
			return Manifest{}, err
		}
		if err := publish(path, dest); err != nil {
			return Manifest{}, err
		}
	}
	return m, nil
}

func checkUnused(path string) error {
	for _, suffix := range []string{"", "-wal", "-shm", "-journal"} {
		if _, err := os.Lstat(path + suffix); err == nil {
			return errors.New("destination or SQLite sidecar already exists, choose a new database path")
		} else if !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	return nil
}
