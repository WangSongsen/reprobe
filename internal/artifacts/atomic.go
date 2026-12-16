package artifacts

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
)

// tmpPrefix marks in-flight writes. Files with this prefix are never treated
// as unknown content: a crash before rename leaves only ignored temp files.
const tmpPrefix = ".tmp-"

// atomicWrite persists data durably via a same-directory temp file, fsync and
// an atomic rename. Readers can never observe a torn file.
func atomicWrite(path string, data []byte) error {
	dir := filepath.Dir(path)
	tmp, err := writeTemp(dir, data)
	if err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return syncDir(dir)
}

// writeTemp durably stages data in a fresh same-directory temp file: O_EXCL
// create, full write, fsync and close. On any failure the temp file is
// removed. The caller owns the publish step (Rename or Link) plus the
// directory fsync; that step is where atomicWrite and writeIndexExclusive
// diverge, so it stays out of this helper.
func writeTemp(dir string, data []byte) (tmpPath string, err error) {
	suffix, err := tmpSuffix()
	if err != nil {
		return "", err
	}
	tmp := filepath.Join(dir, tmpPrefix+suffix)
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return "", err
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return "", err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return "", err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return "", err
	}
	return tmp, nil
}

// syncDir flushes the directory entry itself so the rename survives a crash.
func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

func tmpSuffix() (string, error) {
	buf := make([]byte, 8)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("temp name: %w", err)
	}
	return hex.EncodeToString(buf), nil
}
