package bridge

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

// DefaultWatermarkMaxAge bounds how long unseen/deleted watermark entries are retained.
const (
	DefaultWatermarkMaxAge = 90 * 24 * time.Hour
	MaxWatermarkFileBytes  = 32 << 20
)

// WatermarkEntry tracks one uploaded remote file so restarts do not re-bill or re-ingest.
type WatermarkEntry struct {
	Size        int64  `json:"size"`
	ModTimeUnix int64  `json:"mod_time_unix"`
	SHA256      string `json:"sha256"`
	UploadedAt  string `json:"uploaded_at"`
}

// WatermarkStore holds persisted upload watermarks keyed by normalized remote path.
type WatermarkStore struct {
	path    string
	Entries map[string]WatermarkEntry `json:"entries"`
}

// ResolveWatermarkPath resolves symlinks on the watermark file or its parent directory so
// atomic renames never clobber a symlink target.
func ResolveWatermarkPath(filePath string) (string, error) {
	abs, err := filepath.Abs(filePath)
	if err != nil {
		return "", fmt.Errorf("resolve watermark path: %w", err)
	}
	dir := filepath.Dir(abs)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", fmt.Errorf("create watermark dir %s: %w", dir, err)
	}
	realDir, err := filepath.EvalSymlinks(dir)
	if err != nil {
		return "", fmt.Errorf("resolve watermark dir %s: %w", dir, err)
	}
	candidate := filepath.Join(realDir, filepath.Base(abs))
	linfo, err := os.Lstat(candidate)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return candidate, nil
		}
		return "", fmt.Errorf("stat watermark path %s: %w", candidate, err)
	}
	if linfo.Mode()&os.ModeSymlink != 0 {
		resolved, rerr := filepath.EvalSymlinks(candidate)
		if rerr != nil {
			return "", fmt.Errorf("resolve watermark symlink %s: %w", candidate, rerr)
		}
		info, serr := os.Stat(resolved)
		if serr != nil {
			return "", fmt.Errorf("stat resolved watermark %s: %w", resolved, serr)
		}
		if info.IsDir() {
			return "", fmt.Errorf("watermark path %s points to a directory", resolved)
		}
		return resolved, nil
	}
	if linfo.IsDir() {
		return "", fmt.Errorf("watermark path %s is a directory", candidate)
	}
	return candidate, nil
}

// AcquireWatermarkLock resolves the watermark path, verifies directory writability, and
// acquires an exclusive non-blocking flock on <resolved>.lock before any SFTP/HTTPS activity.
func AcquireWatermarkLock(filePath string) (string, func(), error) {
	resolved, err := ResolveWatermarkPath(filePath)
	if err != nil {
		return "", nil, err
	}
	dir := filepath.Dir(resolved)

	// Verify directory writability up front so we never download/POST and fail Save() afterwards.
	probe, err := os.CreateTemp(dir, ".sftpbridge-probe-*")
	if err != nil {
		return "", nil, fmt.Errorf("watermark dir %s is not writable: %w", dir, err)
	}
	probeName := probe.Name()
	_ = probe.Close()
	_ = os.Remove(probeName)

	lockPath := resolved + ".lock"
	if linfo, lerr := os.Lstat(lockPath); lerr == nil {
		if !linfo.Mode().IsRegular() {
			return "", nil, fmt.Errorf("watermark lock %s must be a regular file (symlinks rejected)", lockPath)
		}
	} else if !errors.Is(lerr, os.ErrNotExist) {
		return "", nil, fmt.Errorf("stat watermark lock %s: %w", lockPath, lerr)
	}
	lockFile, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return "", nil, fmt.Errorf("open watermark lock %s: %w", lockPath, err)
	}
	if err := lockFileExclusiveNonBlock(lockFile, lockPath); err != nil {
		_ = lockFile.Close()
		return "", nil, err
	}
	unlock := func() {
		unlockFile(lockFile)
		_ = lockFile.Close()
	}
	return resolved, unlock, nil
}

// LoadWatermarks reads the watermark file if present (bounded, no symlinks), or initializes an empty store.
func LoadWatermarks(filePath string) (*WatermarkStore, error) {
	ws := &WatermarkStore{
		path:    filePath,
		Entries: map[string]WatermarkEntry{},
	}
	raw, err := ReadBoundedRegularFile(filePath, MaxWatermarkFileBytes)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return ws, nil
		}
		return nil, fmt.Errorf("read watermark file: %w", err)
	}
	if len(raw) == 0 {
		return ws, nil
	}
	var disk struct {
		Entries map[string]WatermarkEntry `json:"entries"`
	}
	if err := json.Unmarshal(raw, &disk); err != nil {
		return nil, fmt.Errorf("parse watermark file: %w", err)
	}
	if disk.Entries != nil {
		ws.Entries = disk.Entries
	}
	return ws, nil
}

// Matches returns true if remotePath has already been uploaded with identical size and mtime.
func (w *WatermarkStore) Matches(remotePath string, size, modTimeUnix int64) bool {
	if w == nil {
		return false
	}
	e, ok := w.Entries[remotePath]
	if !ok {
		return false
	}
	return e.Size == size && e.ModTimeUnix == modTimeUnix && e.SHA256 != ""
}

// Prune removes entries absent from seen whose UploadedAt timestamp is older than maxAge.
// Callers must only invoke Prune after a complete, non-truncated directory listing.
func (w *WatermarkStore) Prune(seen map[string]struct{}, maxAge time.Duration, now time.Time) int {
	if w == nil || maxAge <= 0 {
		return 0
	}
	cutoff := now.UTC().Add(-maxAge)
	pruned := 0
	for p, e := range w.Entries {
		if _, ok := seen[p]; ok {
			continue
		}
		if e.UploadedAt == "" {
			continue
		}
		ts, err := time.Parse(time.RFC3339, e.UploadedAt)
		if err != nil {
			continue
		}
		if ts.Before(cutoff) {
			delete(w.Entries, p)
			pruned++
		}
	}
	return pruned
}

// RecordAndSave records a successful upload and atomically persists with 0600 via temp-file + fsync + rename.
func (w *WatermarkStore) RecordAndSave(remotePath string, size, modTimeUnix int64, shaHex string, now time.Time) error {
	if w == nil {
		return nil
	}
	w.Entries[remotePath] = WatermarkEntry{
		Size:        size,
		ModTimeUnix: modTimeUnix,
		SHA256:      shaHex,
		UploadedAt:  now.UTC().Format(time.RFC3339),
	}
	return w.Save()
}

// Save writes compact watermark JSON with mode 0600 atomically using temp-file + fsync + rename.
func (w *WatermarkStore) Save() error {
	dir := filepath.Dir(w.path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create watermark dir: %w", err)
	}
	payload, err := json.Marshal(struct {
		Entries map[string]WatermarkEntry `json:"entries"`
	}{Entries: w.Entries})
	if err != nil {
		return err
	}
	payload = append(payload, '\n')

	tmp, err := os.CreateTemp(dir, ".sftpbridge-wm-*.tmp")
	if err != nil {
		return fmt.Errorf("create temp watermark: %w", err)
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = tmp.Close()
			_ = os.Remove(tmpName)
		}
	}()

	if err := tmp.Chmod(0o600); err != nil {
		return fmt.Errorf("chmod temp watermark: %w", err)
	}
	if _, err := tmp.Write(payload); err != nil {
		return fmt.Errorf("write temp watermark: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		return fmt.Errorf("fsync temp watermark: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temp watermark: %w", err)
	}
	if err := os.Rename(tmpName, w.path); err != nil {
		return fmt.Errorf("rename watermark: %w", err)
	}
	cleanup = false
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
	return nil
}
