package bridge

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"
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

// LoadWatermarks reads the watermark file if present, or initializes an empty store.
func LoadWatermarks(filePath string) (*WatermarkStore, error) {
	ws := &WatermarkStore{
		path:    filePath,
		Entries: map[string]WatermarkEntry{},
	}
	raw, err := os.ReadFile(filePath)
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

// Save writes the watermark JSON with mode 0600 atomically using temp-file + fsync + rename.
func (w *WatermarkStore) Save() error {
	dir := filepath.Dir(w.path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create watermark dir: %w", err)
	}
	payload, err := json.MarshalIndent(struct {
		Entries map[string]WatermarkEntry `json:"entries"`
	}{Entries: w.Entries}, "", "  ")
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
