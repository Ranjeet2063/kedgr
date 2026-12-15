package trivyscan

import (
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"time"
	"unicode/utf8"

	"kedgr/internal/fsretry"
	"kedgr/internal/strictjson"
	"kedgr/internal/trivy"
)

const (
	stateFileName  = "state.json"
	scannerTmpDir  = "tmp"
	maxRecordBytes = trivy.MaxReportBytes + 4096
)

var (
	errInvalidRecord = errors.New("invalid trivy state record")
	errStorage       = errors.New("trivy storage unavailable")
)

type record struct {
	Version int          `json:"version"`
	Claimed time.Time    `json:"claimed"`
	Report  trivy.Report `json:"report"`
}

func loadRecord(dir string, now time.Time) (record, error) {
	if dir == "" || now.IsZero() {
		return record{}, errInvalidRecord
	}
	path := filepath.Join(dir, stateFileName)
	info, err := os.Lstat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return record{}, fs.ErrNotExist
	}
	if err != nil {
		return record{}, errStorage
	}
	if !info.Mode().IsRegular() {
		return record{}, errInvalidRecord
	}

	f, err := os.Open(path)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return record{}, fs.ErrNotExist
		}
		return record{}, errStorage
	}
	defer f.Close()

	finfo, err := f.Stat()
	if err != nil || !os.SameFile(info, finfo) || !finfo.Mode().IsRegular() {
		return record{}, errInvalidRecord
	}

	data, err := io.ReadAll(io.LimitReader(f, maxRecordBytes+1))
	if err != nil {
		return record{}, errStorage
	}
	if len(data) > maxRecordBytes || !utf8.Valid(data) {
		return record{}, errInvalidRecord
	}

	var wire struct {
		Version *int            `json:"version"`
		Claimed *time.Time      `json:"claimed"`
		Report  json.RawMessage `json:"report"`
	}
	if err := strictjson.Unmarshal(data, &wire); err != nil {
		return record{}, errInvalidRecord
	}
	if wire.Version == nil || *wire.Version != 1 || wire.Claimed == nil || len(wire.Report) == 0 {
		return record{}, errInvalidRecord
	}

	report, err := trivy.DecodeReport(wire.Report, now)
	if err != nil {
		return record{}, errInvalidRecord
	}

	claimed := wire.Claimed.UTC()
	if claimed.After(now) {
		return record{}, errInvalidRecord
	}
	if report.Status == trivy.Pending {
		if !claimed.IsZero() {
			return record{}, errInvalidRecord
		}
	} else if claimed.IsZero() || claimed.Before(report.Slot) {
		return record{}, errInvalidRecord
	}

	return record{
		Version: 1,
		Claimed: claimed,
		Report:  report,
	}, nil
}

func saveRecord(dir string, r record) error {
	if dir == "" || r.Version != 1 {
		return errInvalidRecord
	}
	r.Claimed = r.Claimed.UTC()
	data, err := json.Marshal(r)
	if err != nil || len(data) > maxRecordBytes {
		return errInvalidRecord
	}

	info, err := os.Lstat(dir)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		if mkErr := os.MkdirAll(dir, 0o700); mkErr != nil {
			return errStorage
		}
	case err != nil:
		return errStorage
	case !info.IsDir():
		return errStorage
	}

	tmp, err := os.CreateTemp(dir, ".state-*.tmp")
	if err != nil {
		return errStorage
	}
	tmpName := tmp.Name()
	renamed := false
	defer func() {
		if !renamed {
			_ = tmp.Close()             //nolint:errcheck // The failed write, chmod, sync, close or rename decides the result.
			_ = fsretry.Remove(tmpName) //nolint:errcheck // Best-effort cleanup of the unpublished temporary file.
		}
	}()

	if err := tmp.Chmod(0o600); err != nil {
		return errStorage
	}
	if _, err := tmp.Write(data); err != nil {
		return errStorage
	}
	if err := tmp.Sync(); err != nil {
		return errStorage
	}
	if err := tmp.Close(); err != nil {
		return errStorage
	}
	if err := fsretry.Rename(tmpName, filepath.Join(dir, stateFileName)); err != nil {
		return errStorage
	}
	renamed = true
	if err := syncDir(dir); err != nil {
		return errStorage
	}
	return nil
}

func syncDir(dir string) error {
	if runtime.GOOS == "windows" {
		return nil
	}
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	syncErr := d.Sync()
	closeErr := d.Close()
	if syncErr != nil {
		return syncErr
	}
	return closeErr
}

// reclaimScannerTemp deletes only abandoned entries beneath <dir>/tmp,
// leaving persistent cache, state and outside directories untouched.
func reclaimScannerTemp(dir string) error {
	if dir == "" {
		return errStorage
	}
	tmpRoot := filepath.Join(dir, scannerTmpDir)
	info, err := os.Lstat(tmpRoot)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil || !info.IsDir() {
		return errStorage
	}
	entries, err := os.ReadDir(tmpRoot)
	if err != nil {
		return errStorage
	}
	for _, entry := range entries {
		if err := fsretry.RemoveAll(filepath.Join(tmpRoot, entry.Name())); err != nil {
			return errStorage
		}
	}
	return nil
}
