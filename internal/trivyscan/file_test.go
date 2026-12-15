package trivyscan

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"kedgr/internal/trivy"
)

func TestRecordRoundTripAndCorruptRejection(t *testing.T) {
	dir := t.TempDir()
	now := time.Date(2026, 12, 15, 2, 5, 0, 0, time.UTC)
	slot := time.Date(2026, 12, 15, 2, 0, 0, 0, time.UTC)
	next := time.Date(2026, 12, 16, 2, 0, 0, 0, time.UTC)

	if _, err := loadRecord(dir, now); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("missing state loadRecord() error = %v, want fs.ErrNotExist", err)
	}

	want := record{
		Version: 1,
		Claimed: slot,
		Report: trivy.Report{
			Version:     1,
			Server:      "agent",
			NodeID:      "node-agent",
			Slot:        slot,
			Finished:    now,
			Next:        next,
			LastSuccess: now,
			Status:      trivy.Succeeded,
			Images: []trivy.Image{
				{
					ID:     imgA,
					Owners: []trivy.Workload{{Project: "shop", Environment: "prod", App: "api", Role: "web", Kind: "image"}},
					Findings: []trivy.Finding{
						{Advisory: "CVE-2026-0001", Package: "openssl", Installed: "3.0.0", Fixed: "3.0.1", Severity: "CRITICAL"},
					},
				},
			},
		},
	}

	if err := saveRecord(dir, want); err != nil {
		t.Fatalf("saveRecord() error = %v", err)
	}

	if runtime.GOOS != "windows" {
		info, err := os.Stat(filepath.Join(dir, stateFileName))
		if err != nil {
			t.Fatalf("stat state file: %v", err)
		}
		if got := info.Mode().Perm(); got != 0o600 {
			t.Fatalf("state file mode = %04o, want 0600", got)
		}
	}

	got, err := loadRecord(dir, now.Add(time.Minute))
	if err != nil {
		t.Fatalf("loadRecord() error = %v", err)
	}
	if got.Version != 1 || !got.Claimed.Equal(slot) || got.Report.Status != trivy.Succeeded || len(got.Report.Images) != 1 {
		t.Fatalf("loadRecord() = %+v, want %+v", got, want)
	}

	// Verify no leftover temp files remain in dir.
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("ReadDir() error = %v", err)
	}
	if len(entries) != 1 || entries[0].Name() != stateFileName {
		t.Fatalf("dir entries = %v, want only %s", entries, stateFileName)
	}

	// Corrupt JSON must be rejected.
	if err := os.WriteFile(filepath.Join(dir, stateFileName), []byte("{corrupt"), 0o600); err != nil {
		t.Fatalf("write corrupt state: %v", err)
	}
	if _, err := loadRecord(dir, now.Add(time.Minute)); err == nil || errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("corrupt state loadRecord() error = %v, want non-NotExist error", err)
	}

	// Missing required fields must be rejected.
	if err := os.WriteFile(filepath.Join(dir, stateFileName), []byte(`{"version":1}`), 0o600); err != nil {
		t.Fatalf("write incomplete state: %v", err)
	}
	if _, err := loadRecord(dir, now.Add(time.Minute)); err == nil || errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("incomplete state loadRecord() error = %v, want non-NotExist error", err)
	}
}
