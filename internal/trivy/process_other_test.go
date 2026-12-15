//go:build !linux

package trivy

import (
	"context"
	"errors"
	"testing"
)

func TestChildRefusesOffLinux(t *testing.T) {
	if handled, code := Child([]string{"version"}); handled || code != 0 {
		t.Fatalf("non-sentinel args: handled=%v code=%d, want false, 0", handled, code)
	}
	if handled, code := Child([]string{childSentinel, "image"}); !handled || code != priorityFailure {
		t.Fatalf("sentinel args off Linux: handled=%v code=%d, want true, %d", handled, code, priorityFailure)
	}
	if err := setScannerPriority(); err == nil {
		t.Fatal("setScannerPriority succeeded off Linux")
	}
	r := Runner{Socket: "unix:///var/run/docker.sock", Dir: t.TempDir()}
	if err := r.Update(context.Background()); !errors.Is(err, errLinuxOnly) {
		t.Fatalf("Update off Linux: err=%v, want %v", err, errLinuxOnly)
	}
	id := "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	if _, err := r.Scan(context.Background(), id); !errors.Is(err, errLinuxOnly) {
		t.Fatalf("Scan off Linux: err=%v, want %v", err, errLinuxOnly)
	}
}
