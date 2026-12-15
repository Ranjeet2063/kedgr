//go:build !linux

package trivy

import "testing"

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
}
