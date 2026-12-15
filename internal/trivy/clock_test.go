package trivy

import (
	"context"
	"errors"
	"testing"
	"testing/synctest"
	"time"
)

func TestScannerClockWaitsAndCancels(t *testing.T) {
	t.Run("until instant", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			start := time.Now()
			if got := Now(); !got.Equal(start) {
				t.Fatalf("Now = %s, want %s", got, start)
			}
			at := start.Add(24 * time.Hour)
			if err := WaitUntil(context.Background(), at); err != nil {
				t.Fatal(err)
			}
			if got := time.Now(); !got.Equal(at) {
				t.Errorf("wait returned at %s, want %s", got, at)
			}
			if got := Now(); !got.Equal(at) {
				t.Errorf("Now after wait = %s, want %s", got, at)
			}
		})
	})
	t.Run("already due", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			start := time.Now()
			for _, at := range []time.Time{start, start.Add(-time.Hour)} {
				if err := WaitUntil(context.Background(), at); err != nil {
					t.Fatal(err)
				}
				if elapsed := time.Since(start); elapsed != 0 {
					t.Errorf("due wait took %s", elapsed)
				}
			}
		})
	})
	t.Run("cancel blocked wait", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			start := time.Now()
			ctx, cancel := context.WithCancel(context.Background())
			done := make(chan error, 1)
			exited := make(chan struct{})
			defer func() { cancel(); <-exited }()
			go func() { defer close(exited); done <- WaitUntil(ctx, start.Add(24*time.Hour)) }()
			synctest.Wait()
			if len(done) != 0 {
				t.Error("wait returned before its instant or cancellation")
			}
			cancel()
			select {
			case err := <-done:
				if !errors.Is(err, context.Canceled) {
					t.Errorf("cancelled wait = %v, want context canceled", err)
				}
			case <-time.After(time.Hour):
				t.Error("cancelled wait did not return")
			}
			if elapsed := time.Since(start); elapsed != 0 {
				t.Errorf("cancellation waited %s", elapsed)
			}
		})
	})
	t.Run("already cancelled", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			start := time.Now()
			ctx, cancel := context.WithCancel(context.Background())
			cancel()
			if err := WaitUntil(ctx, start.Add(24*time.Hour)); !errors.Is(err, context.Canceled) {
				t.Errorf("cancelled wait = %v, want context canceled", err)
			}
			if elapsed := time.Since(start); elapsed != 0 {
				t.Errorf("cancelled wait took %s", elapsed)
			}
		})
	})
}
