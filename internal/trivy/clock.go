package trivy

import (
	"context"
	"time"
)

// Now is the scanner wall clock shared by scheduling and evidence validation.
func Now() time.Time { return time.Now() }

// WaitUntil waits for a scanner-clock instant or cancellation. Callers recheck
// Now after waking to account for wall-clock changes before claiming a slot.
func WaitUntil(ctx context.Context, at time.Time) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	delay := at.Sub(Now())
	if delay <= 0 {
		return nil
	}
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}
