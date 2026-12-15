package node

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"sync"

	"kedgr/internal/engine"
	"kedgr/internal/nodeproto"
	"kedgr/internal/trivy"
)

// ErrTrivyOwnershipUnavailable is returned before the node has received a valid
// ownership snapshot from the agent.
var ErrTrivyOwnershipUnavailable = errors.New("ownership unavailable")

// TrivyOwnership holds the latest validated scanner ownership in memory only.
// Callers receive cloned snapshots so concurrent exchanges never mutate an
// active scan's view.
type TrivyOwnership struct {
	mu      sync.RWMutex
	has     bool
	current trivy.Ownership
}

// Set validates and installs next as the node's current in-memory ownership.
// An invalid snapshot leaves the previous value unchanged.
func (o *TrivyOwnership) Set(next trivy.Ownership) error {
	if err := trivy.ValidateOwnership(next); err != nil {
		return err
	}
	copied := next
	copied.Owners = slices.Clone(next.Owners)
	o.mu.Lock()
	o.current = copied
	o.has = true
	o.mu.Unlock()
	return nil
}

// Get returns a copy of the latest accepted ownership snapshot, or
// ErrTrivyOwnershipUnavailable before the first valid Set.
func (o *TrivyOwnership) Get(ctx context.Context) (trivy.Ownership, error) {
	if err := ctx.Err(); err != nil {
		return trivy.Ownership{}, err
	}
	o.mu.RLock()
	has := o.has
	copied := o.current
	if has {
		copied.Owners = slices.Clone(o.current.Owners)
	}
	o.mu.RUnlock()
	if !has {
		return trivy.Ownership{}, ErrTrivyOwnershipUnavailable
	}
	return copied, nil
}

// ComposeCommitted returns a check reporting whether project is a committed
// Compose directory under root. A missing directory or absent marker returns
// (false, nil); a symlinked project directory, non-regular marker, invalid
// project name or unreadable filesystem entry returns an error.
func ComposeCommitted(root string) func(string) (bool, error) {
	return func(project string) (bool, error) {
		if root == "" || !engine.ValidComposeProject(project) {
			return false, errComposeEntry
		}
		p := filepath.Join(root, project)
		ok, err := committed(p)
		if err != nil {
			return false, err
		}
		if ok {
			return true, nil
		}
		// committed returns (false, nil) for both a missing marker and a
		// non-regular marker; treat a present non-regular marker as malformed.
		marker, merr := os.Lstat(filepath.Join(p, nodeproto.ComposeCommitMarker))
		switch {
		case errors.Is(merr, fs.ErrNotExist):
			return false, nil
		case merr != nil:
			return false, merr
		case !marker.Mode().IsRegular():
			return false, errComposeEntry
		}
		return false, nil
	}
}
