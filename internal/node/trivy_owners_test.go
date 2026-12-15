package node

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"testing"

	"kedgr/internal/engine"
	"kedgr/internal/nodeproto"
	"kedgr/internal/trivy"
	"kedgr/internal/trivyscan"
)

type fakeNodeDocker struct {
	containers []engine.InventoryContainer
	snapshots  map[string]engine.ContainerSnapshot
	images     map[string]engine.Image
}

func (f *fakeNodeDocker) InventoryContainers(context.Context) ([]engine.InventoryContainer, error) {
	return f.containers, nil
}
func (f *fakeNodeDocker) InspectContainer(_ context.Context, id string) (engine.ContainerSnapshot, error) {
	return f.snapshots[id], nil
}
func (f *fakeNodeDocker) InspectImage(_ context.Context, ref string) (engine.Image, error) {
	return f.images[ref], nil
}

func TestNodeComposeCommittedAndOwnershipStore(t *testing.T) {
	root := t.TempDir()
	check := ComposeCommitted(root)

	// Missing directory -> uncommitted (false, nil).
	ok, err := check("shop-missing")
	if err != nil || ok {
		t.Fatalf("missing project: (%t, %v), want (false, nil)", ok, err)
	}

	// Directory without commit marker -> uncommitted (false, nil).
	uncommittedDir := filepath.Join(root, "shop-uncommitted")
	if err := os.Mkdir(uncommittedDir, 0o700); err != nil {
		t.Fatal(err)
	}
	ok, err = check("shop-uncommitted")
	if err != nil || ok {
		t.Fatalf("uncommitted project: (%t, %v), want (false, nil)", ok, err)
	}

	// Committed directory with regular marker -> (true, nil).
	committedDir := filepath.Join(root, "shop-committed")
	if err := os.Mkdir(committedDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(committedDir, nodeproto.ComposeCommitMarker), []byte("committed\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	ok, err = check("shop-committed")
	if err != nil || !ok {
		t.Fatalf("committed project: (%t, %v), want (true, nil)", ok, err)
	}

	// Malformed marker (directory instead of regular file) -> inventory failure.
	badMarkerDir := filepath.Join(root, "shop-bad-marker")
	if err := os.MkdirAll(filepath.Join(badMarkerDir, nodeproto.ComposeCommitMarker), 0o700); err != nil {
		t.Fatal(err)
	}
	if ok, err := check("shop-bad-marker"); err == nil || ok {
		t.Fatalf("directory marker: (%t, %v), want (false, error)", ok, err)
	}

	// Invalid project name -> error.
	if ok, err := check("../escape"); err == nil || ok {
		t.Fatalf("invalid project name: (%t, %v), want (false, error)", ok, err)
	}

	// Symlinked project directory -> inventory failure (skip only if OS blocks symlinks without privilege).
	targetDir := filepath.Join(t.TempDir(), "real")
	if err := os.Mkdir(targetDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(targetDir, nodeproto.ComposeCommitMarker), []byte("committed\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	symlinkPath := filepath.Join(root, "shop-symlink")
	if err := os.Symlink(targetDir, symlinkPath); err != nil {
		if runtime.GOOS != "windows" {
			t.Fatal(err)
		}
	} else {
		if ok, err := check("shop-symlink"); err == nil || ok {
			t.Fatalf("symlinked project dir: (%t, %v), want (false, error)", ok, err)
		}
	}

	// In-memory TrivyOwnership store.
	var store TrivyOwnership
	if _, err := store.Get(context.Background()); !errors.Is(err, ErrTrivyOwnershipUnavailable) {
		t.Fatalf("Get() before Set error = %v, want ErrTrivyOwnershipUnavailable", err)
	}
	if err := store.Set(trivy.Ownership{Server: "worker-1", NodeID: "n2"}); err == nil {
		t.Fatal("Set() accepted nil Owners, want error")
	}

	const imgA = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	initial := trivy.Ownership{
		Server: "worker-1",
		NodeID: "n2",
		Owners: []trivy.Owner{
			{Workload: trivy.Workload{Project: "shop", Environment: "prod", App: "db", Kind: "compose"}, ComposeProject: "shop-committed"},
			{Workload: trivy.Workload{Project: "shop", Environment: "prod", App: "cache", Kind: "compose"}, ComposeProject: "shop-uncommitted"},
		},
	}
	if err := store.Set(initial); err != nil {
		t.Fatalf("Set() error = %v", err)
	}
	// Mutating caller's input must not affect the stored snapshot.
	initial.Owners[0].ComposeProject = "mutated"

	got, err := store.Get(context.Background())
	if err != nil {
		t.Fatalf("Get() error = %v", err)
	}
	if got.Owners[0].ComposeProject != "shop-committed" {
		t.Fatalf("stored ownership mutated through input slice: %+v", got)
	}

	// Integrate with trivyscan.Inventory.
	docker := &fakeNodeDocker{
		containers: []engine.InventoryContainer{
			{ID: "c1", Image: "pg:17", ImageID: imgA, State: "running", Labels: map[string]string{"com.docker.compose.project": "shop-committed", "com.docker.compose.service": "pg", "com.docker.compose.oneoff": "False"}},
			{ID: "c2", Image: "redis:7", ImageID: imgA, State: "running", Labels: map[string]string{"com.docker.compose.project": "shop-uncommitted", "com.docker.compose.service": "redis", "com.docker.compose.oneoff": "False"}},
		},
		snapshots: map[string]engine.ContainerSnapshot{
			"c1": {ID: "c1", ImageID: imgA, State: "running", Running: true, Labels: map[string]string{"com.docker.compose.project": "shop-committed", "com.docker.compose.service": "pg", "com.docker.compose.oneoff": "False"}},
			"c2": {ID: "c2", ImageID: imgA, State: "running", Running: true, Labels: map[string]string{"com.docker.compose.project": "shop-uncommitted", "com.docker.compose.service": "redis", "com.docker.compose.oneoff": "False"}},
		},
		images: map[string]engine.Image{imgA: {ID: imgA}},
	}
	inv := trivyscan.Inventory{
		Docker:    docker,
		Ownership: store.Get,
		Committed: check,
	}
	snap, err := inv.Current(context.Background())
	if err != nil {
		t.Fatalf("Inventory.Current() error = %v", err)
	}
	wantPairs := []trivy.RunningPair{
		{Workload: trivy.Workload{Project: "shop", Environment: "prod", App: "db", Role: "pg", Kind: "compose"}, ImageID: imgA},
	}
	if !slices.Equal(snap.Pairs, wantPairs) {
		t.Fatalf("Pairs = %+v, want %+v", snap.Pairs, wantPairs)
	}
}
