package deploy

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"kedgr/internal/manifest"
	"kedgr/internal/state"
)

func TestAppliedComposeSitesIncludesPlacementAndPreservesProjects(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	key := filepath.Join(dir, "key")
	if err := os.WriteFile(key, make([]byte, 32), 0600); err != nil {
		t.Fatal(err)
	}
	if err := state.CopyTestDatabase(dir); err != nil {
		t.Fatal(err)
	}
	store, err := state.OpenForTest(dir, key, "prod")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.Close() })

	ctx := context.Background()
	recordApp := func(reqID, app, manifestJSON string) {
		t.Helper()
		op, _, err := store.Admit(ctx, state.Admission{
			RequestID:     reqID,
			ActorID:       "admin",
			Kind:          "deploy",
			App:           app,
			PublicRequest: []byte(`{}`),
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := store.Finish(ctx, op.ID, state.Outcome{
			State:   "succeeded",
			Release: &state.Release{App: app, Digest: "d-" + app, Manifest: []byte(manifestJSON)},
		}); err != nil {
			t.Fatal(err)
		}
	}

	manifestJSON := `{
		"project": "shop",
		"network": "overlay",
		"apps": {
			"api": {"kind": "image", "image": "example/api:v1"},
			"cache": {"kind": "compose", "file": "compose.yml"},
			"db": {"kind": "compose", "file": "compose.yml", "project_name": "custom-db", "placement": {"server": "worker-1"}}
		}
	}`
	recordApp("req-api", "api", manifestJSON)
	recordApp("req-cache", "cache", manifestJSON)
	recordApp("req-db", "db", manifestJSON)

	c := &Controller{Store: store, Project: "shop", Environment: "prod"}
	sites, err := c.AppliedComposeSites(ctx)
	if err != nil {
		t.Fatalf("AppliedComposeSites() error = %v", err)
	}
	if len(sites) != 2 {
		t.Fatalf("AppliedComposeSites() len = %d (%+v), want 2", len(sites), sites)
	}
	if sites[0].Project != "custom-db" || sites[0].App != "db" || !manifest.SameWhere(sites[0].Where, manifest.OnServer{Server: "worker-1"}) {
		t.Fatalf("sites[0] = %+v, want custom-db/db OnServer(worker-1)", sites[0])
	}
	if sites[1].Project != "shop-prod-cache" || sites[1].App != "cache" || !manifest.SameWhere(sites[1].Where, manifest.Anywhere{}) {
		t.Fatalf("sites[1] = %+v, want shop-prod-cache/cache Anywhere", sites[1])
	}

	projects, err := c.AppliedComposeProjects(ctx)
	if err != nil {
		t.Fatalf("AppliedComposeProjects() error = %v", err)
	}
	if len(projects) != 2 || projects["custom-db"] != "db" || projects["shop-prod-cache"] != "cache" {
		t.Fatalf("AppliedComposeProjects() = %+v, want custom-db->db and shop-prod-cache->cache", projects)
	}

	// Unreadable applied manifest must fail both methods.
	recordApp("req-bad", "broken", `{}`)
	if _, err := c.AppliedComposeSites(ctx); err == nil {
		t.Fatal("AppliedComposeSites() succeeded with unreadable applied manifest, want error")
	}
	if _, err := c.AppliedComposeProjects(ctx); err == nil {
		t.Fatal("AppliedComposeProjects() succeeded with unreadable applied manifest, want error")
	}
}
