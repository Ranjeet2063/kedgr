package agent

import (
	"context"
	"testing"
	"time"

	"kedgr/internal/api"
	"kedgr/internal/monitor"
	"kedgr/internal/state"
)

func perServerDesired(n uint64) *uint64 { return &n }

func perServerSwarmUnit(name string, desired *uint64, replicas ...api.Replica) api.App {
	running := 0
	for _, r := range replicas {
		if r.State == "running" {
			running++
		}
	}
	return api.App{
		Ref: api.AppRef{Kind: "swarm", Name: name},
		Roles: []api.Role{{
			Name:        name,
			Desired:     desired,
			Running:     running,
			EveryServer: true,
			Replicas:    replicas,
		}},
	}
}

func perServerBindings() []state.Binding {
	return []state.Binding{
		{App: "api", Role: "web", Unit: 1, Name: "demo-prod-api-web", ServiceID: "svc-1"},
		{App: "api", Role: "web", Unit: 2, Name: "demo-prod-api-web-2", ServiceID: "svc-2"},
	}
}

func findApp(t *testing.T, apps []api.App, kind, name string) api.App {
	t.Helper()
	for _, a := range apps {
		if a.Ref.Kind == kind && a.Ref.Name == name {
			return a
		}
	}
	t.Fatalf("app %s:%s not found in %+v", kind, name, apps)
	return api.App{}
}

func TestLogicalInventoryMergesUnitsOfARole(t *testing.T) {
	u1r1 := api.Replica{TaskID: "t1", ContainerID: "c1", State: "running", Health: "healthy", Server: "s2"}
	u1r2 := api.Replica{TaskID: "t2", ContainerID: "c2", State: "running", Health: "healthy", Server: "s3"}
	u2r1 := api.Replica{TaskID: "t3", ContainerID: "c3", State: "running", Health: "healthy", Server: "s2"}
	u2r2 := api.Replica{TaskID: "t4", ContainerID: "c4", State: "running", Health: "healthy", Server: "s3"}
	apps := []api.App{
		perServerSwarmUnit("demo-prod-api-web", perServerDesired(2), u1r1, u1r2),
		perServerSwarmUnit("demo-prod-api-web-2", perServerDesired(2), u2r1, u2r2),
	}
	ids := map[string]string{
		"demo-prod-api-web":   "svc-1",
		"demo-prod-api-web-2": "svc-2",
	}
	out := logicalInventory(apps, perServerBindings(), ids, nil)
	if len(out) != 1 {
		t.Fatalf("got %d apps, want 1: %+v", len(out), out)
	}
	app := out[0]
	if app.Ref.Kind != "image" || app.Ref.Name != "api" || app.DockerName != "demo-prod-api-web" {
		t.Fatalf("app = %+v", app)
	}
	if len(app.Roles) != 1 {
		t.Fatalf("got %d roles, want 1: %+v", len(app.Roles), app.Roles)
	}
	role := app.Roles[0]
	if role.Name != "web" || role.DockerName != "demo-prod-api-web" {
		t.Errorf("role name/docker_name = (%q, %q), want (web, demo-prod-api-web)", role.Name, role.DockerName)
	}
	if role.Running != 4 {
		t.Errorf("role.Running = %d, want 4", role.Running)
	}
	if role.Desired == nil || *role.Desired != 4 {
		t.Errorf("role.Desired = %v, want 4", role.Desired)
	}
	if !role.EveryServer {
		t.Errorf("role.EveryServer = false, want true")
	}
	if role.PerServer != 2 {
		t.Errorf("role.PerServer = %d, want 2", role.PerServer)
	}
	if len(role.Replicas) != 4 {
		t.Fatalf("len(role.Replicas) = %d, want 4: %+v", len(role.Replicas), role.Replicas)
	}
	wantTasks := []string{"t1", "t2", "t3", "t4"}
	for i, want := range wantTasks {
		if role.Replicas[i].TaskID != want {
			t.Errorf("replica[%d].TaskID = %q, want %q", i, role.Replicas[i].TaskID, want)
		}
	}
}

func TestLogicalInventoryKeepsAMissingUnitsCount(t *testing.T) {
	u1r1 := api.Replica{TaskID: "t1", ContainerID: "c1", State: "running", Health: "healthy", Server: "s2"}
	u1r2 := api.Replica{TaskID: "t2", ContainerID: "c2", State: "running", Health: "healthy", Server: "s3"}
	u2r1 := api.Replica{TaskID: "t3", ContainerID: "c3", State: "running", Health: "healthy", Server: "s2"}
	u2r2 := api.Replica{TaskID: "t4", ContainerID: "c4", State: "running", Health: "healthy", Server: "s3"}

	t.Run("unit 2 absent", func(t *testing.T) {
		apps := []api.App{
			perServerSwarmUnit("demo-prod-api-web", perServerDesired(2), u1r1, u1r2),
		}
		ids := map[string]string{"demo-prod-api-web": "svc-1"}
		out := logicalInventory(apps, perServerBindings(), ids, nil)
		app := findApp(t, out, "image", "api")
		if len(app.Roles) != 1 {
			t.Fatalf("got %d roles, want 1: %+v", len(app.Roles), app.Roles)
		}
		role := app.Roles[0]
		if role.Running != 2 || len(role.Replicas) != 2 {
			t.Errorf("running=%d replicas=%d, want 2 and 2", role.Running, len(role.Replicas))
		}
		if role.Desired == nil || *role.Desired != 4 {
			t.Errorf("role.Desired = %v, want 4", role.Desired)
		}
		if role.PerServer != 2 {
			t.Errorf("role.PerServer = %d, want 2", role.PerServer)
		}
	})

	t.Run("unit 2 has another service id", func(t *testing.T) {
		apps := []api.App{
			perServerSwarmUnit("demo-prod-api-web", perServerDesired(2), u1r1, u1r2),
			perServerSwarmUnit("demo-prod-api-web-2", perServerDesired(2), u2r1, u2r2),
		}
		ids := map[string]string{
			"demo-prod-api-web":   "svc-1",
			"demo-prod-api-web-2": "foreign-id",
		}
		out := logicalInventory(apps, perServerBindings(), ids, nil)
		app := findApp(t, out, "image", "api")
		if len(app.Roles) != 1 {
			t.Fatalf("got %d roles, want 1: %+v", len(app.Roles), app.Roles)
		}
		role := app.Roles[0]
		if role.Running != 2 || len(role.Replicas) != 2 {
			t.Errorf("running=%d replicas=%d, want 2 and 2", role.Running, len(role.Replicas))
		}
		if role.Desired == nil || *role.Desired != 4 {
			t.Errorf("role.Desired = %v, want 4", role.Desired)
		}
		if role.PerServer != 2 {
			t.Errorf("role.PerServer = %d, want 2", role.PerServer)
		}
		foreign := findApp(t, out, "swarm", "demo-prod-api-web-2")
		if foreign.Managed == nil || *foreign.Managed {
			t.Errorf("mismatched service should stay unmanaged: %+v", foreign)
		}
	})

	t.Run("unit 2 present without desired count", func(t *testing.T) {
		apps := []api.App{
			perServerSwarmUnit("demo-prod-api-web", perServerDesired(2), u1r1, u1r2),
			perServerSwarmUnit("demo-prod-api-web-2", nil, u2r1, u2r2),
		}
		ids := map[string]string{
			"demo-prod-api-web":   "svc-1",
			"demo-prod-api-web-2": "svc-2",
		}
		out := logicalInventory(apps, perServerBindings(), ids, nil)
		app := findApp(t, out, "image", "api")
		if len(app.Roles) != 1 {
			t.Fatalf("got %d roles, want 1: %+v", len(app.Roles), app.Roles)
		}
		role := app.Roles[0]
		if role.Desired == nil || *role.Desired != 4 {
			t.Errorf("role.Desired = %v, want 4", role.Desired)
		}
		if role.Running != 4 || len(role.Replicas) != 4 {
			t.Errorf("running=%d replicas=%d, want 4 and 4", role.Running, len(role.Replicas))
		}
		if role.PerServer != 2 {
			t.Errorf("role.PerServer = %d, want 2", role.PerServer)
		}
	})

	t.Run("no unit with a desired count", func(t *testing.T) {
		apps := []api.App{
			perServerSwarmUnit("demo-prod-api-web", nil, u1r1, u1r2),
		}
		ids := map[string]string{"demo-prod-api-web": "svc-1"}
		out := logicalInventory(apps, perServerBindings(), ids, nil)
		app := findApp(t, out, "image", "api")
		if len(app.Roles) != 1 {
			t.Fatalf("got %d roles, want 1: %+v", len(app.Roles), app.Roles)
		}
		if app.Roles[0].Desired != nil {
			t.Errorf("role.Desired = %d, want nil", *app.Roles[0].Desired)
		}
	})
}

func TestLostUnitOfAPerServerRoleIsDown(t *testing.T) {
	t0 := time.Date(2026, 12, 13, 10, 0, 0, 0, time.UTC)
	now := t0
	w := monitor.NewDownWatch(func() time.Time { return now })
	ref := api.AppRef{Kind: "image", Name: "api"}
	check := w.Check(ref, "web")

	u1 := perServerSwarmUnit("demo-prod-api-web", perServerDesired(2),
		api.Replica{TaskID: "t1", ContainerID: "c1", State: "running", Health: "healthy", Server: "s2"},
		api.Replica{TaskID: "t2", ContainerID: "c2", State: "running", Health: "healthy", Server: "s3"},
	)
	u2 := perServerSwarmUnit("demo-prod-api-web-2", perServerDesired(2),
		api.Replica{TaskID: "t3", ContainerID: "c3", State: "running", Health: "healthy", Server: "s2"},
		api.Replica{TaskID: "t4", ContainerID: "c4", State: "running", Health: "healthy", Server: "s3"},
	)

	full := logicalInventory(
		[]api.App{u1, u2},
		perServerBindings(),
		map[string]string{"demo-prod-api-web": "svc-1", "demo-prod-api-web-2": "svc-2"},
		nil,
	)
	w.Observe(now, full, nil)
	if got := check.Run(context.Background()); got.State != monitor.OK || got.Detail != "4 of 4 replicas running" {
		t.Fatalf("with all units: got %s %q, want OK %q", got.State, got.Detail, "4 of 4 replicas running")
	}

	lost := logicalInventory(
		[]api.App{u1},
		perServerBindings(),
		map[string]string{"demo-prod-api-web": "svc-1"},
		nil,
	)
	now = t0.Add(10 * time.Second)
	w.Observe(now, lost, nil)
	if got := check.Run(context.Background()); got.State == monitor.OK || got.Detail != "2 of 4 replicas running, not yet confirmed" {
		t.Fatalf("immediately after losing unit 2: got %s %q, want not OK %q", got.State, got.Detail, "2 of 4 replicas running, not yet confirmed")
	}

	now = t0.Add(10*time.Second + monitor.DownConfirm)
	w.Observe(now, lost, nil)
	if got := check.Run(context.Background()); got.State != monitor.Critical || got.Detail != "2 of 4 replicas running for 2m" {
		t.Fatalf("after DownConfirm: got %s %q, want Critical %q", got.State, got.Detail, "2 of 4 replicas running for 2m")
	}
}

func TestUnitMissingAtAgentStartIsDown(t *testing.T) {
	t0 := time.Date(2026, 12, 13, 10, 0, 0, 0, time.UTC)
	now := t0
	w := monitor.NewDownWatch(func() time.Time { return now })
	ref := api.AppRef{Kind: "image", Name: "api"}
	check := w.Check(ref, "web")

	u1 := perServerSwarmUnit("demo-prod-api-web", perServerDesired(2),
		api.Replica{TaskID: "t1", ContainerID: "c1", State: "running", Health: "healthy", Server: "s2"},
		api.Replica{TaskID: "t2", ContainerID: "c2", State: "running", Health: "healthy", Server: "s3"},
	)
	lost := logicalInventory(
		[]api.App{u1},
		perServerBindings(),
		map[string]string{"demo-prod-api-web": "svc-1"},
		nil,
	)
	w.Observe(now, lost, nil)
	if got := check.Run(context.Background()); got.State == monitor.OK || got.Detail != "2 of 4 replicas running, not yet confirmed" {
		t.Fatalf("first observation with unit 2 missing: got %s %q, want not OK %q", got.State, got.Detail, "2 of 4 replicas running, not yet confirmed")
	}

	now = t0.Add(monitor.DownConfirm)
	w.Observe(now, lost, nil)
	if got := check.Run(context.Background()); got.State != monitor.Critical || got.Detail != "2 of 4 replicas running for 2m" {
		t.Fatalf("after DownConfirm at agent start: got %s %q, want Critical %q", got.State, got.Detail, "2 of 4 replicas running for 2m")
	}
}
