package agent

import (
	"context"
	"testing"
	"time"

	"kedgr/internal/api"
	"kedgr/internal/deploy"
	"kedgr/internal/engine"
	"kedgr/internal/manifest"
	"kedgr/internal/monitor"
	"kedgr/internal/state"
)

func TestServiceProbeOfAPerServerRoleUsesTheAlias(t *testing.T) {
	ctx := context.Background()
	two := 2
	one := 1
	mTwo := manifest.Manifest{
		Project: "demo",
		Apps: map[string]manifest.App{
			"api": {Kind: "image", Roles: map[string]manifest.Role{
				"web": {Placement: &manifest.Placement{EveryServer: true, PerServer: &two}},
			}},
		},
	}
	mOne := manifest.Manifest{
		Project: "demo",
		Apps: map[string]manifest.App{
			"api": {Kind: "image", Roles: map[string]manifest.Role{
				"web": {Placement: &manifest.Placement{EveryServer: true, PerServer: &one}},
			}},
		},
	}

	t.Run("two units use alias", func(t *testing.T) {
		s := openIngressStore(t)
		recordBoundRelease(t, s, "rel-two", probeTargetsManifest, []state.Binding{
			{App: "api", Role: "web", Name: "demo-lab-api-web", ServiceID: "svc-1", Unit: 1},
			{App: "api", Role: "web", Name: "demo-lab-api-web-2", ServiceID: "svc-2", Unit: 2},
		})
		w := NewMonitoring(monitoringConfig(""), nil, &deploy.Controller{Store: s, Environment: "lab"}, func(string) {})
		got, err := w.serviceTarget(ctx, mTwo, manifest.ServiceProbe{App: "api", Role: "web", Port: 8080})
		if err != nil || got != "api-web" {
			t.Fatalf("serviceTarget(two units) = %q, %v, want %q", got, err, "api-web")
		}
	})

	t.Run("one unit with stale higher bindings uses unit 1", func(t *testing.T) {
		s := openIngressStore(t)
		recordBoundRelease(t, s, "rel-stale", probeTargetsManifest, []state.Binding{
			{App: "api", Role: "web", Name: "lab-api-web", ServiceID: "svc-1", Unit: 1},
			{App: "api", Role: "web", Name: "demo-lab-api-web-2", ServiceID: "svc-2", Unit: 2},
			{App: "api", Role: "web", Name: "demo-lab-api-web-3", ServiceID: "svc-3", Unit: 3},
		})
		w := NewMonitoring(monitoringConfig(""), nil, &deploy.Controller{Store: s, Environment: "lab"}, func(string) {})
		got, err := w.serviceTarget(ctx, mOne, manifest.ServiceProbe{App: "api", Role: "web", Port: 8080})
		if err != nil || got != "lab-api-web" {
			t.Fatalf("serviceTarget(one unit with stale higher) = %q, %v, want %q", got, err, "lab-api-web")
		}
	})

	t.Run("one unit with only higher bindings uses generated unit 1 name", func(t *testing.T) {
		s := openIngressStore(t)
		recordBoundRelease(t, s, "rel-higher-only", probeTargetsManifest, []state.Binding{
			{App: "api", Role: "web", Name: "demo-lab-api-web-2", ServiceID: "svc-2", Unit: 2},
			{App: "api", Role: "web", Name: "demo-lab-api-web-3", ServiceID: "svc-3", Unit: 3},
		})
		w := NewMonitoring(monitoringConfig(""), nil, &deploy.Controller{Store: s, Environment: "lab"}, func(string) {})
		got, err := w.serviceTarget(ctx, mOne, manifest.ServiceProbe{App: "api", Role: "web", Port: 8080})
		if err != nil || got != "demo-lab-api-web" {
			t.Fatalf("serviceTarget(only higher bindings) = %q, %v, want %q", got, err, "demo-lab-api-web")
		}
	})
}

func TestTaskFailuresAddUpAcrossUnits(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	recent := now.Add(-time.Minute)

	s := openIngressStore(t)
	recordBoundRelease(t, s, "rel-failures", probeTargetsManifest, []state.Binding{
		{App: "api", Role: "web", Name: "demo-lab-api-web", ServiceID: "svc-1", Unit: 1},
		{App: "api", Role: "web", Name: "demo-lab-api-web-2", ServiceID: "svc-2", Unit: 2},
	})
	cluster := &serverCluster{
		tasks: map[string][]engine.ServiceTask{
			"svc-1": {
				{ID: "t1", ServiceID: "svc-1", State: "failed", Timestamp: recent},
				{ID: "t2", ServiceID: "svc-1", State: "rejected", Timestamp: recent},
			},
			"svc-2": {
				{ID: "t3", ServiceID: "svc-2", State: "failed", Timestamp: recent},
				{ID: "t4", ServiceID: "svc-2", State: "failed", Timestamp: recent},
				{ID: "t5", ServiceID: "svc-2", State: "failed", Timestamp: recent},
			},
		},
	}
	hs, err := engine.HostsOf("box", map[string]engine.Host{"box": nodeDaemon{node: "n1"}})
	if err != nil {
		t.Fatal(err)
	}
	w := NewMonitoring(monitoringConfig(""), engine.Assemble(cluster, hs), &deploy.Controller{Store: s, Environment: "lab"}, func(string) {})
	got, err := w.taskFailures(ctx, now)
	if err != nil {
		t.Fatalf("taskFailures: %v", err)
	}
	key := monitor.RoleKey(api.AppRef{Kind: "image", Name: "api"}, "web")
	if got[key] != 5 {
		t.Fatalf("taskFailures[%s] = %d, want 5", key, got[key])
	}
}
