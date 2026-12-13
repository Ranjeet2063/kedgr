package agent

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"kedgr/internal/api"
	"kedgr/internal/engine"
	"kedgr/internal/monitor"
	"kedgr/internal/state"
)

func TestDockerVersionsResult(t *testing.T) {
	names := map[string]string{
		"n1": "pg",
		"n2": "api1",
		"n3": "api2",
	}
	cases := []struct {
		name      string
		nodes     []engine.Node
		wantState string
		wantText  string
	}{
		{
			name: "all equal is ok",
			nodes: []engine.Node{
				{ID: "n1", State: "ready", EngineVersion: "29.7.2"},
				{ID: "n2", State: "ready", EngineVersion: "29.7.2"},
				{ID: "n3", State: "ready", EngineVersion: "29.7.2"},
			},
			wantState: monitor.OK,
			wantText:  "Docker 29.7.2 on 3 servers",
		},
		{
			name: "one server is singular",
			nodes: []engine.Node{
				{ID: "n1", State: "ready", EngineVersion: "29.7.2"},
			},
			wantState: monitor.OK,
			wantText:  "Docker 29.7.2 on 1 server",
		},
		{
			name: "mismatch warns with sorted names",
			nodes: []engine.Node{
				{ID: "n1", State: "ready", EngineVersion: "29.7.2"},
				{ID: "n2", State: "ready", EngineVersion: "29.1.3"},
				{ID: "n3", State: "ready", EngineVersion: "29.7.2"},
			},
			wantState: monitor.Warning,
			wantText:  "Docker differs between servers: api1 29.1.3, api2 29.7.2, pg 29.7.2; run the same Docker build on every server",
		},
		{
			name: "down node with another version does not warn",
			nodes: []engine.Node{
				{ID: "n1", State: "ready", EngineVersion: "29.7.2"},
				{ID: "n2", State: "ready", EngineVersion: "29.7.2"},
				{ID: "n3", State: "down", EngineVersion: "29.1.3"},
			},
			wantState: monitor.OK,
			wantText:  "Docker 29.7.2 on 2 servers",
		},
		{
			name: "node missing from the names map is skipped",
			nodes: []engine.Node{
				{ID: "n1", State: "ready", EngineVersion: "29.7.2"},
				{ID: "n2", State: "ready", EngineVersion: "29.7.2"},
				{ID: "orphan", State: "ready", EngineVersion: "29.1.3"},
			},
			wantState: monitor.OK,
			wantText:  "Docker 29.7.2 on 2 servers",
		},
		{
			name: "ready node without a valid version is unknown",
			nodes: []engine.Node{
				{ID: "n1", State: "ready", EngineVersion: "29.7.2"},
				{ID: "n2", State: "ready", EngineVersion: ""},
				{ID: "n3", State: "ready", EngineVersion: "bad version"},
			},
			wantState: monitor.Unknown,
			wantText:  "Docker version unknown on api1, api2",
		},
		{
			name:      "no ready node is unknown",
			nodes:     []engine.Node{{ID: "n1", State: "down", EngineVersion: "29.7.2"}},
			wantState: monitor.Unknown,
			wantText:  "no ready Swarm node",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := dockerVersionsResult(names, tc.nodes)
			if got.State != tc.wantState || got.Detail != tc.wantText {
				t.Fatalf("dockerVersionsResult = %+v, want state %q detail %q", got, tc.wantState, tc.wantText)
			}
		})
	}
}

func TestDockerVersionsUsesTheClusterServerNames(t *testing.T) {
	// Two workers want the same label "web"; ServerNames falls back to ID prefixes.
	nodes := []engine.Node{
		{ID: "agent00000000000000000001", Hostname: "box", State: "ready", EngineVersion: "29.7.2", Labels: map[string]string{"kedgr.server": "box"}},
		{ID: "webone0000000000000000003", Hostname: "web", State: "ready", EngineVersion: "29.1.3", Labels: map[string]string{"kedgr.server": "web"}},
		{ID: "webtwo0000000000000000004", Hostname: "web", State: "ready", EngineVersion: "29.7.2", Labels: map[string]string{"kedgr.server": "web"}},
	}
	names := engine.ServerNames("agent00000000000000000001", "box", nodes)
	got := dockerVersionsResult(names, nodes)
	want := "Docker differs between servers: box 29.7.2, webone000000 29.1.3, webtwo000000 29.7.2; run the same Docker build on every server"
	if got.State != monitor.Warning || got.Detail != want {
		t.Fatalf("dockerVersionsResult = %+v, want warning %q", got, want)
	}
}

func TestDoctorReportsDockerVersions(t *testing.T) {
	cases := []struct {
		name         string
		nodes        []engine.Node
		wantOK       bool
		wantCritical bool
		wantParts    []string
	}{
		{
			name: "mismatch is not ok and not critical",
			nodes: []engine.Node{
				{ID: "n1", Hostname: "pg", Role: "manager", State: "ready", ManagerReachability: "reachable", EngineVersion: "29.7.2"},
				{ID: "n2", Hostname: "api1", Role: "worker", State: "ready", EngineVersion: "29.1.3"},
			},
			wantOK:       false,
			wantCritical: false,
			wantParts:    []string{"api1 29.1.3", "pg 29.7.2"},
		},
		{
			name: "equal versions are ok",
			nodes: []engine.Node{
				{ID: "n1", Hostname: "pg", Role: "manager", State: "ready", ManagerReachability: "reachable", EngineVersion: "29.7.2"},
				{ID: "n2", Hostname: "api1", Role: "worker", State: "ready", EngineVersion: "29.7.2"},
			},
			wantOK:       true,
			wantCritical: false,
			wantParts:    []string{"Docker 29.7.2 on 2 servers"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			hs, err := engine.HostsOf("pg", map[string]engine.Host{"pg": doctorServerHost{nodeDaemon: nodeDaemon{node: "n1"}}})
			if err != nil {
				t.Fatal(err)
			}
			e := engine.Assemble(&serverCluster{nodes: tc.nodes}, hs)
			h := HandlerWithMetrics(monitoringConfig(""), e, nil)
			w := serveRequest(t, h, http.MethodGet, "/v1/projects/demo/environments/lab/doctor", monitoringToken("a"))
			if w.Code != http.StatusOK {
				t.Fatalf("doctor: %d %s", w.Code, w.Body.String())
			}
			var report api.DoctorReport
			if err := json.Unmarshal(w.Body.Bytes(), &report); err != nil {
				t.Fatalf("decode doctor: %v", err)
			}
			var got *api.Check
			for i := range report.Checks {
				if report.Checks[i].Name == "docker_versions" {
					got = &report.Checks[i]
					break
				}
			}
			if got == nil {
				t.Fatalf("docker_versions check missing from doctor report: %+v", report.Checks)
			}
			if got.OK != tc.wantOK || got.Critical != tc.wantCritical {
				t.Errorf("docker_versions check = %+v, want OK=%v Critical=%v", *got, tc.wantOK, tc.wantCritical)
			}
			for _, part := range tc.wantParts {
				if !strings.Contains(got.Detail, part) {
					t.Errorf("docker_versions detail %q missing %q", got.Detail, part)
				}
			}
		})
	}
}

func TestClusterChecksIncludeDockerVersions(t *testing.T) {
	nodes := []engine.Node{
		{ID: "n1", Hostname: "pg", Role: "manager", State: "ready", ManagerReachability: "reachable", EngineVersion: "29.7.2"},
		{ID: "n2", Hostname: "api1", Role: "worker", State: "ready", EngineVersion: "29.7.2"},
	}
	hs, err := engine.HostsOf("pg", map[string]engine.Host{"pg": opsHost{nodeDaemon: nodeDaemon{node: "n1"}}})
	if err != nil {
		t.Fatal(err)
	}
	sh, f, _, _ := clusterRouteFile(t)
	f.Server = "pg"
	sh.Engine = engine.Assemble(&serverCluster{nodes: nodes}, hs)
	h := openClusterRouteHost(t, sh, f)

	var check monitor.Check
	for _, ch := range h.cluster.checks(context.Background()) {
		if ch.Name() == "docker_versions" {
			check = ch
			break
		}
	}
	if check == nil {
		t.Fatal("docker_versions check missing")
	}
	if check.Interval() != 30*time.Second || check.Failures() != 2 {
		t.Fatalf("docker_versions interval=%s failures=%d, want 30s and 2", check.Interval(), check.Failures())
	}

	now := time.Date(2026, 12, 13, 10, 0, 0, 0, time.UTC)
	if err := h.cluster.store.PutCheck(context.Background(), state.CheckState{
		Name: dockerVersionsCheck, State: monitor.OK, Detail: "Docker 29.7.2 on 2 servers", Since: now,
	}); err != nil {
		t.Fatal(err)
	}
	rows, err := h.cluster.CheckRows(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range rows {
		if r.Name == dockerVersionsCheck {
			if r.Server != "" {
				t.Fatalf("docker_versions Server = %q, want empty", r.Server)
			}
			return
		}
	}
	t.Fatal("docker_versions row missing from CheckRows")
}
