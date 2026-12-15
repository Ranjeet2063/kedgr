package agent

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"slices"
	"sync/atomic"
	"testing"

	"kedgr/internal/engine"
	"kedgr/internal/scope"
	"kedgr/internal/state"
	"kedgr/internal/trivy"
	"kedgr/internal/trivyscan"
)

type trivyOwnersCluster struct {
	engine.Cluster
	nodes       []engine.Node
	nodesErr    error
	services    map[string]engine.ServiceSnapshot
	serviceErrs map[string]error
}

func (c *trivyOwnersCluster) Nodes(context.Context) ([]engine.Node, error) {
	if c.nodesErr != nil {
		return nil, c.nodesErr
	}
	return c.nodes, nil
}

func (c *trivyOwnersCluster) InspectService(_ context.Context, name string) (engine.ServiceSnapshot, error) {
	if err := c.serviceErrs[name]; err != nil {
		return engine.ServiceSnapshot{}, err
	}
	snap, ok := c.services[name]
	if !ok {
		return engine.ServiceSnapshot{}, &engine.StatusError{Code: 404}
	}
	return snap, nil
}

type trivyLocalHost struct {
	engine.Host
	nodeID     string
	nodeErr    error
	containers []engine.InventoryContainer
	snapshots  map[string]engine.ContainerSnapshot
	images     map[string]engine.Image
}

func (h *trivyLocalHost) NodeID(context.Context) (string, error) {
	if h.nodeErr != nil {
		return "", h.nodeErr
	}
	return h.nodeID, nil
}

func (h *trivyLocalHost) InventoryContainers(context.Context) ([]engine.InventoryContainer, error) {
	return h.containers, nil
}

func (h *trivyLocalHost) InspectContainer(_ context.Context, id string) (engine.ContainerSnapshot, error) {
	snap, ok := h.snapshots[id]
	if !ok {
		return engine.ContainerSnapshot{}, &engine.StatusError{Code: 404}
	}
	return snap, nil
}

func (h *trivyLocalHost) InspectImage(_ context.Context, ref string) (engine.Image, error) {
	img, ok := h.images[ref]
	if !ok {
		return engine.Image{}, &engine.StatusError{Code: 404}
	}
	return img, nil
}

func serviceSnap(id, name string) engine.ServiceSnapshot {
	spec, err := json.Marshal(map[string]string{"Name": name})
	if err != nil {
		panic(err)
	}
	return engine.ServiceSnapshot{ID: id, Spec: spec}
}

func recordStoredReleases(t *testing.T, s *state.Store, id, manifestJSON string, bindings []state.Binding) {
	t.Helper()
	ctx := context.Background()
	var m struct {
		Apps map[string]json.RawMessage `json:"apps"`
	}
	if err := json.Unmarshal([]byte(manifestJSON), &m); err != nil {
		t.Fatal(err)
	}
	apps := make([]string, 0, len(m.Apps))
	for app := range m.Apps {
		apps = append(apps, app)
	}
	slices.Sort(apps)
	for _, app := range apps {
		var own []state.Binding
		for _, b := range bindings {
			if b.App == app {
				own = append(own, b)
			}
		}
		op, _, err := s.Admit(ctx, state.Admission{
			RequestID:     id + "-" + app,
			ActorID:       "ci",
			Kind:          "deploy",
			App:           app,
			PublicRequest: []byte(`{}`),
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := s.Finish(ctx, op.ID, state.Outcome{
			State:   "succeeded",
			Release: &state.Release{App: app, Digest: "d-" + app, Manifest: []byte(manifestJSON), Bindings: own},
		}); err != nil {
			t.Fatal(err)
		}
	}
}

func openTrivyOwnersHost(t *testing.T, id scope.ID, cl engine.Cluster, local *trivyLocalHost, remotes []string, dial func(context.Context) (net.Conn, error)) (*Host, *engine.Hosts) {
	t.Helper()
	sh, f := hostedFile(t, id)
	hs, err := engine.HostsOf("box", map[string]engine.Host{"box": local})
	if err != nil {
		t.Fatal(err)
	}
	for _, nodeID := range remotes {
		hs.RegisterForTest(engine.Remote{
			NodeID:  nodeID,
			Address: netip.MustParseAddrPort("127.0.0.1:7711"),
			Token:   []byte("node-token"),
		}, dial)
	}
	sh.Engine = engine.Assemble(cl, hs)
	h, err := Open(sh, f)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { h.Close() })
	return h, hs
}

func TestUnreachableRemoteComposeDoesNotBlockLocalOwnership(t *testing.T) {
	const (
		imgA = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
		imgB = "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	)
	id := scope.ID{Project: "shop", Environment: "prod"}
	var remoteDials atomic.Int32
	stoppedDial := func(context.Context) (net.Conn, error) {
		remoteDials.Add(1)
		return nil, errors.New("connection refused")
	}

	cl := &trivyOwnersCluster{
		nodes: []engine.Node{
			{ID: "n1", Hostname: "box", Role: "manager", State: "ready", Availability: "active", Labels: map[string]string{"kedgr.server": "box"}},
			{ID: "n2", Hostname: "worker", Role: "worker", State: "ready", Availability: "active", Labels: map[string]string{"kedgr.server": "worker"}},
		},
		services: map[string]engine.ServiceSnapshot{
			"shop-prod-api-web":   serviceSnap("svc-web-1", "shop-prod-api-web"),
			"shop-prod-api-web-2": serviceSnap("svc-web-2", "shop-prod-api-web-2"),
		},
	}
	local := &trivyLocalHost{
		nodeID: "n1",
		containers: []engine.InventoryContainer{
			{
				ID: "ctr-local-svc", Image: "api:v1", ImageID: imgA, State: "running",
				Labels: map[string]string{
					"com.docker.swarm.service.id":   "svc-web-1",
					"com.docker.swarm.service.name": "shop-prod-api-web",
					"com.docker.swarm.task.id":      "task-1",
					"kedgr.project":                 "shop",
					"kedgr.environment":             "prod",
					"kedgr.app":                     "api",
					"kedgr.role":                    "web",
				},
			},
			{
				ID: "ctr-local-cmp", Image: "cache:v1", ImageID: imgB, State: "running",
				Labels: map[string]string{
					"com.docker.compose.project": "shop-prod-cache",
					"com.docker.compose.service": "redis",
					"com.docker.compose.oneoff":  "False",
				},
			},
		},
		snapshots: map[string]engine.ContainerSnapshot{
			"ctr-local-svc": {
				ID: "ctr-local-svc", ImageID: imgA, State: "running", Running: true,
				Labels: map[string]string{
					"com.docker.swarm.service.id":   "svc-web-1",
					"com.docker.swarm.service.name": "shop-prod-api-web",
					"com.docker.swarm.task.id":      "task-1",
					"kedgr.project":                 "shop",
					"kedgr.environment":             "prod",
					"kedgr.app":                     "api",
					"kedgr.role":                    "web",
				},
			},
			"ctr-local-cmp": {
				ID: "ctr-local-cmp", ImageID: imgB, State: "running", Running: true,
				Labels: map[string]string{
					"com.docker.compose.project": "shop-prod-cache",
					"com.docker.compose.service": "redis",
					"com.docker.compose.oneoff":  "False",
				},
			},
		},
		images: map[string]engine.Image{
			imgA: {ID: imgA},
			imgB: {ID: imgB},
		},
	}

	h, hs := openTrivyOwnersHost(t, id, cl, local, []string{"n2"}, stoppedDial)
	manifestJSON := `{
		"project": "shop",
		"network": "overlay",
		"apps": {
			"api": {"kind": "image", "image": "example/api:v1"},
			"cache": {"kind": "compose", "file": "compose.yml"},
			"db": {"kind": "compose", "file": "compose.yml", "placement": {"server": "worker"}}
		}
	}`
	recordStoredReleases(t, h.runtimes[id].deployment.Store, "r1", manifestJSON, []state.Binding{
		{App: "api", Role: "web", Unit: 1, Name: "shop-prod-api-web", ServiceID: "svc-web-1"},
		{App: "api", Role: "web", Unit: 2, Name: "shop-prod-api-web-2", ServiceID: "svc-web-2"},
	})

	ctx := context.Background()
	read := h.trivyOwnership(ctx)
	if got := remoteDials.Load(); got != 0 {
		t.Fatalf("remote dial calls during trivyOwnership = %d, want 0", got)
	}
	if !read.Complete {
		t.Fatalf("read.Complete = false, want true (gaps=%+v, servers=%+v)", read.Gaps, read.Servers)
	}
	if len(read.Gaps) != 0 {
		t.Fatalf("read.Gaps = %+v, want empty", read.Gaps)
	}

	localEntry, ok := read.Servers["n1"]
	if !ok || localEntry.Err != nil {
		t.Fatalf("local server entry = %+v (ok=%t), want nil err", localEntry, ok)
	}
	remoteEntry, ok := read.Servers["n2"]
	if !ok || remoteEntry.Err != nil {
		t.Fatalf("remote server entry = %+v (ok=%t), want nil err", remoteEntry, ok)
	}
	if localEntry.Ownership.Server != "box" || remoteEntry.Ownership.Server != "worker" {
		t.Fatalf("server names = (%q, %q), want (box, worker)", localEntry.Ownership.Server, remoteEntry.Ownership.Server)
	}

	wantWeb := trivy.Workload{Project: "shop", Environment: "prod", App: "api", Role: "web", Kind: "image"}
	wantLocalCmp := trivy.Owner{
		Workload:       trivy.Workload{Project: "shop", Environment: "prod", App: "cache", Kind: "compose"},
		ComposeProject: "shop-prod-cache",
	}
	wantRemoteCmp := trivy.Owner{
		Workload:       trivy.Workload{Project: "shop", Environment: "prod", App: "db", Kind: "compose"},
		ComposeProject: "shop-prod-db",
	}
	if !slices.Contains(localEntry.Ownership.Owners, wantLocalCmp) {
		t.Fatalf("local owners = %+v, missing %+v", localEntry.Ownership.Owners, wantLocalCmp)
	}
	if slices.Contains(localEntry.Ownership.Owners, wantRemoteCmp) {
		t.Fatalf("local owners unexpectedly include remote compose app: %+v", localEntry.Ownership.Owners)
	}
	if !slices.Contains(remoteEntry.Ownership.Owners, wantRemoteCmp) {
		t.Fatalf("remote owners = %+v, missing %+v", remoteEntry.Ownership.Owners, wantRemoteCmp)
	}
	// Both physical units of the same logical role must be present.
	wantUnit1 := trivy.Owner{Workload: wantWeb, ServiceID: "svc-web-1", ServiceName: "shop-prod-api-web"}
	wantUnit2 := trivy.Owner{Workload: wantWeb, ServiceID: "svc-web-2", ServiceName: "shop-prod-api-web-2"}
	for name, entry := range map[string]serverOwnership{"local": localEntry, "remote": remoteEntry} {
		if !slices.Contains(entry.Ownership.Owners, wantUnit1) || !slices.Contains(entry.Ownership.Owners, wantUnit2) {
			t.Fatalf("%s owners = %+v, want both units of api/web", name, entry.Ownership.Owners)
		}
	}

	// Local inventory succeeds using localEntry while contacting the stopped remote node fails only for that server.
	inv := trivyscan.Inventory{
		Docker: local,
		Ownership: func(context.Context) (trivy.Ownership, error) {
			return localEntry.Ownership, nil
		},
	}
	snap, err := inv.Current(ctx)
	if err != nil {
		t.Fatalf("local Inventory.Current() error = %v", err)
	}
	if len(snap.Pairs) != 2 {
		t.Fatalf("local Pairs = %+v, want 2 pairs", snap.Pairs)
	}
	if _, err := hs.Host(ctx, "worker"); err == nil {
		t.Fatal("hs.Host(worker) succeeded on stopped node, want error")
	}

	t.Run("remote_server_ownership_error_is_isolated_from_local_server", func(t *testing.T) {
		// Remove n2 from the manager node list so n2's ownership entry cannot be resolved.
		cl.nodes = cl.nodes[:1]
		isolated := h.trivyOwnership(ctx)
		if isolated.Complete {
			t.Fatal("Complete = true when registered remote node cannot be named, want false")
		}
		loc, ok := isolated.Servers["n1"]
		if !ok || loc.Err != nil {
			t.Fatalf("local entry = %+v (ok=%t), want local ownership to succeed despite remote server error", loc, ok)
		}
		if !slices.Contains(loc.Ownership.Owners, wantLocalCmp) || !slices.Contains(loc.Ownership.Owners, wantUnit1) {
			t.Fatalf("local owners lost after remote server error: %+v", loc.Ownership.Owners)
		}
		rem, ok := isolated.Servers["n2"]
		if !ok || rem.Err == nil {
			t.Fatalf("remote entry = %+v (ok=%t), want error isolated to n2", rem, ok)
		}
		wantGapWorkload := trivy.Workload{Project: "shop", Environment: "prod", App: "db", Kind: "compose"}
		if !slices.ContainsFunc(isolated.Gaps, func(g trivy.Gap) bool { return g.Workload == wantGapWorkload }) {
			t.Fatalf("Gaps = %+v, want gap for remote compose app %+v", isolated.Gaps, wantGapWorkload)
		}
	})
}

func TestComposeOwnershipUsesAppliedPlacementWithoutRemoteHost(t *testing.T) {
	id := scope.ID{Project: "billing", Environment: "prod"}
	var remoteDials atomic.Int32
	failDial := func(context.Context) (net.Conn, error) {
		remoteDials.Add(1)
		return nil, errors.New("must not connect to remote host during ownership construction")
	}

	cl := &trivyOwnersCluster{
		nodes: []engine.Node{
			{ID: "n1", Hostname: "box", Role: "manager", State: "ready", Availability: "active", Labels: map[string]string{"kedgr.server": "box", "tier": "data"}},
			{ID: "n2", Hostname: "worker", Role: "worker", State: "ready", Availability: "active", Labels: map[string]string{"kedgr.server": "worker", "tier": "data"}},
		},
	}
	local := &trivyLocalHost{nodeID: "n1"}
	h, _ := openTrivyOwnersHost(t, id, cl, local, []string{"n2"}, failDial)

	manifestJSON := `{
		"project": "billing",
		"network": "overlay",
		"apps": {
			"defaultapp": {"kind": "compose", "file": "compose.yml"},
			"ledger": {"kind": "compose", "file": "compose.yml", "project_name": "custom-ledger", "placement": {"server": "worker"}},
			"pinnedlocal": {"kind": "compose", "file": "compose.yml", "placement": {"server": "box"}},
			"ambiguous": {"kind": "compose", "file": "compose.yml", "placement": {"labels": {"tier": "data"}}}
		}
	}`
	recordStoredReleases(t, h.runtimes[id].deployment.Store, "r1", manifestJSON, nil)

	ctx := context.Background()
	read := h.trivyOwnership(ctx)
	if got := remoteDials.Load(); got != 0 {
		t.Fatalf("remote connections during placement resolution = %d, want 0", got)
	}
	if !read.Complete {
		t.Fatalf("Complete = false, want true so unrelated workloads remain complete (gaps=%+v)", read.Gaps)
	}

	wantDefault := trivy.Owner{
		Workload:       trivy.Workload{Project: "billing", Environment: "prod", App: "defaultapp", Kind: "compose"},
		ComposeProject: "billing-prod-defaultapp",
	}
	wantPinnedLocal := trivy.Owner{
		Workload:       trivy.Workload{Project: "billing", Environment: "prod", App: "pinnedlocal", Kind: "compose"},
		ComposeProject: "billing-prod-pinnedlocal",
	}
	wantLedger := trivy.Owner{
		Workload:       trivy.Workload{Project: "billing", Environment: "prod", App: "ledger", Kind: "compose"},
		ComposeProject: "custom-ledger",
	}
	wantAmbiguous := trivy.Workload{Project: "billing", Environment: "prod", App: "ambiguous", Kind: "compose"}

	loc := read.Servers["n1"]
	rem := read.Servers["n2"]
	if loc.Err != nil || rem.Err != nil {
		t.Fatalf("server errors = (%v, %v), want nil", loc.Err, rem.Err)
	}
	if !slices.Contains(loc.Ownership.Owners, wantDefault) || !slices.Contains(loc.Ownership.Owners, wantPinnedLocal) {
		t.Fatalf("local owners = %+v, want defaultapp and pinnedlocal", loc.Ownership.Owners)
	}
	if !slices.Contains(rem.Ownership.Owners, wantLedger) {
		t.Fatalf("remote owners = %+v, want custom-ledger mapped to app ledger", rem.Ownership.Owners)
	}
	// Ambiguous OnLabels must NOT be guessed onto any server and must produce a gap.
	for nodeID, entry := range read.Servers {
		for _, o := range entry.Ownership.Owners {
			if o.Workload.App == "ambiguous" {
				t.Fatalf("ambiguous OnLabels app was guessed onto server %s: %+v", nodeID, o)
			}
		}
	}
	if len(read.Gaps) != 1 || read.Gaps[0].Workload != wantAmbiguous || read.Gaps[0].Reason == "" {
		t.Fatalf("Gaps = %+v, want single gap for ambiguous app", read.Gaps)
	}

	t.Run("single_server_on_labels_unique_match", func(t *testing.T) {
		cl1 := &trivyOwnersCluster{
			nodes: []engine.Node{
				{ID: "n1", Hostname: "box", Role: "manager", State: "ready", Availability: "active", Labels: map[string]string{"kedgr.server": "box", "tier": "DATA"}},
			},
		}
		h1, _ := openTrivyOwnersHost(t, id, cl1, &trivyLocalHost{nodeID: "n1"}, nil, failDial)
		recordStoredReleases(t, h1.runtimes[id].deployment.Store, "r1", `{
			"project": "billing",
			"network": "overlay",
			"apps": {
				"labeled": {"kind": "compose", "file": "compose.yml", "placement": {"labels": {"tier": "data"}}}
			}
		}`, nil)
		r1 := h1.trivyOwnership(ctx)
		if !r1.Complete || len(r1.Gaps) != 0 {
			t.Fatalf("single-server OnLabels read = %+v, want complete with no gaps", r1)
		}
		wantLabeled := trivy.Owner{
			Workload:       trivy.Workload{Project: "billing", Environment: "prod", App: "labeled", Kind: "compose"},
			ComposeProject: "billing-prod-labeled",
		}
		if !slices.Contains(r1.Servers["n1"].Ownership.Owners, wantLabeled) {
			t.Fatalf("n1 owners = %+v, want %+v", r1.Servers["n1"].Ownership.Owners, wantLabeled)
		}
	})

	t.Run("manager_nodes_and_inspect_service_failures_mark_incomplete", func(t *testing.T) {
		clFail := &trivyOwnersCluster{
			nodesErr:    errors.New("manager nodes unavailable"),
			serviceErrs: map[string]error{"billing-prod-api-web": errors.New("inspect failed")},
		}
		hFail, _ := openTrivyOwnersHost(t, id, clFail, &trivyLocalHost{nodeID: "n1"}, []string{"n2"}, failDial)
		recordStoredReleases(t, hFail.runtimes[id].deployment.Store, "r1", `{
			"project": "billing",
			"network": "overlay",
			"apps": {
				"api": {"kind": "image", "image": "example/api:v1"},
				"localcmp": {"kind": "compose", "file": "compose.yml"},
				"remotecmp": {"kind": "compose", "file": "compose.yml", "placement": {"server": "worker"}}
			}
		}`, []state.Binding{
			{App: "api", Role: "web", Unit: 1, Name: "billing-prod-api-web", ServiceID: "svc-1"},
		})
		rf := hFail.trivyOwnership(ctx)
		if rf.Complete {
			t.Fatal("Complete = true on manager failure, want false")
		}
		if rf.Servers["n1"].Err != nil {
			t.Fatalf("local server err = %v, want nil (local Anywhere compose stays available)", rf.Servers["n1"].Err)
		}
		if rf.Servers["n2"].Err == nil {
			t.Fatal("remote server err = nil on nodes failure, want error")
		}
		if len(rf.Gaps) < 2 {
			t.Fatalf("Gaps = %+v, want gaps for failed service inspect and unresolved remote compose", rf.Gaps)
		}
	})
}

func TestTrivyOwnershipServiceInspectIdentity(t *testing.T) {
	id := scope.ID{Project: "shop", Environment: "prod"}
	wantWorkload := trivy.Workload{Project: "shop", Environment: "prod", App: "api", Role: "web", Kind: "image"}
	manifestJSON := `{
		"project": "shop",
		"network": "overlay",
		"apps": {
			"api": {"kind": "image", "image": "example/api:v1"}
		}
	}`
	binding := []state.Binding{
		{App: "api", Role: "web", Unit: 1, Name: "shop-prod-api-web", ServiceID: "svc-1"},
	}

	incompleteCases := []struct {
		name string
		snap engine.ServiceSnapshot
	}{
		{name: "missing_spec", snap: engine.ServiceSnapshot{ID: "svc-1"}},
		{name: "null_spec", snap: engine.ServiceSnapshot{ID: "svc-1", Spec: json.RawMessage("null")}},
		{name: "empty_spec_object", snap: engine.ServiceSnapshot{ID: "svc-1", Spec: json.RawMessage("{}")}},
		{name: "empty_spec_name", snap: engine.ServiceSnapshot{ID: "svc-1", Spec: json.RawMessage(`{"Name":""}`)}},
		{name: "empty_live_id", snap: engine.ServiceSnapshot{ID: "", Spec: json.RawMessage(`{"Name":"shop-prod-api-web"}`)}},
		{name: "mismatched_spec_name", snap: engine.ServiceSnapshot{ID: "svc-1", Spec: json.RawMessage(`{"Name":"other-service"}`)}},
	}

	for _, tc := range incompleteCases {
		t.Run("incomplete_"+tc.name, func(t *testing.T) {
			cl := &trivyOwnersCluster{
				nodes:    []engine.Node{{ID: "n1", Hostname: "box", Role: "manager", State: "ready", Availability: "active", Labels: map[string]string{"kedgr.server": "box"}}},
				services: map[string]engine.ServiceSnapshot{"shop-prod-api-web": tc.snap},
			}
			h, _ := openTrivyOwnersHost(t, id, cl, &trivyLocalHost{nodeID: "n1"}, nil, nil)
			recordStoredReleases(t, h.runtimes[id].deployment.Store, "r1", manifestJSON, binding)

			read := h.trivyOwnership(context.Background())
			if read.Complete {
				t.Fatalf("Complete = true for %s, want false", tc.name)
			}
			if len(read.Servers["n1"].Ownership.Owners) != 0 {
				t.Fatalf("owners = %+v for %s, want empty", read.Servers["n1"].Ownership.Owners, tc.name)
			}
			wantGap := trivy.Gap{Workload: wantWorkload, Reason: "service inspection failed"}
			if !slices.Contains(read.Gaps, wantGap) {
				t.Fatalf("Gaps = %+v for %s, want %+v", read.Gaps, tc.name, wantGap)
			}
		})
	}

	t.Run("confirmed_replacement", func(t *testing.T) {
		cl := &trivyOwnersCluster{
			nodes: []engine.Node{{ID: "n1", Hostname: "box", Role: "manager", State: "ready", Availability: "active", Labels: map[string]string{"kedgr.server": "box"}}},
			services: map[string]engine.ServiceSnapshot{
				"shop-prod-api-web": serviceSnap("svc-replaced", "shop-prod-api-web"),
			},
		}
		h, _ := openTrivyOwnersHost(t, id, cl, &trivyLocalHost{nodeID: "n1"}, nil, nil)
		recordStoredReleases(t, h.runtimes[id].deployment.Store, "r1", manifestJSON, binding)

		read := h.trivyOwnership(context.Background())
		if !read.Complete {
			t.Fatalf("Complete = false for confirmed replacement, want true (gaps=%+v)", read.Gaps)
		}
		if len(read.Gaps) != 0 {
			t.Fatalf("Gaps = %+v for confirmed replacement, want empty", read.Gaps)
		}
		if len(read.Servers["n1"].Ownership.Owners) != 0 {
			t.Fatalf("owners = %+v for confirmed replacement, want empty", read.Servers["n1"].Ownership.Owners)
		}
	})
}
