package deploy

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
	"testing/synctest"

	"kedgr/internal/api"
	"kedgr/internal/manifest"
	"kedgr/internal/state"
)

func TestPerServerDeploysOneGlobalServicePerUnit(t *testing.T) {
	ctx := context.Background()
	f, e := newEveryServerFixture(t, twoTierAPINodes())
	m := everyServerManifest(t, "", `,"placement":{"every_server":true,"per_server":3,"labels":{"zone":"eu","tier":"api"}},"health":{"test":["CMD","true"]}`)
	img := "ghcr.io/acme/api@sha256:" + strings.Repeat("1", 64)

	if op := f.deploy("dep-1", "api", img, m); op.State != "succeeded" {
		t.Fatalf("deploy state=%s err=%q", op.State, op.Err)
	}

	wantCalls := []string{
		"service create demo-test-api-web",
		"service create demo-test-api-web-2",
		"service create demo-test-api-web-3",
	}
	if got := e.calls.all(); !slices.Equal(got, wantCalls) {
		t.Fatalf("calls = %v, want %v", got, wantCalls)
	}

	wantNames := []string{"demo-test-api-web", "demo-test-api-web-2", "demo-test-api-web-3"}
	wantConstraints := []string{"node.labels.tier==api", "node.labels.zone==eu"}
	var unit1Spec json.RawMessage
	var wantBindings []state.Binding
	for idx, name := range wantNames {
		live, err := e.InspectService(ctx, name)
		if err != nil {
			t.Fatalf("InspectService(%s): %v", name, err)
		}
		var spec struct {
			Name string
			Mode struct {
				Global     *struct{}
				Replicated *struct{ Replicas int }
			}
			TaskTemplate struct {
				Placement *struct {
					Constraints []string
				}
				Networks []struct {
					Aliases []string
				}
			}
		}
		if err := json.Unmarshal(live.Spec, &spec); err != nil {
			t.Fatalf("unmarshal %s: %v", name, err)
		}
		if spec.Name != name {
			t.Errorf("%s: Name = %q", name, spec.Name)
		}
		if spec.Mode.Global == nil || spec.Mode.Replicated != nil {
			t.Errorf("%s: Mode = %+v, want Global", name, spec.Mode)
		}
		if len(spec.TaskTemplate.Networks) != 1 || !slices.Contains(spec.TaskTemplate.Networks[0].Aliases, "api-web") {
			t.Errorf("%s: Networks = %+v, want alias api-web", name, spec.TaskTemplate.Networks)
		}
		if spec.TaskTemplate.Placement == nil || !slices.Equal(spec.TaskTemplate.Placement.Constraints, wantConstraints) {
			t.Errorf("%s: Constraints = %+v, want %v", name, spec.TaskTemplate.Placement, wantConstraints)
		}
		if idx == 0 {
			unit1Spec = live.Spec
		} else {
			expected, err := renamed(unit1Spec, name)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(live.Spec, expected) {
				t.Errorf("%s spec differs from renamed unit 1:\ngot:  %s\nwant: %s", name, live.Spec, expected)
			}
		}
		wantBindings = append(wantBindings, state.Binding{App: "api", Role: "web", Name: name, ServiceID: live.ID, Unit: idx + 1})
	}

	gotBindings, err := f.store.Bindings(ctx, "api")
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(gotBindings, wantBindings) {
		t.Fatalf("bindings = %+v, want %+v", gotBindings, wantBindings)
	}
}

func TestPerServerOneIsTheEveryServerService(t *testing.T) {
	ctx := context.Background()
	img := "ghcr.io/acme/api@sha256:" + strings.Repeat("1", 64)
	deploySpec := func(roleExtra string) (string, []byte) {
		f, e := newEveryServerFixture(t, twoTierAPINodes())
		m := everyServerManifest(t, "", roleExtra)
		op := f.deploy("dep-1", "api", img, m)
		if op.State != "succeeded" {
			t.Fatalf("deploy state=%s err=%q", op.State, op.Err)
		}
		live, err := e.InspectService(ctx, "demo-test-api-web")
		if err != nil {
			t.Fatal(err)
		}
		normalized := bytes.ReplaceAll(live.Spec, []byte(op.ID), []byte("OP-ID"))
		return specName(live.Spec), normalized
	}

	nameAbsent, specAbsent := deploySpec(`,"placement":{"every_server":true,"labels":{"tier":"api"}},"health":{"test":["CMD","true"]}`)
	nameOne, specOne := deploySpec(`,"placement":{"every_server":true,"per_server":1,"labels":{"tier":"api"}},"health":{"test":["CMD","true"]}`)
	if nameAbsent != nameOne {
		t.Fatalf("service names differ: absent=%q per_server:1=%q", nameAbsent, nameOne)
	}
	if !bytes.Equal(specAbsent, specOne) {
		t.Fatalf("spec bytes differ:\nabsent:      %s\nper_server1: %s", specAbsent, specOne)
	}
}

func TestPerServerRedeployUpdatesUnitsInOrder(t *testing.T) {
	ctx := context.Background()
	f, e := newEveryServerFixture(t, twoTierAPINodes())
	m := everyServerManifest(t, "", `,"placement":{"every_server":true,"per_server":2,"labels":{"tier":"api"}},"health":{"test":["CMD","true"]}`)
	img1 := "ghcr.io/acme/api@sha256:" + strings.Repeat("1", 64)
	img2 := "ghcr.io/acme/api@sha256:" + strings.Repeat("2", 64)

	if op := f.deploy("dep-1", "api", img1, m); op.State != "succeeded" {
		t.Fatalf("deploy 1 state=%s err=%q", op.State, op.Err)
	}
	s1Before, err := e.InspectService(ctx, "demo-test-api-web")
	if err != nil {
		t.Fatal(err)
	}
	s2Before, err := e.InspectService(ctx, "demo-test-api-web-2")
	if err != nil {
		t.Fatal(err)
	}

	e.calls.reset()
	readySeenBeforeUnit2 := false
	e.mu.Lock()
	e.onUpdate = func(name string) {
		if name != "demo-test-api-web-2" {
			return
		}
		active, err := f.store.Active(ctx)
		if err != nil {
			return
		}
		events, err := f.store.EventsAfter(ctx, active.ID, 0, 100)
		if err != nil {
			return
		}
		for _, ev := range events {
			if ev.Kind == "rollout" && strings.Contains(string(ev.Data), `"ready"`) {
				readySeenBeforeUnit2 = true
			}
		}
	}
	e.mu.Unlock()

	op := f.deploy("dep-2", "api", img2, m)
	if op.State != "succeeded" {
		t.Fatalf("deploy 2 state=%s err=%q", op.State, op.Err)
	}
	if readySeenBeforeUnit2 {
		t.Fatal("rollout ready event was emitted before unit 2 was updated")
	}

	wantCalls := []string{
		"service update demo-test-api-web",
		"service update demo-test-api-web-2",
	}
	if got := e.calls.all(); !slices.Equal(got, wantCalls) {
		t.Fatalf("calls = %v, want %v", got, wantCalls)
	}
	s1After, err := e.InspectService(ctx, "demo-test-api-web")
	if err != nil {
		t.Fatal(err)
	}
	s2After, err := e.InspectService(ctx, "demo-test-api-web-2")
	if err != nil {
		t.Fatal(err)
	}
	if s1After.ID != s1Before.ID || s2After.ID != s2Before.ID {
		t.Fatalf("service IDs changed: (%s,%s) -> (%s,%s)", s1Before.ID, s2Before.ID, s1After.ID, s2After.ID)
	}

	events, err := f.store.EventsAfter(ctx, op.ID, 0, 100)
	if err != nil {
		t.Fatal(err)
	}
	var phases []string
	for _, ev := range events {
		if ev.Kind != "rollout" {
			continue
		}
		var body api.RolloutEvent
		if err := json.Unmarshal(ev.Data, &body); err != nil {
			t.Fatal(err)
		}
		phases = append(phases, body.Role+":"+body.Status)
	}
	if want := []string{"web:started", "web:ready"}; !slices.Equal(phases, want) {
		t.Fatalf("rollout milestones = %v, want %v", phases, want)
	}
}

func TestRaisingPerServerAddsUnitsAfterUpdates(t *testing.T) {
	ctx := context.Background()
	f, e := newEveryServerFixture(t, twoTierAPINodes())
	m2 := everyServerManifest(t, "", `,"placement":{"every_server":true,"per_server":2,"labels":{"tier":"api"}},"health":{"test":["CMD","true"]}`)
	m3 := everyServerManifest(t, "", `,"placement":{"every_server":true,"per_server":3,"labels":{"tier":"api"}},"health":{"test":["CMD","true"]}`)
	img1 := "ghcr.io/acme/api@sha256:" + strings.Repeat("1", 64)
	img2 := "ghcr.io/acme/api@sha256:" + strings.Repeat("2", 64)

	if op := f.deploy("dep-1", "api", img1, m2); op.State != "succeeded" {
		t.Fatalf("deploy 1 state=%s err=%q", op.State, op.Err)
	}
	s1Before, err := e.InspectService(ctx, "demo-test-api-web")
	if err != nil {
		t.Fatal(err)
	}
	s2Before, err := e.InspectService(ctx, "demo-test-api-web-2")
	if err != nil {
		t.Fatal(err)
	}

	e.calls.reset()
	if op := f.deploy("dep-2", "api", img2, m3); op.State != "succeeded" {
		t.Fatalf("deploy 2 state=%s err=%q", op.State, op.Err)
	}
	wantCalls := []string{
		"service update demo-test-api-web",
		"service update demo-test-api-web-2",
		"service create demo-test-api-web-3",
	}
	if got := e.calls.all(); !slices.Equal(got, wantCalls) {
		t.Fatalf("calls = %v, want %v", got, wantCalls)
	}
	s1After, err := e.InspectService(ctx, "demo-test-api-web")
	if err != nil {
		t.Fatal(err)
	}
	s2After, err := e.InspectService(ctx, "demo-test-api-web-2")
	if err != nil {
		t.Fatal(err)
	}
	s3After, err := e.InspectService(ctx, "demo-test-api-web-3")
	if err != nil {
		t.Fatal(err)
	}
	if s1After.ID != s1Before.ID || s2After.ID != s2Before.ID {
		t.Fatalf("existing service IDs changed: (%s,%s) -> (%s,%s)", s1Before.ID, s2Before.ID, s1After.ID, s2After.ID)
	}
	gotBindings, err := f.store.Bindings(ctx, "api")
	if err != nil {
		t.Fatal(err)
	}
	wantBindings := []state.Binding{
		{App: "api", Role: "web", Name: "demo-test-api-web", ServiceID: s1After.ID, Unit: 1},
		{App: "api", Role: "web", Name: "demo-test-api-web-2", ServiceID: s2After.ID, Unit: 2},
		{App: "api", Role: "web", Name: "demo-test-api-web-3", ServiceID: s3After.ID, Unit: 3},
	}
	if !slices.Equal(gotBindings, wantBindings) {
		t.Fatalf("bindings = %+v, want %+v", gotBindings, wantBindings)
	}
}

func TestRaisingPerServerFailureRemovesOnlyNewUnits(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx := context.Background()
		f, e := newEveryServerFixture(t, twoTierAPINodes())
		m2 := everyServerManifest(t, `,"deploy":{"deploy_timeout":"10s"}`, `,"placement":{"every_server":true,"per_server":2,"labels":{"tier":"api"}},"health":{"test":["CMD","true"]}`)
		m3 := everyServerManifest(t, `,"deploy":{"deploy_timeout":"10s"}`, `,"placement":{"every_server":true,"per_server":3,"labels":{"tier":"api"}},"health":{"test":["CMD","true"]}`)
		img1 := "ghcr.io/acme/api@sha256:" + strings.Repeat("1", 64)
		img2 := "ghcr.io/acme/api@sha256:" + strings.Repeat("2", 64)

		if op := f.deploy("dep-1", "api", img1, m2); op.State != "succeeded" {
			t.Fatalf("deploy 1 state=%s err=%q", op.State, op.Err)
		}
		before1, err := e.InspectService(ctx, "demo-test-api-web")
		if err != nil {
			t.Fatal(err)
		}
		before2, err := e.InspectService(ctx, "demo-test-api-web-2")
		if err != nil {
			t.Fatal(err)
		}
		bindingsBefore, err := f.store.Bindings(ctx, "api")
		if err != nil {
			t.Fatal(err)
		}

		e.mu.Lock()
		e.unhealthyService = "demo-test-api-web-3"
		e.mu.Unlock()
		op := f.deploy("dep-raise-fail", "api", img2, m3)
		if op.State != "rolled_back" {
			t.Fatalf("state=%s err=%q, want rolled_back", op.State, op.Err)
		}
		after1, err := e.InspectService(ctx, "demo-test-api-web")
		if err != nil {
			t.Fatal(err)
		}
		after2, err := e.InspectService(ctx, "demo-test-api-web-2")
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(after1.Spec, before1.Spec) || !bytes.Equal(after2.Spec, before2.Spec) {
			t.Fatalf("units 1-2 were not restored to prior specs")
		}
		if _, err := e.InspectService(ctx, "demo-test-api-web-3"); err == nil {
			t.Fatal("unit 3 service still exists after failed raise")
		}
		bindingsAfter, err := f.store.Bindings(ctx, "api")
		if err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(bindingsAfter, bindingsBefore) {
			t.Fatalf("bindings = %+v, want %+v", bindingsAfter, bindingsBefore)
		}
	})
}

func TestPerServerFailureInALaterUnitRestoresEarlierUnits(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx := context.Background()
		f, e := newEveryServerFixture(t, twoTierAPINodes())
		m := everyServerManifest(t, `,"deploy":{"deploy_timeout":"10s"}`, `,"placement":{"every_server":true,"per_server":2,"labels":{"tier":"api"}},"health":{"test":["CMD","true"]}`)
		img1 := "ghcr.io/acme/api@sha256:" + strings.Repeat("1", 64)
		img2 := "ghcr.io/acme/api@sha256:" + strings.Repeat("2", 64)

		if op := f.deploy("dep-1", "api", img1, m); op.State != "succeeded" {
			t.Fatalf("deploy 1 state=%s err=%q", op.State, op.Err)
		}
		before1, err := e.InspectService(ctx, "demo-test-api-web")
		if err != nil {
			t.Fatal(err)
		}
		before2, err := e.InspectService(ctx, "demo-test-api-web-2")
		if err != nil {
			t.Fatal(err)
		}
		bindingsBefore, err := f.store.Bindings(ctx, "api")
		if err != nil {
			t.Fatal(err)
		}

		e.mu.Lock()
		e.unhealthyService = "demo-test-api-web-2"
		e.unhealthyImage = img2
		e.mu.Unlock()
		op := f.deploy("dep-unit2-fail", "api", img2, m)
		if op.State != "rolled_back" {
			t.Fatalf("state=%s err=%q, want rolled_back", op.State, op.Err)
		}
		after1, err := e.InspectService(ctx, "demo-test-api-web")
		if err != nil {
			t.Fatal(err)
		}
		after2, err := e.InspectService(ctx, "demo-test-api-web-2")
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(after1.Spec, before1.Spec) {
			t.Fatalf("unit 1 spec not restored:\ngot:  %s\nwant: %s", after1.Spec, before1.Spec)
		}
		if !bytes.Equal(after2.Spec, before2.Spec) {
			t.Fatalf("unit 2 spec not restored:\ngot:  %s\nwant: %s", after2.Spec, before2.Spec)
		}
		bindingsAfter, err := f.store.Bindings(ctx, "api")
		if err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(bindingsAfter, bindingsBefore) {
			t.Fatalf("bindings = %+v, want %+v", bindingsAfter, bindingsBefore)
		}
		events, err := f.store.EventsAfter(ctx, op.ID, 0, 100)
		if err != nil {
			t.Fatal(err)
		}
		terminals := 0
		for _, ev := range events {
			if ev.Kind == "rolled_back" || ev.Kind == "failed" || ev.Kind == "succeeded" || ev.Kind == "recovery_required" {
				terminals++
			}
		}
		if terminals != 1 {
			t.Fatalf("terminal events = %d, want 1", terminals)
		}
	})
}

func TestPerServerFirstDeployFailureRemovesCreatedUnits(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx := context.Background()
		f, e := newEveryServerFixture(t, twoTierAPINodes())
		m := everyServerManifest(t, `,"deploy":{"deploy_timeout":"10s"}`, `,"placement":{"every_server":true,"per_server":2,"labels":{"tier":"api"}},"health":{"test":["CMD","true"]}`)
		img1 := "ghcr.io/acme/api@sha256:" + strings.Repeat("1", 64)

		e.mu.Lock()
		e.unhealthyService = "demo-test-api-web-2"
		e.mu.Unlock()
		op := f.deploy("dep-first-fail", "api", img1, m)
		if op.State != "failed" {
			t.Fatalf("state=%s err=%q, want failed", op.State, op.Err)
		}
		for _, name := range []string{"demo-test-api-web", "demo-test-api-web-2"} {
			if _, err := e.InspectService(ctx, name); err == nil {
				t.Errorf("service %s still exists after failed first deploy", name)
			}
		}
		bindings, err := f.store.Bindings(ctx, "api")
		if err != nil {
			t.Fatal(err)
		}
		if len(bindings) != 0 {
			t.Fatalf("bindings = %+v, want none", bindings)
		}
	})
}

func TestPerServerClaimsEveryUnitName(t *testing.T) {
	ctx := context.Background()
	f, _ := newEveryServerFixture(t, twoTierAPINodes())
	m := everyServerManifest(t, "", `,"placement":{"every_server":true,"per_server":3,"labels":{"tier":"api"}},"health":{"test":["CMD","true"]}`)
	claims, err := f.ctrl.effectiveNames(ctx, Request{DeployRequest: api.DeployRequest{App: "api", Manifest: m}}, nil)
	if err != nil {
		t.Fatalf("effectiveNames: %v", err)
	}
	var services []string
	for _, cl := range claims {
		if cl.Kind == state.ClaimService {
			services = append(services, cl.Name)
		}
	}
	want := []string{"demo-test-api-web", "demo-test-api-web-2", "demo-test-api-web-3"}
	if !slices.Equal(services, want) {
		t.Fatalf("service claims = %v, want %v", services, want)
	}

	// Unit-1 name is 62 chars ("demo-test-<longApp>-web"); per_server: 2 yields 64-char "-2" name and must refuse.
	longApp := strings.Repeat("a", 62-len("demo-test--web"))
	raw := `{"project":"demo","network":"overlay",` +
		`"servers":{"a":{"ssh":"ops@10.0.0.1","address":"10.0.0.1","agent":true},"b":{"ssh":"ops@10.0.0.2","address":"10.0.0.2"}},` +
		`"apps":{"` + longApp + `":{"kind":"image","image":"ghcr.io/acme/api","roles":{"web":{"command":["serve"],"placement":{"every_server":true,"per_server":2},"health":{"test":["CMD","true"]}}}}}}`
	longM, err := manifest.DecodeJSON([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	_, err = f.ctrl.effectiveNames(ctx, Request{DeployRequest: api.DeployRequest{App: longApp, Manifest: *longM}}, nil)
	wantName := "demo-test-" + longApp + "-web-2"
	var refusal Refusal
	if !errors.As(err, &refusal) || !strings.Contains(string(refusal), wantName) {
		t.Fatalf("62-char unit-1 with per_server 2: err = %v, want Refusal naming %s", err, wantName)
	}
}

func TestPerServerNetworkNameClashAtTheAgent(t *testing.T) {
	ctx := context.Background()
	f, _ := newEveryServerFixture(t, twoTierAPINodes())

	// Seed another app bound to two units, with unit 1 claiming "demo-test-api-web-2" and unit 2 claiming a different name,
	// so keeping only the last bound name per role would miss the clash.
	seedOp, _, err := f.store.Admit(ctx, state.Admission{RequestID: "seed-other", ActorID: "admin", Kind: "deploy", App: "other", PublicRequest: []byte(`{}`)})
	if err != nil {
		t.Fatal(err)
	}
	if err := f.store.Finish(ctx, seedOp.ID, state.Outcome{
		State: "succeeded",
		Release: &state.Release{
			App:      "other",
			Digest:   "sha256:" + strings.Repeat("9", 64),
			Manifest: []byte(`{}`),
			Bindings: []state.Binding{
				{App: "other", Role: "web", Name: "demo-test-api-web-2", ServiceID: "other-1", Unit: 1},
				{App: "other", Role: "web", Name: "demo-test-other-web-2", ServiceID: "other-2", Unit: 2},
			},
		},
	}); err != nil {
		t.Fatal(err)
	}

	m := everyServerManifest(t, "", `,"placement":{"every_server":true,"per_server":2,"labels":{"tier":"api"}},"health":{"test":["CMD","true"]}`)
	img := "ghcr.io/acme/api@sha256:" + strings.Repeat("1", 64)
	err = f.ctrl.checkNetworkNames(ctx, Request{DeployRequest: api.DeployRequest{Kind: "deploy", App: "api", Version: img, Manifest: m}})
	const want = "network name demo-test-api-web-2 is shared by roles api/web and other/web"
	var refusal Refusal
	if !errors.As(err, &refusal) || string(refusal) != want {
		t.Fatalf("checkNetworkNames err = %v, want Refusal(%q)", err, want)
	}
}

func TestPerServerRecoveryRestoresEveryUnit(t *testing.T) {
	ctx := context.Background()
	f, e := newEveryServerFixture(t, twoTierAPINodes())
	m := everyServerManifest(t, "", `,"placement":{"every_server":true,"per_server":2,"labels":{"tier":"api"}},"health":{"test":["CMD","true"]}`)
	img1 := "ghcr.io/acme/api@sha256:" + strings.Repeat("1", 64)
	img2 := "ghcr.io/acme/api@sha256:" + strings.Repeat("2", 64)

	if op := f.deploy("dep-1", "api", img1, m); op.State != "succeeded" {
		t.Fatalf("deploy 1 state=%s err=%q", op.State, op.Err)
	}
	before1, err := e.InspectService(ctx, "demo-test-api-web")
	if err != nil {
		t.Fatal(err)
	}
	before2, err := e.InspectService(ctx, "demo-test-api-web-2")
	if err != nil {
		t.Fatal(err)
	}

	// Simulate an interrupted deploy left running after updating unit 1 and issuing unit 2's update.
	op, _, err := f.store.Admit(ctx, state.Admission{RequestID: "interrupted-per-server", ActorID: "admin", Kind: "deploy", App: "api", PublicRequest: []byte(`{}`)})
	if err != nil {
		t.Fatal(err)
	}
	spec2Unit1 := bytes.ReplaceAll(before1.Spec, []byte(img1), []byte(img2))
	spec2Unit2 := bytes.ReplaceAll(before2.Spec, []byte(img1), []byte(img2))
	if err := f.store.RecordIntent(ctx, op.ID, state.Intent{
		Ordinal: 0, Kind: "update", Role: "web", Name: "demo-test-api-web",
		ServiceID: before1.ID, SeenVersion: before1.Version, Generation: op.ID,
		Before: before1.Spec, Desired: spec2Unit1,
	}); err != nil {
		t.Fatal(err)
	}
	if err := e.UpdateService(ctx, before1.ID, before1.Version, spec2Unit1, nil); err != nil {
		t.Fatal(err)
	}
	if err := f.store.MarkStep(ctx, op.ID, 0, "verified", json.RawMessage(`{}`)); err != nil {
		t.Fatal(err)
	}
	if err := f.store.RecordIntent(ctx, op.ID, state.Intent{
		Ordinal: 1, Kind: "update", Role: "web", Name: "demo-test-api-web-2",
		ServiceID: before2.ID, SeenVersion: before2.Version, Generation: op.ID,
		Before: before2.Spec, Desired: spec2Unit2,
	}); err != nil {
		t.Fatal(err)
	}
	if err := e.UpdateService(ctx, before2.ID, before2.Version, spec2Unit2, nil); err != nil {
		t.Fatal(err)
	}
	if err := f.store.MarkStep(ctx, op.ID, 1, "issued", json.RawMessage(`{}`)); err != nil {
		t.Fatal(err)
	}

	if err := f.ctrl.Recover(ctx); err != nil {
		t.Fatalf("Recover: %v", err)
	}
	gotOp, err := f.store.Operation(ctx, op.ID)
	if err != nil {
		t.Fatal(err)
	}
	if gotOp.State != "interrupted" {
		t.Fatalf("recovered op state = %s (err=%q), want interrupted", gotOp.State, gotOp.Err)
	}
	after1, err := e.InspectService(ctx, "demo-test-api-web")
	if err != nil {
		t.Fatal(err)
	}
	after2, err := e.InspectService(ctx, "demo-test-api-web-2")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(after1.Spec, before1.Spec) || !bytes.Equal(after2.Spec, before2.Spec) {
		t.Fatalf("recovery did not restore both units to their prior specs")
	}
}

func routedEveryServerManifest(t *testing.T, perServer int) manifest.Manifest {
	t.Helper()
	intPtr := func(n int) *int { return &n }
	return manifest.Manifest{
		Project: "demo",
		Apps: map[string]manifest.App{
			"api": {
				Kind: "image",
				Roles: map[string]manifest.Role{
					"web": {
						Port:      8080,
						Hostnames: []string{"api.example.com"},
						Placement: &manifest.Placement{EveryServer: true, PerServer: intPtr(perServer)},
					},
				},
			},
		},
	}
}

func TestRoutesOfAPerServerRoleUseTheAlias(t *testing.T) {
	mTwo := routedEveryServerManifest(t, 2)
	mOne := routedEveryServerManifest(t, 1)

	gotTwo := appRouteWants(mTwo, "test", "api", []state.Binding{
		{App: "api", Role: "web", Name: "demo-test-api-web", ServiceID: "s1", Unit: 1},
		{App: "api", Role: "web", Name: "demo-test-api-web-2", ServiceID: "s2", Unit: 2},
	})
	if len(gotTwo) != 1 || gotTwo[0].Service != "http://api-web:8080" {
		t.Fatalf("two units = %+v, want http://api-web:8080", gotTwo)
	}

	gotBound := appRouteWants(mOne, "test", "api", []state.Binding{
		{App: "api", Role: "web", Name: "custom-web", ServiceID: "s1", Unit: 1},
	})
	if len(gotBound) != 1 || gotBound[0].Service != "http://custom-web:8080" {
		t.Fatalf("one unit bound = %+v, want http://custom-web:8080", gotBound)
	}

	gotUnbound := appRouteWants(mOne, "test", "api", nil)
	if len(gotUnbound) != 1 || gotUnbound[0].Service != "http://demo-test-api-web:8080" {
		t.Fatalf("one unit unbound = %+v, want http://demo-test-api-web:8080", gotUnbound)
	}
}

func TestRoutesOfAOneUnitRoleIgnoreHigherUnits(t *testing.T) {
	mOne := routedEveryServerManifest(t, 1)

	gotAll := appRouteWants(mOne, "test", "api", []state.Binding{
		{App: "api", Role: "web", Name: "demo-test-api-web", ServiceID: "s1", Unit: 1},
		{App: "api", Role: "web", Name: "demo-test-api-web-2", ServiceID: "s2", Unit: 2},
		{App: "api", Role: "web", Name: "demo-test-api-web-3", ServiceID: "s3", Unit: 3},
	})
	if len(gotAll) != 1 || gotAll[0].Service != "http://demo-test-api-web:8080" {
		t.Fatalf("units 1,2,3 = %+v, want http://demo-test-api-web:8080", gotAll)
	}

	gotHigherOnly := appRouteWants(mOne, "test", "api", []state.Binding{
		{App: "api", Role: "web", Name: "demo-test-api-web-2", ServiceID: "s2", Unit: 2},
		{App: "api", Role: "web", Name: "demo-test-api-web-3", ServiceID: "s3", Unit: 3},
	})
	if len(gotHigherOnly) != 1 || gotHigherOnly[0].Service != "http://demo-test-api-web:8080" {
		t.Fatalf("units 2,3 only = %+v, want http://demo-test-api-web:8080", gotHigherOnly)
	}
}
