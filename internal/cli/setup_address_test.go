package cli

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/netip"
	"strings"
	"testing"

	"kedgr/internal/api"
	"kedgr/internal/engine"
	"kedgr/internal/manifest"
	"kedgr/internal/node"
	"kedgr/internal/scope"
	"kedgr/internal/setup"
	"kedgr/internal/swarmjoin"
)

const addressNodeID = "nodeapi100000000000000001"

func kedgrAddressOverlay() string {
	s := strings.Replace(twoServerNodeOverlay, "address: 172.31.250.10", "address: 172.31.250.10\n    kedgr_address: 100.64.0.5", 1)
	return strings.Replace(s, "address: 172.31.250.11", "address: 172.31.250.11\n    kedgr_address: 100.64.0.6", 1)
}

func TestSetupTargetsCarryBothAddresses(t *testing.T) {
	isolatedUserConfig(t)
	for _, keyed := range []bool{false, true} {
		overlay := twoServerNodeOverlay
		if keyed {
			overlay = kedgrAddressOverlay()
		}
		dir := writeClusterManifest(t, overlay)
		for _, extra := range [][]string{nil, {"--server", "pg"}, {"--server", "api1"}, {"--server", "pg", "--remove"}} {
			var flags setupCLIFlags
			args := append([]string{"-e", "p5", "--manifest-dir", dir}, extra...)
			f, from, code := parseSetupFlags(args, io.Discard, setupFlagSet(&flags, io.Discard), &flags)
			if code != 0 {
				t.Fatalf("parse %v: exit %d", args, code)
			}
			targets := setupTargets(f, from.manifest)
			wantCount := 1
			if len(extra) == 0 {
				wantCount = 2
			}
			if len(targets) != wantCount {
				t.Fatalf("targets=%d, want %d", len(targets), wantCount)
			}
			for _, target := range targets {
				want := from.manifest.Servers[target.server].Address
				var swarm net.IP
				if keyed {
					swarm = net.ParseIP(want)
					want = from.manifest.Servers[target.server].KedgrAddress
				}
				if !target.defaultListenIP.Equal(net.ParseIP(want)) || !target.swarmIP.Equal(swarm) {
					t.Errorf("keyed=%v args=%v target=%s: Kedgr=%s Swarm=%s, want %s %s", keyed, extra, target.server, target.defaultListenIP, target.swarmIP, want, swarm)
				}
				if target.isNode && target.agentAddress != "172.31.250.10" {
					t.Errorf("agent Swarm address = %q", target.agentAddress)
				}
			}
		}
	}
	t.Run("single server fallback", func(t *testing.T) {
		overlay, _, _ := strings.Cut(kedgrAddressOverlay(), "  api1:")
		dir := writeClusterManifest(t, overlay)
		var flags setupCLIFlags
		f, from, code := parseSetupFlags([]string{"-e", "p5", "--manifest-dir", dir}, io.Discard, setupFlagSet(&flags, io.Discard), &flags)
		if code != 0 {
			t.Fatalf("parse exit %d", code)
		}
		targets := setupTargets(f, from.manifest)
		if len(targets) != 1 || !targets[0].defaultListenIP.Equal(net.ParseIP("100.64.0.5")) || !targets[0].swarmIP.Equal(net.ParseIP("172.31.250.10")) {
			t.Fatalf("single server targets = %+v", targets)
		}
	})
	t.Run("equal addresses need no Swarm override", func(t *testing.T) {
		kedgr, swarm := serverAddrs(manifest.Server{Address: "10.0.0.5", KedgrAddress: "::ffff:10.0.0.5"})
		if !kedgr.Equal(net.ParseIP("10.0.0.5")) || swarm != nil {
			t.Fatalf("addresses = %s %s", kedgr, swarm)
		}
	})
	t.Run("migration carries both addresses", func(t *testing.T) {
		m := &manifest.Manifest{Servers: map[string]manifest.Server{"pg": {SSH: "ops@pg", Address: "10.0.0.5", KedgrAddress: "100.64.0.5"}}}
		cmd := migrateCommand{selector: "--server", manifest: m, f: migrateFlags{server: "pg", env: "p5"}}
		if err := cmd.destination(); err != nil {
			t.Fatal(err)
		}
		o := migrateSessionOptions(cmd, scope.ID{Project: "shop", Environment: "p5"}, migrateSourceEntry{}, api.HandoffStatus{}, "")
		if !o.DefaultListenIP.Equal(net.ParseIP("100.64.0.5")) || !o.SwarmIP.Equal(net.ParseIP("10.0.0.5")) {
			t.Fatalf("migration addresses = %s %s", o.DefaultListenIP, o.SwarmIP)
		}
	})
}

func addressNodePair(t *testing.T, existing bool) (*nodeFakeHost, *nodeFakeHost, map[string]*recordingRunner) {
	t.Helper()
	fake := newJoinClusterFake(t, addressNodeID)
	mgr := &nodeFakeHost{joinFakeHost: &joinFakeHost{
		base: installedManagerBox(t, "ops@pg", "172.31.250.10"), isManager: true, fake: fake, nodeID: "nodepg0000000000000000001",
	}, serverDigest: testNodeDigest}
	mgr.base.config = strings.ReplaceAll(mgr.base.config, "172.31.250.10:7710", "100.64.0.5:7710")
	var box *nodeFakeHost
	if existing {
		box = makeExistingNodeBox(t, fake, addressNodeID, "")
	} else {
		box = &nodeFakeHost{joinFakeHost: &joinFakeHost{base: inactiveFreshBox(t, "ops@api1", "172.31.250.11"), fake: fake, nodeID: addressNodeID}}
	}
	box.base.probe += "addr=100.64.0.6\n"
	rec := withRecordedRunners(t, map[string]setup.Runner{"ops@pg": mgr, "ops@api1": box})
	t.Setenv("KEDGR_SHOP_P5_TOKEN", testNodeAdminTok)
	withSetupServers(t, func(context.Context, string, string, string, string) ([]api.Server, error) {
		return []api.Server{{Name: "api1", Role: "worker", State: "ready", Availability: "active", Node: "current"}}, nil
	})
	return mgr, box, rec
}

func runAddressSetup(t *testing.T, overlay string) setupReport {
	t.Helper()
	dir := writeClusterManifest(t, overlay)
	code, out, errout := runSetupCmd("-e", "p5", "--server", "api1", "--manifest-dir", dir, "--json")
	if code != 0 || errout != "" {
		t.Fatalf("exit %d stderr %q\n%s", code, errout, out)
	}
	var report setupReport
	if err := json.Unmarshal([]byte(out), &report); err != nil {
		t.Fatal(err)
	}
	return report
}

func assertSwarmAddressScripts(t *testing.T, rec map[string]*recordingRunner) {
	t.Helper()
	for _, want := range []string{
		" agent swarm-join '172.31.250.11' '172.31.250.10'",
		" agent host-mtu '172.31.250.11'", " agent reach '172.31.250.10:2377'", " agent reach '172.31.250.10:7946'",
	} {
		if scriptIndex(rec["ops@api1"].scripts, want) < 0 {
			t.Errorf("missing %q in scripts %q", want, rec["ops@api1"].scripts)
		}
	}
	labelSeen := false
	for i, script := range rec["ops@pg"].scripts {
		if strings.Contains(script, " agent node-label") {
			labelSeen = true
			var req swarmjoin.LabelRequest
			if err := json.Unmarshal(rec["ops@pg"].stdins[i], &req); err != nil {
				t.Fatal(err)
			}
			if req.Address != "172.31.250.11" {
				t.Errorf("node label address = %q", req.Address)
			}
		}
	}
	if !labelSeen {
		t.Fatal("node-label was not called")
	}
}

func TestJoinUsesTheSwarmAddressForSwarm(t *testing.T) {
	_, _, rec := addressNodePair(t, false)
	report := runAddressSetup(t, kedgrAddressOverlay())
	assertSwarmAddressScripts(t, rec)
	if got := report.Steps[1].Detail; got != "linux amd64, systemd, 100.64.0.6 and 172.31.250.11 assigned" {
		t.Fatalf("check detail = %q", got)
	}
}

func TestNodeListensAndRegistersOnKedgrAddress(t *testing.T) {
	_, box, rec := addressNodePair(t, false)
	runAddressSetup(t, kedgrAddressOverlay())
	assertKedgrNodeAddress(t, box, rec)
}

func assertKedgrNodeAddress(t *testing.T, box *nodeFakeHost, rec map[string]*recordingRunner) {
	t.Helper()
	var cfg node.File
	if err := json.Unmarshal([]byte(box.nodeConfig), &cfg); err != nil {
		t.Fatal(err)
	}
	if cfg.Listen != "100.64.0.6:7711" {
		t.Errorf("node.json listen = %q", cfg.Listen)
	}
	want := " agent server-register " + addressNodeID + " '100.64.0.6:7711'"
	if scriptIndex(rec["ops@pg"].scripts, want) < 0 {
		t.Errorf("missing registration %q", want)
	}
}

func TestNodeReRegistersWhenKedgrAddressChanges(t *testing.T) {
	mgr, box, rec := addressNodePair(t, true)
	report := runAddressSetup(t, kedgrAddressOverlay())
	assertKedgrNodeAddress(t, box, rec)
	if mgr.registerCount != 1 || !box.restartedNode {
		t.Errorf("registrations=%d restarted=%v", mgr.registerCount, box.restartedNode)
	}
	for _, step := range report.Steps {
		if step.Step == "node" && step.Status != setup.StatusChanged {
			t.Errorf("node step = %+v", step)
		}
	}
}

func TestNodeCheckNeedsBothAddresses(t *testing.T) {
	for _, tc := range []struct{ name, missing, want string }{
		{"missing Swarm", "172.31.250.11/24", "172.31.250.11 is not assigned to this server: the manifest's address for it must be one of its addresses"},
		{"missing Kedgr", "100.64.0.6", "100.64.0.6 is not assigned to this server: the manifest's kedgr_address for it must be one of its addresses"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, box, _ := addressNodePair(t, false)
			box.base.probe = strings.ReplaceAll(box.base.probe, "addr="+tc.missing+"\n", "")
			dir := writeClusterManifest(t, kedgrAddressOverlay())
			code, out, errout := runSetupCmd("-e", "p5", "--server", "api1", "--manifest-dir", dir, "--json")
			var report setupReport
			if err := json.Unmarshal([]byte(out), &report); err != nil {
				t.Fatal(err)
			}
			last := report.Steps[len(report.Steps)-1]
			if code != 1 || errout != "" || last.Step != "check" || last.Detail != tc.want {
				t.Fatalf("exit %d stderr=%q last=%+v, want check %q", code, errout, last, tc.want)
			}
		})
	}
}

func TestLeaveFindsARegistrationUnderEitherAddress(t *testing.T) {
	for _, addr := range []string{"100.64.0.6:7711", "172.31.250.11:7711", "ambiguous"} {
		t.Run(addr, func(t *testing.T) { testAddressLeave(t, true, addr) })
	}
}

func testAddressLeave(t *testing.T, keyed bool, addr string) {
	t.Helper()
	mgr, box, fake, events, rec := makeLeavePair(t, addressNodeID)
	box.base.probe = strings.ReplaceAll(box.base.probe, "swarm=active false", "swarm=inactive false")
	fake.mu.Lock()
	delete(fake.managerNodes, addressNodeID)
	fake.mu.Unlock()
	mgr.resolveNodes = []engine.Node{}
	if addr == "ambiguous" {
		mgr.resolveRemotes = []engine.Remote{
			{NodeID: addressNodeID, Address: netip.MustParseAddrPort("100.64.0.6:7711")},
			{NodeID: "nodeapi200000000000000001", Address: netip.MustParseAddrPort("172.31.250.11:7711")},
		}
	} else {
		mgr.resolveRemotes = []engine.Remote{{NodeID: addressNodeID, Address: netip.MustParseAddrPort(addr)}}
	}
	overlay := twoServerNodeOverlay
	if keyed {
		overlay = kedgrAddressOverlay()
	}
	dir := writeClusterManifest(t, overlay)
	code, out, errout := runSetupCmd("-e", "p5", "--server", "api1", "--leave", "--manifest-dir", dir, "--json")
	if errout != "" {
		t.Fatal(errout)
	}
	if addr == "ambiguous" {
		var report setupReport
		if err := json.Unmarshal([]byte(out), &report); err != nil {
			t.Fatal(err)
		}
		last := report.Steps[len(report.Steps)-1]
		want := "server api1 matches more than one Swarm node or registration; resolve the conflict before retrying leave"
		if code != 1 || last.Step != "cluster" || last.Detail != want || len(*events) != 0 {
			t.Fatalf("exit %d last=%+v events=%v, want %q", code, last, *events, want)
		}
	} else if code != 0 || mgr.unregisteredID != addressNodeID {
		t.Fatalf("exit %d unregistered=%q\n%s", code, mgr.unregisteredID, out)
	}
	var resolves []string
	for _, script := range rec["ops@pg"].scripts {
		if strings.Contains(script, " agent node-resolve ") {
			resolves = append(resolves, script)
		}
	}
	wantCount := 1
	if keyed {
		wantCount = 2
	}
	if len(resolves) != wantCount {
		t.Fatalf("node-resolve calls=%d, want %d: %q", len(resolves), wantCount, resolves)
	}
}

func TestJoinWithoutKedgrAddressIsUnchanged(t *testing.T) {
	t.Run("join", func(t *testing.T) {
		_, box, rec := addressNodePair(t, false)
		runAddressSetup(t, twoServerNodeOverlay)
		assertSwarmAddressScripts(t, rec)
		var cfg node.File
		if err := json.Unmarshal([]byte(box.nodeConfig), &cfg); err != nil || cfg.Listen != "172.31.250.11:7711" {
			t.Fatalf("node config = %s error=%v", box.nodeConfig, err)
		}
	})
	t.Run("leave", func(t *testing.T) { testAddressLeave(t, false, "172.31.250.11:7711") })
}
