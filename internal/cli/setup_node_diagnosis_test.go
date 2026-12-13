package cli

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"kedgr/internal/api"
	"kedgr/internal/setup"
)

type nodeDiagnosisRunner struct {
	setup.Runner
	box           *nodeFakeHost
	events        *[]string
	remote        bool
	inactive      bool
	code          int
	err           error
	contextErrors *[]string
}

func (r *nodeDiagnosisRunner) Run(ctx context.Context, script string, stdin io.Reader) (setup.Result, error) {
	event := ""
	switch {
	case script == "systemctl is-active --quiet kedgr-node":
		event = "active"
	case strings.Contains(script, " agent reach ") && strings.Contains(script, "100.64.0.6:7711"):
		event = "local"
		if r.remote {
			event = "remote"
		}
	case strings.Contains(script, "systemctl stop kedgr-node"):
		event = "stop"
	case strings.Contains(script, "mv -f /usr/local/bin/kedgr.prev /usr/local/bin/kedgr"):
		event = "rollback"
	}
	if event != "" {
		*r.events = append(*r.events, event)
	}
	if event == "active" || event == "local" || event == "remote" {
		deadline, bounded := ctx.Deadline()
		if ctx.Err() != nil || !bounded || time.Until(deadline) > 15*time.Second {
			*r.contextErrors = append(*r.contextErrors, "diagnosis needs a live bounded recovery context")
		}
		if event == "active" {
			r.box.mu.Lock()
			active := r.box.nodeActive && !r.inactive
			r.box.mu.Unlock()
			if !active {
				return setup.Result{Code: 3}, nil
			}
			return setup.Result{}, nil
		}
		if !strings.Contains(script, "'/usr/local/bin/kedgr' agent reach '100.64.0.6:7711'") {
			return setup.Result{}, errors.New("reach must use the node binary and its address")
		}
		return setup.Result{Code: r.code, Stderr: []byte("untrusted diagnostic")}, r.err
	}
	return r.Runner.Run(ctx, script, stdin)
}

func TestNodeStepDiagnosesMissingRegistration(t *testing.T) {
	const unreachable = "kedgr-node runs and listens on 100.64.0.6:7711, but pg cannot reach it: allow 7711/tcp from pg to 100.64.0.6"
	const unlisted = "kedgr-node runs and pg reaches 100.64.0.6:7711, but the agent does not list this server as current"
	const old = "kedgr-node did not come up"
	for _, tc := range []struct {
		name, path             string
		inactive               bool
		localCode, remoteCode  int
		remoteErr              error
		recoveryFail, canceled bool
		want                   string
		events                 []string
	}{
		{name: "first install unreachable", remoteCode: 1, want: unreachable + "; kedgr-node was stopped", events: []string{"active", "local", "remote", "stop"}},
		{name: "inactive node", inactive: true, remoteCode: 1, want: old, events: []string{"active", "stop"}},
		{name: "agent reaches node", want: unlisted + "; kedgr-node was stopped", events: []string{"active", "local", "remote", "stop"}},
		{name: "older agent binary", remoteCode: 2, want: old, events: []string{"active", "local", "remote", "stop"}},
		{name: "local reach fails", localCode: 1, want: old, events: []string{"active", "local", "stop"}},
		{name: "agent transport fails", remoteCode: 1, remoteErr: errors.New("ssh disconnected"), want: old, events: []string{"active", "local", "remote", "stop"}},
		{name: "upgrade unreachable", path: "upgrade", remoteCode: 1, want: unreachable + "; the previous kedgr node was put back", events: []string{"active", "local", "remote", "rollback"}},
		{name: "unchanged unreachable", path: "unchanged", remoteCode: 1, want: unreachable, events: []string{"active", "local", "remote"}},
		{name: "unconfirmed stop", remoteCode: 1, recoveryFail: true, want: unreachable + "; stopping it could not be confirmed", events: []string{"active", "local", "remote", "stop"}},
		{name: "unconfirmed rollback", path: "upgrade", remoteCode: 1, recoveryFail: true, want: unreachable + "; restoring and restarting the previous one could not be confirmed", events: []string{"active", "local", "remote", "rollback"}},
		{name: "canceled install", canceled: true, remoteCode: 1, want: old, events: []string{"stop"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := writeClusterManifest(t, kedgrAddressOverlay())
			synctest.Test(t, func(t *testing.T) {
				const nodeID = "nodeapi100000000000000001"
				fake := newJoinClusterFake(t, nodeID)
				mgr := &nodeFakeHost{joinFakeHost: &joinFakeHost{base: installedManagerBox(t, "ops@pg", "172.31.250.10"), isManager: true, fake: fake, nodeID: "nodepg0000000000000000001"}, serverDigest: testNodeDigest}
				box := &nodeFakeHost{joinFakeHost: &joinFakeHost{base: inactiveFreshBox(t, "ops@api1", "172.31.250.11"), fake: fake, nodeID: nodeID}}
				if tc.path != "" {
					sha := ""
					if tc.path == "upgrade" {
						sha = strings.Repeat("a", 64)
					}
					box = makeExistingNodeBox(t, fake, nodeID, sha)
				}
				box.base.probe += "addr=100.64.0.6\n"
				box.nodeConfig = strings.ReplaceAll(box.nodeConfig, "172.31.250.11:7711", "100.64.0.6:7711")
				mgr.base.config = strings.ReplaceAll(mgr.base.config, "172.31.250.10:7710", "100.64.0.5:7710")
				if tc.recoveryFail {
					box.failStopCode = 1
					box.failRollbackCode = 1
				}
				var events, contextErrors []string
				local := &nodeDiagnosisRunner{Runner: box, box: box, events: &events, inactive: tc.inactive, code: tc.localCode, contextErrors: &contextErrors}
				remote := &nodeDiagnosisRunner{Runner: mgr, box: box, events: &events, remote: true, code: tc.remoteCode, err: tc.remoteErr, contextErrors: &contextErrors}
				withRecordedRunners(t, map[string]setup.Runner{"ops@pg": remote, "ops@api1": local})
				t.Setenv("KEDGR_SHOP_P5_TOKEN", testNodeAdminTok)
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				withSetupServers(t, func(context.Context, string, string, string, string) ([]api.Server, error) {
					if tc.canceled && box.startedNode {
						cancel()
					}
					return []api.Server{{Name: "api1", Role: "worker", State: "ready", Availability: "active", Node: "unreachable"}}, nil
				})
				code, out, errout := runSetupCtx(ctx, "-e", "p5", "--server", "api1", "--manifest-dir", dir, "--json")
				if code != 1 || errout != "" {
					t.Fatalf("exit %d stderr %q stdout %s", code, errout, out)
				}
				var report setupReport
				if err := json.Unmarshal([]byte(out), &report); err != nil {
					t.Fatal(err)
				}
				last := report.Steps[len(report.Steps)-1]
				if last.Step != "node" || last.Status != setup.StatusFailed || last.Detail != tc.want {
					t.Errorf("node result = %+v, want %q", last, tc.want)
				}
				if !slices.Equal(events, tc.events) {
					t.Errorf("events = %v, want %v", events, tc.events)
				}
				if len(contextErrors) > 0 {
					t.Error(contextErrors)
				}
				if box.stoppedNode != (tc.path == "" && !tc.recoveryFail) || box.restoredPrev != (tc.path == "upgrade" && !tc.recoveryFail) {
					t.Errorf("recovery: stopped=%v restored=%v", box.stoppedNode, box.restoredPrev)
				}
			})
		})
	}
}
