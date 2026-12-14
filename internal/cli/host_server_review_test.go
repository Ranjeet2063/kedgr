package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
	"testing/synctest"

	"kedgr/internal/api"
	"kedgr/internal/setup"
	"kedgr/internal/state"
	"kedgr/internal/swarmjoin"
)

type installedHostMove struct {
	dst         *fakeMoveAgent
	srv         *setupServer
	config, dir string
}

func installHostMove(t *testing.T, address string, failPull bool) installedHostMove {
	t.Helper()
	row := movingRow()
	row.Apps, row.Volumes, row.Network, row.Protected = nil, nil, "p5net", false
	var err error
	row.KeyID, err = state.KeyIDOfBytes(bytes.Repeat([]byte{7}, 32))
	if err != nil {
		t.Fatal(err)
	}
	src, srv, cfg := migrateCommandFixture(t, row)
	dst := newFakeMoveAgent(t, api.HandoffStatus{})
	dst.failPull = failPull
	srv.probe += "addr=127.0.0.1/8\n"
	probe := state.HandoffProbe{KeyID: row.KeyID, Tokens: []state.FileToken{{Name: "admin", Digest: strings.Repeat("d", 64), Scope: "admin"}}}
	srv.handoffState, err = setup.EncodeHandoffState(probe)
	if err != nil {
		t.Fatal(err)
	}
	srv.onConfig = func() {
		dst.adopt(src)
		probe.HasRow = true
		dst.locked(func() {
			probe.Handoff = state.Handoff{Phase: state.HandoffParked, Side: state.HandoffTarget, Attempt: dst.row.Attempt}
		})
		var encodeErr error
		srv.handoffState, encodeErr = setup.EncodeHandoffState(probe)
		if encodeErr != nil {
			t.Error(encodeErr)
		}
	}
	dir := manifestWithServers(t, "pi op@c "+address)
	code, out, errs := runMigrateCmd("-e", "dev", "--host", "op@c", "--listen", dst.addr(), "--manifest-dir", dir, "--config", cfg, "--json")
	var report migrateReport
	if err := json.Unmarshal([]byte(out), &report); err != nil {
		t.Fatalf("exit %d: %v\n%s\n%s", code, err, out, errs)
	}
	if failPull {
		if code != 1 || report.StoppedAt != "pull" {
			t.Fatalf("move: exit %d\n%s\n%s", code, out, errs)
		}
	} else if code != 0 || !report.OK {
		t.Fatalf("move: exit %d\n%s\n%s", code, out, errs)
	}
	if got := writtenHostConfig(t, srv); got.Listen != dst.addr() {
		t.Fatalf("installed config: %+v", got)
	}
	srv.onConfig = nil
	srv.probe = installedServer(t, "op@c").probe + "addr=127.0.0.1/8\n"
	return installedHostMove{dst, srv, cfg, dir}
}

func TestMigrateHostAbortUsesInstalledAddress(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := installHostMove(t, "172.31.250.10", true)
		var attempt string
		h.dst.locked(func() {
			attempt = h.dst.row.Attempt
			h.dst.calls = nil
		})
		if !setup.ValidMoveAttempt(attempt) {
			t.Fatalf("parked attempt %q", attempt)
		}
		code, out, errs := runMigrateCmd("-e", "dev", "--abort", "--host", "op@c", "--manifest-dir", h.dir, "--config", h.config, "--json")
		var report migrateReport
		if err := json.Unmarshal([]byte(out), &report); err != nil {
			t.Fatal(err)
		}
		if code != 0 || !report.OK {
			t.Fatalf("abort: exit %d\n%s\n%s", code, out, errs)
		}
		if !slices.Contains(h.dst.requests(), "POST handoff/discard") {
			t.Fatalf("abort did not discard parked attempt %s: requests %v\n%s", attempt, h.dst.requests(), out)
		}
		last := report.Steps[len(report.Steps)-1]
		if last.Step != "discard" || last.Status != setup.StatusChanged {
			t.Fatalf("abort discard = %+v", last)
		}
		h.dst.locked(func() {
			if h.dst.row.Attempt != attempt || h.dst.row.Phase != "parked" {
				t.Errorf("parked copy after abort: %+v", h.dst.row)
			}
		})
	})
}

func TestMigrateHostThenSetupKeepsNodeName(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := installHostMove(t, "127.0.0.1", false)
		cfg := writtenHostConfig(t, h.srv)
		nodeName := cfg.Server
		if nodeName == "" {
			nodeName = "raspberrypi"
		}
		var labeled bool
		h.srv.labelAnswer = func(_ context.Context, in []byte) (setup.Result, error) {
			var req swarmjoin.LabelRequest
			if err := json.Unmarshal(in, &req); err != nil {
				return setup.Result{}, err
			}
			labeled = true
			if req.Server != nodeName {
				return setup.Result{Code: 1, Stderr: []byte(fmt.Sprintf("server at %s is named %s in the cluster; use that name", req.Address, nodeName))}, nil
			}
			return defaultLabelAnswer(in, false), nil
		}
		code, out, errs := runSetupCmd("-e", "dev", "--dry-run", "--manifest-dir", h.dir, "--config", h.config, "--json")
		var report setupReport
		if err := json.Unmarshal([]byte(out), &report); err != nil {
			t.Fatal(err)
		}
		if code != 0 || !report.OK || !labeled {
			t.Fatalf("setup: exit %d, label checked %v\n%s\n%s", code, labeled, out, errs)
		}
		found := false
		for _, step := range report.Steps {
			if step.Step == "label" {
				found = step.Status == setup.StatusOK && strings.Contains(step.Detail, "kedgr.server=pi")
			}
		}
		if !found {
			t.Fatalf("label step did not keep pi: %+v", report.Steps)
		}
	})
}
