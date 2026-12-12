package agent

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"kedgr/internal/engine"
	"kedgr/internal/state"
)

type boundServicePlanEngine struct {
	planEngine
	services map[string]engine.ServiceSnapshot
}

func (e boundServicePlanEngine) InspectService(_ context.Context, name string) (engine.ServiceSnapshot, error) {
	if s, ok := e.services[name]; ok {
		return s, nil
	}
	return engine.ServiceSnapshot{}, &engine.StatusError{Code: 404}
}

func (e boundServicePlanEngine) Nodes(context.Context) ([]engine.Node, error) {
	return []engine.Node{
		{ID: "n1", State: "ready", Availability: "active", Labels: map[string]string{"kedgr.server": "test", "tier": "api"}},
	}, nil
}

func TestDryRunShowsModeRefusalsOverHTTP(t *testing.T) {
	const (
		switchText = "a role cannot switch between every_server and replicas in place; remove the app with kedgr remove, then deploy it again"
		boundText  = "bound service unavailable"
		hiddenText = "operation unavailable or invalid"
	)

	seedBinding := func(t *testing.T, f *approvalFixture, serviceID string) {
		t.Helper()
		ctx := context.Background()
		op, _, err := f.s.Admit(ctx, state.Admission{RequestID: "seed-1", ActorID: "alice", Kind: "deploy", App: "api", PublicRequest: json.RawMessage(`{}`)})
		if err != nil {
			t.Fatal(err)
		}
		binding := state.Binding{App: "api", Role: "web", Name: "demo-lab-api-web", ServiceID: serviceID}
		if err := f.s.Finish(ctx, op.ID, state.Outcome{
			State:   "succeeded",
			Release: &state.Release{App: "api", Digest: "ghcr.io/acme/api@" + apDigest, Manifest: []byte(apManifestSource), Bindings: []state.Binding{binding}},
		}); err != nil {
			t.Fatal(err)
		}
	}

	deployBody := func(reqID string, dryRun bool, everyServer bool) string {
		placement := `{"labels":{"tier":"api"}}`
		role := `{"replicas":1}`
		if everyServer {
			placement = `{"every_server":true,"labels":{"tier":"api"}}`
			role = `{}`
		}
		return `{"request_id":"` + reqID + `","app":"api","version":"` + apDigest + `","dry_run":` + map[bool]string{true: "true", false: "false"}[dryRun] +
			`,"manifest":{"project":"demo","network":"overlay",` +
			`"servers":{"test":{"ssh":"ops@10.0.0.5","address":"10.0.0.5","agent":true}},` +
			`"apps":{"api":{"kind":"image","image":"ghcr.io/acme/api","placement":` + placement + `,"roles":{"web":` + role + `}}}}}`
	}

	replicatedLive := engine.ServiceSnapshot{
		ID:   "svc-web-1",
		Spec: json.RawMessage(`{"Name":"demo-lab-api-web","Mode":{"Replicated":{"Replicas":1}}}`),
	}

	for _, tc := range []struct {
		name        string
		boundID     string
		everyServer bool
		wantText    string
	}{
		{
			name:        "mode switch",
			boundID:     "svc-web-1",
			everyServer: true,
			wantText:    switchText,
		},
		{
			name:        "mismatched bound service ID",
			boundID:     "svc-web-old",
			everyServer: false,
			wantText:    boundText,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newApprovalFixture(t, false, nil)
			eng := boundServicePlanEngine{services: map[string]engine.ServiceSnapshot{
				"demo-lab-api-web": replicatedLive,
				replicatedLive.ID:  replicatedLive,
			}}
			f.ctrl.Engine = eng
			f.ctrl.Hosts = hostOf(eng)
			seedBinding(t, f, tc.boundID)

			historyBefore, err := f.s.DeployHistory(context.Background(), "api")
			if err != nil {
				t.Fatalf("DeployHistory before dry run: %v", err)
			}

			// 1. Synchronous dry run (per R3-P26: "dry_run": true in the JSON body).
			w := f.call("POST", "/deploys", apDeployToken, deployBody("dry-1", true, tc.everyServer))
			if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), tc.wantText) || strings.Contains(w.Body.String(), hiddenText) {
				t.Fatalf("dry run = %d %s, want 400 containing %q (not %q)", w.Code, w.Body.String(), tc.wantText, hiddenText)
			}
			f.noOperation()
			if op, err := f.s.OperationForRequest(context.Background(), "dry-1"); !errors.Is(err, sql.ErrNoRows) {
				t.Fatalf("OperationForRequest(dry-1) = (%+v, %v), want sql.ErrNoRows", op, err)
			}
			historyAfter, err := f.s.DeployHistory(context.Background(), "api")
			if err != nil {
				t.Fatalf("DeployHistory after dry run: %v", err)
			}
			if len(historyAfter) != len(historyBefore) {
				t.Fatalf("DeployHistory changed on dry run: before=%d after=%d", len(historyBefore), len(historyAfter))
			}

			// 2. Real deploy request with its own request ID records the same public error.
			w2 := f.call("POST", "/deploys", apDeployToken, deployBody("real-1", false, tc.everyServer))
			if w2.Code != http.StatusAccepted {
				t.Fatalf("real deploy = %d %s, want 202", w2.Code, w2.Body.String())
			}
			var accepted struct {
				OperationID string `json:"operation_id"`
			}
			if err := json.Unmarshal(w2.Body.Bytes(), &accepted); err != nil || accepted.OperationID == "" {
				t.Fatalf("accepted body = %s, err = %v", w2.Body.String(), err)
			}
			drainCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			if err := f.ctrl.Drain(drainCtx); err != nil {
				t.Fatalf("Drain: %v", err)
			}
			op, err := f.s.Operation(context.Background(), accepted.OperationID)
			if err != nil {
				t.Fatalf("Operation: %v", err)
			}
			if op.State != "failed" || op.Err != tc.wantText {
				t.Fatalf("operation state=%s err=%q, want failed %q", op.State, op.Err, tc.wantText)
			}
			// Confirm the HTTP operation endpoint exposes the text rather than hiding it as "operation failed".
			if got := safeOperationError(op); got != tc.wantText {
				t.Fatalf("safeOperationError = %q, want %q", got, tc.wantText)
			}
		})
	}
}
