package node

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"kedgr/internal/engine"
	"kedgr/internal/nodeproto"
	"kedgr/internal/strictjson"
	"kedgr/internal/trivy"
	"kedgr/internal/trivyscan"
)

const (
	testTrivyNodeID = "abcdefghijklmnopqrstuvwxy"
	testTrivyServer = "worker-1"
	testImageA      = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	testImageB      = "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
)

func newTrivyTestHandler(t *testing.T, dial DialFunc, root string, scans TrivyReader) http.Handler {
	t.Helper()
	allow, err := nodeproto.NewAllowlist(nodeproto.Routes)
	if err != nil {
		t.Fatal(err)
	}
	f := File{Listen: "127.0.0.1:7711", DockerSocket: DefaultDockerSocket, TokenDigest: nodeproto.TokenDigest(testToken)}
	h, err := Handler(f, allow, dial, fakeHost{}, engine.Compose{}, root, scans)
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func sampleTrivyReport(server, nodeID string, now time.Time, imageID string) trivy.Report {
	slot := now.Add(-2 * time.Hour).UTC().Truncate(time.Second)
	finished := slot.Add(2 * time.Minute)
	next := slot.Add(24 * time.Hour)
	return trivy.Report{
		Version:     1,
		Server:      server,
		NodeID:      nodeID,
		Slot:        slot,
		Finished:    finished,
		Next:        next,
		LastSuccess: finished,
		Status:      trivy.Succeeded,
		Images: []trivy.Image{{
			ID: imageID,
			Owners: []trivy.Workload{{
				Project:     "shop",
				Environment: "prod",
				App:         "api",
				Role:        "web",
				Kind:        "image",
			}},
			Findings: []trivy.Finding{{
				Advisory:  "CVE-2026-0001",
				Package:   "openssl",
				Installed: "3.0.1",
				Fixed:     "3.0.2",
				Severity:  "CRITICAL",
			}},
		}},
	}
}

func sampleOwnershipRequest(server, nodeID string) nodeproto.TrivyRequest {
	return nodeproto.TrivyRequest{
		Server: server,
		NodeID: nodeID,
		Owners: []nodeproto.TrivyOwner{{
			Workload: nodeproto.TrivyWorkload{
				Project:     "shop",
				Environment: "prod",
				App:         "api",
				Role:        "web",
				Kind:        "image",
			},
			ServiceID:   "svc1",
			ServiceName: "shop_prod_api_web",
		}},
	}
}

type mutableTrivyDocker struct {
	mu         sync.Mutex
	listErr    error
	containers []engine.InventoryContainer
	snapshots  map[string]engine.ContainerSnapshot
	images     map[string]engine.Image
}

func (d *mutableTrivyDocker) InventoryContainers(context.Context) ([]engine.InventoryContainer, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.listErr != nil {
		return nil, d.listErr
	}
	if d.containers == nil {
		return nil, nil
	}
	return slices.Clone(d.containers), nil
}

func (d *mutableTrivyDocker) InspectContainer(_ context.Context, id string) (engine.ContainerSnapshot, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.snapshots[id], nil
}

func (d *mutableTrivyDocker) InspectImage(_ context.Context, ref string) (engine.Image, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.images[ref], nil
}

func (d *mutableTrivyDocker) setRunningImage(containerID, imageID string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	labels := map[string]string{
		"com.docker.swarm.service.id":   "svc1",
		"com.docker.swarm.service.name": "shop_prod_api_web",
		"com.docker.swarm.task.id":      "task1",
		"kedgr.project":                 "shop",
		"kedgr.environment":             "prod",
		"kedgr.app":                     "api",
		"kedgr.role":                    "web",
	}
	d.containers = []engine.InventoryContainer{{
		ID:      containerID,
		Image:   "registry.example/api:latest",
		ImageID: imageID,
		State:   "running",
		Labels:  labels,
	}}
	d.snapshots = map[string]engine.ContainerSnapshot{
		containerID: {
			ID:      containerID,
			ImageID: imageID,
			State:   "running",
			Running: true,
			Labels:  labels,
		},
	}
	d.images = map[string]engine.Image{
		imageID: {ID: imageID},
	}
}

type countingTrivyReader struct {
	exchanges atomic.Int32
	inner     TrivyReader
}

func (c *countingTrivyReader) Exchange(ctx context.Context, o trivy.Ownership) (trivy.Report, trivy.InventorySnapshot, error) {
	c.exchanges.Add(1)
	return c.inner.Exchange(ctx, o)
}

// fakeTrivyScanner is an instrumented Scanner boundary whose Update and Scan
// methods count every real scanner invocation and record scanned image IDs.
type fakeTrivyScanner struct {
	updates  atomic.Int32
	scans    atomic.Int32
	mu       sync.Mutex
	scanned  []string
	findings map[string][]trivy.Finding
}

func (s *fakeTrivyScanner) Update(context.Context) error {
	s.updates.Add(1)
	return nil
}

func (s *fakeTrivyScanner) Scan(_ context.Context, imageID string) ([]trivy.Finding, error) {
	s.scans.Add(1)
	s.mu.Lock()
	s.scanned = append(s.scanned, imageID)
	findings := slices.Clone(s.findings[imageID])
	s.mu.Unlock()
	if findings == nil {
		findings = []trivy.Finding{}
	}
	return findings, nil
}

func (s *fakeTrivyScanner) scannedIDs() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.scanned)
}

// testNodeScanner pairs an instrumented fakeTrivyScanner with TrivyOwnership
// and a committed report snapshot so tests can prove the counter observes a
// real scan before verifying repeated exchanges trigger zero further scans.
type testNodeScanner struct {
	server    string
	nodeID    string
	owners    *TrivyOwnership
	docker    trivyscan.Docker
	committed func(string) (bool, error)
	scanner   *fakeTrivyScanner

	mu     sync.RWMutex
	report trivy.Report
}

func (w *testNodeScanner) runSlot(ctx context.Context) error {
	inv := trivyscan.Inventory{
		Docker:    w.docker,
		Ownership: w.owners.Get,
		Committed: w.committed,
	}
	cur, err := inv.Current(ctx)
	if err != nil {
		return err
	}
	targets := trivyscan.Targets(cur)
	if len(targets) > 0 {
		if err := w.scanner.Update(ctx); err != nil {
			return err
		}
	}
	images := make([]trivy.Image, 0, len(targets))
	for _, tgt := range targets {
		findings, err := w.scanner.Scan(ctx, tgt.ImageID)
		if err != nil {
			return err
		}
		images = append(images, trivy.Image{
			ID:       tgt.ImageID,
			Owners:   tgt.Owners,
			Findings: findings,
		})
	}
	slot := trivy.Now().Add(-2 * time.Hour).UTC().Truncate(time.Second)
	finished := slot.Add(2 * time.Minute)
	w.mu.Lock()
	w.report = trivy.Report{
		Version:     1,
		Server:      w.server,
		NodeID:      w.nodeID,
		Slot:        slot,
		Finished:    finished,
		Next:        slot.Add(24 * time.Hour),
		LastSuccess: finished,
		Status:      trivy.Succeeded,
		Images:      images,
	}
	w.mu.Unlock()
	return nil
}

func (w *testNodeScanner) snapshot() trivy.Report {
	w.mu.RLock()
	defer w.mu.RUnlock()
	return w.report
}

func (w *testNodeScanner) exchange() TrivyExchange {
	return TrivyExchange{
		Server:    w.server,
		NodeID:    w.nodeID,
		Owners:    w.owners,
		Report:    w.snapshot,
		Docker:    w.docker,
		Committed: w.committed,
	}
}

func TestTrivyNodeRouteRequiresAuthentication(t *testing.T) {
	docker := newFakeDocker(t)
	trivyDocker := &mutableTrivyDocker{}
	trivyDocker.setRunningImage("c1", testImageA)
	now := trivy.Now()
	report := sampleTrivyReport(testTrivyServer, testTrivyNodeID, now, testImageA)
	var owners TrivyOwnership
	root := t.TempDir()
	reader := &countingTrivyReader{
		inner: TrivyExchange{
			Server:    testTrivyServer,
			NodeID:    testTrivyNodeID,
			Owners:    &owners,
			Report:    func() trivy.Report { return report },
			Docker:    trivyDocker,
			Committed: ComposeCommitted(root),
		},
	}
	h := newTrivyTestHandler(t, docker.dial, root, reader)
	validBody, err := json.Marshal(sampleOwnershipRequest(testTrivyServer, testTrivyNodeID))
	if err != nil {
		t.Fatal(err)
	}
	encoded := base64.RawURLEncoding.EncodeToString(testToken)

	// Missing or invalid tokens are rejected before touching Docker or the scanner reader.
	for name, header := range map[string]http.Header{
		"no header":                 nil,
		"wrong token":               {"Authorization": {bearer([]byte("other token"))}},
		"token without Bearer":      {"Authorization": {encoded}},
		"padded token":              {"Authorization": {"Bearer " + base64.URLEncoding.EncodeToString(testToken)}},
		"two Authorization headers": {"Authorization": {bearer(testToken), bearer(testToken)}},
		"empty token":               {"Authorization": {"Bearer "}},
	} {
		w := serveBody(h, http.MethodPost, nodeproto.TrivyPath, header, validBody)
		if w.Code != http.StatusUnauthorized || fault(t, w) != nodeproto.FaultToken {
			t.Errorf("%s: got %d %s, want 401 token", name, w.Code, w.Body)
		}
	}
	w := serveBody(h, http.MethodPost, nodeproto.TrivyPath+"?token="+encoded, nil, validBody)
	if w.Code != http.StatusUnauthorized || fault(t, w) != nodeproto.FaultToken {
		t.Errorf("token in query: got %d %s, want 401 token", w.Code, w.Body)
	}
	if reader.exchanges.Load() != 0 || len(docker.requests()) != 0 {
		t.Fatalf("unauthorized requests reached reader (%d) or Docker (%d)", reader.exchanges.Load(), len(docker.requests()))
	}

	// Unsafe route forms with a valid token are rejected as disallowed routes.
	for _, tc := range []struct {
		method, target string
	}{
		{http.MethodGet, nodeproto.TrivyPath},
		{http.MethodPut, nodeproto.TrivyPath},
		{http.MethodDelete, nodeproto.TrivyPath},
		{http.MethodPost, nodeproto.TrivyPath + "?x=1"},
		{http.MethodPost, nodeproto.TrivyPath + "/"},
		{http.MethodPost, "/kedgr-node/v1/%74rivy"},
		{http.MethodPost, "/kedgr-node/v1/../v1/trivy"},
	} {
		w := serveBody(h, tc.method, tc.target, authorized(), validBody)
		if w.Code != http.StatusForbidden || fault(t, w) != nodeproto.FaultRoute {
			t.Errorf("%s %s: got %d %s, want 403 route", tc.method, tc.target, w.Code, w.Body)
		}
	}

	// Oversized body (> MaxOwnershipBytes) is rejected with 400 body.
	oversized := append([]byte(`{"server":"worker-1","node_id":"abcdefghijklmnopqrstuvwxy","owners":[]}`),
		[]byte(strings.Repeat(" ", trivy.MaxOwnershipBytes))...)
	w = serveBody(h, http.MethodPost, nodeproto.TrivyPath, authorized(), oversized)
	if w.Code != http.StatusBadRequest || fault(t, w) != nodeproto.FaultBody {
		t.Errorf("oversized body: got %d %s, want 400 body", w.Code, w.Body)
	}

	// Invalid owner inventories are rejected with 400 body.
	for name, body := range map[string]string{
		"not json":       "{",
		"missing owners": `{"server":"worker-1","node_id":"abcdefghijklmnopqrstuvwxy"}`,
		"null owners":    `{"server":"worker-1","node_id":"abcdefghijklmnopqrstuvwxy","owners":null}`,
		"unknown field":  `{"server":"worker-1","node_id":"abcdefghijklmnopqrstuvwxy","owners":[],"extra":1}`,
		"duplicate key":  `{"server":"worker-1","server":"worker-1","node_id":"abcdefghijklmnopqrstuvwxy","owners":[]}`,
		"bad server":     `{"server":"bad server","node_id":"abcdefghijklmnopqrstuvwxy","owners":[]}`,
		"mixed owner": `{"server":"worker-1","node_id":"abcdefghijklmnopqrstuvwxy","owners":[` +
			`{"workload":{"project":"shop","environment":"prod","app":"api","role":"web","kind":"image"},` +
			`"service_id":"svc1","service_name":"shop_prod_api_web","compose_project":"shop-prod-api"}]}`,
		"duplicate service": `{"server":"worker-1","node_id":"abcdefghijklmnopqrstuvwxy","owners":[` +
			`{"workload":{"project":"shop","environment":"prod","app":"api","role":"web","kind":"image"},"service_id":"svc1","service_name":"svc_a"},` +
			`{"workload":{"project":"shop","environment":"prod","app":"api","role":"worker","kind":"image"},"service_id":"svc1","service_name":"svc_b"}]}`,
	} {
		w := serveBody(h, http.MethodPost, nodeproto.TrivyPath, authorized(), []byte(body))
		if w.Code != http.StatusBadRequest || fault(t, w) != nodeproto.FaultBody {
			t.Errorf("%s: got %d %s, want 400 body", name, w.Code, w.Body)
		}
	}
	if reader.exchanges.Load() != 0 {
		t.Fatalf("invalid requests reached reader %d times", reader.exchanges.Load())
	}

	// Unavailable scanner (nil TrivyReader) answers 503.
	noScanner := newTrivyTestHandler(t, docker.dial, t.TempDir(), nil)
	w = serveBody(noScanner, http.MethodPost, nodeproto.TrivyPath, authorized(), validBody)
	if w.Code != http.StatusServiceUnavailable {
		t.Errorf("nil scanner: got %d %s, want 503", w.Code, w.Body)
	}

	// Valid authenticated request succeeds.
	w = serveBody(h, http.MethodPost, nodeproto.TrivyPath, authorized(), validBody)
	if w.Code != http.StatusOK {
		t.Fatalf("valid request: got %d %s, want 200", w.Code, w.Body)
	}
	var resp nodeproto.TrivyResponse
	if err := strictjson.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if resp.Report.Server != testTrivyServer || resp.Inventory.Server != testTrivyServer {
		t.Fatalf("unexpected response identity: %+v", resp)
	}
}

func TestTrivyExchangeCannotTriggerOrChooseAnImage(t *testing.T) {
	docker := newFakeDocker(t)
	trivyDocker := &mutableTrivyDocker{}
	trivyDocker.setRunningImage("c1", testImageA)
	var owners TrivyOwnership
	root := t.TempDir()
	req := sampleOwnershipRequest(testTrivyServer, testTrivyNodeID)
	validBody, err := json.Marshal(req)
	if err != nil {
		t.Fatal(err)
	}
	initialOwn, err := decodeTrivyOwnership(validBody)
	if err != nil {
		t.Fatal(err)
	}
	if err := owners.Set(initialOwn); err != nil {
		t.Fatal(err)
	}
	scanner := &fakeTrivyScanner{
		findings: map[string][]trivy.Finding{
			testImageA: {{
				Advisory:  "CVE-2026-0001",
				Package:   "openssl",
				Installed: "3.0.1",
				Fixed:     "3.0.2",
				Severity:  "CRITICAL",
			}},
		},
	}
	worker := &testNodeScanner{
		server:    testTrivyServer,
		nodeID:    testTrivyNodeID,
		owners:    &owners,
		docker:    trivyDocker,
		committed: ComposeCommitted(root),
		scanner:   scanner,
	}
	// First prove the instrumented scanner boundary observes a real scheduled scan.
	if err := worker.runSlot(t.Context()); err != nil {
		t.Fatalf("initial runSlot: %v", err)
	}
	if scanner.updates.Load() != 1 || scanner.scans.Load() != 1 || !slices.Equal(scanner.scannedIDs(), []string{testImageA}) {
		t.Fatalf("control scan did not record invocation: updates=%d scans=%d ids=%v",
			scanner.updates.Load(), scanner.scans.Load(), scanner.scannedIDs())
	}
	committedLastSuccess := worker.snapshot().LastSuccess

	reader := &countingTrivyReader{inner: worker.exchange()}
	h := newTrivyTestHandler(t, docker.dial, root, reader)

	// Requests trying to smuggle an image target or scan trigger are refused.
	for name, body := range map[string]string{
		"image field": `{"server":"worker-1","node_id":"abcdefghijklmnopqrstuvwxy","owners":[],"image":"` + testImageB + `"}`,
		"scan flag":   `{"server":"worker-1","node_id":"abcdefghijklmnopqrstuvwxy","owners":[],"scan":true}`,
	} {
		w := serveBody(h, http.MethodPost, nodeproto.TrivyPath, authorized(), []byte(body))
		if w.Code != http.StatusBadRequest || fault(t, w) != nodeproto.FaultBody {
			t.Errorf("%s: got %d %s, want 400 body", name, w.Code, w.Body)
		}
	}

	// Repeated valid exchanges never invoke a scan or update, or change LastSuccess.
	for i := range 5 {
		w := serveBody(h, http.MethodPost, nodeproto.TrivyPath, authorized(), validBody)
		if w.Code != http.StatusOK {
			t.Fatalf("exchange %d: got %d %s, want 200", i, w.Code, w.Body)
		}
		var resp nodeproto.TrivyResponse
		if err := strictjson.Unmarshal(w.Body.Bytes(), &resp); err != nil {
			t.Fatalf("exchange %d decode: %v", i, err)
		}
		if !resp.Report.LastSuccess.Equal(committedLastSuccess) {
			t.Fatalf("exchange %d LastSuccess = %v, want %v", i, resp.Report.LastSuccess, committedLastSuccess)
		}
	}
	if scanner.updates.Load() != 1 {
		t.Fatalf("db updates after exchanges = %d, want 1 (0 from exchanges)", scanner.updates.Load())
	}
	if scanner.scans.Load() != 1 || !slices.Equal(scanner.scannedIDs(), []string{testImageA}) {
		t.Fatalf("scans after exchanges = %d (%v), want 1 ([%s], 0 from exchanges)",
			scanner.scans.Load(), scanner.scannedIDs(), testImageA)
	}
	if reader.exchanges.Load() != 5 {
		t.Fatalf("exchange count = %d, want 5", reader.exchanges.Load())
	}
}

func TestTrivyExchangeReturnsFreshInventoryWithOldReport(t *testing.T) {
	docker := newFakeDocker(t)
	trivyDocker := &mutableTrivyDocker{}
	trivyDocker.setRunningImage("c1", testImageA)
	var owners TrivyOwnership
	root := t.TempDir()
	body, err := json.Marshal(sampleOwnershipRequest(testTrivyServer, testTrivyNodeID))
	if err != nil {
		t.Fatal(err)
	}
	initialOwn, err := decodeTrivyOwnership(body)
	if err != nil {
		t.Fatal(err)
	}
	if err := owners.Set(initialOwn); err != nil {
		t.Fatal(err)
	}
	scanner := &fakeTrivyScanner{
		findings: map[string][]trivy.Finding{
			testImageA: {{
				Advisory:  "CVE-2026-0001",
				Package:   "openssl",
				Installed: "3.0.1",
				Fixed:     "3.0.2",
				Severity:  "CRITICAL",
			}},
		},
	}
	worker := &testNodeScanner{
		server:    testTrivyServer,
		nodeID:    testTrivyNodeID,
		owners:    &owners,
		docker:    trivyDocker,
		committed: ComposeCommitted(root),
		scanner:   scanner,
	}
	if err := worker.runSlot(t.Context()); err != nil {
		t.Fatalf("initial runSlot: %v", err)
	}
	if scanner.scans.Load() != 1 || !slices.Equal(scanner.scannedIDs(), []string{testImageA}) {
		t.Fatalf("control scan = %d (%v), want 1 ([%s])", scanner.scans.Load(), scanner.scannedIDs(), testImageA)
	}
	h := newTrivyTestHandler(t, docker.dial, root, worker.exchange())

	// First exchange: image A in both committed report and live inventory.
	w := serveBody(h, http.MethodPost, nodeproto.TrivyPath, authorized(), body)
	if w.Code != http.StatusOK {
		t.Fatalf("first exchange: %d %s", w.Code, w.Body)
	}
	var first nodeproto.TrivyResponse
	if err := strictjson.Unmarshal(w.Body.Bytes(), &first); err != nil {
		t.Fatalf("first decode: %v", err)
	}
	if len(first.Report.Images) != 1 || first.Report.Images[0].ID != testImageA {
		t.Fatalf("first report images = %+v, want %s", first.Report.Images, testImageA)
	}
	if len(first.Inventory.Pairs) != 1 || first.Inventory.Pairs[0].ImageID != testImageA {
		t.Fatalf("first inventory pairs = %+v, want %s", first.Inventory.Pairs, testImageA)
	}

	// Replace image A with B under the exact same service ID without running any scan.
	trivyDocker.setRunningImage("c2", testImageB)
	w = serveBody(h, http.MethodPost, nodeproto.TrivyPath, authorized(), body)
	if w.Code != http.StatusOK {
		t.Fatalf("second exchange: %d %s", w.Code, w.Body)
	}
	var second nodeproto.TrivyResponse
	if err := strictjson.Unmarshal(w.Body.Bytes(), &second); err != nil {
		t.Fatalf("second decode: %v", err)
	}
	if len(second.Report.Images) != 1 || second.Report.Images[0].ID != testImageA {
		t.Fatalf("second report images = %+v, want unchanged %s", second.Report.Images, testImageA)
	}
	if len(second.Inventory.Pairs) != 1 || second.Inventory.Pairs[0].ImageID != testImageB {
		t.Fatalf("second inventory pairs = %+v, want fresh %s", second.Inventory.Pairs, testImageB)
	}
	if scanner.updates.Load() != 1 || scanner.scans.Load() != 1 || !slices.Equal(scanner.scannedIDs(), []string{testImageA}) {
		t.Fatalf("scanner activity after replacement exchange: updates=%d scans=%d ids=%v, want 1/1/[%s]",
			scanner.updates.Load(), scanner.scans.Load(), scanner.scannedIDs(), testImageA)
	}
}

func TestTrivyExchangeRefusesIncompleteCurrentInventory(t *testing.T) {
	docker := newFakeDocker(t)
	trivyDocker := &mutableTrivyDocker{listErr: errors.New("docker daemon unavailable")}
	now := trivy.Now()
	report := sampleTrivyReport(testTrivyServer, testTrivyNodeID, now, testImageA)
	var owners TrivyOwnership
	root := t.TempDir()
	h := newTrivyTestHandler(t, docker.dial, root, TrivyExchange{
		Server:    testTrivyServer,
		NodeID:    testTrivyNodeID,
		Owners:    &owners,
		Report:    func() trivy.Report { return report },
		Docker:    trivyDocker,
		Committed: ComposeCommitted(root),
	})
	body, err := json.Marshal(sampleOwnershipRequest(testTrivyServer, testTrivyNodeID))
	if err != nil {
		t.Fatal(err)
	}

	// Failed Docker inventory list must return 502, never 200 with empty pairs.
	w := serveBody(h, http.MethodPost, nodeproto.TrivyPath, authorized(), body)
	if w.Code != http.StatusBadGateway {
		t.Fatalf("failed inventory list: got %d %s, want 502", w.Code, w.Body)
	}
	if strings.Contains(w.Body.String(), "docker daemon unavailable") {
		t.Errorf("response leaked internal error text: %q", w.Body.String())
	}

	// Null container list must also fail closed with 502, never 200.
	trivyDocker.mu.Lock()
	trivyDocker.listErr = nil
	trivyDocker.containers = nil
	trivyDocker.mu.Unlock()
	w = serveBody(h, http.MethodPost, nodeproto.TrivyPath, authorized(), body)
	if w.Code != http.StatusBadGateway {
		t.Fatalf("null inventory list: got %d %s, want 502", w.Code, w.Body)
	}

	// A positively established empty list succeeds with an explicit empty pairs array.
	trivyDocker.mu.Lock()
	trivyDocker.containers = []engine.InventoryContainer{}
	trivyDocker.mu.Unlock()
	w = serveBody(h, http.MethodPost, nodeproto.TrivyPath, authorized(), body)
	if w.Code != http.StatusOK {
		t.Fatalf("empty inventory list: got %d %s, want 200", w.Code, w.Body)
	}
	var resp nodeproto.TrivyResponse
	if err := strictjson.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode empty inventory response: %v", err)
	}
	if resp.Inventory.Pairs == nil || len(resp.Inventory.Pairs) != 0 {
		t.Fatalf("empty inventory pairs = %#v, want non-nil empty slice", resp.Inventory.Pairs)
	}
}

func TestNodeRestartNeedsNewOwnershipExchange(t *testing.T) {
	docker := newFakeDocker(t)
	trivyDocker := &mutableTrivyDocker{}
	trivyDocker.setRunningImage("c1", testImageA)
	now := trivy.Now()
	report := sampleTrivyReport(testTrivyServer, testTrivyNodeID, now, testImageA)
	root := t.TempDir()
	body, err := json.Marshal(sampleOwnershipRequest(testTrivyServer, testTrivyNodeID))
	if err != nil {
		t.Fatal(err)
	}

	// First process lifetime: ownership starts absent and is populated by an exchange.
	var owners1 TrivyOwnership
	if _, err := owners1.Get(t.Context()); !errors.Is(err, ErrTrivyOwnershipUnavailable) {
		t.Fatalf("before exchange: %v, want ErrTrivyOwnershipUnavailable", err)
	}
	h1 := newTrivyTestHandler(t, docker.dial, root, TrivyExchange{
		Server:    testTrivyServer,
		NodeID:    testTrivyNodeID,
		Owners:    &owners1,
		Report:    func() trivy.Report { return report },
		Docker:    trivyDocker,
		Committed: ComposeCommitted(root),
	})
	if w := serveBody(h1, http.MethodPost, nodeproto.TrivyPath, authorized(), body); w.Code != http.StatusOK {
		t.Fatalf("first lifetime exchange: %d %s", w.Code, w.Body)
	}
	if got, err := owners1.Get(t.Context()); err != nil || len(got.Owners) != 1 {
		t.Fatalf("owners1 after exchange = %+v, %v", got, err)
	}
	// Ownership is memory-only: nothing is persisted under root.
	if entries, err := os.ReadDir(root); err != nil || len(entries) != 0 {
		t.Fatalf("root entries after exchange = %v, %v, want none", entries, err)
	}

	// Restart: a fresh TrivyOwnership and Handler start without ownership until the next exchange.
	var owners2 TrivyOwnership
	h2 := newTrivyTestHandler(t, docker.dial, root, TrivyExchange{
		Server:    testTrivyServer,
		NodeID:    testTrivyNodeID,
		Owners:    &owners2,
		Report:    func() trivy.Report { return report },
		Docker:    trivyDocker,
		Committed: ComposeCommitted(root),
	})
	if _, err := owners2.Get(t.Context()); !errors.Is(err, ErrTrivyOwnershipUnavailable) {
		t.Fatalf("after restart before exchange: %v, want ErrTrivyOwnershipUnavailable", err)
	}
	if w := serveBody(h2, http.MethodPost, nodeproto.TrivyPath, authorized(), body); w.Code != http.StatusOK {
		t.Fatalf("post-restart exchange: %d %s", w.Code, w.Body)
	}
	if got, err := owners2.Get(t.Context()); err != nil || len(got.Owners) != 1 || got.Server != testTrivyServer {
		t.Fatalf("owners2 after exchange = %+v, %v", got, err)
	}
}

func TestTrivyNodeRejectsWrongRequestIdentity(t *testing.T) {
	docker := newFakeDocker(t)
	trivyDocker := &mutableTrivyDocker{}
	trivyDocker.setRunningImage("c1", testImageA)
	now := trivy.Now()
	report := sampleTrivyReport(testTrivyServer, testTrivyNodeID, now, testImageA)
	var owners TrivyOwnership
	root := t.TempDir()
	h := newTrivyTestHandler(t, docker.dial, root, TrivyExchange{
		Server:    testTrivyServer,
		NodeID:    testTrivyNodeID,
		Owners:    &owners,
		Report:    func() trivy.Report { return report },
		Docker:    trivyDocker,
		Committed: ComposeCommitted(root),
	})

	// Seed valid ownership first so we can verify rejected requests do not overwrite it.
	goodBody, err := json.Marshal(sampleOwnershipRequest(testTrivyServer, testTrivyNodeID))
	if err != nil {
		t.Fatal(err)
	}
	if w := serveBody(h, http.MethodPost, nodeproto.TrivyPath, authorized(), goodBody); w.Code != http.StatusOK {
		t.Fatalf("seed exchange: %d %s", w.Code, w.Body)
	}

	// Wrong local Swarm node ID is rejected before installing ownership.
	wrongNode, _ := json.Marshal(sampleOwnershipRequest(testTrivyServer, "wrongnode0000000000000000"))
	w := serveBody(h, http.MethodPost, nodeproto.TrivyPath, authorized(), wrongNode)
	if w.Code != http.StatusForbidden || fault(t, w) != nodeproto.FaultScope {
		t.Errorf("wrong node_id: got %d %s, want 403 scope", w.Code, w.Body)
	}

	// Wrong configured server name is rejected before installing ownership.
	wrongServer, _ := json.Marshal(sampleOwnershipRequest("worker-2", testTrivyNodeID))
	w = serveBody(h, http.MethodPost, nodeproto.TrivyPath, authorized(), wrongServer)
	if w.Code != http.StatusForbidden || fault(t, w) != nodeproto.FaultScope {
		t.Errorf("wrong server: got %d %s, want 403 scope", w.Code, w.Body)
	}

	got, err := owners.Get(t.Context())
	if err != nil || got.Server != testTrivyServer || got.NodeID != testTrivyNodeID {
		t.Fatalf("stored ownership after rejections = %+v, %v", got, err)
	}
}
