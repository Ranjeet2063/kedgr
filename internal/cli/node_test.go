package cli

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"kedgr/internal/engine"
	"kedgr/internal/node"
	"kedgr/internal/nodeproto"
	"kedgr/internal/trivy"
)

// TestNodeCommandUsage checks that every malformed kedgr node line exits 2 with the usage line before any file is read:
// each names a file that does not exist, which would otherwise fail with exit 1.
func TestNodeCommandUsage(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "missing.json")
	for _, args := range [][]string{
		{"node"},
		{"node", "x"},
		{"node", "--config"},
		{"node", "--", "x"},
		{"node", "--config", "--"},
		{"node", "--config", ""},
		{"node", "--config", missing, "x"},
		{"node", "--config", missing, "--", "x"},
		{"node", "--config", missing, "--config", missing},
		{"node", "x", "--config", missing},
		{"node", "--listen", "10.0.0.5:7711", "--config", missing},
		// A help flag does not excuse the rest of the line.
		{"node", "--help", "--", "extra"},
		{"node", "extra", "--help"},
		{"node", "-h", "x"},
		{"node", "--help", "--config"},
		{"node", "--config", missing, "--help", "x"},
		{"node", "--help", "--config", missing, "--config", missing},
	} {
		code, out, errs := runCLI(args...)
		if code != 2 || out != "" || errs != "usage: kedgr node --config PATH\n" {
			t.Errorf("%q: exit %d, stdout %q, stderr %q", args, code, out, errs)
		}
	}

	code, out, errs := runCLI("node", "--config", missing)
	if runtime.GOOS != "linux" {
		if code != 1 || out != "" || errs != "node requires Linux\n" {
			t.Errorf("on %s: exit %d, stdout %q, stderr %q", runtime.GOOS, code, out, errs)
		}
		return
	}
	if code != 1 || out != "" || !strings.Contains(errs, "missing.json") {
		t.Errorf("a missing file: exit %d, stdout %q, stderr %q", code, out, errs)
	}
}

// TestNodeCommandHelp checks that a well-formed kedgr node line with a help flag, and kedgr help node, print the command's
// help, whose synopsis shows --config PATH as required.
func TestNodeCommandHelp(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "missing.json")
	for _, args := range [][]string{
		{"node", "--help"},
		{"node", "-h"},
		{"node", "--config", missing, "--help"},
		{"node", "-h", "--config", missing},
		{"help", "node"},
	} {
		code, out, errs := runCLI(args...)
		first, _, _ := strings.Cut(out, "\n")
		if code != 0 || first != "usage: kedgr node --config PATH" || !strings.Contains(out, "--config") || errs != "" {
			t.Errorf("%q: exit %d, stdout %q, stderr %q", args, code, out, errs)
		}
	}
}

// TestShippedAllowlistIsValid keeps kedgr node's "node: invalid route table" exit unreachable in a release.
func TestShippedAllowlistIsValid(t *testing.T) {
	if _, err := nodeproto.NewAllowlist(nodeproto.Routes); err != nil {
		t.Fatal(err)
	}
}

// writeProject writes dir with a compose.yaml and, when committed, the commit marker.
func writeProject(t *testing.T, dir string, committed bool) {
	t.Helper()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "compose.yaml"), []byte("services: {}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if committed {
		if err := os.WriteFile(filepath.Join(dir, nodeproto.ComposeCommitMarker), []byte("committed\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

// nodeFile is a node file that listens on listen.
func nodeFile(listen string) node.File {
	return node.File{Listen: listen, DockerSocket: node.DefaultDockerSocket, TokenDigest: nodeproto.TokenDigest([]byte("node-test-token"))}
}

// A node started on an address another node serves stops before it touches the Compose root: the serving node's
// in-progress candidate and the P.prev it replaces stay as they are (4d review r3 F16).
func TestNodeOnAnOccupiedAddressLeavesTheComposeRoot(t *testing.T) {
	serving, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer serving.Close()
	root := t.TempDir()
	writeProject(t, filepath.Join(root, "shop"), false)
	writeProject(t, filepath.Join(root, "shop.prev"), true)
	allow, err := nodeproto.NewAllowlist(nodeproto.Routes)
	if err != nil {
		t.Fatal(err)
	}
	var log bytes.Buffer
	if code := serveNode(nodeFile(serving.Addr().String()), allow, root, slog.New(slog.NewTextHandler(&log, nil))); code != 1 {
		t.Fatalf("exit %d, want 1: %s", code, log.String())
	}
	if _, err := os.Stat(filepath.Join(root, "shop", "compose.yaml")); err != nil {
		t.Errorf("the serving node's candidate is gone: %v", err)
	}
	if _, err := os.Stat(filepath.Join(root, "shop.prev", nodeproto.ComposeCommitMarker)); err != nil {
		t.Errorf("the serving node's P.prev is gone: %v", err)
	}
}

// A node whose Compose root cannot be recovered stops with a fixed line, and closes its listener before it does.
func TestNodeThatCannotRecoverItsComposeRootClosesItsListener(t *testing.T) {
	probe, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := probe.Addr().String()
	if err := probe.Close(); err != nil {
		t.Fatal(err)
	}
	root := filepath.Join(t.TempDir(), "root")
	if err := os.WriteFile(root, []byte("not a directory"), 0o600); err != nil {
		t.Fatal(err)
	}
	allow, err := nodeproto.NewAllowlist(nodeproto.Routes)
	if err != nil {
		t.Fatal(err)
	}
	var log bytes.Buffer
	if code := serveNode(nodeFile(addr), allow, root, slog.New(slog.NewTextHandler(&log, nil))); code != 1 || !strings.Contains(log.String(), "node cannot recover its Compose root") {
		t.Fatalf("exit %d, log %q; want 1 and the fixed line", code, log.String())
	}
	again, err := net.Listen("tcp", addr)
	if err != nil {
		t.Fatalf("the listener stayed open: %v", err)
	}
	again.Close() //nolint:errcheck // The test only needed to bind it.
}

type nodeTestHost struct {
	engine.Host
	nodeID     string
	containers []engine.InventoryContainer
	snapshots  map[string]engine.ContainerSnapshot
	images     map[string]engine.Image
}

func (h nodeTestHost) NodeID(context.Context) (string, error) { return h.nodeID, nil }
func (h nodeTestHost) InventoryContainers(context.Context) ([]engine.InventoryContainer, error) {
	if h.containers == nil {
		return []engine.InventoryContainer{}, nil
	}
	return h.containers, nil
}
func (h nodeTestHost) InspectContainer(_ context.Context, id string) (engine.ContainerSnapshot, error) {
	if snap, ok := h.snapshots[id]; ok {
		return snap, nil
	}
	return engine.ContainerSnapshot{}, &engine.StatusError{Code: 404}
}
func (h nodeTestHost) InspectImage(_ context.Context, ref string) (engine.Image, error) {
	if img, ok := h.images[ref]; ok {
		return img, nil
	}
	return engine.Image{}, &engine.StatusError{Code: 404}
}

type nodePipeListener struct {
	conns  chan net.Conn
	closed chan struct{}
	once   sync.Once
}

func newNodePipeListener() *nodePipeListener {
	return &nodePipeListener{
		conns:  make(chan net.Conn, 16),
		closed: make(chan struct{}),
	}
}

func (l *nodePipeListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.conns:
		return c, nil
	case <-l.closed:
		return nil, net.ErrClosed
	}
}

func (l *nodePipeListener) Close() error {
	l.once.Do(func() { close(l.closed) })
	return nil
}

func (l *nodePipeListener) Addr() net.Addr {
	return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 7711}
}

func (l *nodePipeListener) dial(ctx context.Context) (net.Conn, error) {
	select {
	case <-l.closed:
		return nil, errors.New("listener closed")
	case <-ctx.Done():
		return nil, ctx.Err()
	default:
	}
	clientConn, serverConn := net.Pipe()
	select {
	case l.conns <- serverConn:
		return clientConn, nil
	case <-l.closed:
		_ = clientConn.Close()
		_ = serverConn.Close()
		return nil, errors.New("listener closed")
	case <-ctx.Done():
		_ = clientConn.Close()
		_ = serverConn.Close()
		return nil, ctx.Err()
	}
}

type blockingNodeScanner struct {
	entered chan struct{}
	release chan struct{}
}

func (s *blockingNodeScanner) Update(context.Context) error {
	select {
	case s.entered <- struct{}{}:
	default:
	}
	<-s.release
	return nil
}

func (s *blockingNodeScanner) Scan(context.Context, string) ([]trivy.Finding, error) {
	return []trivy.Finding{}, nil
}

func TestServeNodeWiresTrivyExchangeAndJoinsWorker(t *testing.T) {
	const (
		nodeID = "node2bbbbbbbbbbbbbbbbbbbb"
		imgA   = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	)
	token := []byte("node-trivy-test-token")

	// Minimal fake Docker server for node.Handler's /v1.44/info (used by disabled & recovery cases).
	dockerSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1.44/info" {
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"Swarm":{"NodeID":"`+nodeID+`"}}`)
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer dockerSrv.Close()
	dockerDial := func(ctx context.Context) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "tcp", dockerSrv.Listener.Addr().String())
	}

	allow, err := nodeproto.NewAllowlist(nodeproto.Routes)
	if err != nil {
		t.Fatal(err)
	}

	sendTrivy := func(t *testing.T, client *http.Client, addr string, owners []nodeproto.TrivyOwner) *http.Response {
		t.Helper()
		body, err := json.Marshal(nodeproto.TrivyRequest{
			Server: "worker1",
			NodeID: nodeID,
			Owners: owners,
		})
		if err != nil {
			t.Fatal(err)
		}
		req, err := http.NewRequest(http.MethodPost, "http://"+addr+nodeproto.TrivyPath, bytes.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+base64.RawURLEncoding.EncodeToString(token))
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		return resp
	}

	// Case 1: Trivy enabled -> serves 200 with Pending report, actually starts the
	// worker goroutine, holds it inside Scanner.Update across context cancel, and
	// proves serveNodeOn cannot return until the worker exits.
	t.Run("enabled", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			dockerLn := newNodePipeListener()
			dockerHTTP := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/v1.44/info" {
					w.Header().Set("Content-Type", "application/json")
					_, _ = io.WriteString(w, `{"Swarm":{"NodeID":"`+nodeID+`"}}`)
					return
				}
				w.WriteHeader(http.StatusNotFound)
			})}
			dockerDone := make(chan struct{})
			go func() {
				defer close(dockerDone)
				_ = dockerHTTP.Serve(dockerLn)
			}()
			defer func() {
				_ = dockerHTTP.Close()
				_ = dockerLn.Close()
				<-dockerDone
			}()

			ln := newNodePipeListener()
			defer ln.Close()
			addr := ln.Addr().String()
			root := filepath.Join(t.TempDir(), "compose")
			hour := trivy.Hour((trivy.Now().In(time.Local).Hour() + 1) % 24)
			cfg := trivy.Config{Hour: hour}
			nf := node.File{
				Listen:       addr,
				DockerSocket: node.DefaultDockerSocket,
				TokenDigest:  nodeproto.TokenDigest(token),
				Server:       "worker1",
				Trivy:        &cfg,
			}
			labels := map[string]string{
				"com.docker.swarm.service.id":   "svc-web",
				"com.docker.swarm.service.name": "shop-prod-api-web",
				"com.docker.swarm.task.id":      "task-1",
				"kedgr.project":                 "shop",
				"kedgr.environment":             "prod",
				"kedgr.app":                     "api",
				"kedgr.role":                    "web",
			}
			host := nodeTestHost{
				nodeID: nodeID,
				containers: []engine.InventoryContainer{{
					ID: "ctr-1", Image: "api:v1", ImageID: imgA, State: "running", Labels: labels,
				}},
				snapshots: map[string]engine.ContainerSnapshot{
					"ctr-1": {ID: "ctr-1", ImageID: imgA, State: "running", Running: true, Labels: labels},
				},
				images: map[string]engine.Image{imgA: {ID: imgA}},
			}
			scanner := &blockingNodeScanner{
				entered: make(chan struct{}, 1),
				release: make(chan struct{}),
			}
			releaseScanner := sync.OnceFunc(func() { close(scanner.release) })
			defer releaseScanner()

			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			var log bytes.Buffer
			done := make(chan int, 1)
			go func() {
				done <- serveNodeOn(ctx, ln, nf, allow, root, dockerLn.dial, host, scanner, slog.New(slog.NewTextHandler(&log, nil)))
			}()

			client := &http.Client{
				Transport: &http.Transport{
					DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
						return ln.dial(ctx)
					},
				},
			}
			defer client.CloseIdleConnections()

			owners := []nodeproto.TrivyOwner{{
				Workload: nodeproto.TrivyWorkload{
					Project: "shop", Environment: "prod", App: "api", Role: "web", Kind: "image",
				},
				ServiceID:   "svc-web",
				ServiceName: "shop-prod-api-web",
			}}
			resp := sendTrivy(t, client, addr, owners)
			var wire nodeproto.TrivyResponse
			decErr := json.NewDecoder(resp.Body).Decode(&wire)
			_ = resp.Body.Close()
			client.CloseIdleConnections()
			if resp.StatusCode != http.StatusOK || decErr != nil {
				releaseScanner()
				cancel()
				<-done
				t.Fatalf("POST /trivy status = %d, decode err = %v (log=%s)", resp.StatusCode, decErr, log.String())
			}
			if wire.Report.Server != "worker1" || wire.Report.NodeID != nodeID || wire.Report.Status != string(trivy.Pending) {
				releaseScanner()
				cancel()
				<-done
				t.Fatalf("wire report = %+v, want pending for worker1/%s", wire.Report, nodeID)
			}

			// Advance virtual clock to the daily slot so the worker goroutine enters Scanner.Update and holds.
			nextSlot, err := trivy.Next(hour, time.Local, trivy.Now())
			if err != nil {
				releaseScanner()
				cancel()
				<-done
				t.Fatal(err)
			}
			if err := trivy.WaitUntil(context.Background(), nextSlot); err != nil {
				releaseScanner()
				cancel()
				<-done
				t.Fatal(err)
			}
			select {
			case <-scanner.entered:
			case <-time.After(10 * time.Second):
				releaseScanner()
				cancel()
				<-done
				t.Fatal("worker goroutine never reached scanner at scheduled slot")
			}

			// Cancel the serve context while the worker is held inside Scanner.Update.
			// serveNodeOn must wait for the worker to exit before returning.
			cancel()
			synctest.Wait()
			select {
			case code := <-done:
				releaseScanner()
				t.Fatalf("serveNodeOn returned %d while worker was still running", code)
			default:
			}

			// Release the worker hold and verify serveNodeOn joins it and exits cleanly.
			releaseScanner()
			select {
			case code := <-done:
				if code != 0 {
					t.Fatalf("serveNodeOn exit = %d, want 0 (log=%s)", code, log.String())
				}
			case <-time.After(10 * time.Second):
				t.Fatal("timed out waiting for serveNodeOn to join worker and exit")
			}
		})
	})

	// Case 2: Trivy disabled -> handler gets nil TrivyReader and returns 503.
	t.Run("disabled", func(t *testing.T) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
		addr := ln.Addr().String()
		root := filepath.Join(t.TempDir(), "compose")
		nf := node.File{
			Listen:       addr,
			DockerSocket: node.DefaultDockerSocket,
			TokenDigest:  nodeproto.TokenDigest(token),
			Server:       "worker1",
			Trivy:        nil,
		}
		ctx, cancel := context.WithCancel(context.Background())
		var log bytes.Buffer
		done := make(chan int, 1)
		go func() {
			done <- serveNodeOn(ctx, ln, nf, allow, root, dockerDial, nodeTestHost{nodeID: nodeID}, nil, slog.New(slog.NewTextHandler(&log, nil)))
		}()

		resp := sendTrivy(t, http.DefaultClient, addr, []nodeproto.TrivyOwner{})
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusServiceUnavailable {
			cancel()
			<-done
			t.Fatalf("disabled node POST /trivy status = %d, want 503", resp.StatusCode)
		}
		cancel()
		select {
		case code := <-done:
			if code != 0 {
				t.Fatalf("disabled serveNodeOn exit = %d, want 0", code)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("timed out waiting for disabled serveNodeOn to exit")
		}
	})

	// Case 3: Compose root recovery failure stops before starting the scanner.
	t.Run("compose recovery failure stops before scanner", func(t *testing.T) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
		badRoot := filepath.Join(t.TempDir(), "not-a-dir")
		if err := os.WriteFile(badRoot, []byte("file"), 0o600); err != nil {
			t.Fatal(err)
		}
		cfg := trivy.Config{Hour: 3}
		nf := node.File{
			Listen:       ln.Addr().String(),
			DockerSocket: node.DefaultDockerSocket,
			TokenDigest:  nodeproto.TokenDigest(token),
			Server:       "worker1",
			Trivy:        &cfg,
		}
		var log bytes.Buffer
		if code := serveNodeOn(context.Background(), ln, nf, allow, badRoot, dockerDial, nodeTestHost{nodeID: nodeID}, nil, slog.New(slog.NewTextHandler(&log, nil))); code != 1 || !strings.Contains(log.String(), "node cannot recover its Compose root") {
			t.Fatalf("exit = %d, log = %q, want 1 and Compose recovery error", code, log.String())
		}
	})
}
