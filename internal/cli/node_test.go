package cli

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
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
	nodeID string
}

func (h nodeTestHost) NodeID(context.Context) (string, error) { return h.nodeID, nil }
func (h nodeTestHost) InventoryContainers(context.Context) ([]engine.InventoryContainer, error) {
	return []engine.InventoryContainer{}, nil
}

func TestServeNodeWiresTrivyExchangeAndJoinsWorker(t *testing.T) {
	const nodeID = "node2bbbbbbbbbbbbbbbbbbbb"
	token := []byte("node-trivy-test-token")

	// Minimal fake Docker server for node.Handler's /v1.44/info.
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

	sendTrivy := func(t *testing.T, addr string) *http.Response {
		t.Helper()
		body, err := json.Marshal(nodeproto.TrivyRequest{
			Server: "worker1",
			NodeID: nodeID,
			Owners: []nodeproto.TrivyOwner{},
		})
		if err != nil {
			t.Fatal(err)
		}
		req, err := http.NewRequest(http.MethodPost, "http://"+addr+nodeproto.TrivyPath, bytes.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+base64.RawURLEncoding.EncodeToString(token))
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		return resp
	}

	// Case 1: Trivy enabled -> serves 200 with Pending report for f.Server and joins worker on cancel.
	t.Run("enabled", func(t *testing.T) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
		addr := ln.Addr().String()
		root := filepath.Join(t.TempDir(), "compose")
		cfg := trivy.Config{Hour: 3}
		nf := node.File{
			Listen:       addr,
			DockerSocket: node.DefaultDockerSocket,
			TokenDigest:  nodeproto.TokenDigest(token),
			Server:       "worker1",
			Trivy:        &cfg,
		}
		ctx, cancel := context.WithCancel(context.Background())
		var log bytes.Buffer
		done := make(chan int, 1)
		go func() {
			done <- serveNodeOn(ctx, ln, nf, allow, root, dockerDial, nodeTestHost{nodeID: nodeID}, slog.New(slog.NewTextHandler(&log, nil)))
		}()

		resp := sendTrivy(t, addr)
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			cancel()
			<-done
			t.Fatalf("POST /trivy status = %d, want 200 (log=%s)", resp.StatusCode, log.String())
		}
		var wire nodeproto.TrivyResponse
		if err := json.NewDecoder(resp.Body).Decode(&wire); err != nil {
			cancel()
			<-done
			t.Fatal(err)
		}
		if wire.Report.Server != "worker1" || wire.Report.NodeID != nodeID || wire.Report.Status != string(trivy.Pending) {
			cancel()
			<-done
			t.Fatalf("wire report = %+v, want pending for worker1/%s", wire.Report, nodeID)
		}
		cancel()
		select {
		case code := <-done:
			if code != 0 {
				t.Fatalf("serveNodeOn exit = %d, want 0 (log=%s)", code, log.String())
			}
		case <-time.After(5 * time.Second):
			t.Fatal("timed out waiting for serveNodeOn to join worker and exit")
		}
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
			done <- serveNodeOn(ctx, ln, nf, allow, root, dockerDial, nodeTestHost{nodeID: nodeID}, slog.New(slog.NewTextHandler(&log, nil)))
		}()

		resp := sendTrivy(t, addr)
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
		if code := serveNodeOn(context.Background(), ln, nf, allow, badRoot, dockerDial, nodeTestHost{nodeID: nodeID}, slog.New(slog.NewTextHandler(&log, nil))); code != 1 || !strings.Contains(log.String(), "node cannot recover its Compose root") {
			t.Fatalf("exit = %d, log = %q, want 1 and Compose recovery error", code, log.String())
		}
	})
}
