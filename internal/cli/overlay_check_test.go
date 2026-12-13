package cli

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"kedgr/internal/agent"
	"kedgr/internal/node"
)

func TestOverlayCheckArgs(t *testing.T) {
	prev := newOverlayCheckHost
	t.Cleanup(func() { newOverlayCheckHost = prev })
	opened := 0
	newOverlayCheckHost = func(context.Context, io.Writer) (agent.OverlayCheckHost, bool) {
		opened++
		return nil, false
	}
	const wantUsage = "usage: kedgr agent overlay-check listen NETWORK | dial NETWORK ADDRESS | stop\n"
	badCases := [][]string{
		nil,
		{"--"},
		{"--help"},
		{"-h"},
		{"bogus"},
		{"listen"},
		{"listen", "lab-net", "extra"},
		{"listen", "lab-net", "--"},
		{"listen", "lab-net", "--", "extra"},
		{"listen", "--"},
		{"listen", "-bad"},
		{"listen", "bad/net"},
		{"listen", ""},
		{"dial"},
		{"dial", "lab-net"},
		{"dial", "lab-net", "10.0.1.9", "extra"},
		{"dial", "lab-net", "10.0.1.9", "--"},
		{"dial", "lab-net", "10.0.1.9", "--", "extra"},
		{"dial", "--", "10.0.1.9"},
		{"dial", "lab-net", "--"},
		{"dial", "bad/net", "10.0.1.9"},
		{"dial", "lab-net", "not-an-ip"},
		{"dial", "lab-net", "10.0.1.9:7079"},
		{"dial", "lab-net", "0.0.0.0"},
		{"dial", "lab-net", "::"},
		{"dial", "lab-net", "fe80::1%eth0"},
		{"stop", "extra"},
		{"stop", "--"},
		{"stop", "--", "extra"},
	}
	for _, args := range badCases {
		var out, diag bytes.Buffer
		code := Run(append([]string{"agent", "overlay-check"}, args...), &out, &diag)
		if code != 2 || out.Len() != 0 || diag.String() != wantUsage || opened != 0 {
			t.Errorf("overlay-check %q: exit %d, stdout %q, stderr %q, opened %d", args, code, out.String(), diag.String(), opened)
		}
	}
}

func TestOverlayCheckExitCodes(t *testing.T) {
	prevHost := newOverlayCheckHost
	prevListen := overlayCheckListen
	prevDial := overlayCheckDial
	prevStop := overlayCheckStop
	t.Cleanup(func() {
		newOverlayCheckHost = prevHost
		overlayCheckListen = prevListen
		overlayCheckDial = prevDial
		overlayCheckStop = prevStop
	})

	t.Run("host unavailable exits 3", func(t *testing.T) {
		newOverlayCheckHost = func(_ context.Context, errout io.Writer) (agent.OverlayCheckHost, bool) {
			_, _ = io.WriteString(errout, "overlay-check: must run as root\n")
			return nil, false
		}
		var out, diag bytes.Buffer
		code := Run([]string{"agent", "overlay-check", "stop"}, &out, &diag)
		if code != 3 || out.Len() != 0 || diag.Len() == 0 {
			t.Fatalf("exit %d, stdout %q, stderr %q", code, out.String(), diag.String())
		}
	})

	newOverlayCheckHost = func(context.Context, io.Writer) (agent.OverlayCheckHost, bool) {
		return nil, true
	}

	t.Run("listen prints address and exits 0", func(t *testing.T) {
		overlayCheckListen = func(_ context.Context, _ agent.OverlayCheckHost, network string) (netip.Addr, error) {
			if network != "lab-net" {
				t.Errorf("network = %q, want lab-net", network)
			}
			return netip.MustParseAddr("10.0.1.9"), nil
		}
		var out, diag bytes.Buffer
		code := Run([]string{"agent", "overlay-check", "listen", "lab-net"}, &out, &diag)
		if code != 0 || out.String() != "10.0.1.9\n" || diag.Len() != 0 {
			t.Fatalf("exit %d, stdout %q, stderr %q", code, out.String(), diag.String())
		}
	})

	t.Run("listen error exits 3", func(t *testing.T) {
		overlayCheckListen = func(context.Context, agent.OverlayCheckHost, string) (netip.Addr, error) {
			return netip.Addr{}, errors.New("overlay check: listener start failed")
		}
		var out, diag bytes.Buffer
		code := Run([]string{"agent", "overlay-check", "listen", "lab-net"}, &out, &diag)
		if code != 3 || out.Len() != 0 || diag.Len() == 0 {
			t.Fatalf("exit %d, stdout %q, stderr %q", code, out.String(), diag.String())
		}
	})

	t.Run("dial reached exits 0", func(t *testing.T) {
		overlayCheckDial = func(_ context.Context, _ agent.OverlayCheckHost, network string, peer netip.Addr) (bool, error) {
			if network != "lab-net" || peer != netip.MustParseAddr("10.0.1.9") {
				t.Errorf("dial(%q, %v)", network, peer)
			}
			return true, nil
		}
		var out, diag bytes.Buffer
		code := Run([]string{"agent", "overlay-check", "dial", "lab-net", "10.0.1.9"}, &out, &diag)
		if code != 0 || out.Len() != 0 || diag.Len() != 0 {
			t.Fatalf("exit %d, stdout %q, stderr %q", code, out.String(), diag.String())
		}
	})

	t.Run("dial not reached exits 1", func(t *testing.T) {
		overlayCheckDial = func(context.Context, agent.OverlayCheckHost, string, netip.Addr) (bool, error) {
			return false, nil
		}
		var out, diag bytes.Buffer
		code := Run([]string{"agent", "overlay-check", "dial", "lab-net", "10.0.1.9"}, &out, &diag)
		if code != 1 || out.Len() != 0 || diag.Len() != 0 {
			t.Fatalf("exit %d, stdout %q, stderr %q", code, out.String(), diag.String())
		}
	})

	t.Run("dial error exits 3", func(t *testing.T) {
		overlayCheckDial = func(context.Context, agent.OverlayCheckHost, string, netip.Addr) (bool, error) {
			return false, errors.New("overlay check: dialer failed")
		}
		var out, diag bytes.Buffer
		code := Run([]string{"agent", "overlay-check", "dial", "lab-net", "10.0.1.9"}, &out, &diag)
		if code != 3 || out.Len() != 0 || diag.Len() == 0 {
			t.Fatalf("exit %d, stdout %q, stderr %q", code, out.String(), diag.String())
		}
	})

	t.Run("stop exits 0 and error exits 3", func(t *testing.T) {
		overlayCheckStop = func(context.Context, agent.OverlayCheckHost) error { return nil }
		var out, diag bytes.Buffer
		if code := Run([]string{"agent", "overlay-check", "stop"}, &out, &diag); code != 0 || out.Len() != 0 || diag.Len() != 0 {
			t.Fatalf("stop ok: exit %d, stdout %q, stderr %q", code, out.String(), diag.String())
		}
		overlayCheckStop = func(context.Context, agent.OverlayCheckHost) error {
			return errors.New("overlay check: container removal failed")
		}
		if code := Run([]string{"agent", "overlay-check", "stop"}, &out, &diag); code != 3 || out.Len() != 0 || diag.Len() == 0 {
			t.Fatalf("stop err: exit %d, stdout %q, stderr %q", code, out.String(), diag.String())
		}
	})
}

func TestOverlayCheckSocketResolution(t *testing.T) {
	prevGOOS := overlayCheckGOOS
	prevEuid := overlayCheckEuid
	prevAgent := overlayCheckAgentConfig
	prevNode := overlayCheckNodeConfig
	prevLoad := overlayCheckLoadAgent
	prevResolve := overlayCheckResolve
	prevOpen := openOverlayCheckHost
	prevStop := overlayCheckStop
	t.Cleanup(func() {
		overlayCheckGOOS = prevGOOS
		overlayCheckEuid = prevEuid
		overlayCheckAgentConfig = prevAgent
		overlayCheckNodeConfig = prevNode
		overlayCheckLoadAgent = prevLoad
		overlayCheckResolve = prevResolve
		openOverlayCheckHost = prevOpen
		overlayCheckStop = prevStop
	})
	overlayCheckGOOS = "linux"
	overlayCheckEuid = func() int { return 0 }
	overlayCheckLoadAgent = agent.LoadFileForCLI
	overlayCheckStop = func(context.Context, agent.OverlayCheckHost) error { return nil }

	identityResolve := func(p string) (string, error) { return p, nil }
	agentBody := func(socket string) []byte {
		return []byte(fmt.Sprintf(`{"listen":"127.0.0.1:7710","docker_socket":%q,"cluster":{"state_dir":"/var/lib/kedgr/cluster/state","key_file":"/var/lib/kedgr/cluster/key"},"environments":[{"project":"demo","environment":"lab","state_dir":"/var/lib/kedgr/state","key_file":"/var/lib/kedgr/key","tokens":[{"digest":%q,"scope":"read"}]}]}`,
			socket, agent.Digest("bty.demo.lab."+strings.Repeat("a", 64))))
	}
	nodeBody := func(socket string) []byte {
		return []byte(fmt.Sprintf(`{"listen":"10.0.0.5:7711","docker_socket":%q,"token_digest":%q}`, socket, strings.Repeat("a", 64)))
	}

	t.Run("node.json-only custom socket is used", func(t *testing.T) {
		dir := t.TempDir()
		overlayCheckAgentConfig = filepath.Join(dir, "absent-agent.json")
		overlayCheckNodeConfig = filepath.Join(dir, "node.json")
		if err := os.WriteFile(overlayCheckNodeConfig, nodeBody("/run/custom-node.sock"), 0o600); err != nil {
			t.Fatal(err)
		}
		overlayCheckResolve = identityResolve
		var gotSocket string
		openOverlayCheckHost = func(_ context.Context, socket string) (agent.OverlayCheckHost, error) {
			gotSocket = socket
			return nil, nil
		}
		var out, diag bytes.Buffer
		if code := Run([]string{"agent", "overlay-check", "stop"}, &out, &diag); code != 0 || diag.Len() != 0 {
			t.Fatalf("exit %d, stderr %q", code, diag.String())
		}
		if gotSocket != "/run/custom-node.sock" {
			t.Fatalf("socket = %q, want /run/custom-node.sock", gotSocket)
		}
	})

	t.Run("agent.json failed ValidateResolved exits 3", func(t *testing.T) {
		dir := t.TempDir()
		overlayCheckAgentConfig = filepath.Join(dir, "agent.json")
		overlayCheckNodeConfig = filepath.Join(dir, "absent-node.json")
		if err := os.WriteFile(overlayCheckAgentConfig, agentBody("/run/agent.sock"), 0o600); err != nil {
			t.Fatal(err)
		}
		resolveCalls := 0
		overlayCheckResolve = func(string) (string, error) {
			resolveCalls++
			return "", errors.New("resolved path mismatch")
		}
		opened := 0
		openOverlayCheckHost = func(_ context.Context, _ string) (agent.OverlayCheckHost, error) {
			opened++
			return nil, nil
		}
		var out, diag bytes.Buffer
		if code := Run([]string{"agent", "overlay-check", "stop"}, &out, &diag); code != 3 || out.Len() != 0 || diag.Len() == 0 || opened != 0 || resolveCalls == 0 {
			t.Fatalf("exit %d, stdout %q, stderr %q, opened %d, resolveCalls %d", code, out.String(), diag.String(), opened, resolveCalls)
		}
	})

	t.Run("agent.json valid custom socket takes precedence over node.json", func(t *testing.T) {
		dir := t.TempDir()
		overlayCheckAgentConfig = filepath.Join(dir, "agent.json")
		overlayCheckNodeConfig = filepath.Join(dir, "node.json")
		if err := os.WriteFile(overlayCheckAgentConfig, agentBody("/run/agent.sock"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(overlayCheckNodeConfig, nodeBody("/run/node.sock"), 0o600); err != nil {
			t.Fatal(err)
		}
		overlayCheckResolve = identityResolve
		var gotSocket string
		openOverlayCheckHost = func(_ context.Context, socket string) (agent.OverlayCheckHost, error) {
			gotSocket = socket
			return nil, nil
		}
		var out, diag bytes.Buffer
		if code := Run([]string{"agent", "overlay-check", "stop"}, &out, &diag); code != 0 || diag.Len() != 0 {
			t.Fatalf("exit %d, stderr %q", code, diag.String())
		}
		if gotSocket != "/run/agent.sock" {
			t.Fatalf("socket = %q, want /run/agent.sock", gotSocket)
		}
	})

	t.Run("fresh server gets default socket", func(t *testing.T) {
		dir := t.TempDir()
		overlayCheckAgentConfig = filepath.Join(dir, "absent-agent.json")
		overlayCheckNodeConfig = filepath.Join(dir, "absent-node.json")
		overlayCheckResolve = identityResolve
		var gotSocket string
		openOverlayCheckHost = func(_ context.Context, socket string) (agent.OverlayCheckHost, error) {
			gotSocket = socket
			return nil, nil
		}
		var out, diag bytes.Buffer
		if code := Run([]string{"agent", "overlay-check", "stop"}, &out, &diag); code != 0 || diag.Len() != 0 {
			t.Fatalf("exit %d, stderr %q", code, diag.String())
		}
		if gotSocket != node.DefaultDockerSocket {
			t.Fatalf("socket = %q, want %q", gotSocket, node.DefaultDockerSocket)
		}
	})

	t.Run("malformed node.json exits 3", func(t *testing.T) {
		dir := t.TempDir()
		overlayCheckAgentConfig = filepath.Join(dir, "absent-agent.json")
		overlayCheckNodeConfig = filepath.Join(dir, "node.json")
		if err := os.WriteFile(overlayCheckNodeConfig, []byte("{bad"), 0o600); err != nil {
			t.Fatal(err)
		}
		overlayCheckResolve = identityResolve
		opened := 0
		openOverlayCheckHost = func(_ context.Context, _ string) (agent.OverlayCheckHost, error) {
			opened++
			return nil, nil
		}
		var out, diag bytes.Buffer
		if code := Run([]string{"agent", "overlay-check", "stop"}, &out, &diag); code != 3 || opened != 0 {
			t.Fatalf("exit %d, stderr %q, opened %d", code, diag.String(), opened)
		}
	})
}

type failingWriter struct{}

func (failingWriter) Write([]byte) (int, error) { return 0, errors.New("broken pipe") }

func TestOverlayCheckListenCleansUpOnWriteFailure(t *testing.T) {
	prevHost := newOverlayCheckHost
	prevListen := overlayCheckListen
	prevStop := overlayCheckStop
	t.Cleanup(func() {
		newOverlayCheckHost = prevHost
		overlayCheckListen = prevListen
		overlayCheckStop = prevStop
	})

	newOverlayCheckHost = func(context.Context, io.Writer) (agent.OverlayCheckHost, bool) {
		return nil, true
	}
	listening := false
	stopBounded := false
	overlayCheckListen = func(context.Context, agent.OverlayCheckHost, string) (netip.Addr, error) {
		listening = true
		return netip.MustParseAddr("10.0.1.9"), nil
	}
	overlayCheckStop = func(ctx context.Context, _ agent.OverlayCheckHost) error {
		_, stopBounded = ctx.Deadline()
		listening = false
		return nil
	}

	var diag bytes.Buffer
	code := Run([]string{"agent", "overlay-check", "listen", "lab-net"}, failingWriter{}, &diag)
	if code != 3 || !strings.Contains(diag.String(), "cannot write answer") {
		t.Fatalf("exit %d, stderr %q", code, diag.String())
	}
	if listening {
		t.Fatal("listener remained after stdout write failure")
	}
	if !stopBounded {
		t.Fatal("cleanup stop context had no deadline")
	}
}
