package cli

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/netip"
	"testing"

	"kedgr/internal/agent"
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
