package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"runtime"
	"syscall"

	"kedgr/internal/agent"
	"kedgr/internal/dockername"
	"kedgr/internal/engine"
	"kedgr/internal/node"
)

const overlayCheckUsage = "usage: kedgr agent overlay-check listen NETWORK | dial NETWORK ADDRESS | stop"

var (
	newOverlayCheckHost = localOverlayCheckHost
	overlayCheckListen  = agent.OverlayCheckListen
	overlayCheckDial    = agent.OverlayCheckDial
	overlayCheckStop    = agent.OverlayCheckStop
)

func parseOverlayCheckArgs(args []string) (action, network string, peer netip.Addr, ok bool) {
	if len(args) == 0 {
		return "", "", netip.Addr{}, false
	}
	switch args[0] {
	case "listen":
		if len(args) != 2 || !dockername.Valid(args[1]) {
			return "", "", netip.Addr{}, false
		}
		return "listen", args[1], netip.Addr{}, true
	case "dial":
		if len(args) != 3 || !dockername.Valid(args[1]) {
			return "", "", netip.Addr{}, false
		}
		addr, err := netip.ParseAddr(args[2])
		if err != nil || addr.Zone() != "" || addr.Unmap().IsUnspecified() {
			return "", "", netip.Addr{}, false
		}
		return "dial", args[1], addr.Unmap(), true
	case "stop":
		if len(args) != 1 {
			return "", "", netip.Addr{}, false
		}
		return "stop", "", netip.Addr{}, true
	}
	return "", "", netip.Addr{}, false
}

func runOverlayCheck(args []string, out, errout io.Writer) (code int) {
	action, network, peer, ok := parseOverlayCheckArgs(args)
	if !ok {
		fmt.Fprintln(errout, overlayCheckUsage)
		return 2
	}
	ctx, stop := commandContextFor(os.Interrupt, syscall.SIGTERM)
	defer finishInterrupt(ctx, stop, &code)
	host, ok := newOverlayCheckHost(ctx, errout)
	if !ok {
		return 3
	}
	switch action {
	case "listen":
		addr, err := overlayCheckListen(ctx, host, network)
		if err != nil {
			fmt.Fprintln(errout, err)
			return 3
		}
		if _, err := io.WriteString(out, addr.String()+"\n"); err != nil {
			fmt.Fprintln(errout, "overlay-check: cannot write answer")
			return 3
		}
		return 0
	case "dial":
		reached, err := overlayCheckDial(ctx, host, network, peer)
		if err != nil {
			fmt.Fprintln(errout, err)
			return 3
		}
		if !reached {
			return 1
		}
		return 0
	case "stop":
		if err := overlayCheckStop(ctx, host); err != nil {
			fmt.Fprintln(errout, err)
			return 3
		}
		return 0
	}
	return 3
}

func localOverlayCheckHost(ctx context.Context, errout io.Writer) (agent.OverlayCheckHost, bool) {
	if runtime.GOOS != "linux" {
		fmt.Fprintln(errout, "overlay-check runs on the server")
		return nil, false
	}
	if os.Geteuid() != 0 {
		fmt.Fprintln(errout, "overlay-check: must run as root")
		return nil, false
	}
	socket := node.DefaultDockerSocket
	if f, err := agent.LoadFile("/etc/kedgr/agent.json"); err == nil && f.ValidateResolved(agent.ResolveLocal) == nil && f.DockerSocket != "" {
		socket = f.DockerSocket
	} else if err != nil && !errors.Is(err, os.ErrNotExist) {
		fmt.Fprintln(errout, "overlay-check: cannot load the installed agent configuration")
		return nil, false
	}
	eng := engine.New(socket, "local", nil)
	host, err := eng.Hosts().Host(ctx, "local")
	if err != nil {
		fmt.Fprintln(errout, "overlay-check: cannot reach Docker")
		return nil, false
	}
	return host, true
}
