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
	"time"

	"kedgr/internal/agent"
	"kedgr/internal/dockername"
	"kedgr/internal/engine"
	"kedgr/internal/node"
)

const (
	overlayCheckUsage       = "usage: kedgr agent overlay-check listen NETWORK | dial NETWORK ADDRESS | stop"
	overlayCheckStopTimeout = 15 * time.Second
)

var (
	newOverlayCheckHost     = localOverlayCheckHost
	overlayCheckListen      = agent.OverlayCheckListen
	overlayCheckDial        = agent.OverlayCheckDial
	overlayCheckStop        = agent.OverlayCheckStop
	overlayCheckGOOS        = runtime.GOOS
	overlayCheckEuid        = os.Geteuid
	overlayCheckAgentConfig = "/etc/kedgr/agent.json"
	overlayCheckNodeConfig  = "/etc/kedgr/node.json"
	overlayCheckLoadAgent   = agent.LoadFile
	overlayCheckResolve     = agent.ResolveLocal
	openOverlayCheckHost    = func(ctx context.Context, socket string) (agent.OverlayCheckHost, error) {
		eng := engine.New(socket, "local", nil)
		return eng.Hosts().Host(ctx, "local")
	}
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
			cleanCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), overlayCheckStopTimeout)
			_ = overlayCheckStop(cleanCtx, host) //nolint:errcheck // The failed stdout write already determines the result.
			cancel()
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
	if overlayCheckGOOS != "linux" {
		fmt.Fprintln(errout, "overlay-check runs on the server")
		return nil, false
	}
	if overlayCheckEuid() != 0 {
		fmt.Fprintln(errout, "overlay-check: must run as root")
		return nil, false
	}
	socket, err := resolveOverlayCheckSocket(overlayCheckAgentConfig, overlayCheckNodeConfig, overlayCheckLoadAgent, overlayCheckResolve)
	if err != nil {
		fmt.Fprintln(errout, err)
		return nil, false
	}
	host, err := openOverlayCheckHost(ctx, socket)
	if err != nil {
		fmt.Fprintln(errout, "overlay-check: cannot reach Docker")
		return nil, false
	}
	return host, true
}

func resolveOverlayCheckSocket(agentPath, nodePath string, loadAgent func(string) (agent.File, error), resolve agent.Resolve) (string, error) {
	f, err := loadAgent(agentPath)
	if err == nil {
		if err := f.ValidateResolved(resolve); err != nil {
			return "", errors.New("overlay-check: cannot load the installed agent configuration")
		}
		if f.DockerSocket != "" {
			return f.DockerSocket, nil
		}
		return node.DefaultDockerSocket, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return "", errors.New("overlay-check: cannot load the installed agent configuration")
	}
	nf, err := node.LoadFile(nodePath)
	if err == nil {
		return nf.DockerSocket, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return "", errors.New("overlay-check: cannot load the installed node configuration")
	}
	return node.DefaultDockerSocket, nil
}
