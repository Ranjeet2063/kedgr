package agent

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"os"
	"runtime"
	"strconv"
	"time"

	"kedgr/internal/engine"
	"kedgr/internal/monitor"
)

const (
	overlayCheckListenName     = "kedgr-overlay-check-listen"
	overlayCheckDialName       = "kedgr-overlay-check-dial"
	overlayCheckLabelKey       = "kedgr.helper"
	overlayCheckLabelValue     = "overlay-check"
	overlayCheckDialWait       = 15 * time.Second
	overlayCheckCleanupTimeout = 15 * time.Second
)

var (
	overlayCheckGOOS = runtime.GOOS
	overlayCheckExe  = os.Executable
)

// OverlayCheckHost is the part of one server's Docker the check uses.
type OverlayCheckHost interface {
	InspectImage(ctx context.Context, ref string) (engine.Image, error)
	ImportImage(ctx context.Context, repo, tag string, changes []string, archive []byte) error
	CreateContainer(ctx context.Context, name string, spec json.RawMessage) (string, error)
	StartContainer(ctx context.Context, id string) error
	InspectContainerDetail(ctx context.Context, id string) (engine.ContainerDetail, error)
	WaitContainer(ctx context.Context, id string) (int, error)
	StopContainer(ctx context.Context, id string, seconds int) error
	RemoveContainer(ctx context.Context, id string) error
}

var _ OverlayCheckHost = engine.Host(nil)

// OverlayCheckListen starts the check's listener on network and returns its address there.
func OverlayCheckListen(ctx context.Context, h OverlayCheckHost, network string) (netip.Addr, error) {
	if h == nil {
		return netip.Addr{}, errors.New("overlay check: Docker unavailable")
	}
	if network == "" {
		return netip.Addr{}, errors.New("overlay check: network required")
	}
	if err := removeOwnedOverlayCheck(ctx, h, overlayCheckListenName); err != nil {
		return netip.Addr{}, err
	}
	image, err := overlayCheckImage(ctx, h)
	if err != nil {
		return netip.Addr{}, err
	}
	token, err := newHelperToken()
	if err != nil {
		return netip.Addr{}, errors.New("overlay check: token unavailable")
	}
	spec, err := overlayCheckListenSpec(network, image, token)
	if err != nil {
		return netip.Addr{}, errors.New("overlay check: container spec unavailable")
	}
	id, err := h.CreateContainer(ctx, overlayCheckListenName, spec)
	if err != nil || id == "" {
		return netip.Addr{}, errors.New("overlay check: listener create failed")
	}
	if err = h.StartContainer(ctx, id); err != nil {
		discardOverlayCheck(ctx, h, id)
		return netip.Addr{}, errors.New("overlay check: listener start failed")
	}
	detail, err := h.InspectContainerDetail(ctx, id)
	if err != nil {
		discardOverlayCheck(ctx, h, id)
		return netip.Addr{}, errors.New("overlay check: listener inspection failed")
	}
	if !detail.Running {
		discardOverlayCheck(ctx, h, id)
		return netip.Addr{}, errors.New("overlay check: listener is not running")
	}
	addr, err := netip.ParseAddr(detail.Addresses[network])
	if err != nil || !addr.Is4() || addr.IsUnspecified() {
		discardOverlayCheck(ctx, h, id)
		return netip.Addr{}, errors.New("overlay check: listener has no IPv4 address on network")
	}
	return addr, nil
}

// OverlayCheckDial opens one TCP connection from a container on network to peer. reached is false when nothing answered;
// err means the check could not run.
func OverlayCheckDial(ctx context.Context, h OverlayCheckHost, network string, peer netip.Addr) (reached bool, err error) {
	if h == nil {
		return false, errors.New("overlay check: Docker unavailable")
	}
	if network == "" {
		return false, errors.New("overlay check: network required")
	}
	if !peer.IsValid() || peer.Zone() != "" || peer.Unmap().IsUnspecified() {
		return false, errors.New("overlay check: invalid peer address")
	}
	if err := removeOwnedOverlayCheck(ctx, h, overlayCheckDialName); err != nil {
		return false, err
	}
	image, err := overlayCheckImage(ctx, h)
	if err != nil {
		return false, err
	}
	spec, err := overlayCheckDialSpec(network, image, peer.Unmap())
	if err != nil {
		return false, errors.New("overlay check: container spec unavailable")
	}
	id, err := h.CreateContainer(ctx, overlayCheckDialName, spec)
	if err != nil || id == "" {
		return false, errors.New("overlay check: dialer create failed")
	}
	defer func() {
		cleanCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), overlayCheckCleanupTimeout)
		defer cancel()
		if rmErr := stopAndRemoveOverlayCheck(cleanCtx, h, id); rmErr != nil && err == nil {
			reached = false
			err = rmErr
		}
	}()
	if err = h.StartContainer(ctx, id); err != nil {
		return false, errors.New("overlay check: dialer start failed")
	}
	waitCtx, cancel := context.WithTimeout(ctx, overlayCheckDialWait)
	defer cancel()
	exitCode, err := h.WaitContainer(waitCtx, id)
	if err != nil {
		return false, errors.New("overlay check: dialer wait failed")
	}
	switch exitCode {
	case 0:
		return true, nil
	case 1:
		return false, nil
	default:
		return false, errors.New("overlay check: dialer failed")
	}
}

// OverlayCheckStop removes the check's containers on this server.
func OverlayCheckStop(ctx context.Context, h OverlayCheckHost) error {
	if h == nil {
		return errors.New("overlay check: Docker unavailable")
	}
	var firstErr error
	for _, name := range []string{overlayCheckListenName, overlayCheckDialName} {
		if err := removeOwnedOverlayCheck(ctx, h, name); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

func overlayCheckImage(ctx context.Context, h OverlayCheckHost) (string, error) {
	if overlayCheckGOOS != "linux" {
		return "", errors.New("overlay check needs a Linux server")
	}
	path, err := overlayCheckExe()
	if err != nil {
		return "", helperUnavailable("agent binary unavailable")
	}
	st, err := os.Stat(path)
	if err != nil || st.IsDir() {
		return "", helperUnavailable("agent binary unavailable")
	}
	bin, err := inspectHelperBinary(path, st)
	if err != nil {
		return "", err
	}
	if !bin.static {
		return "", errors.New("overlay check needs a statically linked kedgr binary")
	}
	ref, _, err := ensureHelperImage(ctx, h, bin)
	return ref, err
}

func removeOwnedOverlayCheck(ctx context.Context, h OverlayCheckHost, name string) error {
	c, err := h.InspectContainerDetail(ctx, name)
	if notFound(err) {
		return nil
	}
	if err != nil {
		return errors.New("overlay check: container inspection failed")
	}
	if c.Labels[overlayCheckLabelKey] != overlayCheckLabelValue {
		return errors.New("overlay check: name is used by another container")
	}
	if c.ID == "" {
		return errors.New("overlay check: container inspection failed")
	}
	return stopAndRemoveOverlayCheck(ctx, h, c.ID)
}

func stopAndRemoveOverlayCheck(ctx context.Context, h OverlayCheckHost, id string) error {
	if err := h.StopContainer(ctx, id, helperStopSeconds); err != nil && !notFound(err) && !statusIs(err, http.StatusNotModified) {
		return errors.New("overlay check: container stop failed")
	}
	if err := h.RemoveContainer(ctx, id); err != nil && !notFound(err) {
		return errors.New("overlay check: container removal failed")
	}
	return nil
}

func discardOverlayCheck(ctx context.Context, h OverlayCheckHost, id string) {
	cleanCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), overlayCheckCleanupTimeout)
	defer cancel()
	_ = stopAndRemoveOverlayCheck(cleanCtx, h, id) //nolint:errcheck // The earlier listener failure already determines the result.
}

func overlayCheckBaseSpec(network, image string) map[string]any {
	return map[string]any{
		"Image":  image,
		"User":   helperUser,
		"Labels": map[string]string{overlayCheckLabelKey: overlayCheckLabelValue},
		"HostConfig": map[string]any{
			"NetworkMode":    network,
			"ReadonlyRootfs": true,
			"CapDrop":        []string{"ALL"},
			"SecurityOpt":    []string{"no-new-privileges"},
			"Memory":         helperMemory,
			"RestartPolicy":  map[string]any{"Name": "no"},
			"LogConfig":      map[string]any{"Type": "none"},
		},
		"NetworkingConfig": map[string]any{
			"EndpointsConfig": map[string]any{network: map[string]any{}},
		},
	}
}

func overlayCheckListenSpec(network, image, token string) (json.RawMessage, error) {
	spec := overlayCheckBaseSpec(network, image)
	spec["Env"] = []string{monitor.HelperTokenEnv + "=" + token}
	return json.Marshal(spec)
}

func overlayCheckDialSpec(network, image string, peer netip.Addr) (json.RawMessage, error) {
	spec := overlayCheckBaseSpec(network, image)
	spec["Entrypoint"] = []string{"/kedgr", "agent", "reach", net.JoinHostPort(peer.String(), strconv.Itoa(monitor.HelperPort))}
	return json.Marshal(spec)
}
