package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"kedgr/internal/engine"
	"kedgr/internal/monitor"
)

type ocSpec struct {
	Image      string
	User       string
	Env        []string
	Entrypoint []string
	Labels     map[string]string
	HostConfig struct {
		NetworkMode     string
		ReadonlyRootfs  bool
		CapDrop         []string
		SecurityOpt     []string
		Memory          int64
		RestartPolicy   struct{ Name string }
		PortBindings    map[string][]engine.PortBinding
		PublishAllPorts bool
		LogConfig       struct{ Type string }
	}
	NetworkingConfig struct {
		EndpointsConfig map[string]any
	}
}

type ocContainer struct {
	id, name  string
	spec      ocSpec
	rawSpec   json.RawMessage
	running   bool
	addresses map[string]string
}

type overlayCheckFake struct {
	images         map[string]string
	containers     map[string]*ocContainer
	names          map[string]string
	calls          []string
	created        []*ocContainer
	nextID         int
	assignAddr     map[string]string
	failCreate     error
	failStart      error
	waitExit       int
	waitErr        error
	importDeadline time.Time
	importBounded  bool
}

func newOverlayCheckFake() *overlayCheckFake {
	return &overlayCheckFake{
		images:     map[string]string{},
		containers: map[string]*ocContainer{},
		names:      map[string]string{},
		assignAddr: map[string]string{"lab-net": "10.0.1.6"},
	}
}

func (f *overlayCheckFake) record(call string) { f.calls = append(f.calls, call) }

func (f *overlayCheckFake) seed(name string, labels map[string]string, running bool) string {
	f.nextID++
	id := fmt.Sprintf("oc-%03d", f.nextID)
	c := &ocContainer{id: id, name: name, running: running}
	c.spec.Labels = labels
	f.containers[id] = c
	f.names[name] = id
	return id
}

func (f *overlayCheckFake) get(ref string) (*ocContainer, error) {
	if c, ok := f.containers[ref]; ok {
		return c, nil
	}
	if id, ok := f.names[ref]; ok {
		return f.containers[id], nil
	}
	return nil, &engine.StatusError{Code: http.StatusNotFound}
}

func (f *overlayCheckFake) InspectImage(_ context.Context, ref string) (engine.Image, error) {
	f.record("InspectImage:" + ref)
	id, ok := f.images[ref]
	if !ok {
		return engine.Image{}, &engine.StatusError{Code: http.StatusNotFound}
	}
	return engine.Image{ID: id}, nil
}

func (f *overlayCheckFake) ImportImage(ctx context.Context, repo, tag string, _ []string, _ []byte) error {
	f.record("ImportImage:" + repo + ":" + tag)
	f.importDeadline, f.importBounded = ctx.Deadline()
	if !f.importBounded {
		return errors.New("Docker stream requires a deadline")
	}
	f.images[repo+":"+tag] = fmt.Sprintf("sha256:%060x", len(f.images)+1)
	return nil
}

func (f *overlayCheckFake) CreateContainer(_ context.Context, name string, spec json.RawMessage) (string, error) {
	f.record("CreateContainer:" + name)
	if f.failCreate != nil {
		return "", f.failCreate
	}
	if _, exists := f.names[name]; exists {
		return "", &engine.StatusError{Code: http.StatusConflict}
	}
	var parsed ocSpec
	if err := json.Unmarshal(spec, &parsed); err != nil {
		return "", err
	}
	if _, ok := f.images[parsed.Image]; !ok {
		return "", &engine.StatusError{Code: http.StatusNotFound}
	}
	f.nextID++
	id := fmt.Sprintf("oc-%03d", f.nextID)
	c := &ocContainer{id: id, name: name, spec: parsed, rawSpec: append(json.RawMessage(nil), spec...)}
	f.containers[id] = c
	f.names[name] = id
	f.created = append(f.created, c)
	return id, nil
}

func (f *overlayCheckFake) StartContainer(_ context.Context, id string) error {
	f.record("StartContainer:" + id)
	if f.failStart != nil {
		return f.failStart
	}
	c, err := f.get(id)
	if err != nil {
		return err
	}
	c.running = true
	c.addresses = map[string]string{}
	for netName := range c.spec.NetworkingConfig.EndpointsConfig {
		if ip, ok := f.assignAddr[netName]; ok {
			c.addresses[netName] = ip
		}
	}
	return nil
}

func (f *overlayCheckFake) InspectContainerDetail(_ context.Context, ref string) (engine.ContainerDetail, error) {
	f.record("InspectContainerDetail:" + ref)
	c, err := f.get(ref)
	if err != nil {
		return engine.ContainerDetail{}, err
	}
	return engine.ContainerDetail{
		ID:             c.id,
		User:           c.spec.User,
		Labels:         c.spec.Labels,
		Running:        c.running,
		ReadonlyRootfs: c.spec.HostConfig.ReadonlyRootfs,
		CapDrop:        c.spec.HostConfig.CapDrop,
		SecurityOpt:    c.spec.HostConfig.SecurityOpt,
		Memory:         c.spec.HostConfig.Memory,
		RestartPolicy:  c.spec.HostConfig.RestartPolicy.Name,
		PortBindings:   c.spec.HostConfig.PortBindings,
		Addresses:      c.addresses,
	}, nil
}

func (f *overlayCheckFake) WaitContainer(ctx context.Context, id string) (int, error) {
	f.record("WaitContainer:" + id)
	if _, ok := ctx.Deadline(); !ok {
		return 0, errors.New("Docker stream requires a deadline")
	}
	c, err := f.get(id)
	if err != nil {
		return 0, err
	}
	c.running = false
	if f.waitErr != nil {
		return 0, f.waitErr
	}
	return f.waitExit, nil
}

func (f *overlayCheckFake) StopContainer(_ context.Context, id string, _ int) error {
	f.record("StopContainer:" + id)
	c, err := f.get(id)
	if err != nil {
		return err
	}
	if !c.running {
		return &engine.StatusError{Code: http.StatusNotModified}
	}
	c.running = false
	return nil
}

func (f *overlayCheckFake) RemoveContainer(_ context.Context, id string) error {
	f.record("RemoveContainer:" + id)
	c, err := f.get(id)
	if err != nil {
		return err
	}
	delete(f.containers, c.id)
	delete(f.names, c.name)
	return nil
}

func withOverlayCheckBinary(t *testing.T) {
	t.Helper()
	exe := writeAgentBinary(t, "overlay-check-test")
	prevGOOS, prevExe := overlayCheckGOOS, overlayCheckExe
	overlayCheckGOOS = "linux"
	overlayCheckExe = func() (string, error) { return exe, nil }
	t.Cleanup(func() {
		overlayCheckGOOS = prevGOOS
		overlayCheckExe = prevExe
	})
}

func assertOverlayHardening(t *testing.T, s ocSpec, network string) {
	t.Helper()
	if !helperTagPattern.MatchString(s.Image) {
		t.Errorf("Image = %q, want %s", s.Image, helperTagPattern)
	}
	if s.User != helperUser {
		t.Errorf("User = %q, want %q", s.User, helperUser)
	}
	if s.Labels["kedgr.helper"] != "overlay-check" || len(s.Labels) != 1 {
		t.Errorf("Labels = %#v, want only kedgr.helper=overlay-check", s.Labels)
	}
	if s.HostConfig.NetworkMode != network {
		t.Errorf("NetworkMode = %q, want %q", s.HostConfig.NetworkMode, network)
	}
	if _, ok := s.NetworkingConfig.EndpointsConfig[network]; !ok || len(s.NetworkingConfig.EndpointsConfig) != 1 {
		t.Errorf("EndpointsConfig = %#v, want only %q", s.NetworkingConfig.EndpointsConfig, network)
	}
	if !s.HostConfig.ReadonlyRootfs {
		t.Error("ReadonlyRootfs = false, want true")
	}
	if !reflect.DeepEqual(s.HostConfig.CapDrop, []string{"ALL"}) {
		t.Errorf("CapDrop = %#v, want [ALL]", s.HostConfig.CapDrop)
	}
	if !slices.Contains(s.HostConfig.SecurityOpt, "no-new-privileges") {
		t.Errorf("SecurityOpt = %#v, want no-new-privileges", s.HostConfig.SecurityOpt)
	}
	if s.HostConfig.Memory != helperMemory {
		t.Errorf("Memory = %d, want %d", s.HostConfig.Memory, helperMemory)
	}
	if s.HostConfig.RestartPolicy.Name != "no" {
		t.Errorf("RestartPolicy = %q, want no", s.HostConfig.RestartPolicy.Name)
	}
	if len(s.HostConfig.PortBindings) != 0 || s.HostConfig.PublishAllPorts {
		t.Errorf("ports published: PortBindings=%#v PublishAllPorts=%v", s.HostConfig.PortBindings, s.HostConfig.PublishAllPorts)
	}
	if s.HostConfig.LogConfig.Type != "none" {
		t.Errorf("LogConfig.Type = %q, want none", s.HostConfig.LogConfig.Type)
	}
}

func TestOverlayCheckListenSpec(t *testing.T) {
	withOverlayCheckBinary(t)
	f := newOverlayCheckFake()
	f.assignAddr["lab-net"] = "10.0.1.9"

	addr, err := OverlayCheckListen(context.Background(), f, "lab-net")
	if err != nil {
		t.Fatalf("OverlayCheckListen: %v", err)
	}
	if addr != netip.MustParseAddr("10.0.1.9") {
		t.Fatalf("addr = %v, want 10.0.1.9", addr)
	}
	if len(f.created) != 1 {
		t.Fatalf("created %d containers, want 1", len(f.created))
	}
	c := f.created[0]
	if c.name != "kedgr-overlay-check-listen" {
		t.Errorf("name = %q, want kedgr-overlay-check-listen", c.name)
	}
	assertOverlayHardening(t, c.spec, "lab-net")
	if len(c.spec.Entrypoint) != 0 {
		t.Errorf("Entrypoint = %#v, want image default", c.spec.Entrypoint)
	}
	if len(c.spec.Env) != 1 {
		t.Fatalf("Env = %#v, want 1 entry", c.spec.Env)
	}
	prefix := monitor.HelperTokenEnv + "="
	token, ok := strings.CutPrefix(c.spec.Env[0], prefix)
	if !ok || !regexp.MustCompile(`^[0-9a-f]{64}$`).MatchString(token) {
		t.Fatalf("Env[0] = %q, want %s<64 hex>", c.spec.Env[0], prefix)
	}
	// Token appears only in Env, never in Labels, Entrypoint, or the returned address.
	if strings.Contains(addr.String(), token) {
		t.Fatalf("returned address contains token")
	}
	for k, v := range c.spec.Labels {
		if strings.Contains(k, token) || strings.Contains(v, token) {
			t.Fatalf("label contains token: %q=%q", k, v)
		}
	}
}

func TestOverlayCheckListenReplacesItsOwnLeftover(t *testing.T) {
	withOverlayCheckBinary(t)
	f := newOverlayCheckFake()
	oldID := f.seed("kedgr-overlay-check-listen", map[string]string{"kedgr.helper": "overlay-check"}, true)

	addr, err := OverlayCheckListen(context.Background(), f, "lab-net")
	if err != nil {
		t.Fatalf("OverlayCheckListen: %v", err)
	}
	if addr != netip.MustParseAddr("10.0.1.6") {
		t.Fatalf("addr = %v, want 10.0.1.6", addr)
	}
	if _, ok := f.containers[oldID]; ok {
		t.Fatalf("old leftover %s still exists", oldID)
	}
	if len(f.created) != 1 || f.created[0].id == oldID {
		t.Fatalf("expected a fresh listener container, created=%d", len(f.created))
	}
	if _, ok := f.names["kedgr-overlay-check-listen"]; !ok {
		t.Fatal("new listener container not registered under name")
	}
}

func TestOverlayCheckDialReplacesItsOwnLeftover(t *testing.T) {
	withOverlayCheckBinary(t)
	f := newOverlayCheckFake()
	oldID := f.seed("kedgr-overlay-check-dial", map[string]string{"kedgr.helper": "overlay-check"}, false)
	f.waitExit = 0

	reached, err := OverlayCheckDial(context.Background(), f, "lab-net", netip.MustParseAddr("10.0.1.9"))
	if err != nil || !reached {
		t.Fatalf("OverlayCheckDial = (%v, %v), want (true, nil)", reached, err)
	}
	if _, ok := f.containers[oldID]; ok {
		t.Fatalf("old leftover %s still exists", oldID)
	}
	if len(f.containers) != 0 {
		t.Fatalf("dialer containers left behind: %#v", f.containers)
	}
	if len(f.created) != 1 {
		t.Fatalf("created %d containers, want 1", len(f.created))
	}
	c := f.created[0]
	assertOverlayHardening(t, c.spec, "lab-net")
	wantEntry := []string{"/kedgr", "agent", "reach", "10.0.1.9:7079"}
	if !reflect.DeepEqual(c.spec.Entrypoint, wantEntry) {
		t.Errorf("Entrypoint = %#v, want %#v", c.spec.Entrypoint, wantEntry)
	}
}

func TestOverlayCheckRefusesAForeignContainer(t *testing.T) {
	withOverlayCheckBinary(t)
	for _, tc := range []struct {
		name      string
		container string
		labels    map[string]string
		run       func(f *overlayCheckFake) error
	}{
		{
			name:      "listen foreign unlabelled",
			container: "kedgr-overlay-check-listen",
			labels:    map[string]string{},
			run: func(f *overlayCheckFake) error {
				_, err := OverlayCheckListen(context.Background(), f, "lab-net")
				return err
			},
		},
		{
			name:      "listen foreign probe helper",
			container: "kedgr-overlay-check-listen",
			labels:    map[string]string{"kedgr.helper": "probe"},
			run: func(f *overlayCheckFake) error {
				_, err := OverlayCheckListen(context.Background(), f, "lab-net")
				return err
			},
		},
		{
			name:      "dial foreign unlabelled",
			container: "kedgr-overlay-check-dial",
			labels:    nil,
			run: func(f *overlayCheckFake) error {
				_, err := OverlayCheckDial(context.Background(), f, "lab-net", netip.MustParseAddr("10.0.1.9"))
				return err
			},
		},
		{
			name:      "stop foreign listen",
			container: "kedgr-overlay-check-listen",
			labels:    map[string]string{"app": "other"},
			run: func(f *overlayCheckFake) error {
				return OverlayCheckStop(context.Background(), f)
			},
		},
		{
			name:      "stop foreign dial",
			container: "kedgr-overlay-check-dial",
			labels:    map[string]string{"app": "other"},
			run: func(f *overlayCheckFake) error {
				return OverlayCheckStop(context.Background(), f)
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newOverlayCheckFake()
			foreignID := f.seed(tc.container, tc.labels, true)
			err := tc.run(f)
			if err == nil {
				t.Fatal("expected error for foreign container, got nil")
			}
			if _, ok := f.containers[foreignID]; !ok {
				t.Fatal("foreign container was removed")
			}
			if len(f.created) != 0 {
				t.Fatalf("created %d containers after foreign refusal", len(f.created))
			}
			for _, call := range f.calls {
				if strings.HasPrefix(call, "StopContainer:") || strings.HasPrefix(call, "RemoveContainer:") || strings.HasPrefix(call, "CreateContainer:") {
					t.Errorf("foreign container triggered mutating call %q", call)
				}
			}
		})
	}
}

func TestOverlayCheckDialReportsTheExitCode(t *testing.T) {
	withOverlayCheckBinary(t)
	peer := netip.MustParseAddr("10.0.1.9")

	t.Run("exit 0 reached", func(t *testing.T) {
		f := newOverlayCheckFake()
		f.waitExit = 0
		reached, err := OverlayCheckDial(context.Background(), f, "lab-net", peer)
		if err != nil || !reached {
			t.Fatalf("OverlayCheckDial = (%v, %v), want (true, nil)", reached, err)
		}
		if len(f.containers) != 0 {
			t.Fatalf("dialer not removed: %#v", f.containers)
		}
	})

	t.Run("exit 1 not reached", func(t *testing.T) {
		f := newOverlayCheckFake()
		f.waitExit = 1
		reached, err := OverlayCheckDial(context.Background(), f, "lab-net", peer)
		if err != nil || reached {
			t.Fatalf("OverlayCheckDial = (%v, %v), want (false, nil)", reached, err)
		}
		if len(f.containers) != 0 {
			t.Fatalf("dialer not removed: %#v", f.containers)
		}
	})

	t.Run("unexpected exit code errors", func(t *testing.T) {
		f := newOverlayCheckFake()
		f.waitExit = 137
		reached, err := OverlayCheckDial(context.Background(), f, "lab-net", peer)
		if err == nil || reached {
			t.Fatalf("OverlayCheckDial = (%v, %v), want (false, error)", reached, err)
		}
		if len(f.containers) != 0 {
			t.Fatalf("dialer not removed: %#v", f.containers)
		}
	})

	t.Run("create failure", func(t *testing.T) {
		f := newOverlayCheckFake()
		f.failCreate = errors.New("boom")
		reached, err := OverlayCheckDial(context.Background(), f, "lab-net", peer)
		if err == nil || reached {
			t.Fatalf("OverlayCheckDial = (%v, %v), want (false, error)", reached, err)
		}
		if len(f.containers) != 0 {
			t.Fatalf("unexpected containers: %#v", f.containers)
		}
	})

	t.Run("start failure removes dialer", func(t *testing.T) {
		f := newOverlayCheckFake()
		f.failStart = errors.New("boom")
		reached, err := OverlayCheckDial(context.Background(), f, "lab-net", peer)
		if err == nil || reached {
			t.Fatalf("OverlayCheckDial = (%v, %v), want (false, error)", reached, err)
		}
		if len(f.containers) != 0 {
			t.Fatalf("dialer not removed after start failure: %#v", f.containers)
		}
	})

	t.Run("wait failure removes dialer", func(t *testing.T) {
		f := newOverlayCheckFake()
		f.waitErr = errors.New("wait failed")
		reached, err := OverlayCheckDial(context.Background(), f, "lab-net", peer)
		if err == nil || reached {
			t.Fatalf("OverlayCheckDial = (%v, %v), want (false, error)", reached, err)
		}
		if len(f.containers) != 0 {
			t.Fatalf("dialer not removed after wait failure: %#v", f.containers)
		}
	})
}

func TestOverlayCheckStopRemovesOwnedContainersAndIsIdempotent(t *testing.T) {
	f := newOverlayCheckFake()
	f.seed("kedgr-overlay-check-listen", map[string]string{"kedgr.helper": "overlay-check"}, true)
	f.seed("kedgr-overlay-check-dial", map[string]string{"kedgr.helper": "overlay-check"}, false)

	if err := OverlayCheckStop(context.Background(), f); err != nil {
		t.Fatalf("first OverlayCheckStop: %v", err)
	}
	if len(f.containers) != 0 {
		t.Fatalf("containers left after stop: %#v", f.containers)
	}
	if err := OverlayCheckStop(context.Background(), f); err != nil {
		t.Fatalf("second OverlayCheckStop: %v", err)
	}
}

func TestEnsureHelperImageDeadline(t *testing.T) {
	withOverlayCheckBinary(t)

	t.Run("unbounded context gets fallback deadline", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			f := newOverlayCheckFake()
			start := time.Now()
			if _, err := OverlayCheckListen(context.Background(), f, "lab-net"); err != nil {
				t.Fatalf("OverlayCheckListen: %v", err)
			}
			if !f.importBounded {
				t.Fatal("ImportImage received an unbounded context")
			}
			if got := f.importDeadline.Sub(start); got != helperImportTimeout {
				t.Fatalf("ImportImage deadline = +%v, want +%v", got, helperImportTimeout)
			}
		})
	})

	t.Run("longer caller deadline is preserved", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			f := newOverlayCheckFake()
			start := time.Now()
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
			defer cancel()
			if _, err := OverlayCheckListen(ctx, f, "lab-net"); err != nil {
				t.Fatalf("OverlayCheckListen: %v", err)
			}
			if !f.importBounded {
				t.Fatal("ImportImage received an unbounded context")
			}
			if got := f.importDeadline.Sub(start); got != 5*time.Minute {
				t.Fatalf("ImportImage deadline = +%v, want +5m0s", got)
			}
		})
	})
}
