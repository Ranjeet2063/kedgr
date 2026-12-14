package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"kedgr/internal/agent"
	"kedgr/internal/setup"
	"kedgr/internal/state"
)

func writtenHostConfig(t *testing.T, srv *setupServer) agent.File {
	t.Helper()
	var cfg agent.File
	if srv.stagedConfig == "" {
		t.Fatal("no agent.json was written")
	}
	if err := json.Unmarshal([]byte(srv.stagedConfig), &cfg); err != nil {
		t.Fatal(err)
	}
	return cfg
}

func TestMigrateHostServer(t *testing.T) {
	for _, tc := range []struct {
		name, host, server string
		listen             bool
	}{
		{"matched name", "op@c", "pi", true},
		{"matched default address", "op@c", "pi", false},
		{"unmatched", "other@c", "", true},
		{"no normalization", "op@C", "", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			row := movingRow()
			var err error
			row.KeyID, err = state.KeyIDOfBytes(bytes.Repeat([]byte{7}, 32))
			if err != nil {
				t.Fatal(err)
			}
			_, srv, cfg := migrateCommandFixture(t, row)
			srv.handoffState, err = setup.EncodeHandoffState(state.HandoffProbe{KeyID: row.KeyID, Tokens: []state.FileToken{{Name: "admin", Digest: strings.Repeat("d", 64), Scope: "admin"}}})
			if err != nil {
				t.Fatal(err)
			}
			args := []string{"-e", "dev", "--host", tc.host, "--config", cfg, "--manifest-dir", manifestWithServers(t, "pi op@c 172.31.250.10"), "--json"}
			if tc.listen {
				args = append(args, "--listen", "172.31.250.10:7710")
			}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			srv.onConfig = cancel
			var stdout, stderr bytes.Buffer
			code := runMigrateWithContext(ctx, args, &stdout, &stderr)
			out, errs := stdout.String(), stderr.String()
			// Cancel at the configuration write so this fixture needs no destination agent.
			if srv.stagedConfig == "" {
				t.Fatalf("no agent.json: exit %d\n%s\n%s", code, out, errs)
			}
			got := writtenHostConfig(t, srv)
			if got.Server != tc.server || got.Listen != "172.31.250.10:7710" {
				t.Fatalf("agent.json server=%q listen=%q, want server=%q listen=172.31.250.10:7710", got.Server, got.Listen, tc.server)
			}
		})
	}
}

func TestSetupHostServer(t *testing.T) {
	for _, tc := range []struct {
		name, host, server string
		listen             bool
		cluster            bool
	}{
		{"multi-server agent", "op@c", "pi", false, true},
		{"matched name", "op@c", "pi", true, false},
		{"matched default address", "op@c", "pi", false, false},
		{"unmatched", "other@c", "", true, false},
		{"no normalization", "op@C", "", true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := freshServer(t, tc.host)
			withSetupRunner(t, srv)
			servers := []string{"pi op@c 172.31.250.10"}
			if tc.cluster {
				servers = append(servers, "worker op@worker 172.31.250.11")
			}
			args := []string{"-e", "dev", "--host", tc.host, "--config", filepath.Join(t.TempDir(), "config.json"), "--manifest-dir", manifestWithServers(t, servers...), "--json"}
			if tc.listen {
				args = append(args, "--listen", "172.31.250.10:7710")
			}
			code, out, errs := runSetupCmd(args...)
			if code != 0 {
				t.Fatalf("exit %d\n%s\n%s", code, out, errs)
			}
			got := writtenHostConfig(t, srv)
			if got.Server != tc.server || got.Listen != "172.31.250.10:7710" {
				t.Fatalf("agent.json server=%q listen=%q, want server=%q listen=172.31.250.10:7710", got.Server, got.Listen, tc.server)
			}
		})
	}
}

func TestHostServerAmbiguityBeforeRequests(t *testing.T) {
	for _, mode := range []string{"move", "--abort", "--cleanup", "setup"} {
		t.Run(mode, func(t *testing.T) {
			src, srv, cfg := migrateCommandFixture(t, movingRow())
			args := []string{"-e", "dev", "--host", "op@c", "--config", cfg, "--manifest-dir", manifestWithServers(t, "pi op@c 172.31.250.10", "other op@c 172.31.250.11"), "--json"}
			run, usage := runMigrateCmd, migrateUsage
			if mode == "setup" {
				run, usage = runSetupCmd, setupUsage
			} else if mode != "move" {
				args = append(args, mode)
			}
			code, out, errs := run(args...)
			if code != 2 || out != "" || !strings.Contains(errs, usage) || !strings.Contains(errs, "other, pi") || !strings.Contains(errs, "use --server") {
				t.Errorf("exit %d\nstdout %s\nstderr %s", code, out, errs)
			}
			if len(src.requests()) != 0 || len(srv.scripts) != 0 {
				t.Errorf("requests before refusal: agent %v, SSH %v", src.requests(), srv.scripts)
			}
		})
	}
}

func TestHostServerAddressDefaults(t *testing.T) {
	dir := manifestWithServers(t, "pi op@base 172.31.250.11")
	if err := os.WriteFile(filepath.Join(dir, "kedgr.dev.yml"), []byte("servers:\n  pi:\n    ssh: op@c\n    kedgr_address: 172.31.250.10\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{"move", "--abort", "--cleanup", "setup"} {
		t.Run(mode, func(t *testing.T) {
			args := []string{"-e", "dev", "--host", "op@c", "--manifest-dir", dir}
			var name, listen, swarm string
			if mode == "setup" {
				var opts setupCLIFlags
				flags := setupFlagSet(&opts, io.Discard)
				f, _, code := parseSetupFlags(args, io.Discard, flags, &opts)
				if code != 0 || f.hostGiven || !f.serverGiven {
					t.Fatalf("exit %d, flags %+v", code, f)
				}
				name, listen, swarm = f.agentServer, f.defaultListenIP.String(), f.swarmIP.String()
			} else {
				if mode != "move" {
					args = append(args, mode)
				}
				cmd, code := parseMigrate(args, io.Discard)
				if code != 0 {
					t.Fatalf("exit %d", code)
				}
				name, listen, swarm = cmd.agentServer, cmd.defaultListenIP.String(), cmd.swarmIP.String()
			}
			if name != "pi" || listen != "172.31.250.10" || swarm != "172.31.250.11" {
				t.Fatalf("server=%q listen=%q swarm=%q", name, listen, swarm)
			}
		})
	}
}
