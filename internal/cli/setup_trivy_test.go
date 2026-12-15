package cli

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"kedgr/internal/agent"
)

func multiServerDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	base := "project: shop\nnetwork: p5net\napps:\n  api:\n    kind: image\n    image: alpine\n    roles:\n      web: {}\n"
	overlay := "servers:\n  pg:\n    ssh: ops@pg\n    address: 172.31.250.10\n    agent: true\n  api1:\n    ssh: ops@api1\n    address: 172.31.250.11\n"
	if err := os.WriteFile(filepath.Join(dir, "kedgr.yml"), []byte(base), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "kedgr.p5.yml"), []byte(overlay), 0o600); err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestSetupTrivyUsageBeforeResolution(t *testing.T) {
	singleDir := projectDir(t)
	clusterDir := multiServerDir(t)
	cases := []struct {
		name string
		args []string
		want string
	}{
		{"hour without enable", []string{"-e", "p5", "--host", "ops@s1", "--manifest-dir", singleDir, "--trivy-hour", "2"}, "--trivy-hour requires --enable-trivy"},
		{"hour with disable", []string{"-e", "p5", "--host", "ops@s1", "--manifest-dir", singleDir, "--disable-trivy", "--trivy-hour", "2"}, "--trivy-hour requires --enable-trivy"},
		{"enable and disable", []string{"-e", "p5", "--host", "ops@s1", "--manifest-dir", singleDir, "--enable-trivy", "--disable-trivy"}, "cannot combine --enable-trivy and --disable-trivy"},
		{"repeated hour", []string{"-e", "p5", "--host", "ops@s1", "--manifest-dir", singleDir, "--enable-trivy", "--trivy-hour", "2", "--trivy-hour", "3"}, "--trivy-hour"},
		{"hour out of range", []string{"-e", "p5", "--host", "ops@s1", "--manifest-dir", singleDir, "--enable-trivy", "--trivy-hour", "24"}, "trivy hour"},
		{"negative hour", []string{"-e", "p5", "--host", "ops@s1", "--manifest-dir", singleDir, "--enable-trivy", "--trivy-hour", "-1"}, "trivy hour"},
		{"plus hour", []string{"-e", "p5", "--host", "ops@s1", "--manifest-dir", singleDir, "--enable-trivy", "--trivy-hour", "+2"}, "trivy hour"},
		{"decimal fraction hour", []string{"-e", "p5", "--host", "ops@s1", "--manifest-dir", singleDir, "--enable-trivy", "--trivy-hour", "2.0"}, "trivy hour"},
		{"cron expression", []string{"-e", "p5", "--host", "ops@s1", "--manifest-dir", singleDir, "--enable-trivy", "--trivy-hour", "0 2 * * *"}, "trivy hour"},
		{"empty hour", []string{"-e", "p5", "--host", "ops@s1", "--manifest-dir", singleDir, "--enable-trivy", "--trivy-hour", ""}, "trivy hour"},
		{"enable with remove", []string{"-e", "p5", "--host", "ops@s1", "--manifest-dir", singleDir, "--remove", "--enable-trivy"}, "--enable-trivy cannot be used with --remove"},
		{"disable with remove", []string{"-e", "p5", "--host", "ops@s1", "--manifest-dir", singleDir, "--remove", "--disable-trivy"}, "--disable-trivy cannot be used with --remove"},
		{"hour with remove", []string{"-e", "p5", "--host", "ops@s1", "--manifest-dir", singleDir, "--remove", "--trivy-hour", "2"}, "--trivy-hour cannot be used with --remove"},
		{"enable with leave", []string{"-e", "p5", "--server", "api1", "--manifest-dir", clusterDir, "--leave", "--enable-trivy"}, "--enable-trivy cannot be used with --leave"},
		{"disable with leave", []string{"-e", "p5", "--server", "api1", "--manifest-dir", clusterDir, "--leave", "--disable-trivy"}, "--disable-trivy cannot be used with --leave"},
		{"enable with cluster-secret", []string{"-e", "p5", "--host", "ops@s1", "--manifest-dir", singleDir, "--cluster-secret", "HOOK", "--enable-trivy"}, "--enable-trivy cannot be used with --cluster-secret"},
		{"disable with cluster-secret", []string{"-e", "p5", "--host", "ops@s1", "--manifest-dir", singleDir, "--cluster-secret", "HOOK", "--disable-trivy"}, "--disable-trivy cannot be used with --cluster-secret"},
		{"cluster enable with --server node", []string{"-e", "p5", "--server", "api1", "--manifest-dir", clusterDir, "--enable-trivy"}, "cluster"},
		{"cluster enable with --server agent", []string{"-e", "p5", "--server", "pg", "--manifest-dir", clusterDir, "--enable-trivy"}, "cluster"},
		{"cluster disable with --host", []string{"-e", "p5", "--host", "ops@pg", "--manifest-dir", clusterDir, "--disable-trivy"}, "cluster"},
		{"cluster enable with --local", []string{"-e", "p5", "--local", "--manifest-dir", clusterDir, "--enable-trivy"}, "cluster"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			server := installedServer(t, "ops@s1")
			made := withSetupRunner(t, server)
			code, out, errout := runSetupCmd(tc.args...)
			if code != 2 || out != "" || made[0] != nil {
				t.Fatalf("exit %d, stdout %q, runner %v, stderr %q", code, out, made, errout)
			}
			if !strings.Contains(errout, "usage: kedgr setup") || !strings.Contains(errout, tc.want) {
				t.Fatalf("stderr = %q, want usage and %q", errout, tc.want)
			}
		})
	}
}

func TestSetupTrivyPreservesAndDisables(t *testing.T) {
	server := &clusterCLIServer{setupServer: installedServer(t, "ops@s1")}
	withClusterCLIServer(t, server)
	base := []string{"-e", "p5", "--host", "ops@s1", "--manifest-dir", projectDir(t), "--json"}
	run := func(extra ...string) (agent.File, map[string]any) {
		t.Helper()
		code, out, errout := runSetupCmd(append(slices.Clone(base), extra...)...)
		if code != 0 || errout != "" {
			t.Fatalf("setup %v: exit %d, stderr %q\nstdout:\n%s", extra, code, errout, out)
		}
		file, err := agent.ParseFile([]byte(server.config))
		if err != nil {
			t.Fatalf("parse agent.json: %v\n%s", err, server.config)
		}
		var raw map[string]any
		if err := json.Unmarshal([]byte(server.config), &raw); err != nil {
			t.Fatal(err)
		}
		cluster, _ := raw["cluster"].(map[string]any)
		return file, cluster
	}

	// 1. First enable defaults to hour 2.
	f, rawCluster := run("--enable-trivy")
	if f.Cluster.Trivy == nil || f.Cluster.Trivy.Hour != 2 {
		t.Fatalf("first enable: got %+v, want hour 2", f.Cluster.Trivy)
	}
	if _, ok := rawCluster["trivy"]; !ok {
		t.Fatalf("raw cluster missing trivy: %v", rawCluster)
	}

	// 2. No-flag rerun preserves hour 2.
	f, _ = run()
	if f.Cluster.Trivy == nil || f.Cluster.Trivy.Hour != 2 {
		t.Fatalf("no-flag rerun: got %+v, want hour 2", f.Cluster.Trivy)
	}

	// 3. Change hour to 0 (midnight).
	f, _ = run("--enable-trivy", "--trivy-hour", "0")
	if f.Cluster.Trivy == nil || f.Cluster.Trivy.Hour != 0 {
		t.Fatalf("hour 0: got %+v, want hour 0", f.Cluster.Trivy)
	}

	// 4. --enable-trivy without hour preserves saved hour 0.
	f, _ = run("--enable-trivy")
	if f.Cluster.Trivy == nil || f.Cluster.Trivy.Hour != 0 {
		t.Fatalf("enable without hour: got %+v, want preserved hour 0", f.Cluster.Trivy)
	}

	// 5. No-flag rerun preserves hour 0.
	f, _ = run()
	if f.Cluster.Trivy == nil || f.Cluster.Trivy.Hour != 0 {
		t.Fatalf("no-flag rerun at 0: got %+v, want hour 0", f.Cluster.Trivy)
	}

	// 6. Change hour to 23.
	f, _ = run("--enable-trivy", "--trivy-hour", "23")
	if f.Cluster.Trivy == nil || f.Cluster.Trivy.Hour != 23 {
		t.Fatalf("hour 23: got %+v, want hour 23", f.Cluster.Trivy)
	}

	// 7. Disable removes trivy from agent.json.
	f, rawCluster = run("--disable-trivy")
	if f.Cluster.Trivy != nil {
		t.Fatalf("disable: got %+v, want nil", f.Cluster.Trivy)
	}
	if _, ok := rawCluster["trivy"]; ok {
		t.Fatalf("disable left trivy key in agent.json: %v", rawCluster)
	}

	// 8. No-flag rerun after disable stays disabled.
	f, _ = run()
	if f.Cluster.Trivy != nil {
		t.Fatalf("no-flag after disable: got %+v, want nil", f.Cluster.Trivy)
	}

	// 9. Re-enable without hour defaults to 2 again.
	f, _ = run("--enable-trivy")
	if f.Cluster.Trivy == nil || f.Cluster.Trivy.Hour != 2 {
		t.Fatalf("re-enable: got %+v, want default hour 2", f.Cluster.Trivy)
	}
}
