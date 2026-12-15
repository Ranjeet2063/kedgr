package setup

import (
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"testing"
)

func TestProbeCapturesIngressInspectFailure(t *testing.T) {
	for _, tc := range []struct{ name, inspect, want string }{
		{"failure with stderr", `echo '[{"Subnet":"10.1.0.0/24"}]'; echo 'daemon timed out' >&2; exit 1`, "ingress_error=daemon timed out"},
		{"failure without stderr", `exit 1`, "ingress_error=inspect exited 1"},
		{"successful empty IPAM", `echo '[]'`, "ingress_subnets=[]"},
		{"successful IPAM with warning", `echo 'warning' >&2; echo '[{"Subnet":"10.1.0.0/24"}]'`, `ingress_subnets=[{"Subnet":"10.1.0.0/24"}]`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, tools := shellFixture(t)
			shellTool(t, tools, "ip", `echo "2: eth0 inet 192.168.50.5/24 scope global eth0"`)
			shellTool(t, tools, "systemctl", `case "$1" in is-active) echo active;; is-enabled) echo enabled;; esac`)
			shellTool(t, tools, "docker", `case "$1 $2" in
				"info --format") echo 'active true';;
				"network inspect") case "$*" in *ingress) `+tc.inspect+`;; *) echo 'overlay swarm true p5net [{"Subnet":"172.20.0.0/24"}]';; esac;;
				*) echo 'Docker version 29.9.3, build test';;
			esac`)
			script, _, _ := strings.Cut(fmt.Sprintf(probeScript, shellQuote("p5net")), "f=/etc/kedgr/agent.json")
			cmd := exec.Command("sh", "-c", script+"\nexit 0\n")
			cmd.Env = append(os.Environ(), "PATH="+tools+":"+os.Getenv("PATH"))
			out, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("probe: %v: %s", err, out)
			}
			if !strings.Contains(string(out), tc.want+"\n") {
				t.Errorf("probe output = %q, want %q", out, tc.want)
			}
			if tc.name == "failure with stderr" && strings.Contains(string(out), "ingress_subnets=") {
				t.Errorf("failed inspect supplied subnet: %q", out)
			}
		})
	}
}

func TestProbePreservesDockerBuildJSON(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("requires sh")
	}
	const buildJSON = `"6a43e3d" "Docker Engine\\Community"`
	var buildLine string
	for _, line := range strings.Split(fmt.Sprintf(probeScript, shellQuote("p5net")), "\n") {
		if strings.Contains(line, "docker_build=") {
			buildLine = line
			break
		}
	}
	if buildLine == "" {
		t.Fatal("Docker build query missing")
	}
	cmd := exec.Command("sh", "-c", "docker() { printf '%s\\n' "+shellQuote(buildJSON)+"; }; t=; "+buildLine)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("build probe: %v: %s", err, out)
	}
	if want := "docker_build=" + buildJSON + "\n"; string(out) != want {
		t.Fatalf("build probe output = %q, want %q; preserve JSON bytes with fixed-format printf", out, want)
	}
	f := ParseFacts("docker_version=29.9.3\n" + string(out))
	if _, ok := f.DockerBuild(); ok || f.DockerBuildRead {
		t.Fatal("platform grammar accepted a literal backslash")
	}
}

func TestProbePreservesNetworkOptionsJSON(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("requires sh")
	}
	const optionsJSON = `{"encrypted":"","other":"back\\slash"}`
	var optionsLine string
	for _, line := range strings.Split(fmt.Sprintf(probeScript, shellQuote("p5net")), "\n") {
		if strings.Contains(line, "network_options=") {
			optionsLine = line
			break
		}
	}
	if optionsLine == "" {
		t.Fatal("network options query missing")
	}
	cmd := exec.Command("sh", "-c", "docker() { printf '%s\\n' "+shellQuote(optionsJSON)+"; }; t=; "+optionsLine)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("options probe: %v: %s", err, out)
	}
	if want := "network_options=" + optionsJSON + "\n"; string(out) != want {
		t.Fatalf("options probe output=%q want %q", out, want)
	}
	if got := ParseFacts(string(out)).NetworkOptions["other"]; got != `back\slash` {
		t.Fatalf("option=%q", got)
	}
}

func TestProbeEmitsClockAndZone(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("requires sh")
	}
	_, tail, ok := strings.Cut(fmt.Sprintf(probeScript, shellQuote("p5net")), "f=/etc/kedgr/agent.json")
	if !ok {
		t.Fatal("probe tail missing")
	}
	cmd := exec.Command("sh", "-c", "f=/etc/kedgr/agent.json"+tail)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("probe tail: %v: %s", err, out)
	}
	f := ParseFacts(string(out))
	if f.ServerTime.IsZero() || f.ZoneOffset == "" || f.ZoneAbbr == "" {
		t.Fatalf("missing clock/zone from real probe: time=%v off=%q abbr=%q\nraw:\n%s", f.ServerTime, f.ZoneOffset, f.ZoneAbbr, out)
	}
}
