// Command faketrivy is a controlled Trivy substitute for tests and the WSL end-to-end harness.
// It accepts only the intended database-update and image-scan argument forms, records each
// invocation under FAKETRIVY_DIR, and returns fixture-driven reports. It is a test tool.
// Production binaries never import it.
package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"kedgr/internal/trivy"
)

const fixtureEnv = "FAKETRIVY_DIR"

// defaultDir is set only by the isolated e2e build's linker flags.
var defaultDir string

type invocation struct {
	Args       []string `json:"args"`
	ImageID    string   `json:"image_id"`
	Nice       int      `json:"nice"`
	IOClass    int      `json:"io_class"`
	Generation int      `json:"generation"`
}

type fixtureResult struct {
	Mode     string          `json:"mode"`
	Findings []trivy.Finding `json:"findings"`
}

var imageDigest = regexp.MustCompile(`^sha256:[a-f0-9]{64}$`)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	dir := os.Getenv(fixtureEnv)
	if dir == "" {
		dir = defaultDir
	}
	if dir == "" {
		fmt.Fprintln(stderr, "FAKETRIVY_DIR is required")
		return 2
	}
	kind, imageID, err := parseArgs(args)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	result, generation, err := loadFixture(dir, imageID)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	nice, ioClass := effectivePriorities()
	if err := recordInvocation(dir, invocation{
		Args:       append([]string(nil), args...),
		ImageID:    imageID,
		Nice:       nice,
		IOClass:    ioClass,
		Generation: generation,
	}); err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	if kind == "update" {
		if result.Mode == "blocked" {
			if err := waitBlocked(dir); err != nil {
				fmt.Fprintln(stderr, err)
				return 1
			}
		}
		return 0
	}
	return emitScan(stdout, stderr, dir, imageID, result)
}

func parseArgs(args []string) (kind, imageID string, err error) {
	if len(args) == 0 || args[0] != "image" {
		return "", "", fmt.Errorf("unexpected command")
	}
	if hasFlag(args, "--download-db-only") {
		if err := matchUpdate(args); err != nil {
			return "", "", err
		}
		return "update", "", nil
	}
	id, err := matchScan(args)
	if err != nil {
		return "", "", err
	}
	return "scan", id, nil
}

func matchUpdate(args []string) error {
	want := []string{
		"image", "--download-db-only",
		"--cache-dir", "",
		"--docker-host", "",
		"--config", "",
		"--ignorefile", "",
		"--parallel", "1",
		"--skip-version-check", "--disable-telemetry",
		"--timeout", "",
	}
	if err := matchForm(args, want); err != nil {
		return err
	}
	return validateHostAndTimeout(args)
}

func matchScan(args []string) (string, error) {
	want := []string{
		"image",
		"--image-src", "docker",
		"--scanners", "vuln",
		"--format", "json",
		"--exit-code", "0",
		"--skip-db-update",
		"--list-all-pkgs=false",
		"--cache-dir", "",
		"--docker-host", "",
		"--config", "",
		"--ignorefile", "",
		"--parallel", "1",
		"--skip-version-check", "--disable-telemetry",
		"--timeout", "",
		"",
	}
	if err := matchForm(args, want); err != nil {
		return "", err
	}
	if err := validateHostAndTimeout(args); err != nil {
		return "", err
	}
	id := args[len(args)-1]
	if !imageDigest.MatchString(id) {
		return "", fmt.Errorf("unexpected command")
	}
	return id, nil
}

// matchForm checks args against want. Empty want entries are nonempty value slots.
func matchForm(args, want []string) error {
	if len(args) != len(want) {
		return fmt.Errorf("unexpected command")
	}
	for i, w := range want {
		if w == "" {
			if args[i] == "" || strings.HasPrefix(args[i], "-") {
				return fmt.Errorf("unexpected command")
			}
			continue
		}
		if args[i] != w {
			return fmt.Errorf("unexpected command")
		}
	}
	return nil
}

func validateHostAndTimeout(args []string) error {
	host, ok := flagValue(args, "--docker-host")
	if !ok || !validDockerHost(host) {
		return fmt.Errorf("unexpected command")
	}
	timeout, ok := flagValue(args, "--timeout")
	if !ok {
		return fmt.Errorf("unexpected command")
	}
	d, err := time.ParseDuration(timeout)
	if err != nil || d <= 0 {
		return fmt.Errorf("unexpected command")
	}
	return nil
}

func flagValue(args []string, name string) (string, bool) {
	for i := 0; i+1 < len(args); i++ {
		if args[i] == name {
			return args[i+1], true
		}
	}
	return "", false
}

func validDockerHost(v string) bool {
	const prefix = "unix://"
	if !strings.HasPrefix(v, prefix) {
		return false
	}
	path := v[len(prefix):]
	return path != "" && filepath.IsAbs(path)
}

func hasFlag(args []string, name string) bool {
	for _, a := range args {
		if a == name {
			return true
		}
	}
	return false
}

func loadFixture(dir, imageID string) (fixtureResult, int, error) {
	name := filepath.Join(dir, "result.json")
	if imageID != "" {
		override := filepath.Join(dir, "image-"+strings.TrimPrefix(imageID, "sha256:")+".json")
		if _, err := os.Stat(override); err == nil {
			name = override
		} else if !os.IsNotExist(err) {
			return fixtureResult{}, 0, err
		}
	}
	data, err := os.ReadFile(name)
	if err != nil {
		return fixtureResult{}, 0, err
	}
	var result fixtureResult
	if err := json.Unmarshal(data, &result); err != nil {
		return fixtureResult{}, 0, err
	}
	switch result.Mode {
	case "clean", "vulnerable", "malformed", "failed", "blocked", "oversized":
	default:
		return fixtureResult{}, 0, fmt.Errorf("unknown fixture mode %q", result.Mode)
	}
	if result.Findings == nil {
		result.Findings = []trivy.Finding{}
	}
	genData, err := os.ReadFile(filepath.Join(dir, "generation"))
	if err != nil {
		return fixtureResult{}, 0, err
	}
	generation, err := strconv.Atoi(strings.TrimSpace(string(genData)))
	if err != nil {
		return fixtureResult{}, 0, err
	}
	return result, generation, nil
}

func recordInvocation(dir string, inv invocation) error {
	path := filepath.Join(dir, "invocations.json")
	var all []invocation
	data, err := os.ReadFile(path)
	if err == nil {
		if err := json.Unmarshal(data, &all); err != nil {
			return err
		}
	} else if !os.IsNotExist(err) {
		return err
	}
	all = append(all, inv)
	out, err := json.Marshal(all)
	if err != nil {
		return err
	}
	return os.WriteFile(path, out, 0o600)
}

func emitScan(stdout, stderr io.Writer, dir, imageID string, result fixtureResult) int {
	switch result.Mode {
	case "failed":
		fmt.Fprintln(stderr, "scan failed")
		return 1
	case "malformed":
		fmt.Fprint(stdout, `{"SchemaVersion":2,"ArtifactType":`)
		return 0
	case "oversized":
		buf := bytes.Repeat([]byte("x"), trivy.MaxStdoutBytes+1)
		_, _ = stdout.Write(buf)
		return 0
	case "blocked":
		if err := waitBlocked(dir); err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		fallthrough
	case "clean", "vulnerable":
		report, err := buildReport(imageID, result.Findings)
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		_, _ = stdout.Write(report)
		if len(report) == 0 || report[len(report)-1] != '\n' {
			fmt.Fprintln(stdout)
		}
		return 0
	default:
		fmt.Fprintln(stderr, "unknown fixture mode")
		return 1
	}
}

func buildReport(imageID string, findings []trivy.Finding) ([]byte, error) {
	type vuln struct {
		VulnerabilityID  string `json:"VulnerabilityID"`
		PkgName          string `json:"PkgName"`
		InstalledVersion string `json:"InstalledVersion"`
		FixedVersion     string `json:"FixedVersion,omitempty"`
		Severity         string `json:"Severity"`
	}
	type result struct {
		Target          string `json:"Target"`
		Class           string `json:"Class"`
		Type            string `json:"Type"`
		Vulnerabilities []vuln `json:"Vulnerabilities"`
	}
	report := map[string]any{
		"SchemaVersion": 2,
		"ArtifactType":  "container_image",
		"Metadata":      map[string]any{"ImageID": imageID},
	}
	if len(findings) == 0 {
		return json.Marshal(report)
	}
	vulns := make([]vuln, 0, len(findings))
	for _, f := range findings {
		vulns = append(vulns, vuln{
			VulnerabilityID:  f.Advisory,
			PkgName:          f.Package,
			InstalledVersion: f.Installed,
			FixedVersion:     f.Fixed,
			Severity:         f.Severity,
		})
	}
	report["Results"] = []result{{
		Target:          imageID,
		Class:           "os-pkgs",
		Type:            "alpine",
		Vulnerabilities: vulns,
	}}
	return json.Marshal(report)
}

func waitBlocked(dir string) error {
	addrData, err := os.ReadFile(filepath.Join(dir, "block.addr"))
	if err != nil {
		return err
	}
	addr := strings.TrimSpace(string(addrData))
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		return err
	}
	defer conn.Close()
	if _, err := io.WriteString(conn, "entered\n"); err != nil {
		return err
	}
	line, err := bufio.NewReader(conn).ReadString('\n')
	if err != nil {
		return err
	}
	if strings.TrimSpace(line) != "release" {
		return fmt.Errorf("blocked release = %q", line)
	}
	return nil
}
