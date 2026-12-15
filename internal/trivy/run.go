package trivy

import (
	"errors"
	"path/filepath"
	"strings"
	"time"
)

const (
	RunTimeout    = 60 * time.Minute
	UpdateTimeout = 10 * time.Minute
	ScanTimeout   = 15 * time.Minute

	childSentinel = "__kedgr_trivy_child"

	priorityFailure = 125
	execFailure     = 126
	argFailure      = 2

	statusPriorityFailed byte = 'P'
	statusExecFailed     byte = 'E'
	statusInvalidArgs    byte = 'A'
)

var (
	ErrPriority      = errors.New("priority")
	ErrDatabase      = errors.New("database")
	ErrTimeout       = errors.New("timeout")
	ErrOutputLimit   = errors.New("output limit")
	ErrStorage       = errors.New("unavailable storage")
	ErrInvocation    = errors.New("scanner invocation failed")
	ErrInvalidReport = errors.New("invalid report")
	errLinuxOnly     = errors.New("trivy scanning requires linux")
)

func validAbsPath(p string) bool {
	return p != "" && filepath.IsAbs(p) && filepath.Clean(p) == p && validText(p, 4096, false)
}

func validUnixSocketURI(uri string) bool {
	if !strings.HasPrefix(uri, "unix://") {
		return false
	}
	return validAbsPath(strings.TrimPrefix(uri, "unix://"))
}

func validFlagTimeout(text string) bool {
	if !validText(text, 32, false) {
		return false
	}
	d, err := time.ParseDuration(text)
	return err == nil && d > 0 && d <= RunTimeout
}

func validateChildArgs(args []string) bool {
	if len(args) == 16 &&
		args[0] == "image" &&
		args[1] == "--download-db-only" &&
		args[2] == "--cache-dir" && validAbsPath(args[3]) &&
		args[4] == "--docker-host" && validUnixSocketURI(args[5]) &&
		args[6] == "--config" && validAbsPath(args[7]) &&
		args[8] == "--ignorefile" && validAbsPath(args[9]) &&
		args[10] == "--parallel" && args[11] == "1" &&
		args[12] == "--skip-version-check" &&
		args[13] == "--disable-telemetry" &&
		args[14] == "--timeout" && validFlagTimeout(args[15]) {
		return true
	}
	if len(args) == 26 &&
		args[0] == "image" &&
		args[1] == "--image-src" && args[2] == "docker" &&
		args[3] == "--scanners" && args[4] == "vuln" &&
		args[5] == "--format" && args[6] == "json" &&
		args[7] == "--exit-code" && args[8] == "0" &&
		args[9] == "--skip-db-update" &&
		args[10] == "--list-all-pkgs=false" &&
		args[11] == "--cache-dir" && validAbsPath(args[12]) &&
		args[13] == "--docker-host" && validUnixSocketURI(args[14]) &&
		args[15] == "--config" && validAbsPath(args[16]) &&
		args[17] == "--ignorefile" && validAbsPath(args[18]) &&
		args[19] == "--parallel" && args[20] == "1" &&
		args[21] == "--skip-version-check" &&
		args[22] == "--disable-telemetry" &&
		args[23] == "--timeout" && validFlagTimeout(args[24]) &&
		imageDigest.MatchString(args[25]) {
		return true
	}
	return false
}
