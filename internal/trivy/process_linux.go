//go:build linux

package trivy

import (
	"os"
	"runtime"

	"golang.org/x/sys/unix"
)

const (
	scannerNice      = 19
	ioprioWhoProcess = 1
	ioprioClassIdle  = 3
	ioprioIdleValue  = ioprioClassIdle << 13
	statusFD         = 3
)

// Package-private hooks overridden only inside tests in this package.
var (
	scannerBinary = "/usr/local/lib/kedgr/trivy"
	setNiceFunc   = func() error {
		return unix.Setpriority(unix.PRIO_PROCESS, 0, scannerNice)
	}
	getNiceFunc = func() (int, error) {
		raw, err := unix.Getpriority(unix.PRIO_PROCESS, 0)
		if err != nil {
			return 0, err
		}
		return 20 - raw, nil
	}
	setIOPrioFunc = func() error {
		_, _, errno := unix.Syscall(unix.SYS_IOPRIO_SET, ioprioWhoProcess, 0, uintptr(ioprioIdleValue))
		if errno != 0 {
			return errno
		}
		return nil
	}
	getIOPrioFunc = func() (uintptr, error) {
		val, _, errno := unix.Syscall(unix.SYS_IOPRIO_GET, ioprioWhoProcess, 0, 0)
		if errno != 0 {
			return 0, errno
		}
		return val >> 13, nil
	}
	execBinaryFunc = unix.Exec
)

// Child handles the internal low-priority scanner child invocation. It accepts
// only validated Trivy update and scan argument forms, sets and verifies CPU
// nice 19 and idle I/O priority on the locked OS thread, and execs the fixed
// scanner binary.
func Child(args []string) (handled bool, code int) {
	if len(args) == 0 || args[0] != childSentinel {
		return false, 0
	}
	prepareStatusFD()
	trivyArgs := args[1:]
	if !validateChildArgs(trivyArgs) {
		writeChildStatus(statusInvalidArgs)
		return true, argFailure
	}
	if err := setScannerPriority(); err != nil {
		writeChildStatus(statusPriorityFailed)
		return true, priorityFailure
	}
	argv := make([]string, 0, 1+len(trivyArgs))
	argv = append(argv, scannerBinary)
	argv = append(argv, trivyArgs...)
	if err := execBinaryFunc(scannerBinary, argv, os.Environ()); err != nil {
		writeChildStatus(statusExecFailed)
		return true, execFailure
	}
	return true, execFailure
}

func setScannerPriority() error {
	runtime.LockOSThread()
	if err := setNiceFunc(); err != nil {
		return ErrPriority
	}
	if err := setIOPrioFunc(); err != nil {
		return ErrPriority
	}
	nice, err := getNiceFunc()
	if err != nil || nice != scannerNice {
		return ErrPriority
	}
	ioClass, err := getIOPrioFunc()
	if err != nil || ioClass != ioprioClassIdle {
		return ErrPriority
	}
	return nil
}

func hasStatusPipe() bool {
	var st unix.Stat_t
	return unix.Fstat(statusFD, &st) == nil && st.Mode&unix.S_IFMT == unix.S_IFIFO
}

func prepareStatusFD() {
	if hasStatusPipe() {
		unix.CloseOnExec(statusFD)
	}
}

func writeChildStatus(code byte) {
	if !hasStatusPipe() {
		return
	}
	if _, err := unix.Write(statusFD, []byte{code}); err != nil {
		return
	}
	if err := unix.Close(statusFD); err != nil {
		return
	}
}
