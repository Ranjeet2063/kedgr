//go:build linux

// Package procgroup puts a child command in its own process group so
// cancellation and parent exit reap its descendants too.
package procgroup

import (
	"os/exec"
	"syscall"
)

// Prepare puts cmd in its own process group and asks the kernel to SIGKILL it
// when the starting process dies, so a child cannot outlive its parent.
func Prepare(cmd *exec.Cmd) {
	if cmd.SysProcAttr == nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{}
	}
	cmd.SysProcAttr.Setpgid = true
	cmd.SysProcAttr.Pdeathsig = syscall.SIGKILL
}

// Kill SIGKILLs the process group of cmd, so every process cmd started dies
// with it.
func Kill(cmd *exec.Cmd) error {
	if cmd.Process == nil {
		return nil
	}
	if err := syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL); err != nil && err != syscall.ESRCH {
		return err
	}
	return nil
}
