//go:build !linux

// Package procgroup puts a child command in its own process group so
// cancellation and parent exit reap its descendants too.
package procgroup

import (
	"os"
	"os/exec"
)

// Prepare changes nothing off Linux.
func Prepare(*exec.Cmd) {}

// Kill kills the process of cmd. Off Linux there is no process group to kill.
func Kill(cmd *exec.Cmd) error {
	if cmd.Process == nil {
		return nil
	}
	if err := cmd.Process.Kill(); err != nil && err != os.ErrProcessDone {
		return err
	}
	return nil
}
