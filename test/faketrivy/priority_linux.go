//go:build linux

package main

import "golang.org/x/sys/unix"

func effectivePriorities() (nice, ioClass int) {
	prio, err := unix.Getpriority(unix.PRIO_PROCESS, 0)
	if err != nil {
		return 0, 0
	}
	// Linux getpriority returns 20-nice; convert to the user-visible nice value.
	nice = 20 - prio
	r0, _, errno := unix.Syscall(unix.SYS_IOPRIO_GET, 1, 0, 0)
	if errno != 0 {
		return nice, 0
	}
	return nice, int(r0>>13) & 0x7
}
