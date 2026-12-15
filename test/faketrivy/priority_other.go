//go:build !linux

package main

func effectivePriorities() (nice, ioClass int) {
	return 0, 0
}
