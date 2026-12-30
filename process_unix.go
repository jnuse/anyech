//go:build !windows

package main

import (
	"os"
	"syscall"
)

// processAlive reports whether pid refers to a live process. Signal 0 performs
// error checking without actually delivering anything.
func processAlive(pid int) bool {
	if pid <= 0 {
		return false
	}
	p, err := os.FindProcess(pid)
	if err != nil {
		return false
	}
	return p.Signal(syscall.Signal(0)) == nil
}
