//go:build windows

package main

import "syscall"

const (
	processQueryLimitedInformation = 0x1000
	stillActive                    = 259 // STILL_ACTIVE, from GetExitCodeProcess
)

// processAlive reports whether pid refers to a live process.
//
// os.FindProcess always succeeds on Windows, so liveness is probed with
// OpenProcess plus GetExitCodeProcess: a handle can only be opened for a process
// that still exists, and its exit code reveals whether it has finished.
func processAlive(pid int) bool {
	if pid <= 0 {
		return false
	}
	h, err := syscall.OpenProcess(processQueryLimitedInformation, false, uint32(pid))
	if err != nil {
		return false
	}
	defer syscall.CloseHandle(h)

	var code uint32
	if err := syscall.GetExitCodeProcess(h, &code); err != nil {
		// The handle opened, so the process object exists; treat an unreadable
		// exit code as alive rather than risk refusing a real reload.
		return true
	}
	return code == stillActive
}
