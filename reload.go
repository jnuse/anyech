package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// pidFileName sits next to the executable so "anyech reload" run from the same
// folder finds the running instance without any user configuration.
const pidFileName = "anyech.pid"

func exeDirPath(name string) (string, error) {
	exe, err := os.Executable()
	if err != nil {
		return "", err
	}
	// Resolve symlinks so a symlinked binary still finds its siblings.
	if resolved, err := filepath.EvalSymlinks(exe); err == nil {
		exe = resolved
	}
	return filepath.Join(filepath.Dir(exe), name), nil
}

func pidFilePath() (string, error) { return exeDirPath(pidFileName) }
func reloadMarkerPath() (string, error) {
	return exeDirPath(pidFileName + ".reload")
}

// writePIDFile records the current process so "anyech reload" can find it.
func writePIDFile() (string, error) {
	path, err := pidFilePath()
	if err != nil {
		return "", err
	}
	if err := os.WriteFile(path, []byte(strconv.Itoa(os.Getpid())), 0o644); err != nil {
		return "", err
	}
	return path, nil
}

func removePIDFile() {
	if path, err := pidFilePath(); err == nil {
		os.Remove(path)
	}
}

func readPIDFile() (int, error) {
	path, err := pidFilePath()
	if err != nil {
		return 0, err
	}
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return 0, fmt.Errorf("no running anyech found (missing %s)", filepath.Base(path))
		}
		return 0, err
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(data)))
	if err != nil {
		return 0, fmt.Errorf("corrupt %s: %w", filepath.Base(path), err)
	}
	return pid, nil
}

// sendReload asks the running instance to re-read its config file.
//
// A marker file is used rather than a signal because SIGHUP does not exist on
// Windows, and a file works identically everywhere. The server polls for the
// marker at a short interval and removes it once handled, so repeated reloads
// are safe.
func sendReload() error {
	pid, err := readPIDFile()
	if err != nil {
		return err
	}
	if !processAlive(pid) {
		removePIDFile()
		return fmt.Errorf("anyech is not running (stale pid %d)", pid)
	}
	marker, err := reloadMarkerPath()
	if err != nil {
		return err
	}
	if err := os.WriteFile(marker, []byte(strconv.Itoa(pid)), 0o644); err != nil {
		return fmt.Errorf("request reload: %w", err)
	}
	return nil
}

// watchReload fires the returned channel whenever a reload is requested.
func watchReload() <-chan struct{} {
	ch := make(chan struct{}, 1)
	marker, err := reloadMarkerPath()
	if err != nil {
		return ch
	}
	go func() {
		ticker := time.NewTicker(300 * time.Millisecond)
		defer ticker.Stop()
		for range ticker.C {
			if _, err := os.Stat(marker); err != nil {
				continue
			}
			os.Remove(marker)
			select {
			case ch <- struct{}{}:
			default: // a reload is already pending; coalesce
			}
		}
	}()
	return ch
}
