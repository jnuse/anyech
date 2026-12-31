package main

// Sampling of coarse runtime state onto the same trace timeline.
//
// These are counters, not aggregates of application behaviour: they are written
// once per interval so that growth (goroutines, heap, file descriptors) is
// visible on the same time axis as request events. Without them a leak is only
// noticeable after the process is already unusable.

import (
	"os"
	"runtime"
	"runtime/debug"
	"time"
)

// goroutineThreadID returns a stable-per-goroutine identifier used as the trace
// thread id. Go does not export the goroutine id, so it is taken from the
// runtime.Stack header ("goroutine 123 [running]:"). This is only used for
// display grouping, never for control flow.
func goroutineThreadID() int64 {
	var buf [64]byte
	n := runtime.Stack(buf[:], false)
	// Parse the decimal id after "goroutine ".
	const prefix = "goroutine "
	b := buf[:n]
	if len(b) <= len(prefix) {
		return 0
	}
	var id int64
	for _, c := range b[len(prefix):] {
		if c < '0' || c > '9' {
			break
		}
		id = id*10 + int64(c-'0')
	}
	return id
}

// sampleRuntime writes runtime counters on a fixed period until the tracer is
// closed. Sampling stops with the tracer, so a disabled trace costs nothing.
func (t *tracer) sampleRuntime() {
	// The sample period is fixed at construction; a reload keeps the existing
	// sampling goroutine rather than restarting it.
	ticker := time.NewTicker(t.cfg.samplePeriod)
	defer ticker.Stop()

	var lastGC uint32
	start := time.Now()
	for {
		select {
		case <-t.selfStop:
			return
		case <-ticker.C:
		}

		var ms runtime.MemStats
		runtime.ReadMemStats(&ms)

		t.Counter("goroutines", runtime.NumGoroutine())
		t.Counter("heap_alloc_mb", float64(ms.HeapAlloc)/(1<<20))
		t.Counter("heap_objects", ms.HeapObjects)
		t.Counter("sys_mb", float64(ms.Sys)/(1<<20))
		t.Counter("gc_count", ms.NumGC)
		if ms.NumGC != lastGC {
			lastGC = ms.NumGC
			// A GC pause storm is itself a symptom worth seeing next to the
			// request events that triggered it.
			if ms.PauseTotalNs > 0 {
				t.Instant(traceCatRuntime, "gc", map[string]any{
					"num_gc":      ms.NumGC,
					"pause_total": durationString(time.Duration(ms.PauseTotalNs)),
				})
			}
		}
		if n, ok := openFileDescriptors(); ok {
			t.Counter("fd_open", n)
		}

		// Self-monitoring: the recorder reports its own cost, so "is tracing the
		// problem?" is answered by the file itself.
		if stats := t.Stats(); stats != nil {
			stats["uptime"] = durationString(time.Since(start))
			stats["file"] = t.Path()
			t.Instant(traceCatTrace, "trace_stats", stats)
		}
	}
}

// openFileDescriptors reports how many descriptors the process holds, when the
// platform makes that cheaply available.
func openFileDescriptors() (int, bool) {
	entries, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		return 0, false
	}
	return len(entries), true
}

// traceProcessState writes the large one-off facts that make the rest of a trace
// interpretable: build info, GOMAXPROCS, and the resolved configuration.
func (t *tracer) traceProcessState(args map[string]any) {
	if t == nil {
		return
	}
	if args == nil {
		args = map[string]any{}
	}
	args["pid"] = os.Getpid()
	args["gomaxprocs"] = runtime.GOMAXPROCS(0)
	args["go_version"] = runtime.Version()
	args["goos"] = runtime.GOOS
	args["goarch"] = runtime.GOARCH
	if bi, ok := debug.ReadBuildInfo(); ok {
		args["build"] = bi.Main.Version
		for _, s := range bi.Settings {
			if s.Key == "vcs.revision" {
				args["vcs_revision"] = s.Value
			}
		}
	}
	t.Instant(traceCatLifecycle, "process_start", args)
}
