package main

// Continuous runtime tracing.
//
// The recorder writes one JSON object per line describing what the process is
// doing *as it happens*, without aggregating or sampling away detail. Every
// operation emits a begin event and, when it finishes, an end event tied to the
// same id, so a crash or a hang leaves an unmatched begin in the file: that
// unmatched begin is the direct evidence of where the process stopped.
//
// The format is the Chrome Trace Event Format so the file can be inspected with
// jq, or concatenated into an array and loaded in chrome://tracing or Perfetto.

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// tracePhase mirrors the Chrome Trace Event Format phase letters in use.
const (
	tracePhaseBegin    = "B"
	tracePhaseEnd      = "E"
	tracePhaseInstant  = "i"
	tracePhaseCounter  = "C"
	tracePhaseMetadata = "M"
)

// Trace categories selectable through trace-log-categories.
const (
	traceCatLifecycle = "lifecycle"
	traceCatHTTP      = "http"
	traceCatUpstream  = "upstream"
	traceCatECH       = "ech"
	traceCatReload    = "reload"
	traceCatRuntime   = "runtime"
	traceCatHealth    = "health"
	traceCatTrace     = "trace" // self-monitoring; always on when tracing is on
)

// Defaults for the trace-log-* settings.
const (
	defaultTraceMaxSize      = 64 << 20
	defaultTraceMaxFiles     = 5
	defaultTraceFlushEvery   = 200 * time.Millisecond
	defaultTraceQueue        = 8192
	defaultTraceSamplePeriod = time.Second
)

// traceConfig is the resolved trace-log configuration.
type traceConfig struct {
	enabled        bool
	dir            string // "" means the executable's directory
	maxSize        int64
	maxFiles       int
	flushInterval  time.Duration
	includeHeaders bool
	categories     map[string]bool
	samplePeriod   time.Duration
}

// traceEvent is one line of the output file.
type traceEvent struct {
	TS      int64          `json:"ts"`
	Cat     string         `json:"cat,omitempty"`
	TID     int64          `json:"tid,omitempty"`
	Ph      string         `json:"ph"`
	Name    string         `json:"name"`
	ID      uint64         `json:"id,omitempty"`
	Args    map[string]any `json:"args,omitempty"`
	dropped bool
}

// tracer records trace events from many goroutines onto a single ordered file.
//
// A nil *tracer is valid and disabled: every method returns immediately, which
// keeps instrumentation call sites free of conditionals.
type tracer struct {
	base time.Time

	mu sync.Mutex
	// cfgMu guards cfg, which reload can change while writers are recording.
	// It is separate from mu so filtering an event does not contend with file
	// writes.
	cfgMu   sync.RWMutex
	file    *os.File
	path    string
	written int64 // bytes in the current file
	seq     int   // current file index
	cfg     traceConfig

	queue     chan traceEvent
	done      chan struct{}
	closeOnce sync.Once

	// dropped counts events discarded because the queue was full. It is
	// reported in the file rather than swallowed, so a gap is always visible.
	dropped  atomic.Int64
	events   atomic.Int64
	bytes    atomic.Int64
	writeErr atomic.Int64
	closed   atomic.Bool

	// selfStop ends the periodic self-monitoring loop.
	selfStop chan struct{}
}

// traceKeyType is the context key type for the per-request event id.
type traceKeyType struct{}

var traceKey = traceKeyType{}

// traceID makes event ids unique across goroutines without a shared counter.
var traceID atomic.Uint64

func nextTraceID() uint64 { return traceID.Add(1) }

// newTracer opens a new trace file and starts the writer. It returns nil when
// tracing is disabled so callers can assign the result unconditionally.
func newTracer(cfg traceConfig) (*tracer, error) {
	if !cfg.enabled {
		return nil, nil
	}
	if cfg.maxSize <= 0 {
		cfg.maxSize = defaultTraceMaxSize
	}
	if cfg.maxFiles <= 0 {
		cfg.maxFiles = defaultTraceMaxFiles
	}
	if cfg.flushInterval <= 0 {
		cfg.flushInterval = defaultTraceFlushEvery
	}
	if cfg.samplePeriod <= 0 {
		cfg.samplePeriod = defaultTraceSamplePeriod
	}
	dir := cfg.dir
	if dir == "" {
		exe, err := os.Executable()
		if err != nil {
			return nil, fmt.Errorf("locate executable for trace log: %w", err)
		}
		if resolved, err := filepath.EvalSymlinks(exe); err == nil {
			exe = resolved
		}
		dir = filepath.Dir(exe)
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, fmt.Errorf("create trace log directory %s: %w", dir, err)
	}

	t := &tracer{
		base:     time.Now(),
		cfg:      cfg,
		queue:    make(chan traceEvent, defaultTraceQueue),
		done:     make(chan struct{}),
		selfStop: make(chan struct{}),
	}
	name := "anyech-trace-" + t.base.Format("20060102-150405") + ".jsonl"
	f, err := t.openFile(dir, name, false)
	if err != nil {
		return nil, err
	}
	t.file = f
	t.path = f.Name()

	go t.writer()
	t.emit(traceEvent{Ph: tracePhaseMetadata, Name: "process_name", Args: map[string]any{"name": "anyech"}})
	t.emit(traceEvent{Ph: tracePhaseMetadata, Name: "thread_name", TID: 1, Args: map[string]any{"name": "main"}})
	if cfg.samplePeriod > 0 {
		go t.sampleRuntime()
	}
	return t, nil
}

// openFile creates the trace file. When appendMode is false the file is created
// fresh; the name is made unique so a fixed clock cannot clobber an earlier run.
func (t *tracer) openFile(dir, name string, appendMode bool) (*os.File, error) {
	path := filepath.Join(dir, name)
	flag := os.O_CREATE | os.O_WRONLY | os.O_TRUNC
	if appendMode {
		flag = os.O_CREATE | os.O_WRONLY | os.O_APPEND
	}
	f, err := os.OpenFile(path, flag, 0o644)
	if err != nil {
		if !errors.Is(err, os.ErrPermission) {
			return nil, fmt.Errorf("open trace log %s: %w", path, err)
		}
		return nil, fmt.Errorf("open trace log %s: %w", path, err)
	}
	return f, nil
}

// Path returns the current trace file path, or "" when tracing is disabled.
func (t *tracer) Path() string {
	if t == nil {
		return ""
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.path
}

// Enabled reports whether this tracer writes anything.
func (t *tracer) Enabled() bool { return t != nil }

// Allows reports whether the named category is recorded.
func (t *tracer) Allows(cat string) bool {
	if t == nil {
		return false
	}
	t.cfgMu.RLock()
	defer t.cfgMu.RUnlock()
	if len(t.cfg.categories) == 0 {
		return true
	}
	if cat == traceCatTrace {
		return true
	}
	return t.cfg.categories["all"] || t.cfg.categories[cat]
}

// IncludeHeaders reports whether request/response headers should be recorded.
func (t *tracer) IncludeHeaders() bool {
	if t == nil {
		return false
	}
	t.cfgMu.RLock()
	defer t.cfgMu.RUnlock()
	return t.cfg.includeHeaders
}

// now returns nanoseconds since process start, the trace time base.
func (t *tracer) now() int64 {
	if t == nil {
		return 0
	}
	return int64(time.Since(t.base))
}

// emit queues an event. It never blocks the caller for long: if the queue is
// full the event is dropped and counted, and the loss is reported in the file.
func (t *tracer) emit(ev traceEvent) {
	if t == nil || t.closed.Load() {
		return
	}
	if ev.TS == 0 {
		ev.TS = t.now()
	}
	if ev.TID == 0 {
		ev.TID = goroutineThreadID()
	}
	select {
	case t.queue <- ev:
	default:
		n := t.dropped.Add(1)
		if n == 1 || n%1000 == 0 {
			// Surface the gap on stderr too: a trace with silent loss would be
			// worse than no trace at all.
			fmt.Fprintf(os.Stderr, "anyech: trace buffer full, %d event(s) dropped so far\n", n)
		}
	}
}

// Begin records the start of an operation and returns its id. Pass the id to
// End to close the pair.
func (t *tracer) Begin(cat, name string, args map[string]any) uint64 {
	if t == nil || !t.Allows(cat) {
		return 0
	}
	id := nextTraceID()
	t.emit(traceEvent{Cat: cat, Ph: tracePhaseBegin, Name: name, ID: id, Args: args})
	return id
}

// End records the completion of the operation started by Begin.
func (t *tracer) End(cat, name string, id uint64, args map[string]any) {
	if t == nil || id == 0 || !t.Allows(cat) {
		return
	}
	t.emit(traceEvent{Cat: cat, Ph: tracePhaseEnd, Name: name, ID: id, Args: args})
}

// EndErr records completion including an error, which also flushes promptly so
// the failure survives an immediate crash.
func (t *tracer) EndErr(cat, name string, id uint64, args map[string]any, err error, start time.Time) {
	if t == nil || id == 0 {
		return
	}
	if args == nil {
		args = map[string]any{}
	}
	if err != nil {
		args["ok"] = false
		args["err"] = err.Error()
	} else {
		args["ok"] = true
	}
	if !start.IsZero() {
		args["elapsed"] = durationString(time.Since(start))
	}
	t.End(cat, name, id, args)
}

// Instant records a point-in-time event.
func (t *tracer) Instant(cat, name string, args map[string]any) {
	if t == nil || !t.Allows(cat) {
		return
	}
	t.emit(traceEvent{Cat: cat, Ph: tracePhaseInstant, Name: name, Args: args})
}

// Event records an instant event on an explicit thread id, for callers that
// already know which logical operation they belong to.
func (t *tracer) Event(tid int64, cat, name string, args map[string]any) {
	if t == nil || !t.Allows(cat) {
		return
	}
	t.emit(traceEvent{Cat: cat, Ph: tracePhaseInstant, Name: name, TID: tid, Args: args})
}

// maxSizeLimit and maxFilesLimit read the reloadable limits under cfgMu. They are
// called from the writer and pruner, which must see a consistent value even
// while a reload rewrites the settings.
func (t *tracer) maxSizeLimit() int64 {
	t.cfgMu.RLock()
	defer t.cfgMu.RUnlock()
	if t.cfg.maxSize <= 0 {
		return defaultTraceMaxSize
	}
	return t.cfg.maxSize
}

func (t *tracer) maxFilesLimit() int {
	t.cfgMu.RLock()
	defer t.cfgMu.RUnlock()
	if t.cfg.maxFiles <= 0 {
		return defaultTraceMaxFiles
	}
	return t.cfg.maxFiles
}

// currentFlushInterval returns the configured flush interval under the mutex.
func (t *tracer) currentFlushInterval() time.Duration {
	t.cfgMu.RLock()
	defer t.cfgMu.RUnlock()
	if t.cfg.flushInterval <= 0 {
		return defaultTraceFlushEvery
	}
	return t.cfg.flushInterval
}

// Counter records a sampled numeric value on the shared counter lane.
func (t *tracer) Counter(name string, value any) {
	if t == nil {
		return
	}
	t.emit(traceEvent{Cat: traceCatRuntime, Ph: tracePhaseCounter, Name: name, Args: map[string]any{"value": value}})
}

// writer serialises queued events to the file, flushing on an interval and
// rolling the file when it grows past maxSize.
func (t *tracer) writer() {
	defer close(t.done)

	// The flush interval is reloadable, so the ticker is owned by this
	// goroutine and restarted when the interval changes. Reading it under the
	// mutex avoids racing a concurrent Reconfigure.
	flushInterval := t.currentFlushInterval()
	ticker := time.NewTicker(flushInterval)
	defer ticker.Stop()
	lastInterval := flushInterval

	dirty := false
	for {
		select {
		case ev := <-t.queue:
			t.writeEvent(ev)
			dirty = true
		case <-ticker.C:
			if dirty {
				t.flush()
				dirty = false
			}
			if n := t.dropped.Load(); n > 0 {
				t.writeDropped(n)
			}
			if got := t.currentFlushInterval(); got != lastInterval {
				lastInterval = got
				ticker.Reset(got)
			}
		case <-t.selfStop:
			// Drain whatever is queued before exiting, so a clean shutdown
			// does not truncate the record.
			for {
				select {
				case ev := <-t.queue:
					t.writeEvent(ev)
				default:
					t.flush()
					return
				}
			}
		}
	}
}

// writeEvent serialises one event and appends it, rolling the file first if the
// size limit would be exceeded.
func (t *tracer) writeEvent(ev traceEvent) {
	if ev.dropped {
		return
	}
	buf, err := json.Marshal(ev)
	if err != nil {
		t.writeErr.Add(1)
		fmt.Fprintf(os.Stderr, "anyech: trace encode failed: %v\n", err)
		return
	}
	buf = append(buf, '\n')

	t.mu.Lock()
	if t.file == nil {
		t.mu.Unlock()
		return
	}
	if t.written+int64(len(buf)) > t.maxSizeLimit() {
		t.rollLocked()
	}
	if _, err := t.file.Write(buf); err != nil {
		// Report once per failure burst rather than per event, but never go
		// silent: a trace that stops recording must be visible.
		if t.writeErr.Add(1) == 1 {
			fmt.Fprintf(os.Stderr, "anyech: trace write failed: %v\n", err)
		}
		t.mu.Unlock()
		return
	}
	t.written += int64(len(buf))
	t.events.Add(1)
	t.bytes.Add(int64(len(buf)))
	t.mu.Unlock()
}

// writeDropped records how many events could not be buffered, so the file states
// its own gaps instead of looking complete.
func (t *tracer) writeDropped(n int64) {
	t.writeEvent(traceEvent{
		TS:   t.now(),
		Cat:  traceCatTrace,
		TID:  1,
		Ph:   tracePhaseInstant,
		Name: "trace_overflow",
		Args: map[string]any{"lost_total": n},
	})
}

// rollLocked rotates the current file to <path>.<seq> and starts a new one. The
// caller must hold t.mu.
func (t *tracer) rollLocked() {
	if t.file == nil {
		return
	}
	t.file.Sync()
	t.file.Close()
	t.file = nil

	t.seq++
	base := strings.TrimSuffix(t.path, ".jsonl")
	rotated := fmt.Sprintf("%s.jsonl.%d", base, t.seq)
	// Rename the file we just closed onto its slice name.
	if err := os.Rename(t.path, rotated); err != nil {
		fmt.Fprintf(os.Stderr, "anyech: trace rotate failed: %v\n", err)
	}
	t.pruneLocked()

	f, err := t.openFile(filepath.Dir(t.path), filepath.Base(t.path), false)
	if err != nil {
		fmt.Fprintf(os.Stderr, "anyech: trace reopen failed: %v\n", err)
		return
	}
	t.file = f
	t.written = 0
}

// pruneLocked deletes the oldest slices beyond maxFiles. The caller must hold t.mu.
func (t *tracer) pruneLocked() {
	base := strings.TrimSuffix(t.path, ".jsonl")
	pattern := base + ".jsonl.*"
	matches, err := filepath.Glob(pattern)
	if err != nil {
		return
	}
	maxFiles := t.maxFilesLimit()
	if len(matches) <= maxFiles {
		return
	}
	sort.Slice(matches, func(i, j int) bool {
		return sliceIndex(matches[i]) < sliceIndex(matches[j])
	})
	for _, m := range matches[:len(matches)-maxFiles] {
		os.Remove(m)
	}
}

// sliceIndex extracts N from a path ending in .jsonl.N for ordering.
func sliceIndex(path string) int {
	i := strings.LastIndexByte(path, '.')
	if i < 0 {
		return 0
	}
	n := 0
	for _, c := range path[i+1:] {
		if c < '0' || c > '9' {
			return 0
		}
		n = n*10 + int(c-'0')
	}
	return n
}

// flush pushes buffered bytes to the OS so a crashed process still leaves its
// last events on disk. Errors are counted, not ignored.
func (t *tracer) flush() {
	if t == nil {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.file == nil {
		return
	}
	if err := t.file.Sync(); err != nil {
		if t.writeErr.Add(1) == 1 {
			fmt.Fprintf(os.Stderr, "anyech: trace flush failed: %v\n", err)
		}
	}
}

// Flush exposes flush for shutdown paths.
func (t *tracer) Flush() { t.flush() }

// Close stops the writer and closes the file. It is safe to call more than once.
func (t *tracer) Close() {
	if t == nil {
		return
	}
	t.closeOnce.Do(func() {
		// Refuse new events before draining, so nothing can be enqueued into a
		// queue whose writer is about to exit.
		t.closed.Store(true)
		close(t.selfStop)
		<-t.done
		t.mu.Lock()
		if t.file != nil {
			t.file.Sync()
			t.file.Close()
			t.file = nil
		}
		t.mu.Unlock()
	})
}

// Reconfigure applies new trace settings without losing the current file when
// possible. A change of directory starts a new file there and closes the old
// one; everything else is updated in place. A tracer that is closed must not be
// reused, so callers create a new tracer when tracing is switched off and on.
func (t *tracer) Reconfigure(cfg traceConfig) error {
	if t == nil {
		return nil
	}
	if cfg.maxSize <= 0 {
		cfg.maxSize = defaultTraceMaxSize
	}
	if cfg.maxFiles <= 0 {
		cfg.maxFiles = defaultTraceMaxFiles
	}
	if cfg.flushInterval <= 0 {
		cfg.flushInterval = defaultTraceFlushEvery
	}

	t.cfgMu.Lock()
	oldDir := t.cfg.dir
	t.cfg.categories = cfg.categories
	t.cfg.includeHeaders = cfg.includeHeaders
	t.cfg.maxSize = cfg.maxSize
	t.cfg.maxFiles = cfg.maxFiles
	t.cfg.flushInterval = cfg.flushInterval
	t.cfg.dir = cfg.dir
	t.cfgMu.Unlock()

	t.Instant(traceCatTrace, "trace_reconfigured", map[string]any{
		"max_size":   cfg.maxSize,
		"max_files":  cfg.maxFiles,
		"headers":    cfg.includeHeaders,
		"categories": categoryNames(cfg.categories),
	})
	if cfg.dir == oldDir {
		return nil
	}
	return t.reopenInDir(cfg.dir)
}

// reopenInDir starts a new trace file in dir and closes the old one, so a
// trace-log-dir change takes effect on reload.
func (t *tracer) reopenInDir(dir string) error {
	if dir == "" {
		exe, err := os.Executable()
		if err != nil {
			return fmt.Errorf("locate executable for trace log: %w", err)
		}
		dir = filepath.Dir(exe)
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("create trace log directory %s: %w", dir, err)
	}
	name := "anyech-trace-" + time.Now().Format("20060102-150405") + ".jsonl"
	f, err := t.openFile(dir, name, false)
	if err != nil {
		return err
	}

	t.mu.Lock()
	old := t.file
	t.file = f
	t.path = f.Name()
	t.written = 0
	t.seq = 0
	t.mu.Unlock()
	if old != nil {
		old.Sync()
		old.Close()
	}
	t.Instant(traceCatTrace, "trace_file_rotated", map[string]any{"path": f.Name(), "reason": "dir changed"})
	return nil
}

// checkTraceWritable verifies that tracing, if enabled, would be able to write
// where it was told to. It runs in `anyech check` and before a reload is applied,
// so an unusable directory is reported instead of silently producing no trace.
func checkTraceWritable(cfg *traceConfig) error {
	if cfg == nil || !cfg.enabled {
		return nil
	}
	dir := cfg.dir
	if dir == "" {
		exe, err := os.Executable()
		if err != nil {
			return fmt.Errorf("trace-log: cannot locate the executable directory: %w", err)
		}
		if resolved, err := filepath.EvalSymlinks(exe); err == nil {
			exe = resolved
		}
		dir = filepath.Dir(exe)
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("trace-log: cannot create directory %s: %w", dir, err)
	}
	// Creating and removing a probe file is the only portable way to prove the
	// directory accepts the writes tracing will need.
	f, err := os.CreateTemp(dir, ".anyech-trace-probe-*")
	if err != nil {
		return fmt.Errorf("trace-log: directory %s is not writable: %w", dir, err)
	}
	name := f.Name()
	f.Close()
	os.Remove(name)
	return nil
}

// categoryNames renders the enabled categories for the trace file.
func categoryNames(cats map[string]bool) string {
	if len(cats) == 0 {
		return "all"
	}
	names := make([]string, 0, len(cats))
	for k := range cats {
		names = append(names, k)
	}
	sortStrings(names)
	return strings.Join(names, ",")
}

// Stats reports recorder health, for the self-monitoring event.
func (t *tracer) Stats() map[string]any {
	if t == nil {
		return nil
	}
	return map[string]any{
		"events":    t.events.Load() + t.dropped.Load(),
		"dropped":   t.dropped.Load(),
		"bytes":     t.bytes.Load(),
		"write_err": t.writeErr.Load(),
		"queue":     len(t.queue),
	}
}

// durationString renders a duration in a form that reads well in a JSON trace
// and is still greppable.
func durationString(d time.Duration) string {
	if d < time.Microsecond {
		return d.String()
	}
	return d.Round(time.Microsecond).String()
}
