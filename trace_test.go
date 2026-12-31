package main

import (
	"bufio"
	"crypto/tls"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// readTrace decodes every event in a trace file.
func readTrace(t *testing.T, path string) []traceEvent {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatalf("open trace: %v", err)
	}
	defer f.Close()
	var out []traceEvent
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64<<10), 1<<20)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var ev traceEvent
		if err := json.Unmarshal([]byte(line), &ev); err != nil {
			t.Fatalf("trace line is not valid JSON: %v: %q", err, line)
		}
		out = append(out, ev)
	}
	if err := sc.Err(); err != nil {
		t.Fatalf("scan trace: %v", err)
	}
	return out
}

func newTestTracer(t *testing.T, mutate func(*traceConfig)) *tracer {
	t.Helper()
	cfg := traceConfig{
		enabled:        true,
		dir:            t.TempDir(),
		maxSize:        1 << 20,
		maxFiles:       3,
		flushInterval:  10 * time.Millisecond,
		categories:     map[string]bool{"all": true},
		samplePeriod:   time.Hour, // tests drive sampling explicitly
		includeHeaders: false,
	}
	if mutate != nil {
		mutate(&cfg)
	}
	tr, err := newTracer(cfg)
	if err != nil {
		t.Fatalf("newTracer: %v", err)
	}
	if tr == nil {
		t.Fatal("tracer is nil although enabled")
	}
	t.Cleanup(tr.Close)
	return tr
}

// closeAndRead stops the tracer so every queued event is written, then decodes
// the file. Reading before the writer drains would race the test against it.
func closeAndRead(t *testing.T, tr *tracer) []traceEvent {
	t.Helper()
	path := tr.Path()
	tr.Close()
	return readTrace(t, path)
}

// TestTracerWritesBeginEndPairs checks the basic contract: a Begin/End pair
// appears as two events sharing an id, so a hung operation is identifiable by an
// unmatched begin.
func TestTracerWritesBeginEndPairs(t *testing.T) {
	tr := newTestTracer(t, nil)
	start := time.Now()
	id := tr.Begin(traceCatHTTP, "request", map[string]any{"method": "GET"})
	tr.EndErr(traceCatHTTP, "request", id, map[string]any{"status": 200}, nil, start)
	events := closeAndRead(t, tr)
	var begins, ends int
	for _, ev := range events {
		if ev.Name != "request" {
			continue
		}
		switch ev.Ph {
		case tracePhaseBegin:
			begins++
		case tracePhaseEnd:
			ends++
			if ev.ID != id {
				t.Errorf("end id = %d, want %d", ev.ID, id)
			}
			if ev.Args["ok"] != true {
				t.Errorf("end args ok = %v, want true", ev.Args["ok"])
			}
		}
	}
	if begins != 1 || ends != 1 {
		t.Fatalf("begin/end = %d/%d, want 1/1", begins, ends)
	}
}

// TestTracerNilIsDisabled checks that the zero value is usable, so instrumentation
// call sites need no conditionals.
func TestTracerNilIsDisabled(t *testing.T) {
	var tr *tracer
	if tr.Enabled() {
		t.Fatal("nil tracer reports enabled")
	}
	if tr.Allows(traceCatHTTP) {
		t.Fatal("nil tracer allows categories")
	}
	id := tr.Begin(traceCatHTTP, "x", nil)
	if id != 0 {
		t.Fatalf("nil tracer returned id %d", id)
	}
	tr.End(traceCatHTTP, "x", id, nil)
	tr.Instant(traceCatHTTP, "x", nil)
	tr.Counter("x", 1)
	tr.Flush()
	tr.Close()
}

// TestTracerConcurrentWritesStayValidJSON exercises the queue from many
// goroutines: every recorded event must remain a complete JSON line.
func TestTracerConcurrentWritesStayValidJSON(t *testing.T) {
	tr := newTestTracer(t, func(c *traceConfig) { c.maxSize = 8 << 20 })

	var wg sync.WaitGroup
	const workers = 8
	const perWorker = 200
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			for i := 0; i < perWorker; i++ {
				id := tr.Begin(traceCatUpstream, "connect", map[string]any{"worker": w, "i": i})
				tr.End(traceCatUpstream, "connect", id, map[string]any{"ok": true})
			}
		}(w)
	}
	wg.Wait()
	events := closeAndRead(t, tr)
	if len(events) < workers*perWorker*2 {
		t.Fatalf("recorded %d events, want at least %d", len(events), workers*perWorker*2)
	}
	if got := tr.Stats()["dropped"]; got != int64(0) {
		t.Fatalf("dropped = %v, want 0", got)
	}
}

// TestTracerRecordsOverflow checks that lost events are counted and reported
// rather than silently missing. The writer is deliberately absent so the queue
// cannot drain.
func TestTracerRecordsOverflow(t *testing.T) {
	tr := &tracer{
		base:  time.Now(),
		queue: make(chan traceEvent, 4),
		done:  make(chan struct{}),
		cfg:   traceConfig{categories: map[string]bool{"all": true}},
	}
	for i := 0; i < 20; i++ {
		tr.Instant(traceCatHTTP, "fill", nil)
	}
	if tr.dropped.Load() == 0 {
		t.Fatal("expected dropped events once the queue filled")
	}
	if got := tr.Stats()["dropped"]; got != int64(16) {
		t.Fatalf("dropped = %v, want 16", got)
	}
}

// TestTracerRollsAndPrunes checks that the file is sliced at maxSize and that old
// slices beyond maxFiles are removed.
func TestTracerRollsAndPrunes(t *testing.T) {
	tr := newTestTracer(t, func(c *traceConfig) {
		c.maxSize = 4 << 10
		c.maxFiles = 2
	})

	payload := strings.Repeat("x", 200)
	for i := 0; i < 200; i++ {
		tr.Instant(traceCatHTTP, "filler", map[string]any{"pad": payload, "i": i})
	}
	path := tr.Path()
	tr.Close()

	dir := filepath.Dir(path)
	matches, err := filepath.Glob(filepath.Join(dir, "anyech-trace-*.jsonl*"))
	if err != nil {
		t.Fatal(err)
	}
	if len(matches) == 0 {
		t.Fatal("no trace files written")
	}
	slices := 0
	for _, m := range matches {
		if sliceIndex(m) > 0 {
			slices++
		}
	}
	if slices == 0 {
		t.Fatal("expected the file to roll at max-size")
	}
	if slices > 2 {
		t.Fatalf("kept %d slices, want at most maxFiles=2", slices)
	}
}

// TestTracerCategoriesFilter checks that a disabled category writes nothing.
func TestTracerCategoriesFilter(t *testing.T) {
	tr := newTestTracer(t, func(c *traceConfig) {
		c.categories = map[string]bool{traceCatECH: true}
	})
	tr.Instant(traceCatHTTP, "should_not_appear", nil)
	tr.Instant(traceCatECH, "should_appear", nil)
	events := closeAndRead(t, tr)
	for _, ev := range events {
		if ev.Name == "should_not_appear" {
			t.Fatal("filtered category was written")
		}
	}
	found := false
	for _, ev := range events {
		if ev.Name == "should_appear" {
			found = true
		}
	}
	if !found {
		t.Fatal("enabled category was not written")
	}
}

// TestRedactHeaders checks that credentials never reach the trace even when
// header recording is enabled.
func TestRedactHeaders(t *testing.T) {
	h := map[string][]string{
		"Authorization": {"Bearer secret"},
		"Cookie":        {"session=abc"},
		"Set-Cookie":    {"a=b"},
		"Content-Type":  {"application/json"},
	}
	out := redactHeaders(h)
	if out["Authorization"] != "<redacted>" {
		t.Fatalf("Authorization = %q", out["Authorization"])
	}
	if out["Cookie"] != "<redacted>" {
		t.Fatalf("Cookie = %q", out["Cookie"])
	}
	if out["Set-Cookie"] != "<redacted>" {
		t.Fatalf("Set-Cookie = %q", out["Set-Cookie"])
	}
	if out["Content-Type"] != "application/json" {
		t.Fatalf("Content-Type = %q", out["Content-Type"])
	}
}

// TestParseByteSize checks the size syntax used by trace-log-max-size.
func TestParseByteSize(t *testing.T) {
	cases := map[string]int64{
		"64MB":   64 << 20,
		"64mb":   64 << 20,
		"1GB":    1 << 30,
		"512KB":  512 << 10,
		"524288": 524288,
		"2B":     2,
	}
	for in, want := range cases {
		got, err := parseByteSize(in)
		if err != nil {
			t.Fatalf("parseByteSize(%q): %v", in, err)
		}
		if got != want {
			t.Fatalf("parseByteSize(%q) = %d, want %d", in, got, want)
		}
	}
	for _, bad := range []string{"", "0", "-1MB", "abc", "1.5MB"} {
		if _, err := parseByteSize(bad); err == nil {
			t.Fatalf("parseByteSize(%q) succeeded, want error", bad)
		}
	}
}

// TestParseTraceCategories checks that a typo is an error rather than an empty
// trace.
func TestParseTraceCategories(t *testing.T) {
	cats, err := parseTraceCategories("all")
	if err != nil {
		t.Fatal(err)
	}
	if !cats["all"] {
		t.Fatal("all not set")
	}
	if _, err := parseTraceCategories("http,upstream"); err != nil {
		t.Fatalf("valid list rejected: %v", err)
	}
	if _, err := parseTraceCategories("http,nonsense"); err == nil {
		t.Fatal("unknown category accepted")
	}
	if _, err := parseTraceCategories(""); err == nil {
		t.Fatal("empty category list accepted")
	}
}

// TestTraceConfigFromFile checks that the trace-log keys parse and reach the
// resolved config, and that validation rejects nonsense.
func TestTraceConfigFromFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "anyech.conf")
	body := strings.Join([]string{
		"upstream = https://a.example",
		"ech-config-list = " + testECHList(t),
		"trace-log = true",
		"trace-log-dir = " + dir,
		"trace-log-max-size = 8MB",
		"trace-log-max-files = 3",
		"trace-log-flush-interval = 50ms",
		"trace-log-headers = true",
		"trace-log-categories = http,upstream",
	}, "\n") + "\n"
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg := parseFileConfig(t, path)
	if cfg.trace == nil || !cfg.trace.enabled {
		t.Fatalf("trace not enabled: %+v", cfg.trace)
	}
	if cfg.trace.maxSize != 8<<20 {
		t.Fatalf("maxSize = %d, want 8MiB", cfg.trace.maxSize)
	}
	if cfg.trace.maxFiles != 3 {
		t.Fatalf("maxFiles = %d, want 3", cfg.trace.maxFiles)
	}
	if cfg.trace.flushInterval != 50*time.Millisecond {
		t.Fatalf("flushInterval = %s", cfg.trace.flushInterval)
	}
	if !cfg.trace.includeHeaders {
		t.Fatal("includeHeaders = false, want true")
	}
	if !cfg.trace.categories["http"] || !cfg.trace.categories["upstream"] {
		t.Fatalf("categories = %v", cfg.trace.categories)
	}
}

// TestTraceConfigRejectsBadValues checks that an unusable trace setting fails
// validation instead of silently producing no trace.
func TestTraceConfigRejectsBadValues(t *testing.T) {
	base := func(extra string) string {
		return "upstream = https://a.example\nech-config-list = " + testECHList(t) + "\n" + extra
	}
	cases := map[string]string{
		"bad size":     "trace-log-max-size = lots",
		"zero files":   "trace-log-max-files = 0",
		"bad category": "trace-log-categories = http,nonsense",
		"bad flush":    "trace-log-flush-interval = 0s",
	}
	for name, extra := range cases {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "anyech.conf")
			if err := os.WriteFile(path, []byte(base(extra)), 0o644); err != nil {
				t.Fatal(err)
			}
			if _, err := loadConfigFile(path); err == nil {
				if _, err := configFromFile(mustLoad(t, path), path); err == nil {
					t.Fatalf("%q was accepted", extra)
				}
			}
		})
	}
}

// mustLoad loads a config file, failing the test if the parser rejects it.
func mustLoad(t *testing.T, path string) *fileConfig {
	t.Helper()
	fc, err := loadConfigFile(path)
	if err != nil {
		t.Fatalf("loadConfigFile: %v", err)
	}
	return fc
}

// TestTracerRecordsRealRequest checks that an actual proxied request produces a
// begin/end pair plus the connection-level events, which is the whole point of
// the file: a stalled request must be reconstructable from it.
func TestTracerRecordsRealRequest(t *testing.T) {
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("hello"))
	}))
	defer upstream.Close()

	u, err := url.Parse(upstream.URL)
	if err != nil {
		t.Fatal(err)
	}
	tr := newTestTracer(t, nil)

	// A plain transport is enough here: the point is that the handler records the
	// client-level events (connection reuse, first byte) alongside the request.
	rt := &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}
	defer rt.CloseIdleConnections()

	cfg := &config{upstream: u, upstreamPath: ""}
	h := newProxyHandlerTraced(cfg, rt, func(string, ...any) {}, tr)
	srv := httptest.NewServer(h)
	defer srv.Close()

	resp, err := http.Get(srv.URL + "/linuxdo")
	if err != nil {
		t.Fatalf("GET: %v", err)
	}
	resp.Body.Close()

	events := closeAndRead(t, tr)
	seen := map[string]bool{}
	var reqID uint64
	for _, ev := range events {
		seen[ev.Name] = true
		if ev.Name == "request" && ev.Ph == tracePhaseBegin {
			reqID = ev.ID
		}
	}
	for _, want := range []string{"request", "got_conn", "first_byte"} {
		if !seen[want] {
			t.Fatalf("trace is missing %q event; saw %v", want, seen)
		}
	}
	if reqID == 0 {
		t.Fatal("no request begin event")
	}
	matched := false
	for _, ev := range events {
		if ev.Name == "request" && ev.Ph == tracePhaseEnd && ev.ID == reqID {
			matched = true
		}
	}
	if !matched {
		// An unmatched begin is exactly what a hang looks like, so a completed
		// request must never produce one.
		t.Fatalf("request begin %d has no matching end", reqID)
	}
}

// TestTracerSurvivesAbruptExit checks the property the whole design rests on: an
// operation that never finishes leaves an unmatched begin on disk, so the file
// identifies where the process stopped. Flushing is what makes that true even
// without a clean shutdown.
func TestTracerSurvivesAbruptExit(t *testing.T) {
	tr := newTestTracer(t, func(c *traceConfig) { c.flushInterval = 10 * time.Millisecond })

	// Begin two operations and never end one of them.
	doneID := tr.Begin(traceCatHTTP, "request", map[string]any{"path": "/ok"})
	tr.End(traceCatHTTP, "request", doneID, map[string]any{"ok": true})
	hungID := tr.Begin(traceCatHTTP, "request", map[string]any{"path": "/hang"})

	// Let the periodic flush put it on disk, then read without closing: a crash
	// would not have closed anything either.
	deadline := time.Now().Add(2 * time.Second)
	var events []traceEvent
	for time.Now().Before(deadline) {
		events = readTrace(t, tr.Path())
		if len(events) > 0 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}

	begun := map[uint64]bool{}
	ended := map[uint64]bool{}
	for _, ev := range events {
		switch ev.Ph {
		case tracePhaseBegin:
			begun[ev.ID] = true
		case tracePhaseEnd:
			ended[ev.ID] = true
		}
	}
	if !begun[hungID] {
		// Without the begin on disk the file could not identify the hang.
		t.Fatalf("hung operation id %d was not flushed; events=%d", hungID, len(events))
	}
	if ended[hungID] {
		t.Fatalf("hung operation %d unexpectedly has an end event", hungID)
	}
	if !ended[doneID] {
		t.Fatalf("completed operation %d lost its end event", doneID)
	}
}

// TestTracerCloseFlushesEverything checks that a clean shutdown does not
// truncate the tail of the record.
func TestTracerCloseFlushesEverything(t *testing.T) {
	tr := newTestTracer(t, func(c *traceConfig) { c.flushInterval = time.Hour })
	for i := 0; i < 500; i++ {
		tr.Instant(traceCatLifecycle, "event", map[string]any{"i": i})
	}
	events := closeAndRead(t, tr)
	count := 0
	for _, ev := range events {
		if ev.Name == "event" {
			count++
		}
	}
	if count != 500 {
		t.Fatalf("recorded %d events after close, want 500", count)
	}
}

// TestTracerReconfigureKeepsFile checks that changing limits in place does not
// start a new file, while changing the directory does.
func TestTracerReconfigureKeepsFile(t *testing.T) {
	tr := newTestTracer(t, nil)
	original := tr.Path()

	cfg := tr.cfg
	cfg.maxFiles = 9
	if err := tr.Reconfigure(cfg); err != nil {
		t.Fatal(err)
	}
	if tr.Path() != original {
		t.Fatalf("path changed to %q on an in-place reconfigure", tr.Path())
	}
	if tr.cfg.maxFiles != 9 {
		t.Fatalf("maxFiles = %d, want 9", tr.cfg.maxFiles)
	}

	newDir := t.TempDir()
	cfg.dir = newDir
	if err := tr.Reconfigure(cfg); err != nil {
		t.Fatal(err)
	}
	if tr.Path() == original {
		t.Fatal("path unchanged after a directory change")
	}
	if filepath.Dir(tr.Path()) != newDir {
		t.Fatalf("path %q is not in the new directory %q", tr.Path(), newDir)
	}
}

// TestTracerReconfigureWhileRecording checks that reloading the trace settings
// while events stream in neither loses the file nor corrupts it.
func TestTracerReconfigureWhileRecording(t *testing.T) {
	tr := newTestTracer(t, func(c *traceConfig) { c.flushInterval = 10 * time.Millisecond })

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < 500; i++ {
			tr.Instant(traceCatHTTP, "during", nil)
		}
	}()

	for i := 0; i < 20; i++ {
		cfg := tr.cfg
		cfg.maxFiles = 2 + i%3
		cfg.flushInterval = time.Duration(5+i) * time.Millisecond
		if err := tr.Reconfigure(cfg); err != nil {
			t.Fatalf("Reconfigure: %v", err)
		}
	}
	wg.Wait()

	events := closeAndRead(t, tr)
	count := 0
	for _, ev := range events {
		if ev.Name == "during" {
			count++
		}
	}
	if count != 500 {
		t.Fatalf("recorded %d events, want 500", count)
	}
}

// TestCheckTraceWritable checks that an unusable trace directory is reported by
// validation instead of silently producing an empty trace.
func TestCheckTraceWritable(t *testing.T) {
	if err := checkTraceWritable(nil); err != nil {
		t.Fatalf("nil config: %v", err)
	}
	if err := checkTraceWritable(&traceConfig{enabled: false}); err != nil {
		t.Fatalf("disabled tracing: %v", err)
	}
	good := t.TempDir()
	if err := checkTraceWritable(&traceConfig{enabled: true, dir: good}); err != nil {
		t.Fatalf("writable dir rejected: %v", err)
	}
	// A path that exists as a file cannot become a directory.
	file := filepath.Join(good, "not-a-dir")
	if err := os.WriteFile(file, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := checkTraceWritable(&traceConfig{enabled: true, dir: file}); err == nil {
		t.Fatal("a file path was accepted as a trace directory")
	}
}

// TestValidateConfigInputsChecksTraceDir checks that `anyech check` style
// validation catches a bad trace directory.
func TestValidateConfigInputsChecksTraceDir(t *testing.T) {
	dir := t.TempDir()
	blocker := filepath.Join(dir, "blocked")
	if err := os.WriteFile(blocker, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg := &config{
		trace: &traceConfig{enabled: true, dir: blocker, maxSize: 1 << 20, maxFiles: 1, flushInterval: time.Second},
	}
	if err := validateConfigInputs(cfg); err == nil {
		t.Fatal("validation accepted an unusable trace directory")
	}
}

// TestTraceRecordsProxyErrorCause checks that a failing request records the real
// error, not just status=502. Without the cause a trace cannot distinguish a
// header timeout from a dead connection.
func TestTraceRecordsProxyErrorCause(t *testing.T) {
	tr := newTestTracer(t, nil)
	cfg := &config{upstream: mustURL(t, "https://upstream.example/")}
	boom := errors.New("upstream connection lost")
	rt := roundTripFunc(func(r *http.Request) (*http.Response, error) {
		return nil, boom
	})
	h := newProxyHandlerTraced(cfg, rt, func(string, ...any) {}, tr)
	srv := httptest.NewServer(h)
	defer srv.Close()

	resp, err := http.Get(srv.URL + "/x")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()

	events := closeAndRead(t, tr)
	found := false
	for _, ev := range events {
		if ev.Name == "request" && ev.Ph == tracePhaseEnd {
			found = true
			if st, _ := ev.Args["status"].(float64); int(st) != http.StatusBadGateway {
				t.Fatalf("status = %v, want 502", ev.Args["status"])
			}
			if ev.Args["err"] != boom.Error() {
				t.Fatalf("err = %v, want %q", ev.Args["err"], boom.Error())
			}
		}
	}
	if !found {
		t.Fatal("no request end event")
	}
}
