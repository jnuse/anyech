package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func testEncodeDNSName(name string) []byte {
	var out []byte
	for _, label := range strings.Split(strings.TrimSuffix(name, "."), ".") {
		if label == "" {
			continue
		}
		out = append(out, byte(len(label)))
		out = append(out, label...)
	}
	return append(out, 0)
}

func dnsQueryMsg(id uint16, name string, qtype uint16, do, cd bool) []byte {
	msg := make([]byte, 12)
	binary.BigEndian.PutUint16(msg[0:], id)
	flags := uint16(0x0100) // RD
	if cd {
		flags |= 0x0010
	}
	binary.BigEndian.PutUint16(msg[2:], flags)
	binary.BigEndian.PutUint16(msg[4:], 1)  // QDCOUNT
	binary.BigEndian.PutUint16(msg[10:], 1) // ARCOUNT: OPT
	msg = append(msg, testEncodeDNSName(name)...)
	var tail [4]byte
	binary.BigEndian.PutUint16(tail[0:2], qtype)
	binary.BigEndian.PutUint16(tail[2:4], 1)
	msg = append(msg, tail[:]...)
	// OPT pseudo-RR: root name, type 41, class 4096, TTL carries DO flag.
	msg = append(msg, 0, 0, 41, 0x10, 0x00, 0, 0, 0, 0, 0, 0)
	if do {
		msg[len(msg)-4] = 0x80
	}
	return msg
}

type testRR struct {
	typ  uint16
	ttl  uint32
	data []byte
}

func soaData(minimum uint32) []byte {
	var b bytes.Buffer
	b.Write(testEncodeDNSName("ns.example"))
	b.Write(testEncodeDNSName("hostmaster.example"))
	for _, v := range []uint32{1, 3600, 600, 86400, minimum} {
		var tmp [4]byte
		binary.BigEndian.PutUint32(tmp[:], v)
		b.Write(tmp[:])
	}
	return b.Bytes()
}

func dnsRespMsg(id uint16, name string, qtype uint16, rcode uint16, tc bool, answers, authority []testRR) []byte {
	msg := make([]byte, 12)
	binary.BigEndian.PutUint16(msg[0:], id)
	flags := uint16(0x8000) | (rcode & 0x0f)
	if tc {
		flags |= 0x0200
	}
	binary.BigEndian.PutUint16(msg[2:], flags)
	binary.BigEndian.PutUint16(msg[4:], 1)
	binary.BigEndian.PutUint16(msg[6:], uint16(len(answers)))
	binary.BigEndian.PutUint16(msg[8:], uint16(len(authority)))
	msg = append(msg, testEncodeDNSName(name)...)
	var tail [4]byte
	binary.BigEndian.PutUint16(tail[0:2], qtype)
	binary.BigEndian.PutUint16(tail[2:4], 1)
	msg = append(msg, tail[:]...)
	writeRRs := func(rrs []testRR) {
		for _, rr := range rrs {
			// Pointer back to the question name at offset 12.
			msg = append(msg, 0xc0, 0x0c)
			var hdr [10]byte
			binary.BigEndian.PutUint16(hdr[0:2], rr.typ)
			binary.BigEndian.PutUint16(hdr[2:4], 1)
			binary.BigEndian.PutUint32(hdr[4:8], rr.ttl)
			binary.BigEndian.PutUint16(hdr[8:10], uint16(len(rr.data)))
			msg = append(msg, hdr[:]...)
			msg = append(msg, rr.data...)
		}
	}
	writeRRs(answers)
	writeRRs(authority)
	return msg
}

func answerA(ip byte, ttl uint32) testRR {
	return testRR{typ: 1, ttl: ttl, data: []byte{192, 0, 2, ip}}
}

func TestParseDoHQueryKey(t *testing.T) {
	q1, ok := parseDoHQuery(dnsQueryMsg(1, "Example.COM", 1, false, false))
	if !ok {
		t.Fatal("valid query rejected")
	}
	if q1.name != "example.com" || q1.qtype != 1 || q1.qclass != 1 || q1.id != 1 {
		t.Fatalf("parsed query = %+v", q1)
	}
	q2, _ := parseDoHQuery(dnsQueryMsg(99, "example.com", 1, false, false))
	if q1.key != q2.key {
		t.Fatal("key depends on transaction ID or name case")
	}
	q3, _ := parseDoHQuery(dnsQueryMsg(1, "example.com", 1, true, false))
	if q3.key == q1.key {
		t.Fatal("DO=1 and DO=0 must not share a cache key")
	}
	q4, _ := parseDoHQuery(dnsQueryMsg(1, "example.com", 28, false, false))
	if q4.key == q1.key {
		t.Fatal("different qtype must not share a cache key")
	}
	q5, _ := parseDoHQuery(dnsQueryMsg(1, "example.com", 1, false, true))
	if q5.key == q1.key {
		t.Fatal("CD=1 and CD=0 must not share a cache key")
	}

	// Non-queries and malformed questions must not be cached.
	bad := dnsQueryMsg(1, "example.com", 1, false, false)
	binary.BigEndian.PutUint16(bad[2:4], 0x8100) // QR=1
	if _, ok := parseDoHQuery(bad); ok {
		t.Fatal("a response was accepted as a query")
	}
	bad = dnsQueryMsg(1, "example.com", 1, false, false)
	binary.BigEndian.PutUint16(bad[2:4], 0x0900) // OPCODE=1
	if _, ok := parseDoHQuery(bad); ok {
		t.Fatal("non-standard opcode was accepted")
	}
	bad = dnsQueryMsg(1, "example.com", 1, false, false)
	binary.BigEndian.PutUint16(bad[4:6], 2) // QDCOUNT=2
	if _, ok := parseDoHQuery(bad); ok {
		t.Fatal("multi-question query was accepted")
	}
	if _, ok := parseDoHQuery([]byte{1, 2, 3}); ok {
		t.Fatal("short message was accepted")
	}
}

func TestParseDNSResponseTTL(t *testing.T) {
	resp := dnsRespMsg(1, "example.com", 1, 0, false, []testRR{
		answerA(1, 300),
		answerA(2, 120),
	}, nil)
	ttl, empty, ok := parseDNSResponseTTL(resp)
	if !ok || empty || ttl != 120 {
		t.Fatalf("ttl = %d, empty=%v, ok=%v; want 120", ttl, empty, ok)
	}

	// An OPT record in additional section must not contribute its flags as TTL.
	withOPT := dnsRespMsg(1, "example.com", 1, 0, false, []testRR{answerA(1, 300)}, nil)
	// Append an OPT record (root name, type 41, class 4096, ttl=0x8000, rdlen 0).
	withOPT = append(withOPT, 0, 0, 41, 0x10, 0x00, 0, 0, 0x80, 0, 0, 0)
	binary.BigEndian.PutUint16(withOPT[10:12], 1)
	ttl, empty, ok = parseDNSResponseTTL(withOPT)
	if !ok || empty || ttl != 300 {
		t.Fatalf("OPT record changed ttl: %d, empty=%v, ok=%v", ttl, empty, ok)
	}

	// Negative answer: SOA MINIMUM caps the TTL.
	neg := dnsRespMsg(1, "nx.example", 1, 3, false, nil, []testRR{{typ: 6, ttl: 900, data: soaData(60)}})
	ttl, empty, ok = parseDNSResponseTTL(neg)
	if !ok || empty || ttl != 60 {
		t.Fatalf("negative ttl = %d, empty=%v, ok=%v; want 60", ttl, empty, ok)
	}

	// Truncated responses and server failures are not cacheable.
	tc := dnsRespMsg(1, "example.com", 1, 0, true, []testRR{answerA(1, 300)}, nil)
	if _, _, ok := parseDNSResponseTTL(tc); ok {
		t.Fatal("truncated response was considered cacheable")
	}
	servfail := dnsRespMsg(1, "example.com", 1, 2, false, nil, nil)
	if _, _, ok := parseDNSResponseTTL(servfail); ok {
		t.Fatal("SERVFAIL was considered cacheable")
	}
	// A valid empty NOERROR/NXDOMAIN has no records and therefore no TTL; it
	// must be reported as an empty answer so the caller can apply its own
	// conservative lifetime.
	emptyMsg := dnsRespMsg(1, "example.com", 1, 0, false, nil, nil)
	ttl, isEmpty, ok := parseDNSResponseTTL(emptyMsg)
	if !ok || !isEmpty || ttl != 0 {
		t.Fatalf("empty response = ttl %d, empty=%v, ok=%v; want empty", ttl, isEmpty, ok)
	}
	nx := dnsRespMsg(1, "example.com", 1, 3, false, nil, nil)
	if ttl, isEmpty, ok := parseDNSResponseTTL(nx); !ok || !isEmpty || ttl != 0 {
		t.Fatalf("empty NXDOMAIN = ttl %d, empty=%v, ok=%v; want empty", ttl, isEmpty, ok)
	}
}

type fakeDoHTransport struct {
	calls atomic.Int32
	mu    sync.Mutex
	body  func() []byte
	ttl   uint32
}

func (f *fakeDoHTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	f.calls.Add(1)
	body := f.body()
	hdr := make(http.Header)
	hdr.Set("Content-Type", "application/dns-message")
	hdr.Set("X-Upstream", "yes")
	return &http.Response{
		Status:        "200 OK",
		StatusCode:    200,
		Proto:         "HTTP/2.0",
		ProtoMajor:    2,
		ProtoMinor:    0,
		Header:        hdr,
		Body:          io.NopCloser(bytes.NewReader(body)),
		ContentLength: int64(len(body)),
		Request:       req,
	}, nil
}

func sendDoHRequest(t *testing.T, rt http.RoundTripper, id uint16, name string, qtype uint16) *http.Response {
	t.Helper()
	body := dnsQueryMsg(id, name, qtype, false, false)
	req, err := http.NewRequest("POST", "https://upstream.example/linuxdo", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/dns-message")
	req.ContentLength = int64(len(body))
	resp, err := rt.RoundTrip(req)
	if err != nil {
		t.Fatalf("RoundTrip: %v", err)
	}
	return resp
}

func newTestCache(t *testing.T, opts ...func(*dohCacheConfig)) *dohCache {
	t.Helper()
	cfg := dohCacheConfig{
		enabled:       true,
		file:          t.TempDir() + "/cache.db",
		optimisticTTL: 72 * time.Hour,
		emptyTTL:      30 * time.Second,
		maxEntries:    100,
	}
	for _, o := range opts {
		o(&cfg)
	}
	c, err := openDohCache(cfg, t.Logf)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return c
}

func TestDohCachingTransportFreshHit(t *testing.T) {
	cache := newTestCache(t)
	fake := &fakeDoHTransport{body: func() []byte {
		return dnsRespMsg(7, "example.com", 1, 0, false, []testRR{answerA(9, 300)}, nil)
	}}
	rt := newDohCachingTransport(fake, cache, nil, t.Logf)

	resp := sendDoHRequest(t, rt, 7, "example.com", 1)
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if got := binary.BigEndian.Uint16(body[0:2]); got != 7 {
		t.Fatalf("first response ID = %d, want 7", got)
	}
	if fake.calls.Load() != 1 {
		t.Fatalf("upstream calls = %d, want 1", fake.calls.Load())
	}

	resp2 := sendDoHRequest(t, rt, 4242, "EXAMPLE.com", 1)
	body2, _ := io.ReadAll(resp2.Body)
	resp2.Body.Close()
	if fake.calls.Load() != 1 {
		t.Fatalf("cache hit went upstream: calls = %d", fake.calls.Load())
	}
	if got := binary.BigEndian.Uint16(body2[0:2]); got != 4242 {
		t.Fatalf("cached response ID = %d, want 4242", got)
	}
	if resp2.Header.Get("Content-Type") != "application/dns-message" || resp2.Header.Get("X-Upstream") != "yes" {
		t.Fatalf("cached headers lost: %v", resp2.Header)
	}
	if resp2.StatusCode != 200 || resp2.ContentLength != int64(len(body2)) {
		t.Fatalf("cached status/length = %d/%d", resp2.StatusCode, resp2.ContentLength)
	}
}

func TestDohCachingTransportStaleServesAndRefreshes(t *testing.T) {
	var clockMu sync.Mutex
	now := time.Unix(1700000000, 0)
	setNow := func(tm time.Time) {
		clockMu.Lock()
		now = tm
		clockMu.Unlock()
	}
	getNow := func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return now
	}

	cache := newTestCache(t)
	cache.clock = getNow

	version := atomic.Int32{}
	fake := &fakeDoHTransport{body: func() []byte {
		v := version.Add(1)
		// First answer has TTL 60; refresh answer has TTL 600 and a new address.
		if v == 1 {
			return dnsRespMsg(1, "example.com", 1, 0, false, []testRR{answerA(1, 60)}, nil)
		}
		return dnsRespMsg(1, "example.com", 1, 0, false, []testRR{answerA(2, 600)}, nil)
	}}
	rt := newDohCachingTransport(fake, cache, nil, t.Logf)

	resp := sendDoHRequest(t, rt, 1, "example.com", 1)
	b1, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if b1[len(b1)-1] != 1 {
		t.Fatalf("first answer IP byte = %d, want 1", b1[len(b1)-1])
	}

	// Move past the 60s TTL but well inside the 72h optimistic window.
	setNow(time.Unix(1700000120, 0))
	resp2 := sendDoHRequest(t, rt, 2, "example.com", 1)
	b2, _ := io.ReadAll(resp2.Body)
	resp2.Body.Close()
	if b2[len(b2)-1] != 1 {
		t.Fatalf("stale answer changed: IP byte = %d, want 1", b2[len(b2)-1])
	}
	if got := binary.BigEndian.Uint16(b2[0:2]); got != 2 {
		t.Fatalf("stale response ID = %d, want 2", got)
	}

	// The background refresh must replace the entry with the new answer.
	deadline := time.Now().Add(5 * time.Second)
	for {
		entry, err := cache.lookup(mustQueryKey(t, "example.com", 1), time.Unix(1700000120, 0))
		if err != nil {
			t.Fatal(err)
		}
		if entry != nil && entry.response[len(entry.response)-1] == 2 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("background refresh did not update the cache (upstream calls=%d)", fake.calls.Load())
		}
		time.Sleep(20 * time.Millisecond)
	}
	if fake.calls.Load() != 2 {
		t.Fatalf("upstream calls = %d, want 2", fake.calls.Load())
	}

	// Now the refreshed TTL (600s) applies.
	resp3 := sendDoHRequest(t, rt, 3, "example.com", 1)
	b3, _ := io.ReadAll(resp3.Body)
	resp3.Body.Close()
	if b3[len(b3)-1] != 2 {
		t.Fatalf("refreshed answer IP byte = %d, want 2", b3[len(b3)-1])
	}
	if fake.calls.Load() != 2 {
		t.Fatalf("fresh refreshed answer went upstream: calls = %d", fake.calls.Load())
	}
}

func TestDohCachingTransportOptimisticExpiry(t *testing.T) {
	now := time.Unix(1700000000, 0)
	cache := newTestCache(t, func(c *dohCacheConfig) {
		c.optimisticTTL = time.Hour
	})
	cache.clock = func() time.Time { return now }

	fake := &fakeDoHTransport{body: func() []byte {
		return dnsRespMsg(1, "example.com", 1, 0, false, []testRR{answerA(1, 60)}, nil)
	}}
	rt := newDohCachingTransport(fake, cache, nil, t.Logf)

	sendDoHRequest(t, rt, 1, "example.com", 1).Body.Close()
	if fake.calls.Load() != 1 {
		t.Fatalf("calls = %d, want 1", fake.calls.Load())
	}

	// Past TTL 60s + optimistic 1h: must go upstream again.
	now = time.Unix(1700000000+60+3600+1, 0)
	sendDoHRequest(t, rt, 2, "example.com", 1).Body.Close()
	if fake.calls.Load() != 2 {
		t.Fatalf("expired optimistic entry was served: calls = %d", fake.calls.Load())
	}
}

func TestDohCachingTransportSkipsNonCacheable(t *testing.T) {
	cache := newTestCache(t)
	fake := &fakeDoHTransport{body: func() []byte {
		return dnsRespMsg(1, "example.com", 1, 0, false, []testRR{answerA(1, 300)}, nil)
	}}
	rt := newDohCachingTransport(fake, cache, nil, t.Logf)

	// A POST that is not a DoH query must pass through untouched.
	body := []byte("form=value")
	req, _ := http.NewRequest("POST", "https://upstream.example/linuxdo", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.ContentLength = int64(len(body))
	resp, err := rt.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if fake.calls.Load() != 1 {
		t.Fatalf("calls = %d, want 1", fake.calls.Load())
	}
	if _, err := cache.lookup(mustQueryKey(t, "example.com", 1), cache.now()); err != nil {
		t.Fatal(err)
	}

	// A TTL of 0 means do not cache.
	cache2 := newTestCache(t)
	fake2 := &fakeDoHTransport{body: func() []byte {
		return dnsRespMsg(1, "example.com", 1, 0, false, []testRR{answerA(1, 0)}, nil)
	}}
	rt2 := newDohCachingTransport(fake2, cache2, nil, t.Logf)
	sendDoHRequest(t, rt2, 1, "example.com", 1).Body.Close()
	entry, err := cache2.lookup(mustQueryKey(t, "example.com", 1), cache2.now())
	if err != nil {
		t.Fatal(err)
	}
	if entry != nil {
		t.Fatal("TTL=0 answer was cached")
	}

	// A truncated response must not be cached.
	cache3 := newTestCache(t)
	fake3 := &fakeDoHTransport{body: func() []byte {
		return dnsRespMsg(1, "example.com", 1, 0, true, []testRR{answerA(1, 300)}, nil)
	}}
	rt3 := newDohCachingTransport(fake3, cache3, nil, t.Logf)
	sendDoHRequest(t, rt3, 1, "example.com", 1).Body.Close()
	entry, err = cache3.lookup(mustQueryKey(t, "example.com", 1), cache3.now())
	if err != nil {
		t.Fatal(err)
	}
	if entry != nil {
		t.Fatal("truncated answer was cached")
	}
}

func mustQueryKey(t *testing.T, name string, qtype uint16) string {
	t.Helper()
	q, ok := parseDoHQuery(dnsQueryMsg(1, name, qtype, false, false))
	if !ok {
		t.Fatalf("failed to build query for %s", name)
	}
	return q.key
}

func TestDohCachePersistsAcrossReopen(t *testing.T) {
	file := t.TempDir() + "/persist.db"
	cfg := dohCacheConfig{enabled: true, file: file, optimisticTTL: 72 * time.Hour, maxEntries: 100}
	c1, err := openDohCache(cfg, t.Logf)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	hdr := http.Header{"Content-Type": []string{"application/dns-message"}}
	body := dnsRespMsg(1, "example.com", 1, 0, false, []testRR{answerA(7, 300)}, nil)
	if err := c1.store(mustQueryKey(t, "example.com", 1), body, hdr, now, 300*time.Second); err != nil {
		t.Fatal(err)
	}
	if err := c1.Close(); err != nil {
		t.Fatal(err)
	}

	c2, err := openDohCache(cfg, t.Logf)
	if err != nil {
		t.Fatal(err)
	}
	defer c2.Close()
	entry, err := c2.lookup(mustQueryKey(t, "example.com", 1), now.Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if entry == nil {
		t.Fatal("entry did not survive reopening the database")
	}
	if !bytes.Equal(entry.response, body) {
		t.Fatal("stored response changed")
	}
	if entry.headers.Get("Content-Type") != "application/dns-message" {
		t.Fatalf("headers lost: %v", entry.headers)
	}
	// Past the optimistic window the entry is gone.
	if entry, _ := c2.lookup(mustQueryKey(t, "example.com", 1), now.Add(300*time.Second+72*time.Hour+time.Second)); entry != nil {
		t.Fatal("entry served beyond the optimistic window")
	}
}

func TestDohCacheConfigParses(t *testing.T) {
	dir := t.TempDir()
	def := parseFileConfig(t, writeConfig(t, dir, "upstream = https://a.example\nech-from-dns = true\n"))
	if def.dohCache == nil || !def.dohCache.enabled {
		t.Fatalf("doh cache default = %+v, want enabled", def.dohCache)
	}
	if def.dohCache.optimisticTTL != 72*time.Hour {
		t.Fatalf("optimistic default = %v, want 72h", def.dohCache.optimisticTTL)
	}
	if def.dohCache.maxEntries != 50000 {
		t.Fatalf("max entries default = %d, want 50000", def.dohCache.maxEntries)
	}
	if def.dohCache.emptyTTL != 30*time.Second {
		t.Fatalf("empty TTL default = %v, want 30s", def.dohCache.emptyTTL)
	}

	off := parseFileConfig(t, writeConfig(t, dir,
		"upstream = https://a.example\nech-from-dns = true\ndoh-cache = false\ndoh-cache-optimistic-ttl = 6h\ndoh-cache-empty-ttl = 5s\ndoh-cache-max-entries = 12\ndoh-cache-file = cache.db\n"))
	if off.dohCache.enabled || off.dohCache.optimisticTTL != 6*time.Hour || off.dohCache.emptyTTL != 5*time.Second || off.dohCache.maxEntries != 12 || off.dohCache.file != "cache.db" {
		t.Fatalf("doh cache parsed = %+v", off.dohCache)
	}

	for name, extra := range map[string]string{
		"negative optimistic TTL": "doh-cache-optimistic-ttl = -1s",
		"negative empty TTL":      "doh-cache-empty-ttl = -1s",
		"zero max entries":        "doh-cache-max-entries = 0",
	} {
		path := writeConfig(t, dir, "upstream = https://a.example\nech-from-dns = true\n"+extra+"\n")
		if _, err := configFromFile(mustLoad(t, path), path); err == nil {
			t.Fatalf("%s accepted", name)
		}
	}
}

// TestProxyHandlerServesDoHFromCache checks the wiring: the cache transport sits
// in front of the upstream transport inside the real proxy handler.
func TestProxyHandlerServesDoHFromCache(t *testing.T) {
	cache := newTestCache(t)
	fake := &fakeDoHTransport{body: func() []byte {
		return dnsRespMsg(1, "example.com", 1, 0, false, []testRR{answerA(5, 300)}, nil)
	}}
	u := mustURL(t, "https://upstream.example/")
	cfg := &config{upstream: u, upstreamPath: "/linuxdo"}
	h := newProxyHandlerWithCache(cfg, fake, t.Logf, nil, cache)

	do := func(id uint16) *httptest.ResponseRecorder {
		body := dnsQueryMsg(id, "example.com", 1, false, false)
		req := httptest.NewRequest("POST", "https://localhost:13145/linuxdo", bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/dns-message")
		req.ContentLength = int64(len(body))
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}
	r1 := do(11)
	if r1.Code != 200 {
		t.Fatalf("first status = %d, body = %s", r1.Code, r1.Body.String())
	}
	r2 := do(22)
	if r2.Code != 200 {
		t.Fatalf("second status = %d", r2.Code)
	}
	if fake.calls.Load() != 1 {
		t.Fatalf("upstream calls = %d, want 1 (second request should be a cache hit)", fake.calls.Load())
	}
	if got := binary.BigEndian.Uint16(r2.Body.Bytes()[0:2]); got != 22 {
		t.Fatalf("second response ID = %d, want 22", got)
	}
}

func TestDohCacheSettingsAreHotOnReload(t *testing.T) {
	dir := t.TempDir()
	oldCfg := parseFileConfig(t, writeConfig(t, dir,
		"upstream = https://a.example\nech-from-dns = true\n"))
	newCfg := parseFileConfig(t, writeConfig(t, dir,
		"upstream = https://a.example\nech-from-dns = true\ndoh-cache-optimistic-ttl = 6h\ndoh-cache-empty-ttl = 5s\ndoh-cache-max-entries = 10\n"))
	diff := diffConfigs(oldCfg, newCfg)
	if len(diff.restart) != 0 {
		t.Fatalf("restart = %v, want none", diff.restart)
	}
	if !diff.hasApplied("doh-cache-optimistic-ttl") || !diff.hasApplied("doh-cache-empty-ttl") || !diff.hasApplied("doh-cache-max-entries") {
		t.Fatalf("applied = %v, want the DoH cache settings", diff.applied)
	}
}

func TestRuntimeStateAppliesDohCacheConfig(t *testing.T) {
	dir := t.TempDir()
	rs := &runtimeState{}

	c1, err := rs.applyDohCacheConfig(&dohCacheConfig{
		enabled: true, file: dir + "/a.db", optimisticTTL: time.Hour, emptyTTL: 30 * time.Second, maxEntries: 10,
	})
	if err != nil || c1 == nil {
		t.Fatalf("enable: cache=%v err=%v", c1, err)
	}
	// Same file: reopened in place, tuning updated.
	c2, err := rs.applyDohCacheConfig(&dohCacheConfig{
		enabled: true, file: dir + "/a.db", optimisticTTL: 2 * time.Hour, emptyTTL: 10 * time.Second, maxEntries: 20,
	})
	if err != nil || c2 != c1 {
		t.Fatalf("reconfigure: cache=%v err=%v, want same cache", c2, err)
	}
	if c2.cfg.optimisticTTL != 2*time.Hour || c2.cfg.emptyTTL != 10*time.Second || c2.cfg.maxEntries != 20 {
		t.Fatalf("tuning not updated: %+v", c2.cfg)
	}
	// Different file: old database closed, new one opened.
	c3, err := rs.applyDohCacheConfig(&dohCacheConfig{
		enabled: true, file: dir + "/b.db", optimisticTTL: time.Hour, maxEntries: 10,
	})
	if err != nil || c3 == nil || c3 == c1 {
		t.Fatalf("new file: cache=%v err=%v", c3, err)
	}
	if err := c1.db.Ping(); err == nil {
		t.Fatal("old database is still open after switching files")
	}
	// Disable: closes and clears.
	c4, err := rs.applyDohCacheConfig(&dohCacheConfig{enabled: false})
	if err != nil || c4 != nil || rs.cache != nil {
		t.Fatalf("disable: cache=%v state=%v err=%v", c4, rs.cache, err)
	}
	if err := c3.db.Ping(); err == nil {
		t.Fatal("database is still open after disabling")
	}
}

func TestDohCacheWritableCheck(t *testing.T) {
	dir := t.TempDir()
	if err := checkDohCacheWritable(&dohCacheConfig{enabled: false}); err != nil {
		t.Fatalf("disabled cache should not be checked: %v", err)
	}
	if err := checkDohCacheWritable(&dohCacheConfig{enabled: true, file: dir + "/sub/cache.db"}); err != nil {
		t.Fatalf("writable dir rejected: %v", err)
	}
	if _, err := os.Stat(dir + "/sub"); err != nil {
		t.Fatalf("cache directory not created: %v", err)
	}
}

// TestDohCacheCachesEmptyAnswer checks that a valid empty response (no records
// and no SOA, e.g. an HTTPS/SVCB query for a name that has none) is cached with
// the conservative empty lifetime instead of hitting upstream on every query.
func TestDohCacheCachesEmptyAnswer(t *testing.T) {
	now := time.Unix(1700000000, 0)
	cache := newTestCache(t, func(c *dohCacheConfig) {
		c.emptyTTL = 30 * time.Second
		c.optimisticTTL = time.Hour
	})
	cache.clock = func() time.Time { return now }

	var version atomic.Int32
	fake := &fakeDoHTransport{body: func() []byte {
		if version.Add(1) == 1 {
			// Empty NOERROR: no answers, no authority records.
			return dnsRespMsg(1, "example.com", 65, 0, false, nil, nil)
		}
		// Refresh discovers the record.
		return dnsRespMsg(1, "example.com", 65, 0, false, []testRR{{typ: 65, ttl: 300, data: []byte{0, 1, 0, 0}}}, nil)
	}}
	rt := newDohCachingTransport(fake, cache, nil, t.Logf)

	resp := sendDoHRequest(t, rt, 1, "example.com", 65)
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if fake.calls.Load() != 1 {
		t.Fatalf("calls = %d, want 1", fake.calls.Load())
	}
	// Empty answer is stored with the configured 30s fresh lifetime.
	entry, err := cache.lookup(mustQueryKey(t, "example.com", 65), now.Add(20*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	if entry == nil {
		t.Fatal("empty answer was not cached")
	}

	// Inside the 30s window: fresh hit, no upstream request.
	sendDoHRequest(t, rt, 2, "example.com", 65).Body.Close()
	if fake.calls.Load() != 1 {
		t.Fatalf("fresh empty answer went upstream: calls = %d", fake.calls.Load())
	}

	// Past 30s: stale answer is returned immediately and refreshed in background.
	now = time.Unix(1700000000+31, 0)
	resp3 := sendDoHRequest(t, rt, 3, "example.com", 65)
	b3, _ := io.ReadAll(resp3.Body)
	resp3.Body.Close()
	if !bytes.Equal(b3[2:], body[2:]) {
		t.Fatal("stale empty answer changed")
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		e, _ := cache.lookup(mustQueryKey(t, "example.com", 65), now)
		if e != nil && !bytes.Equal(e.response[2:], body[2:]) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("empty answer refresh did not update cache (calls=%d)", fake.calls.Load())
		}
		time.Sleep(20 * time.Millisecond)
	}
	if fake.calls.Load() != 2 {
		t.Fatalf("calls = %d, want 2", fake.calls.Load())
	}

	// With empty-answer caching disabled (emptyTTL = 0) nothing is stored.
	cacheOff := newTestCache(t, func(c *dohCacheConfig) { c.emptyTTL = 0 })
	fakeOff := &fakeDoHTransport{body: func() []byte {
		return dnsRespMsg(1, "example.com", 65, 0, false, nil, nil)
	}}
	rtOff := newDohCachingTransport(fakeOff, cacheOff, nil, t.Logf)
	sendDoHRequest(t, rtOff, 1, "example.com", 65).Body.Close()
	if e, _ := cacheOff.lookup(mustQueryKey(t, "example.com", 65), cacheOff.now()); e != nil {
		t.Fatal("empty answer cached while doh-cache-empty-ttl is 0")
	}
	sendDoHRequest(t, rtOff, 2, "example.com", 65).Body.Close()
	if fakeOff.calls.Load() != 2 {
		t.Fatalf("disabled empty cache: calls = %d, want 2", fakeOff.calls.Load())
	}
}

// TestDohCacheFillsCanceledQueryInBackground checks that when the client
// cancels a DoH query before upstream answers (browsers routinely do this for
// HTTPS/SVCB queries within milliseconds), the query is still finished in the
// background and its answer stored, so the next query is a cache hit instead of
// another upstream request.
func TestDohCacheFillsCanceledQueryInBackground(t *testing.T) {
	cache := newTestCache(t)

	started := make(chan struct{}, 1)
	var calls atomic.Int32
	base := roundTripFunc(func(req *http.Request) (*http.Response, error) {
		n := calls.Add(1)
		if n == 1 {
			// First attempt is the client's request: hang until it cancels.
			started <- struct{}{}
			<-req.Context().Done()
			return nil, req.Context().Err()
		}
		// Background fill: finish normally.
		body := dnsRespMsg(1, "cancel.example", 65, 0, false, nil, nil)
		hdr := http.Header{"Content-Type": []string{"application/dns-message"}}
		return &http.Response{
			Status: "200 OK", StatusCode: 200, Proto: "HTTP/2.0", ProtoMajor: 2,
			Header: hdr, Body: io.NopCloser(bytes.NewReader(body)),
			ContentLength: int64(len(body)), Request: req,
		}, nil
	})
	rt := newDohCachingTransport(base, cache, nil, t.Logf)

	ctx, cancel := context.WithCancel(context.Background())
	body := dnsQueryMsg(1, "cancel.example", 65, false, false)
	req, _ := http.NewRequestWithContext(ctx, "POST", "https://upstream.example/linuxdo", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/dns-message")
	req.ContentLength = int64(len(body))

	errCh := make(chan error, 1)
	go func() {
		resp, err := rt.RoundTrip(req)
		if resp != nil {
			resp.Body.Close()
		}
		errCh <- err
	}()
	<-started
	cancel()
	select {
	case err := <-errCh:
		if err == nil || !errors.Is(err, context.Canceled) {
			t.Fatalf("RoundTrip error = %v, want context canceled", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("RoundTrip did not return after cancel")
	}

	// Wait for the background fill to store the answer.
	key := mustQueryKey(t, "cancel.example", 65)
	deadline := time.Now().Add(5 * time.Second)
	for {
		entry, err := cache.lookup(key, cache.now())
		if err != nil {
			t.Fatal(err)
		}
		if entry != nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("canceled query was not filled in the background (calls=%d)", calls.Load())
		}
		time.Sleep(10 * time.Millisecond)
	}

	// The next query is served from cache: one canceled call + one fill call.
	resp := sendDoHRequest(t, rt, 2, "cancel.example", 65)
	if resp.StatusCode != 200 {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
	resp.Body.Close()
	if calls.Load() != 2 {
		t.Fatalf("upstream calls = %d, want 2 (canceled + one background fill)", calls.Load())
	}
}
