package main

// Persistent optimistic cache for DoH (DNS-over-HTTPS) answers.
//
// A DoH query is a POST whose body is a DNS wire message (or a GET with a
// "dns" query parameter). DNS answers are inherently cacheable: the response
// carries a TTL, and the same question always yields the same answer. This cache
// stores answers in a local SQLite database (pure Go, no cgo) so they survive
// restarts.
//
// The cache is "optimistic" (RFC 8767 serve-stale): once an entry's DNS TTL has
// expired it is still served immediately while a background request refreshes
// it from upstream, up to a configurable optimistic window (3 days by default).
// That way a transient upstream failure never turns into a browser-visible
// resolution failure for a name the proxy answered recently, and a stale answer
// is refreshed as soon as the upstream is reachable again.

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	_ "modernc.org/sqlite"
)

const (
	defaultDohCacheEnabled       = true
	defaultDohCacheOptimisticTTL = 72 * time.Hour
	defaultDohCacheEmptyTTL      = 30 * time.Second
	defaultDohCacheMaxEntries    = 50000
	dohCacheFileName             = "anyech-doh-cache.db"
	maxDoHMessageSize            = 65535
	// How often the same stale key may trigger a background refresh. Without
	// this, every request for a stale name while upstream is down would start
	// another upstream attempt.
	dohCacheRefreshMinInterval = 10 * time.Second
	// Refresh requests are independent of any client, so they need their own
	// deadline.
	dohCacheRefreshTimeout = 15 * time.Second
)

// dohCacheConfig is the resolved DoH cache configuration.
type dohCacheConfig struct {
	enabled       bool
	file          string // "" means anyech-doh-cache.db next to the executable
	optimisticTTL time.Duration
	// emptyTTL is the fresh lifetime given to an empty (no records, no SOA)
	// DNS answer. The response carries no TTL to use, so a short conservative
	// value is applied; 0 disables caching empty answers.
	emptyTTL   time.Duration
	maxEntries int
}

// dohCacheEntry is one cached DoH response.
type dohCacheEntry struct {
	response   []byte
	headers    http.Header
	storedAt   time.Time
	freshUntil time.Time
	staleUntil time.Time
}

// dnsQuery is the cacheable identity of a DoH request.
type dnsQuery struct {
	id       uint16
	key      string
	name     string // human readable question name, for traces/logs
	qtype    uint16
	qclass   uint16
	dnssecOK bool
}

// dohCache is the SQLite-backed store. A nil *dohCache is disabled.
type dohCache struct {
	mu        sync.RWMutex
	cfg       dohCacheConfig
	db        *sql.DB
	clock     func() time.Time
	logger    func(string, ...any)
	trace     *tracer
	ctx       context.Context
	cancel    context.CancelFunc
	refreshMu sync.Mutex
	refreshes map[string]time.Time
	refreshWG sync.WaitGroup
	stores    int
	closed    bool
}

// resolveDohCacheFile turns an empty config path into the default next to the
// executable.
func resolveDohCacheFile(file string) (string, error) {
	if file != "" {
		return file, nil
	}
	exe, err := os.Executable()
	if err != nil {
		return "", fmt.Errorf("locate executable for DoH cache: %w", err)
	}
	if resolved, err := filepath.EvalSymlinks(exe); err == nil {
		exe = resolved
	}
	return filepath.Join(filepath.Dir(exe), dohCacheFileName), nil
}

// checkDohCacheWritable proves the cache location can be created before the
// server starts or a reload is accepted, the same way trace-log does.
func checkDohCacheWritable(cfg *dohCacheConfig) error {
	if cfg == nil || !cfg.enabled {
		return nil
	}
	file, err := resolveDohCacheFile(cfg.file)
	if err != nil {
		return fmt.Errorf("doh-cache: %w", err)
	}
	dir := filepath.Dir(file)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("doh-cache: cannot create directory %s: %w", dir, err)
	}
	f, err := os.CreateTemp(dir, ".anyech-cache-probe-*")
	if err != nil {
		return fmt.Errorf("doh-cache: directory %s is not writable: %w", dir, err)
	}
	name := f.Name()
	f.Close()
	os.Remove(name)
	return nil
}

// openDohCache opens (creating if needed) the SQLite database.
func openDohCache(cfg dohCacheConfig, logger func(string, ...any)) (*dohCache, error) {
	if !cfg.enabled {
		return nil, nil
	}
	if cfg.maxEntries <= 0 {
		cfg.maxEntries = defaultDohCacheMaxEntries
	}
	if cfg.optimisticTTL < 0 {
		cfg.optimisticTTL = 0
	}
	if cfg.emptyTTL < 0 {
		cfg.emptyTTL = 0
	}
	file, err := resolveDohCacheFile(cfg.file)
	if err != nil {
		return nil, err
	}
	cfg.file = file
	if err := os.MkdirAll(filepath.Dir(file), 0o755); err != nil {
		return nil, fmt.Errorf("doh-cache: create directory: %w", err)
	}
	db, err := sql.Open("sqlite", file)
	if err != nil {
		return nil, fmt.Errorf("doh-cache: open %s: %w", file, err)
	}
	// A single connection keeps writes serialized, which avoids SQLITE_BUSY
	// between the request path and the background refresh without retry loops.
	db.SetMaxOpenConns(1)
	for _, pragma := range []string{
		"PRAGMA journal_mode = WAL",
		"PRAGMA synchronous = NORMAL",
		"PRAGMA busy_timeout = 5000",
	} {
		if _, err := db.Exec(pragma); err != nil {
			db.Close()
			return nil, fmt.Errorf("doh-cache: %s: %w", pragma, err)
		}
	}
	if _, err := db.Exec(`CREATE TABLE IF NOT EXISTS doh_cache (
		key BLOB PRIMARY KEY,
		response BLOB NOT NULL,
		headers TEXT NOT NULL,
		stored_at INTEGER NOT NULL,
		fresh_until INTEGER NOT NULL,
		stale_until INTEGER NOT NULL
	)`); err != nil {
		db.Close()
		return nil, fmt.Errorf("doh-cache: create table: %w", err)
	}
	if _, err := db.Exec(`CREATE INDEX IF NOT EXISTS doh_cache_stale_until ON doh_cache(stale_until)`); err != nil {
		db.Close()
		return nil, fmt.Errorf("doh-cache: create index: %w", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	c := &dohCache{
		cfg:       cfg,
		db:        db,
		clock:     time.Now,
		logger:    logger,
		ctx:       ctx,
		cancel:    cancel,
		refreshes: make(map[string]time.Time),
	}
	c.prune()
	return c, nil
}

func (c *dohCache) now() time.Time {
	if c != nil && c.clock != nil {
		return c.clock()
	}
	return time.Now()
}

func (c *dohCache) setTrace(tr *tracer) {
	if c == nil {
		return
	}
	c.mu.Lock()
	c.trace = tr
	c.mu.Unlock()
}

// updateConfig applies a hot reload of the tuning values without reopening the
// database.
func (c *dohCache) updateConfig(cfg dohCacheConfig) {
	if c == nil {
		return
	}
	c.mu.Lock()
	file, _ := resolveDohCacheFile(cfg.file)
	c.cfg.optimisticTTL = cfg.optimisticTTL
	c.cfg.emptyTTL = cfg.emptyTTL
	c.cfg.maxEntries = cfg.maxEntries
	c.cfg.file = file
	c.mu.Unlock()
}

// sameFile reports whether cfg points at the database already open.
func (c *dohCache) sameFile(cfg dohCacheConfig) bool {
	if c == nil {
		return false
	}
	file, err := resolveDohCacheFile(cfg.file)
	if err != nil {
		return false
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.cfg.file == file && !c.closed
}

// Close cancels background refreshes and closes the database.
func (c *dohCache) Close() error {
	if c == nil {
		return nil
	}
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil
	}
	c.closed = true
	c.mu.Unlock()
	c.cancel()
	c.refreshWG.Wait()
	return c.db.Close()
}

// Path returns the database file in use.
func (c *dohCache) Path() string {
	if c == nil {
		return ""
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.cfg.file
}

func (c *dohCache) logf(format string, args ...any) {
	if c != nil && c.logger != nil {
		c.logger(format, args...)
	}
}

// lookup returns the cached entry for key if it is still within the optimistic
// window. A fresh entry may be served without any upstream request; a stale one
// carries freshUntil in the past so the caller knows to refresh in background.
func (c *dohCache) lookup(key string, now time.Time) (*dohCacheEntry, error) {
	row := c.db.QueryRow(`SELECT response, headers, stored_at, fresh_until, stale_until FROM doh_cache WHERE key = ?`, []byte(key))
	var response []byte
	var headersJSON string
	var storedAt, freshUntil, staleUntil int64
	if err := row.Scan(&response, &headersJSON, &storedAt, &freshUntil, &staleUntil); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, nil
		}
		return nil, err
	}
	if now.UnixMilli() > staleUntil {
		return nil, nil
	}
	var hdr http.Header
	if err := json.Unmarshal([]byte(headersJSON), &hdr); err != nil {
		hdr = http.Header{}
	}
	return &dohCacheEntry{
		response:   response,
		headers:    hdr,
		storedAt:   time.UnixMilli(storedAt),
		freshUntil: time.UnixMilli(freshUntil),
		staleUntil: time.UnixMilli(staleUntil),
	}, nil
}

// store inserts or replaces an entry.
func (c *dohCache) store(key string, response []byte, hdr http.Header, now time.Time, ttl time.Duration) error {
	c.mu.RLock()
	optimistic := c.cfg.optimisticTTL
	c.mu.RUnlock()
	freshUntil := now.Add(ttl)
	staleUntil := freshUntil.Add(optimistic)
	headersJSON, err := json.Marshal(hdr)
	if err != nil {
		return err
	}
	_, err = c.db.Exec(`INSERT INTO doh_cache(key, response, headers, stored_at, fresh_until, stale_until)
		VALUES(?, ?, ?, ?, ?, ?)
		ON CONFLICT(key) DO UPDATE SET
			response = excluded.response,
			headers = excluded.headers,
			stored_at = excluded.stored_at,
			fresh_until = excluded.fresh_until,
			stale_until = excluded.stale_until`,
		[]byte(key), response, string(headersJSON),
		now.UnixMilli(), freshUntil.UnixMilli(), staleUntil.UnixMilli())
	if err != nil {
		return err
	}
	c.mu.Lock()
	c.stores++
	runPrune := c.stores%256 == 0
	c.mu.Unlock()
	if runPrune {
		c.prune()
	}
	return nil
}

// lifetimeFor turns a parsed response TTL into the fresh lifetime to store.
// It reports false when the answer must not be cached: an explicit TTL of 0, or
// an empty answer while empty caching is disabled.
func (c *dohCache) lifetimeFor(ttl uint32, empty bool) (time.Duration, bool) {
	if empty {
		c.mu.RLock()
		emptyTTL := c.cfg.emptyTTL
		c.mu.RUnlock()
		if emptyTTL <= 0 {
			return 0, false
		}
		return emptyTTL, true
	}
	if ttl == 0 {
		return 0, false
	}
	return time.Duration(ttl) * time.Second, true
}

// prune drops entries past the optimistic window and enforces maxEntries.
func (c *dohCache) prune() {
	now := c.now().UnixMilli()
	_, _ = c.db.Exec(`DELETE FROM doh_cache WHERE stale_until < ?`, now)
	c.mu.RLock()
	maxEntries := c.cfg.maxEntries
	c.mu.RUnlock()
	if maxEntries <= 0 {
		return
	}
	var count int
	if err := c.db.QueryRow(`SELECT COUNT(*) FROM doh_cache`).Scan(&count); err != nil || count <= maxEntries {
		return
	}
	excess := count - maxEntries
	_, _ = c.db.Exec(`DELETE FROM doh_cache WHERE key IN (SELECT key FROM doh_cache ORDER BY stored_at ASC LIMIT ?)`, excess)
}

// allowRefresh reports whether a background refresh for key may start now.
func (c *dohCache) allowRefresh(key string, now time.Time) bool {
	c.refreshMu.Lock()
	defer c.refreshMu.Unlock()
	if len(c.refreshes) > 512 {
		for k, t := range c.refreshes {
			if now.Sub(t) > time.Minute {
				delete(c.refreshes, k)
			}
		}
	}
	if t, ok := c.refreshes[key]; ok && now.Sub(t) < dohCacheRefreshMinInterval {
		return false
	}
	c.refreshes[key] = now
	return true
}

// --- DNS wire format helpers ---

// parseDoHQuery validates a standard single-question DNS query and derives its
// cache key. Compression pointers are rejected in the question because clients
// are not allowed to use them there.
func parseDoHQuery(msg []byte) (dnsQuery, bool) {
	var q dnsQuery
	if len(msg) < 12 {
		return q, false
	}
	q.id = binary.BigEndian.Uint16(msg[0:2])
	flags := binary.BigEndian.Uint16(msg[2:4])
	if flags&0x8000 != 0 { // QR: must be a query
		return q, false
	}
	if (flags>>11)&0x0f != 0 { // OPCODE: only standard queries
		return q, false
	}
	if binary.BigEndian.Uint16(msg[4:6]) != 1 { // QDCOUNT
		return q, false
	}
	cd := flags&0x0010 != 0

	off := 12
	var wire bytes.Buffer
	var name strings.Builder
	for {
		if off >= len(msg) {
			return q, false
		}
		l := int(msg[off])
		off++
		if l == 0 {
			wire.WriteByte(0)
			break
		}
		if l&0xc0 != 0 || l > 63 || off+l > len(msg) {
			return q, false
		}
		label := msg[off : off+l]
		wire.WriteByte(byte(l))
		for _, b := range label {
			wire.WriteByte(lowerASCII(b))
		}
		if name.Len() > 0 {
			name.WriteByte('.')
		}
		for _, b := range label {
			name.WriteByte(byte(lowerASCII(b)))
		}
		off += l
	}
	if off+4 > len(msg) {
		return q, false
	}
	q.qtype = binary.BigEndian.Uint16(msg[off : off+2])
	q.qclass = binary.BigEndian.Uint16(msg[off+2 : off+4])
	off += 4
	q.name = name.String()

	// Look for the EDNS OPT record to include the DO bit in the key: a DNSSEC
	// answer (DO=1) may contain records a plain query (DO=0) should not see.
	an := int(binary.BigEndian.Uint16(msg[6:8]))
	ns := int(binary.BigEndian.Uint16(msg[8:10]))
	ar := int(binary.BigEndian.Uint16(msg[10:12]))
	for i := 0; i < an+ns+ar; i++ {
		next, ok := skipDNSName(msg, off)
		if !ok || next+10 > len(msg) {
			break
		}
		rtype := binary.BigEndian.Uint16(msg[next : next+2])
		ttl := binary.BigEndian.Uint32(msg[next+4 : next+8])
		rdlen := int(binary.BigEndian.Uint16(msg[next+8 : next+10]))
		next += 10
		if next+rdlen > len(msg) {
			break
		}
		if i >= an+ns && rtype == 41 {
			q.dnssecOK = ttl&0x8000 != 0
		}
		off = next + rdlen
	}

	var key bytes.Buffer
	key.Write(wire.Bytes())
	var tc [4]byte
	binary.BigEndian.PutUint16(tc[0:2], q.qtype)
	binary.BigEndian.PutUint16(tc[2:4], q.qclass)
	key.Write(tc[:])
	if q.dnssecOK {
		key.WriteByte(1)
	} else {
		key.WriteByte(0)
	}
	if cd {
		key.WriteByte(1)
	} else {
		key.WriteByte(0)
	}
	q.key = key.String()
	return q, true
}

func lowerASCII(b byte) byte {
	if b >= 'A' && b <= 'Z' {
		return b + ('a' - 'A')
	}
	return b
}

// skipDNSName returns the offset just past the name at off, following
// compression pointers.
func skipDNSName(msg []byte, off int) (int, bool) {
	end := off
	jumps := 0
	for {
		if off >= len(msg) {
			return 0, false
		}
		l := int(msg[off])
		if l == 0 {
			if end == off {
				end = off + 1
			}
			return end, true
		}
		if l&0xc0 == 0xc0 {
			if off+1 >= len(msg) {
				return 0, false
			}
			if end == off {
				end = off + 2
			}
			ptr := int(binary.BigEndian.Uint16(msg[off:off+2]) & 0x3fff)
			if ptr >= len(msg) {
				return 0, false
			}
			jumps++
			if jumps > 16 {
				return 0, false
			}
			off = ptr
			continue
		}
		if l&0xc0 != 0 || l > 63 || off+1+l > len(msg) {
			return 0, false
		}
		off += 1 + l
		if end < off {
			end = off
		}
	}
}

// parseDNSResponseTTL computes how long a DNS response may be cached: the
// smallest TTL of any real resource record (OPT is skipped; its TTL field is
// flags, not a TTL), additionally capped by SOA MINIMUM for negative answers.
// Truncated or error responses are not cacheable. A TTL of 0 means "do not
// cache" and is returned as-is. When the response is a valid NOERROR/NXDOMAIN
// with no resource records at all (empty=true), no TTL is present and the caller
// applies its own conservative lifetime.
func parseDNSResponseTTL(resp []byte) (ttl uint32, empty bool, ok bool) {
	if len(resp) < 12 {
		return 0, false, false
	}
	flags := binary.BigEndian.Uint16(resp[2:4])
	if flags&0x8000 == 0 { // QR must be set
		return 0, false, false
	}
	if flags&0x0200 != 0 { // TC: truncated, the answer is incomplete
		return 0, false, false
	}
	rcode := flags & 0x000f
	if rcode != 0 && rcode != 3 { // only NOERROR and NXDOMAIN
		return 0, false, false
	}
	qd := int(binary.BigEndian.Uint16(resp[4:6]))
	an := int(binary.BigEndian.Uint16(resp[6:8]))
	ns := int(binary.BigEndian.Uint16(resp[8:10]))
	ar := int(binary.BigEndian.Uint16(resp[10:12]))

	off := 12
	for i := 0; i < qd; i++ {
		next, ok := skipDNSName(resp, off)
		if !ok || next+4 > len(resp) {
			return 0, false, false
		}
		off = next + 4
	}

	var minTTL uint32
	found := false
	consider := func(ttl uint32) {
		if !found || ttl < minTTL {
			minTTL = ttl
			found = true
		}
	}
	for i := 0; i < an+ns+ar; i++ {
		next, ok := skipDNSName(resp, off)
		if !ok || next+10 > len(resp) {
			return 0, false, false
		}
		rtype := binary.BigEndian.Uint16(resp[next : next+2])
		ttl := binary.BigEndian.Uint32(resp[next+4 : next+8])
		rdlen := int(binary.BigEndian.Uint16(resp[next+8 : next+10]))
		rdata := next + 10
		if rdata+rdlen > len(resp) {
			return 0, false, false
		}
		if rtype != 41 { // OPT pseudo-RR: TTL field is extended RCODE/flags
			consider(ttl)
			if rtype == 6 && rdlen >= 22 { // SOA: minimum is the last 4 bytes
				minimum := binary.BigEndian.Uint32(resp[rdata+rdlen-4 : rdata+rdlen])
				consider(minimum)
			}
		}
		off = rdata + rdlen
	}
	if !found {
		// A syntactically valid NOERROR/NXDOMAIN with no records (e.g. an
		// HTTPS/SVCB query for a name that has none) is a cacheable "empty
		// answer": there is simply no TTL to read from it.
		return 0, true, true
	}
	return minTTL, false, true
}

// --- HTTP transport wrapper ---

// dohCachingTransport intercepts DoH POST requests, answers cacheable ones from
// the persistent cache, and stores upstream answers.
type dohCachingTransport struct {
	base   http.RoundTripper
	cache  *dohCache
	trace  *tracer
	logger func(string, ...any)
}

func newDohCachingTransport(base http.RoundTripper, cache *dohCache, tr *tracer, logger func(string, ...any)) http.RoundTripper {
	if cache == nil {
		return base
	}
	cache.setTrace(tr)
	return &dohCachingTransport{base: base, cache: cache, trace: tr, logger: logger}
}

func (t *dohCachingTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if t.cache == nil || req.Method != http.MethodPost || !isDoHRequest(req) {
		return t.base.RoundTrip(req)
	}
	if req.ContentLength > maxDoHMessageSize {
		return t.base.RoundTrip(req)
	}
	if req.Body == nil || req.Body == http.NoBody {
		return t.base.RoundTrip(req)
	}

	origBody := req.Body
	data, err := io.ReadAll(io.LimitReader(origBody, maxDoHMessageSize+1))
	if err != nil {
		origBody.Close()
		return nil, err
	}
	if len(data) > maxDoHMessageSize {
		// Not a DNS message (or pathological); forward untouched.
		req.Body = struct {
			io.Reader
			io.Closer
		}{io.MultiReader(bytes.NewReader(data), origBody), origBody}
		return t.base.RoundTrip(req)
	}
	origBody.Close()
	req.Body = io.NopCloser(bytes.NewReader(data))
	req.ContentLength = int64(len(data))
	req.GetBody = func() (io.ReadCloser, error) {
		return io.NopCloser(bytes.NewReader(data)), nil
	}

	q, ok := parseDoHQuery(data)
	if !ok {
		return t.base.RoundTrip(req)
	}

	now := t.cache.now()
	entry, err := t.cache.lookup(q.key, now)
	if err != nil {
		t.logf("doh-cache: lookup %s: %v", q.name, err)
	}
	if entry != nil {
		if !now.After(entry.freshUntil) {
			t.cache.traceEvent("doh_cache_hit", q, map[string]any{
				"name":  q.name,
				"qtype": q.qtype,
			})
			return cachedDoHResponse(req, entry, q.id), nil
		}
		// Expired but still inside the optimistic window: answer immediately
		// from cache and refresh in the background.
		t.cache.traceEvent("doh_cache_stale", q, map[string]any{
			"name":       q.name,
			"qtype":      q.qtype,
			"stale_for":  durationString(now.Sub(entry.freshUntil)),
			"stale_left": durationString(entry.staleUntil.Sub(now)),
		})
		if t.cache.allowRefresh(q.key, now) {
			t.startBackgroundFetch(req, data, q, "refresh")
		}
		return cachedDoHResponse(req, entry, q.id), nil
	}
	t.cache.traceEvent("doh_cache_miss", q, map[string]any{
		"name":  q.name,
		"qtype": q.qtype,
	})

	resp, err := t.base.RoundTrip(req)
	if err != nil {
		// A browser often sends an HTTPS/SVCB (type 65) query alongside A and
		// AAAA and cancels it within milliseconds, before upstream answers.
		// Nothing was stored, so the next visit sends the same query again.
		// Finish the query in the background on the cache's own context and
		// store the answer; the client is already gone, and DoH queries are
		// idempotent so the extra upstream request is harmless.
		if errors.Is(err, context.Canceled) || errors.Is(req.Context().Err(), context.Canceled) {
			if t.cache.allowRefresh(q.key, t.cache.now()) {
				t.cache.traceEvent("doh_cache_fill_start", q, map[string]any{
					"name": q.name, "qtype": q.qtype,
				})
				t.startBackgroundFetch(req, data, q, "fill")
			}
		}
		return nil, err
	}
	if resp.StatusCode != http.StatusOK || !isDoHResponse(resp.Header) {
		return resp, nil
	}
	body, rerr := io.ReadAll(io.LimitReader(resp.Body, maxDoHMessageSize+1))
	if rerr != nil {
		// Let the caller see the original stream error by putting the bytes we
		// already read back in front of the rest.
		resp.Body = struct {
			io.Reader
			io.Closer
		}{io.MultiReader(bytes.NewReader(body), resp.Body), resp.Body}
		return resp, nil
	}
	resp.Body.Close()
	resp.Body = io.NopCloser(bytes.NewReader(body))
	resp.ContentLength = int64(len(body))
	resp.Header.Set("Content-Length", strconv.Itoa(len(body)))

	if ttl, empty, ok := parseDNSResponseTTL(body); ok {
		lifetime, use := t.cache.lifetimeFor(ttl, empty)
		if use {
			if err := t.cache.store(q.key, body, cloneHeader(resp.Header), t.cache.now(), lifetime); err != nil {
				t.logf("doh-cache: store %s: %v", q.name, err)
			} else {
				args := map[string]any{
					"name":  q.name,
					"qtype": q.qtype,
					"ttl":   durationString(lifetime),
				}
				if empty {
					args["empty"] = true
				}
				t.cache.traceEvent("doh_cache_store", q, args)
			}
		}
	}
	return resp, nil
}

// startBackgroundFetch launches one background upstream request, either to
// refresh a stale entry ("refresh") or to finish a query the client canceled
// before it was answered ("fill").
func (t *dohCachingTransport) startBackgroundFetch(req *http.Request, data []byte, q dnsQuery, kind string) {
	clone := req.Clone(t.cache.ctx)
	clone.Body = io.NopCloser(bytes.NewReader(data))
	clone.ContentLength = int64(len(data))
	clone.GetBody = func() (io.ReadCloser, error) {
		return io.NopCloser(bytes.NewReader(data)), nil
	}
	okName := "doh_cache_" + kind
	failName := okName + "_failed"
	t.cache.refreshWG.Add(1)
	go func() {
		defer t.cache.refreshWG.Done()
		ctx, cancel := context.WithTimeout(t.cache.ctx, dohCacheRefreshTimeout)
		defer cancel()
		clone = clone.WithContext(ctx)
		resp, err := t.base.RoundTrip(clone)
		if err != nil {
			t.cache.traceEvent(failName, q, map[string]any{
				"name": q.name, "qtype": q.qtype, "err": err.Error(),
			})
			return
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK || !isDoHResponse(resp.Header) {
			t.cache.traceEvent(failName, q, map[string]any{
				"name": q.name, "qtype": q.qtype, "status": resp.StatusCode,
			})
			return
		}
		body, err := io.ReadAll(io.LimitReader(resp.Body, maxDoHMessageSize+1))
		if err != nil || len(body) > maxDoHMessageSize {
			return
		}
		ttl, empty, ok := parseDNSResponseTTL(body)
		if !ok {
			return
		}
		lifetime, use := t.cache.lifetimeFor(ttl, empty)
		if !use {
			return
		}
		if err := t.cache.store(q.key, body, cloneHeader(resp.Header), t.cache.now(), lifetime); err != nil {
			t.logf("doh-cache: %s store %s: %v", kind, q.name, err)
			return
		}
		args := map[string]any{
			"name": q.name, "qtype": q.qtype, "ttl": durationString(lifetime),
		}
		if empty {
			args["empty"] = true
		}
		t.cache.traceEvent(okName, q, args)
	}()
}

func (t *dohCachingTransport) logf(format string, args ...any) {
	if t != nil && t.logger != nil {
		t.logger(format, args...)
	}
}

// traceEvent records a cache event on the runtime tracer, keeping the trace
// useful for seeing how often answers came from the cache.
func (c *dohCache) traceEvent(name string, q dnsQuery, args map[string]any) {
	if c == nil {
		return
	}
	c.mu.RLock()
	tr := c.trace
	c.mu.RUnlock()
	if tr != nil {
		tr.Instant(traceCatUpstream, name, args)
	}
}

func isDoHResponse(h http.Header) bool {
	ct := h.Get("Content-Type")
	if i := strings.IndexByte(ct, ';'); i >= 0 {
		ct = ct[:i]
	}
	return strings.ToLower(strings.TrimSpace(ct)) == "application/dns-message"
}

func cloneHeader(h http.Header) http.Header {
	out := make(http.Header, len(h))
	for k, v := range h {
		out[k] = append([]string(nil), v...)
	}
	return out
}

// cachedDoHResponse builds the HTTP response served from a cache entry, fixing
// up the DNS transaction ID to match the client's query.
func cachedDoHResponse(req *http.Request, entry *dohCacheEntry, id uint16) *http.Response {
	body := append([]byte(nil), entry.response...)
	if len(body) >= 2 {
		binary.BigEndian.PutUint16(body[0:2], id)
	}
	hdr := cloneHeader(entry.headers)
	hdr.Set("Content-Length", strconv.Itoa(len(body)))
	return &http.Response{
		Status:        "200 OK",
		StatusCode:    http.StatusOK,
		Proto:         "HTTP/2.0",
		ProtoMajor:    2,
		ProtoMinor:    0,
		Header:        hdr,
		Body:          io.NopCloser(bytes.NewReader(body)),
		ContentLength: int64(len(body)),
		Request:       req,
	}
}
