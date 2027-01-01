package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/http/httputil"
	"net/url"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// errECHNotAccepted is returned from VerifyConnection if the upstream completes
// a handshake without ECH. crypto/tls already fails such a handshake with an
// *tls.ECHRejectionError when EncryptedClientHelloConfigList is set, so this is
// a defensive assertion: it also fires if the config list ever becomes empty,
// which would otherwise silently downgrade us to a plaintext SNI.
var errECHNotAccepted = errors.New("upstream did not accept Encrypted Client Hello")

const (
	// upstreamDialTimeout bounds both the TCP connect and the TLS handshake to
	// the upstream. net/http does not apply TLSHandshakeTimeout to custom TLS
	// dialers, so it is enforced here.
	upstreamDialTimeout = 10 * time.Second
)

// echTransport is a RoundTripper that dials the upstream itself so that ECH is
// mandatory and self-healing. The ECHConfigList can be swapped at runtime, either
// because a periodic DNS refresh produced a new one or because the upstream
// rejected ours and handed us a retry config.
type echTransport struct {
	upstream *url.URL
	logf     func(string, ...any)
	dialer   *net.Dialer

	// Transport tuning, resolved from config (with defaults set by
	// newECHTransport so direct callers and tests keep the historical values).
	dialTimeout           time.Duration
	tlsHandshakeTimeout   time.Duration
	responseHeaderTimeout time.Duration
	idleConnTimeout       time.Duration
	maxIdleConns          int
	maxIdleConnsPerHost   int
	keepAlive             time.Duration
	expectContinueTimeout time.Duration
	http2                 bool
	tlsServerName         string
	failoverCooldown      time.Duration
	failoverMaxCooldown   time.Duration
	dialHedge             time.Duration
	healthCheckEnabled    bool
	healthCheckInterval   time.Duration
	healthCheckTimeout    time.Duration

	// h2PingInterval is how long an HTTP/2 connection may go without receiving
	// any frame before a PING health check is sent. h2PingTimeout is how long to
	// wait for the PING ack before the connection is closed. Together they are
	// what stops a connection whose peer silently stopped responding from being
	// reused forever (see TestDeadH2ConnectionIsClosedByPing).
	h2PingInterval time.Duration
	h2PingTimeout  time.Duration
	// h2WriteByteTimeout closes an HTTP/2 connection when bytes cannot be
	// written to it, which catches a peer that accepts data but never drains it.
	h2WriteByteTimeout time.Duration

	// connMaxLifetime is how long an upstream connection may be reused before it
	// is retired in the background. Standard library transports only retire idle
	// connections, so a busy connection can live forever; capping its lifetime
	// bounds how long a subtly broken path (one that still answers pings but
	// misbehaves at the application layer) can affect traffic. 0 disables it.
	connMaxLifetime time.Duration

	mu      sync.Mutex
	list    []byte      // current serialized ECHConfigList
	tlsConf *tls.Config // built from list; immutable once installed

	// rts is a small pool of independent transports. An HTTP/2 transport keeps
	// at most one connection per address, and a single stuck HTTP/2 connection
	// takes down every request routed to it. Spreading requests across a few
	// transports means one stuck connection fails roughly one shard's worth of
	// requests instead of all of them. Address selection state (active,
	// cooldowns, EWMA) is shared by all of them because dialTLS runs on the
	// echTransport itself.
	rts []*http.Transport

	// nextShard rotates the starting shard for each request.
	nextShard atomic.Uint32

	// tlsBase is cloned when building each tls.Config, so callers can add
	// settings (extra roots, etc.) without losing the ECH fields. Nil in the
	// common case.
	tlsBase *tls.Config

	// connectAddrs, when non-empty, overrides the addresses dialled for the
	// upstream. Without it the upstream hostname is resolved through the hosts
	// file or the system resolver, the latter of which leaks the real name in
	// plaintext DNS even though ECH hides it from the TLS handshake.
	connectAddrs []string

	// active is the index into connectAddrs that last completed a handshake. New
	// connections start there and walk forward only when it fails, so a working
	// address keeps being used until it breaks, and a broken one costs a single
	// attempt instead of one on every connection. -1 means "start at the top".
	active int

	// failedAt records when each connectAddrs entry last failed. Entries whose
	// timestamp is within their current cooldown are tried after healthy ones,
	// but are never permanently removed: once the cooldown expires they rejoin
	// the normal rotation, so a recovered address is picked up without a restart.
	failedAt []time.Time

	// failCount and cooldownUntil implement exponential backoff per address.
	// failCount resets on a successful handshake or successful health probe.
	failCount     []int
	cooldownUntil []time.Time

	// dialEWMA is the exponentially weighted moving average of a successful
	// TCP+TLS handshake duration per address. It drives the adaptive hedge delay:
	// a fast, healthy primary is given more room before a backup is started.
	dialEWMA []time.Duration

	// healthStop is the cancel function of the running health-check loop (if
	// any). It is replaced when health-check settings change on reload.
	healthStop context.CancelFunc

	// recycleStop is the cancel function of the connection-recycling loop.
	recycleStop context.CancelFunc

	// hostsPaths are the hosts files consulted before falling back to DNS.
	hostsPaths []string

	// addrSource records where connectAddr came from, for logging.
	addrSource string

	// trace records a continuous, detailed runtime log when configured. A nil
	// tracer is valid and disables every trace call site.
	trace *tracer
}

func newECHTransport(upstream *url.URL, echConfigList []byte, logf func(string, ...any)) *echTransport {
	t := &echTransport{
		upstream:              upstream,
		logf:                  logf,
		dialer:                &net.Dialer{Timeout: upstreamDialTimeout, KeepAlive: 30 * time.Second},
		dialTimeout:           upstreamDialTimeout,
		tlsHandshakeTimeout:   upstreamDialTimeout,
		responseHeaderTimeout: 0,
		idleConnTimeout:       90 * time.Second,
		maxIdleConns:          100,
		maxIdleConnsPerHost:   16,
		keepAlive:             30 * time.Second,
		expectContinueTimeout: time.Second,
		http2:                 true,
		failoverCooldown:      30 * time.Second,
		failoverMaxCooldown:   10 * time.Minute,
		dialHedge:             500 * time.Millisecond,
		healthCheckInterval:   30 * time.Second,
		healthCheckTimeout:    5 * time.Second,
		h2PingInterval:        defaultUpstreamH2PingInterval,
		h2PingTimeout:         defaultUpstreamH2PingTimeout,
		h2WriteByteTimeout:    defaultUpstreamH2WriteByteTimeout,
		connMaxLifetime:       defaultUpstreamConnMaxLifetime,
		active:                -1,
	}
	t.mu.Lock()
	t.rts = t.newTransportPoolLocked(echConfigList)
	t.mu.Unlock()
	return t
}

// newTransportLocked builds a transport for the given ECHConfigList. The caller
// must hold t.mu.
func (t *echTransport) newTransportLocked(list []byte) *http.Transport {
	t.list = append([]byte(nil), list...)
	cfg := (&tls.Config{}).Clone()
	if t.tlsBase != nil {
		cfg = t.tlsBase.Clone()
	}
	// ECH requires TLS 1.3. ServerName is the inner (real) SNI; the outer SNI
	// comes from the config's public_name. An explicit upstream-server-name
	// overrides the verification/SNI name (the ECH outer name is separate).
	cfg.MinVersion = tls.VersionTLS13
	if t.tlsServerName != "" {
		cfg.ServerName = t.tlsServerName
	} else if cfg.ServerName == "" {
		cfg.ServerName = t.upstream.Hostname()
	}
	if t.http2 {
		cfg.NextProtos = []string{"h2", "http/1.1"}
	} else {
		cfg.NextProtos = []string{"http/1.1"}
	}
	cfg.EncryptedClientHelloConfigList = t.list
	cfg.VerifyConnection = func(cs tls.ConnectionState) error {
		if !cs.ECHAccepted {
			return errECHNotAccepted
		}
		return nil
	}
	t.tlsConf = cfg

	// HTTP/2 needs explicit health checking. MaxIdleConnsPerHost and
	// IdleConnTimeout only retire *idle* connections, so an h2 connection with
	// requests in flight is reused indefinitely even after the peer stops
	// responding. Without SendPingTimeout the client never probes, every request
	// on that connection blocks until its own deadline, and a single stuck
	// upstream connection can stall the whole proxy.
	tr := &http.Transport{
		// Proxy is deliberately nil: an intermediary would see the upstream
		// address anyway, which defeats the point of ECH.
		Proxy:                 nil,
		ForceAttemptHTTP2:     t.http2,
		MaxIdleConns:          t.maxIdleConns,
		MaxIdleConnsPerHost:   t.maxIdleConnsPerHost,
		IdleConnTimeout:       t.idleConnTimeout,
		ExpectContinueTimeout: t.expectContinueTimeout,
		ResponseHeaderTimeout: t.responseHeaderTimeout,
		TLSHandshakeTimeout:   t.tlsHandshakeTimeout,
		DialTLSContext:        t.dialTLS,
		TLSClientConfig:       t.tlsConf,
	}
	if t.http2 {
		tr.HTTP2 = &http.HTTP2Config{
			SendPingTimeout:  t.h2PingInterval,
			PingTimeout:      t.h2PingTimeout,
			WriteByteTimeout: t.h2WriteByteTimeout,
			CountError:       t.countH2Error,
		}
	}
	return tr
}

// transportShards is how many independent transports are kept. Each can hold its
// own HTTP/2 connection per address, so a single connection stalling only takes
// down the requests assigned to that shard.
const transportShards = 3

// newTransportPoolLocked builds the shard pool for the given ECHConfigList. The
// caller must hold t.mu.
func (t *echTransport) newTransportPoolLocked(list []byte) []*http.Transport {
	n := transportShards
	if n < 1 {
		n = 1
	}
	out := make([]*http.Transport, 0, n)
	for i := 0; i < n; i++ {
		out = append(out, t.newTransportLocked(list))
	}
	return out
}

// closeIdlePools closes idle connections on every old shard and drops the slice.
func closeIdlePools(pool []*http.Transport) {
	for _, rt := range pool {
		if rt != nil {
			rt.CloseIdleConnections()
		}
	}
}

// countH2Error records HTTP/2 level failures. These never surface as a request
// error (the ping check closes the connection underneath in-flight requests), so
// without this counter a connection silently dying is invisible.
func (t *echTransport) countH2Error(errType string) {
	switch errType {
	case "conn_close_lost_ping", "timeout_reading_response_header", "timeout_waiting_for_continue_response":
		t.trace.Instant(traceCatUpstream, "h2_conn_error", map[string]any{"error": errType})
		t.logf("upstream HTTP/2 connection failed health check (%s); closing it", errType)
	default:
		t.trace.Instant(traceCatUpstream, "h2_error", map[string]any{"error": errType})
	}
}

// dialTLS connects to the upstream and completes a TLS handshake that must
// negotiate ECH. If the upstream rejects our ECH config but supplies a retry
// config (RFC 9458 / tls.ECHRejectionError), the retry config is adopted and a
// fresh connection is attempted once.
//
// Retrying here rather than in RoundTrip means the request body is untouched
// when the handshake fails, so no body replay is needed.
func (t *echTransport) dialTLS(ctx context.Context, network, addr string) (net.Conn, error) {
	// Redirect the connection to the pinned addresses while TLS keeps verifying
	// the certificate against the real upstream name, so pinning cannot weaken
	// authentication.
	addrs := t.connectAddrs
	if len(addrs) == 0 {
		addrs = []string{addr}
	}

	// tryAddrs dials the preferred healthy address first and only starts a
	// backup when the primary fails immediately or has been silent for the
	// adaptive hedge delay. Healthy connections therefore cost exactly one
	// attempt; a hung address still fails over quickly.
	tryAddrs := func() (net.Conn, error) {
		return t.tryAddrs(ctx, network, addrs)
	}

	conn, err := tryAddrs()
	if err == nil {
		return conn, nil
	}

	var rej *tls.ECHRejectionError
	if !errors.As(err, &rej) {
		return nil, err
	}
	// An empty retry config list is the server's authenticated statement that it
	// does not support ECH for this name. Failing closed is correct.
	if len(rej.RetryConfigList) == 0 {
		t.logf("upstream %s rejected ECH and offered no retry config; failing closed", t.upstream.Host)
		return nil, err
	}
	if !t.adoptRetryConfig(rej.RetryConfigList) {
		return nil, err
	}
	t.logf("upstream %s rejected our ECH config; adopted its retry config and reconnecting", t.upstream.Host)

	// Retry once with the adopted config. A second rejection is final: looping
	// would just spin against an upstream that keeps refusing us.
	return tryAddrs()
}

// maxParallelDials bounds how many addresses are dialled at once for a single
// connection. The primary starts immediately; backups only start on immediate
// failure or after the adaptive hedge delay, so this cap is rarely reached.
const maxParallelDials = 3

// tryAddrs implements primary-first dialling with adaptive hedging.
func (t *echTransport) tryAddrs(ctx context.Context, network string, addrs []string) (net.Conn, error) {
	order := t.addrOrder(len(addrs))
	if len(order) == 1 {
		idx := order[0]
		a := addrs[idx]
		start := time.Now()
		id := t.trace.Begin(traceCatUpstream, "connect", map[string]any{
			"addr": a, "idx": idx, "hedge": false, "candidates": 1,
		})
		conn, err := t.dialAndHandshake(ctx, network, a)
		if err == nil {
			t.recordAddrSuccess(idx, time.Since(start))
			t.trace.EndErr(traceCatUpstream, "connect", id, map[string]any{"addr": a}, nil, start)
			t.logf("upstream address %s connected", a)
			return conn, nil
		}
		if ctx.Err() == nil {
			t.recordAddrFailure(idx, a, err)
		}
		t.trace.EndErr(traceCatUpstream, "connect", id, map[string]any{"addr": a, "canceled": ctx.Err() != nil}, err, start)
		return nil, err
	}

	type result struct {
		idx      int
		addr     string
		conn     net.Conn
		err      error
		duration time.Duration
	}

	attemptCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	results := make(chan result, len(order))
	start := time.Now()
	next := 0
	inFlight := 0
	started := 0
	var lastErr error

	var hedgeTimer *time.Timer
	var hedgeCh <-chan time.Time
	stopHedge := func() {
		if hedgeTimer != nil {
			hedgeTimer.Stop()
			hedgeTimer = nil
			hedgeCh = nil
		}
	}
	armHedge := func(idx int) {
		stopHedge()
		if next >= len(order) || inFlight >= maxParallelDials {
			return
		}
		hedgeTimer = time.NewTimer(t.hedgeDelay(idx))
		hedgeCh = hedgeTimer.C
	}
	startNext := func() bool {
		if next >= len(order) || inFlight >= maxParallelDials {
			return false
		}
		idx := order[next]
		next++
		inFlight++
		started++
		a := addrs[idx]
		// Snapshot the counters the dialer goroutine reports: the loop keeps
		// mutating them, so reading them from the goroutine would race.
		hedged := started > 1
		startedAt := started
		go func() {
			attemptStart := time.Now()
			id := t.trace.Begin(traceCatUpstream, "connect", map[string]any{
				"addr": a, "idx": idx, "hedge": hedged,
				"candidates": len(order), "started": startedAt,
			})
			conn, err := t.dialAndHandshake(attemptCtx, network, a)
			duration := time.Since(attemptStart)
			if conn != nil && attemptCtx.Err() != nil {
				conn.Close()
				conn = nil
				err = attemptCtx.Err()
			}
			t.trace.EndErr(traceCatUpstream, "connect", id, map[string]any{
				"addr": a, "hedge": hedged,
			}, err, attemptStart)
			results <- result{idx: idx, addr: a, conn: conn, err: err, duration: duration}
		}()
		armHedge(idx)
		return true
	}
	// finish cancels all outstanding attempts and closes connections that lost
	// the race. It does not wait for the losing dialers: DialContext and the
	// TLS handshake honour attemptCtx, and the results channel is buffered for
	// every candidate, so they can finish and be discarded asynchronously.
	finish := func() {
		stopHedge()
		cancel()
		for {
			select {
			case r := <-results:
				if r.conn != nil {
					r.conn.Close()
				}
			default:
				return
			}
		}
	}

	startNext()
	for {
		if inFlight == 0 && next >= len(order) {
			finish()
			return nil, lastErr
		}
		select {
		case <-ctx.Done():
			finish()
			if lastErr != nil {
				return nil, lastErr
			}
			return nil, ctx.Err()
		case <-hedgeCh:
			hedgeTimer = nil
			hedgeCh = nil
			t.trace.Instant(traceCatUpstream, "hedge_fire", map[string]any{
				"waited":  durationString(time.Since(start)),
				"started": started,
				"reason":  "primary_silent",
			})
			startNext()
		case r := <-results:
			inFlight--
			if r.err == nil {
				t.recordAddrSuccess(r.idx, r.duration)
				t.trace.Instant(traceCatUpstream, "winner", map[string]any{
					"addr":       r.addr,
					"hedged":     started > 1,
					"started":    started,
					"candidates": len(order),
					"total":      durationString(time.Since(start)),
				})
				if started > 1 {
					t.logf("upstream address %s won dial race (duration=%s, started=%d, candidates=%d)",
						r.addr, time.Since(start).Round(time.Millisecond), started, len(order))
				}
				finish()
				return r.conn, nil
			}
			lastErr = r.err

			var rej *tls.ECHRejectionError
			if errors.As(r.err, &rej) {
				finish()
				return nil, r.err
			}
			if ctx.Err() != nil {
				finish()
				return nil, r.err
			}
			t.recordAddrFailure(r.idx, r.addr, r.err)
			// A failed attempt frees its slot: start the next healthy candidate
			// immediately instead of waiting for a hedge timer.
			if !startNext() {
				stopHedge()
			}
		}
	}
}

// hedgeDelay returns how long to wait for idx before starting a backup. It is
// the configured base delay or twice that address's successful handshake EWMA,
// whichever is larger. A learned slow path is thus allowed to finish without
// spawning redundant dials, while an unknown or hung path gets a prompt backup.
func (t *echTransport) hedgeDelay(idx int) time.Duration {
	t.mu.Lock()
	base := t.dialHedge
	var ewma time.Duration
	if idx >= 0 && idx < len(t.dialEWMA) {
		ewma = t.dialEWMA[idx]
	}
	t.mu.Unlock()
	if base < 0 {
		base = 0
	}
	d := 2 * ewma
	if d < base {
		d = base
	}
	return d
}

// recordAddrSuccess records a successful handshake, updates the address's
// handshake-time EWMA, makes it the sticky active address, and clears its
// failure state.
func (t *echTransport) recordAddrSuccess(idx int, duration time.Duration) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if idx < 0 || idx >= len(t.connectAddrs) {
		return
	}
	t.growAddrStateLocked(len(t.connectAddrs))
	if duration > 0 && idx < len(t.dialEWMA) {
		if t.dialEWMA[idx] == 0 {
			t.dialEWMA[idx] = duration
		} else {
			t.dialEWMA[idx] = (t.dialEWMA[idx]*3 + duration) / 4
		}
	}
	t.active = idx
	if idx < len(t.failedAt) {
		t.failedAt[idx] = time.Time{}
	}
	if idx < len(t.failCount) {
		t.failCount[idx] = 0
	}
	if idx < len(t.cooldownUntil) {
		t.cooldownUntil[idx] = time.Time{}
	}
}

// recordAddrFailure marks an address as recently failed and advances the sticky
// active address when it was the one being tried, so the next connection starts
// elsewhere even if every address in this round fails. The address is only
// deprioritized for failoverCooldown, never permanently removed.
func (t *echTransport) recordAddrFailure(idx int, addr string, err error) {
	now := time.Now()
	t.mu.Lock()
	n := len(t.connectAddrs)
	t.growAddrStateLocked(n)
	if idx >= 0 && idx < n {
		t.failedAt[idx] = now
		t.failCount[idx]++
		t.cooldownUntil[idx] = now.Add(t.cooldownForFailuresLocked(t.failCount[idx]))
		if t.active == idx {
			t.active = (idx + 1) % n
		}
	}
	more := n > 1
	var cooldown time.Duration
	var failCount int
	if idx >= 0 && idx < n {
		cooldown = t.cooldownUntil[idx].Sub(now)
		failCount = t.failCount[idx]
	}
	t.mu.Unlock()
	if more {
		t.logf("upstream address %s failed: %v; trying next", addr, err)
	}
	t.trace.Instant(traceCatUpstream, "addr_failed", map[string]any{
		"addr":       addr,
		"idx":        idx,
		"fail_count": failCount,
		"cooldown":   durationString(cooldown),
		"err":        err.Error(),
	})
}

// growAddrStateLocked resizes per-address bookkeeping slices to n. The caller
// must hold t.mu.
func (t *echTransport) growAddrStateLocked(n int) {
	if len(t.failedAt) != n {
		grown := make([]time.Time, n)
		copy(grown, t.failedAt)
		t.failedAt = grown
	}
	if len(t.failCount) != n {
		grown := make([]int, n)
		copy(grown, t.failCount)
		t.failCount = grown
	}
	if len(t.cooldownUntil) != n {
		grown := make([]time.Time, n)
		copy(grown, t.cooldownUntil)
		t.cooldownUntil = grown
	}
	if len(t.dialEWMA) != n {
		grown := make([]time.Duration, n)
		copy(grown, t.dialEWMA)
		t.dialEWMA = grown
	}
}

// cooldownForFailuresLocked returns the cooldown duration for the given
// consecutive failure count: base, 2*base, 4*base, ... capped at max. The
// caller must hold t.mu.
func (t *echTransport) cooldownForFailuresLocked(failures int) time.Duration {
	base := t.failoverCooldown
	if base <= 0 {
		return 0
	}
	max := t.failoverMaxCooldown
	if max < base {
		max = base
	}
	d := base
	for i := 1; i < failures; i++ {
		if d >= max/2 {
			return max
		}
		d *= 2
	}
	if d > max {
		return max
	}
	return d
}

// markAddrHealthy clears failure bookkeeping after a successful handshake or
// probe.
func (t *echTransport) markAddrHealthy(idx int) {
	t.mu.Lock()
	if idx >= 0 && idx < len(t.connectAddrs) {
		if idx < len(t.failedAt) {
			t.failedAt[idx] = time.Time{}
		}
		if idx < len(t.failCount) {
			t.failCount[idx] = 0
		}
		if idx < len(t.cooldownUntil) {
			t.cooldownUntil[idx] = time.Time{}
		}
	}
	t.mu.Unlock()
}

// addrOrder returns the indices to attempt, in order, for this dial: starting at
// the sticky active address and wrapping around. Addresses that failed within
// their cooldown are moved behind healthy ones, but still appear exactly once so
// an all-dead round terminates instead of looping. Among backups, addresses with
// a faster learned handshake time come first; among cooling addresses, the one
// whose cooldown ends soonest comes first.
func (t *echTransport) addrOrder(n int) []int {
	t.mu.Lock()
	start := 0
	if len(t.connectAddrs) == n && t.active >= 0 && t.active < n {
		start = t.active
	}
	cooldown := t.failoverCooldown
	failedAt := append([]time.Time(nil), t.failedAt...)
	cooldownUntil := append([]time.Time(nil), t.cooldownUntil...)
	ewma := append([]time.Duration(nil), t.dialEWMA...)
	t.mu.Unlock()

	base := make([]int, n)
	for i := range base {
		base[i] = (start + i) % n
	}
	if cooldown <= 0 && len(ewma) == 0 {
		return base
	}
	now := time.Now()
	var healthy, cooling []int
	for _, idx := range base {
		until := time.Time{}
		if idx < len(cooldownUntil) {
			until = cooldownUntil[idx]
		}
		if until.IsZero() && idx < len(failedAt) && !failedAt[idx].IsZero() {
			// Tests and older state may only populate failedAt; apply the base
			// cooldown in that case.
			until = failedAt[idx].Add(cooldown)
		}
		if !until.IsZero() && now.Before(until) {
			cooling = append(cooling, idx)
		} else {
			healthy = append(healthy, idx)
		}
	}
	// Keep healthy[0] as the primary (the sticky active address, or the first
	// healthy one in rotation), and order backups by learned handshake time.
	if len(healthy) > 1 {
		backups := healthy[1:]
		sort.SliceStable(backups, func(i, j int) bool {
			a, b := backups[i], backups[j]
			var da, db time.Duration
			if a < len(ewma) {
				da = ewma[a]
			}
			if b < len(ewma) {
				db = ewma[b]
			}
			if da == 0 {
				da = time.Duration(1<<63 - 1)
			}
			if db == 0 {
				db = time.Duration(1<<63 - 1)
			}
			return da < db
		})
	}
	if len(cooling) > 1 {
		deadline := func(idx int) time.Time {
			if idx < len(cooldownUntil) && !cooldownUntil[idx].IsZero() {
				return cooldownUntil[idx]
			}
			if idx < len(failedAt) && !failedAt[idx].IsZero() {
				return failedAt[idx].Add(cooldown)
			}
			return time.Time{}
		}
		sort.SliceStable(cooling, func(i, j int) bool {
			return deadline(cooling[i]).Before(deadline(cooling[j]))
		})
	}
	return append(healthy, cooling...)
}

// activeAddr returns the index into a connectAddrs-shaped list of length n that
// should be tried first, falling back to the top when no address has worked yet
// or the list is not a pinned one.
func (t *echTransport) activeAddr(n int) int {
	t.mu.Lock()
	defer t.mu.Unlock()
	if len(t.connectAddrs) != n || t.active < 0 || t.active >= n {
		return 0
	}
	return t.active
}

// setActiveAddr remembers the address that just completed a handshake, so the
// next connection reuses it instead of restarting at the top of the list.
func (t *echTransport) setActiveAddr(idx int) {
	t.mu.Lock()
	if idx >= 0 && idx < len(t.connectAddrs) {
		t.active = idx
		if idx < len(t.failedAt) {
			t.failedAt[idx] = time.Time{}
		}
		if idx < len(t.failCount) {
			t.failCount[idx] = 0
		}
		if idx < len(t.cooldownUntil) {
			t.cooldownUntil[idx] = time.Time{}
		}
	}
	t.mu.Unlock()
}

// dialAndHandshake opens a TCP connection and completes a TLS handshake that must
// negotiate ECH.
func (t *echTransport) dialAndHandshake(ctx context.Context, network, addr string) (net.Conn, error) {
	dialer := t.dialer
	if t.dialTimeout > 0 || t.keepAlive > 0 {
		d := *t.dialer
		if t.dialTimeout > 0 {
			d.Timeout = t.dialTimeout
		}
		if t.keepAlive > 0 {
			d.KeepAlive = t.keepAlive
		}
		dialer = &d
	}
	// The connect and handshake phases are traced separately: a hanging TCP
	// connect and a hanging TLS handshake have different causes, and only the
	// split makes that visible in the file.
	connectStart := time.Now()
	cid := t.trace.Begin(traceCatUpstream, "tcp_connect", map[string]any{"addr": addr})
	conn, err := dialer.DialContext(ctx, network, addr)
	t.trace.EndErr(traceCatUpstream, "tcp_connect", cid, map[string]any{"addr": addr}, err, connectStart)
	if err != nil {
		return nil, err
	}

	t.mu.Lock()
	cfg := t.tlsConf
	t.mu.Unlock()

	tlsConn := tls.Client(conn, cfg)
	handshakeTimeout := t.tlsHandshakeTimeout
	if handshakeTimeout <= 0 {
		handshakeTimeout = upstreamDialTimeout
	}
	hctx, cancel := context.WithTimeout(ctx, handshakeTimeout)
	defer cancel()

	hsStart := time.Now()
	hid := t.trace.Begin(traceCatUpstream, "tls_handshake", map[string]any{"addr": addr})
	err = tlsConn.HandshakeContext(hctx)
	if err != nil {
		conn.Close()
		t.trace.EndErr(traceCatUpstream, "tls_handshake", hid, map[string]any{"addr": addr}, err, hsStart)
		return nil, err
	}
	st := tlsConn.ConnectionState()
	t.trace.End(traceCatUpstream, "tls_handshake", hid, map[string]any{
		"addr":    addr,
		"ok":      true,
		"tls":     tlsVersionName(st.Version),
		"alpn":    st.NegotiatedProtocol,
		"ech":     st.ECHAccepted,
		"elapsed": durationString(time.Since(hsStart)),
	})
	return tlsConn, nil
}

// tlsVersionName renders a TLS version for the trace.
func tlsVersionName(v uint16) string {
	switch v {
	case tls.VersionTLS12:
		return "TLS1.2"
	case tls.VersionTLS13:
		return "TLS1.3"
	default:
		return fmt.Sprintf("0x%04x", v)
	}
}

// adoptRetryConfig installs an ECHConfigList supplied by the upstream. The list
// arrives inside the outer TLS handshake, so it is authenticated by the
// public_name certificate; it is still parsed before use so a malformed value
// can never become the active config.
func (t *echTransport) adoptRetryConfig(list []byte) bool {
	if len(list) == 0 {
		return false
	}
	if _, err := parseECHConfigList(list); err != nil {
		t.logf("ignoring malformed ECH retry config from upstream: %v", err)
		return false
	}
	t.install(list)
	return true
}

// SetECHConfig installs a freshly fetched ECHConfigList (e.g. from a periodic
// DNS refresh) and reports whether it replaced a different list.
func (t *echTransport) SetECHConfig(list []byte) bool {
	return t.install(list)
}

func (t *echTransport) install(list []byte) bool {
	t.mu.Lock()
	if bytes.Equal(t.list, list) {
		t.mu.Unlock()
		return false
	}
	old := t.rts
	t.rts = t.newTransportPoolLocked(list)
	t.mu.Unlock()
	t.trace.Instant(traceCatECH, "ech_install", map[string]any{"bytes": len(list)})

	// Retire connections negotiated with the previous config so the new one takes
	// effect; in-flight requests keep their existing connection.
	closeIdlePools(old)
	return true
}

// upstreamPort returns the port to dial for the upstream, defaulting to 443.
func upstreamPort(u *url.URL) string {
	if p := u.Port(); p != "" {
		return p
	}
	return "443"
}

// maxReplayBody is the largest request body that may be buffered for a retry.
// DoH queries are far smaller than this (a DNS message is bounded by 64KiB), so
// buffering them costs nothing while a large upload is never held in memory.
const maxReplayBody = 64 << 10

// RoundTrip sends the request through one of the transport shards. The starting
// shard rotates per request, which spreads load without coordination and keeps
// any single stuck connection from catching every request.
//
// When a request is safe to replay and the attempt fails because of a connection
// level fault (a stalled or closed HTTP/2 connection), the request is retried
// once on a different shard. Without this a single stalled connection turns
// every DoH query landing on it into a browser-visible name-resolution failure,
// even though the query itself is idempotent and a fresh connection would have
// answered it.
func (t *echTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	// Buffer a replayable body once, before the first attempt can consume it.
	first := req
	if t.canReplay(req) {
		var err error
		first, err = t.bufferForReplay(req)
		if err != nil {
			return nil, err
		}
	}

	t.mu.Lock()
	pool := t.rts
	t.mu.Unlock()
	if len(pool) == 0 {
		return nil, errors.New("anyech: no upstream transport available")
	}

	start := int(t.nextShard.Add(1)) % len(pool)
	shard := pool[start]
	resp, err := shard.RoundTrip(first)
	if err == nil || !isRetryableError(err) {
		return resp, err
	}

	// The connection just failed with a connection-level error. Retire the shard
	// that carried it: the standard library does not notice a dead HTTP/2
	// connection until a request on it fails, so keeping the shard would hand
	// the same broken connection to the next request (and to the retry below).
	fresh := t.retireShard(start, shard)

	retryReq, ok := replayCopy(first)
	if !ok {
		return resp, err
	}

	t.trace.Instant(traceCatUpstream, "request_retry", map[string]any{
		"method": req.Method,
		"path":   req.URL.RequestURI(),
		"err":    err.Error(),
	})
	t.logf("upstream %s %s failed on a bad connection (%v); retrying once", req.Method, req.URL.Path, err)

	// Retry on the fresh transport: it has no pooled connections, so the request
	// is guaranteed a new dial instead of another stale connection.
	if fresh == nil {
		return resp, err
	}
	resp2, err2 := fresh.RoundTrip(retryReq)
	if err2 != nil {
		t.trace.Instant(traceCatUpstream, "request_retry_failed", map[string]any{
			"method": req.Method, "path": req.URL.RequestURI(), "err": err2.Error(),
		})
		return resp2, err2
	}
	t.trace.Instant(traceCatUpstream, "request_retry_ok", map[string]any{
		"method": req.Method, "path": req.URL.RequestURI(),
	})
	return resp2, nil
}

// retireShard replaces the transport at index with a freshly built one, so its
// dead connections cannot serve another request, and returns the replacement.
// It does nothing if the pool changed underneath (concurrent reload, recycle or
// another request retiring the same shard); in that case the current transport
// at that index is returned if it is not the failed one.
func (t *echTransport) retireShard(index int, failed *http.Transport) *http.Transport {
	t.mu.Lock()
	if index < 0 || index >= len(t.rts) {
		t.mu.Unlock()
		return nil
	}
	if t.rts[index] != failed {
		cur := t.rts[index]
		t.mu.Unlock()
		return cur
	}
	fresh := t.newTransportLocked(t.list)
	t.rts[index] = fresh
	t.mu.Unlock()

	failed.CloseIdleConnections()
	t.trace.Instant(traceCatUpstream, "shard_retired", map[string]any{"shard": index})
	return fresh
}

// replayCopy builds a second request from the first one, with a fresh body if
// the request has one. It reports false when the body cannot be supplied again,
// in which case the caller must surface the original error instead of resending
// a truncated body.
func replayCopy(first *http.Request) (*http.Request, bool) {
	if first.Body == nil || first.Body == http.NoBody || first.ContentLength == 0 {
		return first.Clone(first.Context()), true
	}
	if first.GetBody == nil {
		return nil, false
	}
	body, err := first.GetBody()
	if err != nil {
		return nil, false
	}
	clone := first.Clone(first.Context())
	clone.Body = body
	return clone, true
}

// isRetryableError reports whether err is a connection-level failure where the
// request never reached a healthy response path, so replaying it is safe.
func isRetryableError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return false
	}
	msg := err.Error()
	return strings.Contains(msg, "http2: client connection lost") ||
		strings.Contains(msg, "http2: timeout awaiting response headers") ||
		strings.Contains(msg, "http2: no cached connection")
}

// canReplay reports whether this request is safe to replay: the method must be
// idempotent, and the body absent, small enough to buffer, or already replayable.
func (t *echTransport) canReplay(req *http.Request) bool {
	switch req.Method {
	case http.MethodGet, http.MethodHead:
		// Idempotent by definition.
	case http.MethodPost:
		// A DoH query is a POST whose body is a DNS message. Resending it is
		// harmless: the same question yields the same answer and the upstream
		// performs no side effect.
		if !isDoHRequest(req) {
			return false
		}
	default:
		return false
	}
	if req.Body == nil || req.Body == http.NoBody || req.ContentLength == 0 {
		return true
	}
	// A declared length above the buffer limit is never replayed, so a large
	// upload is never read into memory just to be resent.
	if req.ContentLength > maxReplayBody {
		return false
	}
	return req.GetBody != nil || req.ContentLength > 0 || req.Body != nil
}

// isDoHRequest reports whether the request carries a DNS wire message.
func isDoHRequest(req *http.Request) bool {
	ct := req.Header.Get("Content-Type")
	if i := strings.IndexByte(ct, ';'); i >= 0 {
		ct = ct[:i]
	}
	ct = strings.ToLower(strings.TrimSpace(ct))
	return ct == "application/dns-message"
}

// bufferForReplay reads a small request body into memory and attaches a GetBody
// that yields a fresh reader each time, so the request can be sent again after a
// connection-level failure. Requests that already have GetBody, or have no body,
// are returned unchanged.
func (t *echTransport) bufferForReplay(req *http.Request) (*http.Request, error) {
	if req.Body == nil || req.Body == http.NoBody || req.ContentLength == 0 || req.GetBody != nil {
		return req, nil
	}
	data, err := io.ReadAll(io.LimitReader(req.Body, maxReplayBody+1))
	if err != nil {
		req.Body.Close()
		return nil, err
	}
	if len(data) > maxReplayBody {
		// Larger than we are willing to buffer. Put the bytes we already read
		// back in front of the rest of the body so the upload still reaches the
		// upstream intact, just without replayability. Truncating here would
		// silently corrupt the request.
		req.Body = struct {
			io.Reader
			io.Closer
		}{io.MultiReader(bytes.NewReader(data), req.Body), req.Body}
		return req, nil
	}
	req.Body.Close()
	req.Body = io.NopCloser(bytes.NewReader(data))
	req.ContentLength = int64(len(data))
	req.GetBody = func() (io.ReadCloser, error) {
		return io.NopCloser(bytes.NewReader(data)), nil
	}
	return req, nil
}

// Configure applies transport tuning values. It rebuilds the live transport so
// the new settings take effect for subsequent connections.
func (t *echTransport) Configure(opts transportOptions) {
	t.mu.Lock()
	if opts.dialTimeout > 0 {
		t.dialTimeout = opts.dialTimeout
	}
	if opts.tlsHandshakeTimeout > 0 {
		t.tlsHandshakeTimeout = opts.tlsHandshakeTimeout
	}
	if opts.idleConnTimeout > 0 {
		t.idleConnTimeout = opts.idleConnTimeout
	}
	if opts.maxIdleConns > 0 {
		t.maxIdleConns = opts.maxIdleConns
	}
	if opts.maxIdleConnsPerHost > 0 {
		t.maxIdleConnsPerHost = opts.maxIdleConnsPerHost
	}
	if opts.keepAlive > 0 {
		t.keepAlive = opts.keepAlive
	}
	if opts.expectContinueTimeout > 0 {
		t.expectContinueTimeout = opts.expectContinueTimeout
	}
	t.responseHeaderTimeout = opts.responseHeaderTimeout
	t.http2 = opts.http2
	t.tlsServerName = opts.tlsServerName
	t.failoverCooldown = opts.failoverCooldown
	if opts.failoverMaxCooldown > 0 {
		t.failoverMaxCooldown = opts.failoverMaxCooldown
	}
	t.dialHedge = opts.dialHedge
	if opts.h2PingInterval > 0 {
		t.h2PingInterval = opts.h2PingInterval
	}
	if opts.h2PingTimeout > 0 {
		t.h2PingTimeout = opts.h2PingTimeout
	}
	if opts.h2WriteByteTimeout > 0 {
		t.h2WriteByteTimeout = opts.h2WriteByteTimeout
	}
	t.connMaxLifetime = opts.connMaxLifetime
	t.healthCheckEnabled = opts.healthCheckEnabled
	if opts.healthCheckInterval > 0 {
		t.healthCheckInterval = opts.healthCheckInterval
	}
	if opts.healthCheckTimeout > 0 {
		t.healthCheckTimeout = opts.healthCheckTimeout
	}
	old := t.rts
	t.rts = t.newTransportPoolLocked(t.list)
	t.mu.Unlock()
	closeIdlePools(old)
}

type transportOptions struct {
	dialTimeout           time.Duration
	tlsHandshakeTimeout   time.Duration
	responseHeaderTimeout time.Duration
	idleConnTimeout       time.Duration
	maxIdleConns          int
	maxIdleConnsPerHost   int
	keepAlive             time.Duration
	expectContinueTimeout time.Duration
	http2                 bool
	tlsServerName         string
	failoverCooldown      time.Duration
	failoverMaxCooldown   time.Duration
	dialHedge             time.Duration
	h2PingInterval        time.Duration
	h2PingTimeout         time.Duration
	h2WriteByteTimeout    time.Duration
	connMaxLifetime       time.Duration
	healthCheckEnabled    bool
	healthCheckInterval   time.Duration
	healthCheckTimeout    time.Duration
}

// SetTLSBase installs a TLS base config that every subsequently built config is
// cloned from, then rebuilds the transport so it takes effect immediately. Used
// by tests to inject a private root CA.
func (t *echTransport) SetTLSBase(base *tls.Config) {
	t.mu.Lock()
	old := t.rts
	t.tlsBase = base
	t.rts = t.newTransportPoolLocked(t.list)
	t.mu.Unlock()
	closeIdlePools(old)
}

// ListAdopted reports whether the active ECH config differs from the one the
// transport was created with. Tests use it to observe the retry-config path.
func (t *echTransport) ListAdopted(original []byte) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	return !bytes.Equal(t.list, original)
}

// startHealthChecks starts background probes for all pinned addresses when
// enabled. Calling it again restarts the loop with the current settings.
func (t *echTransport) startHealthChecks(parent context.Context) {
	t.stopHealthChecks()
	if !t.healthCheckEnabled || len(t.connectAddrs) <= 1 {
		return
	}
	ctx, cancel := context.WithCancel(parent)
	t.mu.Lock()
	t.healthStop = cancel
	interval := t.healthCheckInterval
	timeout := t.healthCheckTimeout
	t.mu.Unlock()
	if interval <= 0 {
		interval = 30 * time.Second
	}
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	go func() {
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				t.probeAllAddrs(ctx, timeout)
			}
		}
	}()
}

// stopHealthChecks stops the background health-check loop if running.
func (t *echTransport) stopHealthChecks() {
	t.mu.Lock()
	stop := t.healthStop
	t.healthStop = nil
	t.mu.Unlock()
	if stop != nil {
		stop()
	}
}

// probeAllAddrs probes each pinned address in parallel. A successful probe
// clears that address's failure state; a failed probe records a failure and
// applies the same exponential backoff as a failed request.
func (t *echTransport) probeAllAddrs(parent context.Context, timeout time.Duration) {
	addrs := append([]string(nil), t.connectAddrs...)
	if len(addrs) <= 1 {
		return
	}
	for i, addr := range addrs {
		i, addr := i, addr
		go func() {
			ctx, cancel := context.WithTimeout(parent, timeout)
			defer cancel()
			start := time.Now()
			probeID := t.trace.Begin(traceCatHealth, "probe", map[string]any{"addr": addr, "idx": i})
			conn, err := t.dialAndHandshake(ctx, "tcp", addr)
			if err == nil {
				conn.Close()
				t.markAddrHealthy(i)
				t.trace.End(traceCatHealth, "probe", probeID, map[string]any{
					"addr": addr, "ok": true, "elapsed": durationString(time.Since(start)),
				})
				return
			}
			if parent.Err() != nil {
				t.trace.EndErr(traceCatHealth, "probe", probeID, map[string]any{"addr": addr, "canceled": true}, err, start)
				return
			}
			t.trace.EndErr(traceCatHealth, "probe", probeID, map[string]any{"addr": addr}, err, start)
			t.recordAddrFailure(i, addr, err)
		}()
	}
}

// startConnRecycle periodically swaps in a fresh transport so no upstream
// connection lives past connMaxLifetime. Go's Transport has no connection
// lifetime knob: CloseIdleConnections only retires idle ones, and a busy HTTP/2
// connection can stay alive indefinitely. Swapping the transport is the only way
// to force busy connections to be replaced; in-flight requests finish on the old
// transport, whose idle connections are closed once it is retired.
func (t *echTransport) startConnRecycle(parent context.Context) {
	t.stopConnRecycle()
	if t.connMaxLifetime <= 0 {
		return
	}
	ctx, cancel := context.WithCancel(parent)
	t.mu.Lock()
	t.recycleStop = cancel
	interval := t.connMaxLifetime
	t.mu.Unlock()

	go func() {
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				t.recycleTransport()
			}
		}
	}()
}

// stopConnRecycle stops the connection-recycling loop if running.
func (t *echTransport) stopConnRecycle() {
	t.mu.Lock()
	stop := t.recycleStop
	t.recycleStop = nil
	t.mu.Unlock()
	if stop != nil {
		stop()
	}
}

// recycleTransport replaces the live transport with a fresh one built from the
// same configuration, retiring the old one. Existing connections finish their
// requests; no new request is routed onto them.
func (t *echTransport) recycleTransport() {
	t.mu.Lock()
	old := t.rts
	t.rts = t.newTransportPoolLocked(t.list)
	connections := t.connMaxLifetime
	t.mu.Unlock()

	closeIdlePools(old)
	t.trace.Instant(traceCatUpstream, "conn_recycled", map[string]any{
		"max_lifetime": durationString(connections),
	})
}

// CloseIdleConnections implements the interface ReverseProxy/net/http checks for.
func (t *echTransport) CloseIdleConnections() {
	t.mu.Lock()
	pool := t.rts
	t.mu.Unlock()
	closeIdlePools(pool)
}

// activeConnectAddr returns the currently sticky upstream address, or "" when
// the address list is not pinned.
func (t *echTransport) activeConnectAddr() string {
	t.mu.Lock()
	defer t.mu.Unlock()
	if len(t.connectAddrs) == 0 || t.active < 0 || t.active >= len(t.connectAddrs) {
		return ""
	}
	return t.connectAddrs[t.active]
}

// statusRecorder captures the response status for the optional access log while
// preserving streaming and hijacking support that ReverseProxy relies on.
type statusRecorder struct {
	http.ResponseWriter
	status int
	wrote  bool
}

func (r *statusRecorder) WriteHeader(code int) {
	if !r.wrote {
		r.status = code
		r.wrote = true
	}
	r.ResponseWriter.WriteHeader(code)
}

func (r *statusRecorder) Write(b []byte) (int, error) {
	if !r.wrote {
		r.status = http.StatusOK
		r.wrote = true
	}
	return r.ResponseWriter.Write(b)
}

func (r *statusRecorder) Flush() {
	if f, ok := r.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

func (r *statusRecorder) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	h, ok := r.ResponseWriter.(http.Hijacker)
	if !ok {
		return nil, nil, errors.New("response writer does not support hijacking")
	}
	return h.Hijack()
}

func (r *statusRecorder) Unwrap() http.ResponseWriter { return r.ResponseWriter }

// newProxyHandler builds the reverse proxy handler. Every request is forwarded to
// the fixed upstream over the mandatory-ECH transport.
func newProxyHandler(cfg *config, rt http.RoundTripper, logger func(string, ...any)) http.Handler {
	return newProxyHandlerTraced(cfg, rt, logger, nil)
}

// newProxyHandlerTraced is newProxyHandler with runtime tracing. A nil tracer
// disables tracing without changing behaviour.
func newProxyHandlerTraced(cfg *config, rt http.RoundTripper, logger func(string, ...any), tr *tracer) http.Handler {
	return newProxyHandlerWithCache(cfg, rt, logger, tr, nil)
}

// newProxyHandlerWithCache is newProxyHandlerTraced with the persistent DoH
// answer cache wrapped around the upstream transport. A nil cache disables it.
func newProxyHandlerWithCache(cfg *config, rt http.RoundTripper, logger func(string, ...any), tr *tracer, cache *dohCache) http.Handler {
	baseRT := rt
	if cache != nil {
		rt = newDohCachingTransport(rt, cache, tr, logger)
	}
	rp := &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(cfg.upstream)
			pr.Out.Host = cfg.upstream.Host // route the upstream by its real authority
			if cfg.upstreamPath != "" {
				// Fixed path: an upstream such as a DoH endpoint serves exactly
				// one route, and joinURLPath would otherwise append the inbound
				// path to it.
				pr.Out.URL.Path = cfg.upstreamPath
				pr.Out.URL.RawPath = ""
			}
			setForwardedHeaders(pr, cfg.trustedProxies)
		},
		Transport: rt,
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			if errors.Is(err, context.Canceled) || r.Context().Err() != nil {
				// The client disconnected before we could answer. This is not an
				// upstream failure and writing a 502 would go nowhere.
				if cfg.accessLog {
					logger("client canceled: %s %s", r.Method, r.URL.Path)
				}
				return
			}
			if box, _ := r.Context().Value(proxyErrKey).(*proxyErrBox); box != nil {
				box.set(err)
			}
			logger("proxy error: %s %s: %v", r.Method, r.URL.Path, err)
			http.Error(w, "anyech: upstream request failed", http.StatusBadGateway)
		},
	}
	if tr == nil && !cfg.accessLog {
		return rp
	}
	if tr == nil {
		// Access logging without tracing: keep the original single-line output.
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			start := time.Now()
			rec := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
			rp.ServeHTTP(rec, r)
			upstream := ""
			if t, ok := baseRT.(*echTransport); ok {
				upstream = t.activeConnectAddr()
			}
			logger("access: %s %s status=%d duration=%s upstream=%s canceled=%t",
				r.Method, r.URL.Path, rec.status, time.Since(start).Round(time.Millisecond), upstream, r.Context().Err() != nil)
		})
	}

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		reqID := tr.Begin(traceCatHTTP, "request", func() map[string]any {
			a := map[string]any{
				"method": r.Method,
				"path":   r.URL.RequestURI(),
				"proto":  r.Proto,
				"client": r.RemoteAddr,
				"host":   r.Host,
			}
			if tr.IncludeHeaders() {
				a["req_headers"] = redactHeaders(r.Header)
			}
			return a
		}())

		// The client trace records what the HTTP client decided: whether a
		// pooled connection was reused, when the first byte of the response
		// arrived, and whether TLS was actually re-negotiated. Without it a
		// stalled pool is indistinguishable from a slow upstream.
		trCtx := httptrace.WithClientTrace(r.Context(), &httptrace.ClientTrace{
			GetConn: func(hostPort string) {
				tr.Event(int64(reqID), traceCatUpstream, "get_conn", map[string]any{"host": hostPort})
			},
			GotConn: func(info httptrace.GotConnInfo) {
				tr.Event(int64(reqID), traceCatUpstream, "got_conn", map[string]any{
					"reused":   info.Reused,
					"was_idle": info.WasIdle,
					"idle":     durationString(info.IdleTime),
					"remote":   info.Conn.RemoteAddr().String(),
				})
			},
			ConnectStart: func(network, addr string) {
				tr.Event(int64(reqID), traceCatUpstream, "connect_start", map[string]any{"network": network, "addr": addr})
			},
			ConnectDone: func(network, addr string, err error) {
				a := map[string]any{"network": network, "addr": addr}
				if err != nil {
					a["err"] = err.Error()
				}
				tr.Event(int64(reqID), traceCatUpstream, "connect_done", a)
			},
			TLSHandshakeStart: func() {
				tr.Event(int64(reqID), traceCatUpstream, "client_tls_start", nil)
			},
			TLSHandshakeDone: func(cs tls.ConnectionState, err error) {
				a := map[string]any{"tls": tlsVersionName(cs.Version), "ech": cs.ECHAccepted, "alpn": cs.NegotiatedProtocol}
				if err != nil {
					a["err"] = err.Error()
				}
				tr.Event(int64(reqID), traceCatUpstream, "client_tls_done", a)
			},
			WroteRequest: func(info httptrace.WroteRequestInfo) {
				a := map[string]any{}
				if info.Err != nil {
					a["err"] = info.Err.Error()
				}
				tr.Event(int64(reqID), traceCatHTTP, "wrote_request", a)
			},
			GotFirstResponseByte: func() {
				tr.Event(int64(reqID), traceCatHTTP, "first_byte", map[string]any{
					"ttfb": durationString(time.Since(start)),
				})
			},
		})
		r = r.WithContext(trCtx)

		box := &proxyErrBox{}
		r = r.WithContext(context.WithValue(r.Context(), proxyErrKey, box))

		rec := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
		rp.ServeHTTP(rec, r)

		upstream := ""
		if t, ok := baseRT.(*echTransport); ok {
			upstream = t.activeConnectAddr()
		}
		canceled := r.Context().Err() != nil
		endArgs := map[string]any{
			"method":   r.Method,
			"path":     r.URL.RequestURI(),
			"status":   rec.status,
			"canceled": canceled,
			"upstream": upstream,
		}
		if err := box.get(); err != nil {
			// Without this the trace only shows status=502 and the cause (header
			// timeout, h2 connection lost, dial failure) is lost.
			endArgs["err"] = err.Error()
		}
		if tr.IncludeHeaders() {
			endArgs["resp_headers"] = redactHeaders(rec.Header())
		}
		tr.EndErr(traceCatHTTP, "request", reqID, endArgs, nil, start)

		if cfg.accessLog {
			logger("access: %s %s status=%d duration=%s upstream=%s canceled=%t",
				r.Method, r.URL.Path, rec.status, time.Since(start).Round(time.Millisecond), upstream, canceled)
		}
	})
}

// proxyErrKey carries a mutable box into the request context so the reverse
// proxy's ErrorHandler can report the failure to the trace's request end event.
type proxyErrKeyType struct{}

var proxyErrKey = proxyErrKeyType{}

// proxyErrBox collects the upstream error for one request.
type proxyErrBox struct {
	mu  sync.Mutex
	err error
}

func (b *proxyErrBox) set(err error) {
	b.mu.Lock()
	b.err = err
	b.mu.Unlock()
}

func (b *proxyErrBox) get() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.err
}

// redactHeaders copies headers for the trace, masking the values that must never
// end up in a log file even when header recording is switched on.
func redactHeaders(h http.Header) map[string]string {
	out := make(map[string]string, len(h))
	for k, v := range h {
		switch strings.ToLower(k) {
		case "authorization", "proxy-authorization", "cookie", "set-cookie", "x-api-key", "api-key":
			out[k] = "<redacted>"
		default:
			out[k] = strings.Join(v, ", ")
		}
	}
	return out
}

// setForwardedHeaders sets X-Forwarded-* on the outbound request, trusting values
// already present only when the immediate peer is in the trusted set. Without
// this a two-hop deployment either loses the original scheme or lets any client
// forge its own address.
func setForwardedHeaders(pr *httputil.ProxyRequest, trusted []*net.IPNet) {
	clientIP := pr.In.RemoteAddr
	if host, _, err := net.SplitHostPort(pr.In.RemoteAddr); err == nil {
		clientIP = host
	}
	inherit := ipInNets(clientIP, trusted)
	if !inherit {
		pr.Out.Header.Del("X-Forwarded-For")
		pr.Out.Header.Del("X-Forwarded-Host")
		pr.Out.Header.Del("X-Forwarded-Proto")
		pr.Out.Header.Del("Forwarded")
	}

	scheme := "http"
	if pr.In.TLS != nil {
		scheme = "https"
	}
	if inherit {
		if proto := pr.In.Header.Get("X-Forwarded-Proto"); proto != "" {
			scheme = proto
		}
	}

	if clientIP != "" {
		// ReverseProxy strips X-Forwarded-For from the outbound request before
		// calling Rewrite, so any chain to preserve has to come from the inbound
		// request -- and only when the immediate peer is trusted.
		var prior []string
		if inherit {
			prior = pr.In.Header.Values("X-Forwarded-For")
		}
		if len(prior) > 0 {
			pr.Out.Header.Set("X-Forwarded-For", strings.Join(prior, ", ")+", "+clientIP)
		} else {
			pr.Out.Header.Set("X-Forwarded-For", clientIP)
		}
	} else {
		pr.Out.Header.Del("X-Forwarded-For")
	}
	pr.Out.Header.Set("X-Forwarded-Host", pr.In.Host)
	pr.Out.Header.Set("X-Forwarded-Proto", scheme)
}

func ipInNets(ip string, nets []*net.IPNet) bool {
	if len(nets) == 0 {
		return false
	}
	parsed := net.ParseIP(ip)
	if parsed == nil {
		return false
	}
	for _, n := range nets {
		if n.Contains(parsed) {
			return true
		}
	}
	return false
}

// sprintf is a tiny indirection so tests can format log lines without importing
// fmt at the call site.
func sprintf(f string, a ...any) string { return fmt.Sprintf(f, a...) }
