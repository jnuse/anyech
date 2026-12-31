package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strings"
	"sync"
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
	dialStagger           time.Duration
	healthCheckEnabled    bool
	healthCheckInterval   time.Duration
	healthCheckTimeout    time.Duration

	mu      sync.Mutex
	list    []byte      // current serialized ECHConfigList
	tlsConf *tls.Config // built from list; immutable once installed
	rt      *http.Transport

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

	// healthStop is the cancel function of the running health-check loop (if
	// any). It is replaced when health-check settings change on reload.
	healthStop context.CancelFunc

	// hostsPaths are the hosts files consulted before falling back to DNS.
	hostsPaths []string

	// addrSource records where connectAddr came from, for logging.
	addrSource string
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
		dialStagger:           250 * time.Millisecond,
		healthCheckInterval:   30 * time.Second,
		healthCheckTimeout:    5 * time.Second,
		active:                -1,
	}
	t.mu.Lock()
	t.rt = t.newTransportLocked(echConfigList)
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
	return &http.Transport{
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

	// tryAddrs races the addresses in sticky order. The first address starts
	// immediately; each subsequent one starts after dialStagger, so a hanging
	// address cannot hold the request for the full dial timeout while another
	// address is healthy. Every address is attempted at most once per dial.
	//
	// It stops early for an ECH rejection, which is a property of the config
	// rather than of the address, and returns that error so the caller can adopt
	// the server's retry config.
	tryAddrs := func() (net.Conn, error) {
		order := t.addrOrder(len(addrs))
		if len(order) == 1 {
			idx := order[0]
			a := addrs[idx]
			conn, err := t.dialAndHandshake(ctx, network, a)
			if err == nil {
				t.setActiveAddr(idx)
				t.logf("upstream address %s connected", a)
				return conn, nil
			}
			if ctx.Err() == nil {
				t.recordAddrFailure(idx, a, err)
			}
			return nil, err
		}

		type result struct {
			idx  int
			addr string
			conn net.Conn
			err  error
		}
		attemptCtx, cancel := context.WithCancel(ctx)
		defer cancel()
		results := make(chan result, len(order))
		start := time.Now()

		// Launch attempts in order, staggered by dialStagger. A worker waits for
		// its stagger slot but aborts without dialling if another address has
		// already succeeded, an ECH rejection arrived, or the client canceled.
		go func() {
			stagger := t.dialStagger
			for i, idx := range order {
				if i > 0 && stagger > 0 {
					timer := time.NewTimer(stagger)
					select {
					case <-timer.C:
					case <-attemptCtx.Done():
						timer.Stop()
						return
					}
				}
				if attemptCtx.Err() != nil {
					return
				}
				go func(idx int, a string) {
					conn, err := t.dialAndHandshake(attemptCtx, network, a)
					if conn != nil && attemptCtx.Err() != nil {
						conn.Close()
						conn = nil
						err = attemptCtx.Err()
					}
					results <- result{idx: idx, addr: a, conn: conn, err: err}
				}(idx, addrs[idx])
			}
		}()

		// finish drains attempts that already completed and closes connections
		// that lost the race. The results channel is buffered for every address,
		// so dialers never block trying to report their result.
		finish := func() {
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

		var lastErr error
		for remaining := len(order); remaining > 0; remaining-- {
			select {
			case <-ctx.Done():
				// The caller has gone away: stop racing and report cancellation
				// rather than blaming any address.
				finish()
				if lastErr != nil {
					return nil, lastErr
				}
				return nil, ctx.Err()
			case r := <-results:
				if r.err == nil {
					t.setActiveAddr(r.idx)
					t.logf("upstream address %s won dial race (duration=%s, candidates=%d)", r.addr, time.Since(start).Round(time.Millisecond), len(order))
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
				// Do not stop the race because one attempt failed: other
				// addresses may still succeed. attemptCtx is cancelled only by
				// this function, and the loop exits once every attempt reports.
				t.recordAddrFailure(r.idx, r.addr, r.err)
			}
		}
		return nil, lastErr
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
	t.mu.Unlock()
	if more {
		t.logf("upstream address %s failed: %v; trying next", addr, err)
	}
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
// failoverCooldown are moved behind healthy ones, but still appear exactly once
// so an all-dead round terminates instead of looping.
func (t *echTransport) addrOrder(n int) []int {
	t.mu.Lock()
	start := 0
	if len(t.connectAddrs) == n && t.active >= 0 && t.active < n {
		start = t.active
	}
	cooldown := t.failoverCooldown
	failedAt := append([]time.Time(nil), t.failedAt...)
	cooldownUntil := append([]time.Time(nil), t.cooldownUntil...)
	t.mu.Unlock()

	base := make([]int, n)
	for i := range base {
		base[i] = (start + i) % n
	}
	if cooldown <= 0 || (len(failedAt) == 0 && len(cooldownUntil) == 0) {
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
	conn, err := dialer.DialContext(ctx, network, addr)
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
	if err := tlsConn.HandshakeContext(hctx); err != nil {
		conn.Close()
		return nil, err
	}
	return tlsConn, nil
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
	old := t.rt
	t.rt = t.newTransportLocked(list)
	t.mu.Unlock()

	// Retire connections negotiated with the previous config so the new one takes
	// effect; in-flight requests keep their existing connection.
	old.CloseIdleConnections()
	return true
}

// upstreamPort returns the port to dial for the upstream, defaulting to 443.
func upstreamPort(u *url.URL) string {
	if p := u.Port(); p != "" {
		return p
	}
	return "443"
}

func (t *echTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	t.mu.Lock()
	rt := t.rt
	t.mu.Unlock()
	return rt.RoundTrip(req)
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
	t.dialStagger = opts.dialStagger
	t.healthCheckEnabled = opts.healthCheckEnabled
	if opts.healthCheckInterval > 0 {
		t.healthCheckInterval = opts.healthCheckInterval
	}
	if opts.healthCheckTimeout > 0 {
		t.healthCheckTimeout = opts.healthCheckTimeout
	}
	old := t.rt
	t.rt = t.newTransportLocked(t.list)
	t.mu.Unlock()
	if old != nil {
		old.CloseIdleConnections()
	}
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
	dialStagger           time.Duration
	healthCheckEnabled    bool
	healthCheckInterval   time.Duration
	healthCheckTimeout    time.Duration
}

// SetTLSBase installs a TLS base config that every subsequently built config is
// cloned from, then rebuilds the transport so it takes effect immediately. Used
// by tests to inject a private root CA.
func (t *echTransport) SetTLSBase(base *tls.Config) {
	t.mu.Lock()
	old := t.rt
	t.tlsBase = base
	t.rt = t.newTransportLocked(t.list)
	t.mu.Unlock()
	old.CloseIdleConnections()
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
			conn, err := t.dialAndHandshake(ctx, "tcp", addr)
			if err == nil {
				conn.Close()
				t.markAddrHealthy(i)
				return
			}
			if parent.Err() != nil {
				return
			}
			t.recordAddrFailure(i, addr, err)
		}()
	}
}

// CloseIdleConnections implements the interface ReverseProxy/net/http checks for.
func (t *echTransport) CloseIdleConnections() {
	t.mu.Lock()
	rt := t.rt
	t.mu.Unlock()
	rt.CloseIdleConnections()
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
			logger("proxy error: %s %s: %v", r.Method, r.URL.Path, err)
			http.Error(w, "anyech: upstream request failed", http.StatusBadGateway)
		},
	}
	if !cfg.accessLog {
		return rp
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		rec := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
		rp.ServeHTTP(rec, r)
		upstream := ""
		if t, ok := rt.(*echTransport); ok {
			upstream = t.activeConnectAddr()
		}
		logger("access: %s %s status=%d duration=%s upstream=%s canceled=%t",
			r.Method, r.URL.Path, rec.status, time.Since(start).Round(time.Millisecond), upstream, r.Context().Err() != nil)
	})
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
