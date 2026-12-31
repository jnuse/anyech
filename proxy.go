package main

import (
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

	// hostsPaths are the hosts files consulted before falling back to DNS.
	hostsPaths []string

	// addrSource records where connectAddr came from, for logging.
	addrSource string
}

func newECHTransport(upstream *url.URL, echConfigList []byte, logf func(string, ...any)) *echTransport {
	t := &echTransport{
		upstream: upstream,
		logf:     logf,
		dialer:   &net.Dialer{Timeout: upstreamDialTimeout, KeepAlive: 30 * time.Second},
		active:   -1,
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
	// comes from the config's public_name.
	cfg.MinVersion = tls.VersionTLS13
	if cfg.ServerName == "" {
		cfg.ServerName = t.upstream.Hostname()
	}
	cfg.NextProtos = []string{"h2", "http/1.1"}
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
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          100,
		MaxIdleConnsPerHost:   16,
		IdleConnTimeout:       90 * time.Second,
		ExpectContinueTimeout: time.Second,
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

	// tryAddrs walks the address list in sticky round-robin order: it begins at
	// the address that last worked and advances one step per failure, wrapping
	// around at the end. So [1 2 3] stays on 1 until it breaks, moves to 2, then
	// 3, then back to 1. Each address is attempted at most once per dial, so a
	// full round of dead addresses fails the request instead of hanging it.
	//
	// It stops early only for an ECH rejection, which is a property of the config
	// rather than of the address, and returns that error so the caller can adopt
	// the server's retry config.
	tryAddrs := func() (net.Conn, error) {
		order := t.addrOrder(len(addrs))
		var lastErr error
		for i, idx := range order {
			a := addrs[idx]
			conn, err := t.dialAndHandshake(ctx, network, a)
			if err == nil {
				t.setActiveAddr(idx)
				return conn, nil
			}
			lastErr = err

			var rej *tls.ECHRejectionError
			if errors.As(err, &rej) {
				return nil, err
			}
			// Any other failure is specific to this address, so a pinned
			// multi-address hosts entry degrades gracefully instead of failing.
			if i < len(order)-1 {
				t.logf("upstream address %s failed: %v; trying next", a, err)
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

// addrOrder returns the indices to attempt, in order, for this dial: starting at
// the sticky active address and wrapping around. Every address appears exactly
// once, so an all-dead round terminates instead of looping.
func (t *echTransport) addrOrder(n int) []int {
	order := make([]int, n)
	start := t.activeAddr(n)
	for i := range order {
		order[i] = (start + i) % n
	}
	return order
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
	}
	t.mu.Unlock()
}

// dialAndHandshake opens a TCP connection and completes a TLS handshake that must
// negotiate ECH.
func (t *echTransport) dialAndHandshake(ctx context.Context, network, addr string) (net.Conn, error) {
	conn, err := t.dialer.DialContext(ctx, network, addr)
	if err != nil {
		return nil, err
	}

	t.mu.Lock()
	cfg := t.tlsConf
	t.mu.Unlock()

	tlsConn := tls.Client(conn, cfg)
	hctx, cancel := context.WithTimeout(ctx, upstreamDialTimeout)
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

// CloseIdleConnections implements the interface ReverseProxy/net/http checks for.
func (t *echTransport) CloseIdleConnections() {
	t.mu.Lock()
	rt := t.rt
	t.mu.Unlock()
	rt.CloseIdleConnections()
}

// newProxyHandler builds the reverse proxy handler. Every request is forwarded to
// the fixed upstream over the mandatory-ECH transport.
func newProxyHandler(cfg *config, rt http.RoundTripper, logger func(string, ...any)) *httputil.ReverseProxy {
	return &httputil.ReverseProxy{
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
			logger("proxy error: %s %s: %v", r.Method, r.URL.Path, err)
			http.Error(w, "anyech: upstream request failed", http.StatusBadGateway)
		},
	}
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
