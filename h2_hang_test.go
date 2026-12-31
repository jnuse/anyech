package main

// Regression tests for the failure the runtime trace exposed: an upstream HTTP/2
// connection whose peer stops answering kept being reused, so every request on
// it blocked on response headers indefinitely while the transport still reported
// the connection as healthy. See README "Upstream address pinning and failover".

import (
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// TestH2ConnectionUsesPingHealthCheck checks that the transport actually carries
// the ping settings that detect a dead connection.
func TestH2ConnectionUsesPingHealthCheck(t *testing.T) {
	u := mustURL(t, "https://upstream.example/")
	rt := newECHTransport(u, nil, func(string, ...any) {})

	tr := currentTransport(t, rt)
	if tr.HTTP2 == nil {
		t.Fatal("HTTP2 config is nil: a dead h2 connection would never be detected")
	}
	if tr.HTTP2.SendPingTimeout <= 0 {
		t.Fatalf("SendPingTimeout = %s, want > 0", tr.HTTP2.SendPingTimeout)
	}
	if tr.HTTP2.PingTimeout <= 0 {
		t.Fatalf("PingTimeout = %s, want > 0", tr.HTTP2.PingTimeout)
	}
	if tr.HTTP2.WriteByteTimeout <= 0 {
		t.Fatalf("WriteByteTimeout = %s, want > 0", tr.HTTP2.WriteByteTimeout)
	}
}

// TestResponseHeaderTimeoutIsNotEmpty checks the second half of the fix: a request
// that is written but never answered must have a deadline of its own, not rely on
// the client eventually giving up.
func TestResponseHeaderTimeoutIsNotEmpty(t *testing.T) {
	path := writeConfig(t, t.TempDir(), strings.Join([]string{
		"upstream = https://a.example",
		"ech-config-list = " + testECHList(t),
	}, "\n")+"\n")
	cfg := parseFileConfig(t, path)
	if cfg.upstreamResponseHeaderTimeout <= 0 {
		t.Fatalf("upstream-response-header-timeout = %s, want a non-zero default", cfg.upstreamResponseHeaderTimeout)
	}
}

// TestDeadH2ConnectionIsClosedByPing covers scenario 1: the peer stops answering
// at the packet level (a blackholed or frozen edge node). Only a PING health check
// can notice this, because no request-level deadline is being missed yet.
func TestDeadH2ConnectionIsClosedByPing(t *testing.T) {
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "ok")
	}))
	srv.EnableHTTP2 = true
	srv.StartTLS()
	defer srv.Close()

	// A man-in-the-middle we can freeze: after freeze, the TCP sockets stay open
	// but nothing is forwarded, which is exactly what a stuck edge node looks like.
	proxy := newFreezableProxy(t, srv.Listener.Addr().String())
	defer proxy.Close()

	tr := &http.Transport{
		TLSClientConfig:   &tls.Config{InsecureSkipVerify: true},
		ForceAttemptHTTP2: true,
		HTTP2: &http.HTTP2Config{
			SendPingTimeout:  200 * time.Millisecond,
			PingTimeout:      200 * time.Millisecond,
			WriteByteTimeout: time.Second,
		},
	}
	defer tr.CloseIdleConnections()
	client := &http.Client{Transport: tr}

	resp, err := client.Get(proxy.URL())
	if err != nil {
		t.Fatalf("warmup: %v", err)
	}
	resp.Body.Close()

	proxy.Freeze()

	// The connection is now dead but still reads as ESTABLISHED. The ping check
	// must tear it down within a few ping intervals instead of hanging forever.
	done := make(chan struct{})
	go func() {
		defer close(done)
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, proxy.URL(), nil)
		if r, err := client.Do(req); err == nil {
			r.Body.Close()
		}
	}()

	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("request hung on a blackholed HTTP/2 connection: the ping health check did not close it")
	}
}

// TestStalledResponseIsBoundedByResponseHeaderTimeout covers scenario 2: the
// connection is alive and answers pings, but the upstream never sends response
// headers. A ping cannot help here; ResponseHeaderTimeout must.
func TestStalledResponseIsBoundedByResponseHeaderTimeout(t *testing.T) {
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Never responds, but the h2 state machine keeps answering pings.
		<-r.Context().Done()
	}))
	srv.EnableHTTP2 = true
	srv.StartTLS()
	defer srv.Close()

	tr := &http.Transport{
		TLSClientConfig:       &tls.Config{InsecureSkipVerify: true},
		ForceAttemptHTTP2:     true,
		ResponseHeaderTimeout: 300 * time.Millisecond,
		HTTP2: &http.HTTP2Config{
			SendPingTimeout: 200 * time.Millisecond,
			PingTimeout:     200 * time.Millisecond,
		},
	}
	defer tr.CloseIdleConnections()
	client := &http.Client{Transport: tr, Timeout: 30 * time.Second}

	start := time.Now()
	resp, err := client.Get(srv.URL)
	if err == nil {
		resp.Body.Close()
	}
	if err == nil {
		t.Fatal("expected a timeout error, got a response")
	}
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Fatalf("request took %s; ResponseHeaderTimeout did not bound it", elapsed)
	}
}

// TestPingIsWhatClosesTheDeadConnection is the negative control for the test
// above: with no HTTP2 ping config the same frozen path hangs past the timeout,
// so the fix is demonstrably the health check and not something incidental.
func TestPingIsWhatClosesTheDeadConnection(t *testing.T) {
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "ok")
	}))
	srv.EnableHTTP2 = true
	srv.StartTLS()
	defer srv.Close()

	proxy := newFreezableProxy(t, srv.Listener.Addr().String())
	defer proxy.Close()

	tr := &http.Transport{
		TLSClientConfig:   &tls.Config{InsecureSkipVerify: true},
		ForceAttemptHTTP2: true,
		// Deliberately no HTTP2 config, as anyech shipped before the fix.
	}
	defer tr.CloseIdleConnections()
	client := &http.Client{Transport: tr}

	resp, err := client.Get(proxy.URL())
	if err != nil {
		t.Fatalf("warmup: %v", err)
	}
	resp.Body.Close()
	proxy.Freeze()

	done := make(chan struct{})
	go func() {
		defer close(done)
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, proxy.URL(), nil)
		if r, err := client.Do(req); err == nil {
			r.Body.Close()
		}
	}()

	select {
	case <-done:
		t.Fatal("request returned without ping settings; the freezable proxy is not simulating a blackhole")
	case <-time.After(5 * time.Second):
		// Expected: without a ping the dead connection is never detected.
	}
}

// TestH2ErrorIsTraced checks that h2-level failures are recorded rather than
// disappearing, since they are invisible to per-request error handling.
func TestH2ErrorIsTraced(t *testing.T) {
	tr := newTestTracer(t, nil)
	u := mustURL(t, "https://upstream.example/")
	rt := newECHTransport(u, nil, func(string, ...any) {})
	rt.trace = tr

	rt.countH2Error("conn_close_lost_ping")
	rt.countH2Error("some_other_error")

	events := closeAndRead(t, tr)
	var lostPing, other bool
	for _, ev := range events {
		switch ev.Name {
		case "h2_conn_error":
			lostPing = true
		case "h2_error":
			other = true
		}
	}
	if !lostPing {
		t.Fatal("a lost-ping connection close was not traced")
	}
	if !other {
		t.Fatal("a generic h2 error was not traced")
	}
}

var _ = net.Dial

// currentTransport returns the live inner transport.
func currentTransport(t *testing.T, rt *echTransport) *http.Transport {
	t.Helper()
	rt.mu.Lock()
	defer rt.mu.Unlock()
	if len(rt.rts) == 0 {
		t.Fatal("transport pool is empty")
	}
	return rt.rts[0]
}

// freezableProxy forwards TCP to a target and can stop forwarding on demand
// while leaving both sockets open, simulating a network path that silently stops
// delivering bytes.
type freezableProxy struct {
	ln     net.Listener
	target string
	frozen atomic.Bool
	mu     sync.Mutex
	conns  []net.Conn
}

func newFreezableProxy(t *testing.T, target string) *freezableProxy {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	p := &freezableProxy{ln: ln, target: target}
	go p.serve()
	return p
}

func (p *freezableProxy) URL() string { return "https://" + p.ln.Addr().String() }

func (p *freezableProxy) Freeze() { p.frozen.Store(true) }

func (p *freezableProxy) Close() {
	p.ln.Close()
	p.mu.Lock()
	for _, c := range p.conns {
		c.Close()
	}
	p.mu.Unlock()
}

func (p *freezableProxy) serve() {
	for {
		in, err := p.ln.Accept()
		if err != nil {
			return
		}
		out, err := net.Dial("tcp", p.target)
		if err != nil {
			in.Close()
			continue
		}
		p.mu.Lock()
		p.conns = append(p.conns, in, out)
		p.mu.Unlock()
		go func() {
			buf := make([]byte, 32<<10)
			for {
				n, err := in.Read(buf)
				if err != nil {
					return
				}
				if p.frozen.Load() {
					// Swallow the bytes: the client sees no response, but the socket
					// remains open, so only a protocol-level health check can notice.
					continue
				}
				if _, err := out.Write(buf[:n]); err != nil {
					return
				}
			}
		}()
		go func() {
			buf := make([]byte, 32<<10)
			for {
				n, err := out.Read(buf)
				if err != nil {
					return
				}
				if p.frozen.Load() {
					continue
				}
				if _, err := in.Write(buf[:n]); err != nil {
					return
				}
			}
		}()
	}
}

// TestConnMaxLifetimeRecyclesTransport checks that the recycling loop actually
// swaps the transport, which is what bounds how long a connection can be reused.
func TestConnMaxLifetimeRecyclesTransport(t *testing.T) {
	u := mustURL(t, "https://upstream.example/")
	rt := newECHTransport(u, nil, func(string, ...any) {})
	rt.Configure(transportOptions{
		dialTimeout:           time.Second,
		tlsHandshakeTimeout:   time.Second,
		idleConnTimeout:       time.Second,
		maxIdleConns:          10,
		maxIdleConnsPerHost:   4,
		keepAlive:             time.Second,
		expectContinueTimeout: time.Second,
		http2:                 true,
		connMaxLifetime:       50 * time.Millisecond,
	})

	before := currentTransport(t, rt)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	rt.startConnRecycle(ctx)
	defer rt.stopConnRecycle()

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if currentTransport(t, rt) != before {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("transport was not recycled within 2s despite a 50ms max lifetime")
}

// TestConnMaxLifetimeZeroDisablesRecycling checks that 0 turns the loop off, so
// users who do not want connections retired can opt out.
func TestConnMaxLifetimeZeroDisablesRecycling(t *testing.T) {
	u := mustURL(t, "https://upstream.example/")
	rt := newECHTransport(u, nil, func(string, ...any) {})
	rt.Configure(transportOptions{
		dialTimeout:           time.Second,
		tlsHandshakeTimeout:   time.Second,
		idleConnTimeout:       time.Second,
		maxIdleConns:          10,
		maxIdleConnsPerHost:   4,
		keepAlive:             time.Second,
		expectContinueTimeout: time.Second,
		http2:                 true,
		connMaxLifetime:       0,
	})

	before := currentTransport(t, rt)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	rt.startConnRecycle(ctx)
	defer rt.stopConnRecycle()

	time.Sleep(150 * time.Millisecond)
	if currentTransport(t, rt) != before {
		t.Fatal("transport was recycled even though connMaxLifetime is 0")
	}
}

// TestH2AndLifetimeConfigKeys checks the new keys parse and reach the transport
// options, and that invalid values are rejected.
func TestH2AndLifetimeConfigKeys(t *testing.T) {
	dir := t.TempDir()
	path := writeConfig(t, dir, strings.Join([]string{
		"upstream = https://a.example",
		"ech-config-list = " + testECHList(t),
		"upstream-h2-ping-interval = 20s",
		"upstream-h2-ping-timeout = 8s",
		"upstream-h2-write-byte-timeout = 5s",
		"upstream-conn-max-lifetime = 15m",
	}, "\n")+"\n")
	cfg := parseFileConfig(t, path)
	if cfg.upstreamH2PingInterval != 20*time.Second {
		t.Fatalf("ping interval = %s", cfg.upstreamH2PingInterval)
	}
	if cfg.upstreamH2PingTimeout != 8*time.Second {
		t.Fatalf("ping timeout = %s", cfg.upstreamH2PingTimeout)
	}
	if cfg.upstreamH2WriteByteTimeout != 5*time.Second {
		t.Fatalf("write byte timeout = %s", cfg.upstreamH2WriteByteTimeout)
	}
	if cfg.upstreamConnMaxLifetime != 15*time.Minute {
		t.Fatalf("conn max lifetime = %s", cfg.upstreamConnMaxLifetime)
	}
	opts := cfg.transportOptions()
	if opts.h2PingInterval != 20*time.Second || opts.h2PingTimeout != 8*time.Second ||
		opts.h2WriteByteTimeout != 5*time.Second || opts.connMaxLifetime != 15*time.Minute {
		t.Fatalf("transport options did not carry the values: %+v", opts)
	}
}

// TestH2ConfigRejectsBadValues checks that a nonsensical h2 health setting fails
// validation instead of silently disabling the health check.
func TestH2ConfigRejectsBadValues(t *testing.T) {
	cases := map[string]string{
		"negative ping interval": "upstream-h2-ping-interval = -1s",
		"zero ping timeout":      "upstream-h2-ping-timeout = 0s",
		"negative write timeout": "upstream-h2-write-byte-timeout = -1s",
		"negative max lifetime":  "upstream-conn-max-lifetime = -1s",
	}
	for name, extra := range cases {
		t.Run(name, func(t *testing.T) {
			path := writeConfig(t, t.TempDir(), strings.Join([]string{
				"upstream = https://a.example",
				"ech-config-list = " + testECHList(t),
				extra,
			}, "\n")+"\n")
			if cfg := parseFileConfigMaybe(t, path); cfg != nil {
				t.Fatalf("%q was accepted", extra)
			}
		})
	}
}

// parseFileConfigMaybe returns nil when the config fails validation.
func parseFileConfigMaybe(t *testing.T, path string) *config {
	t.Helper()
	fc, err := loadConfigFile(path)
	if err != nil {
		return nil
	}
	cfg, err := configFromFile(fc, path)
	if err != nil {
		return nil
	}
	return cfg
}

// TestConnMaxLifetimeDefaultIsShort checks the shorter default that keeps a
// silently dead connection from staying in rotation for long.
func TestConnMaxLifetimeDefaultIsShort(t *testing.T) {
	if defaultUpstreamConnMaxLifetime != 2*time.Minute {
		t.Fatalf("default conn max lifetime = %s, want 2m", defaultUpstreamConnMaxLifetime)
	}
	path := writeConfig(t, t.TempDir(), "upstream = https://a.example\nech-config-list = "+testECHList(t)+"\n")
	cfg := parseFileConfig(t, path)
	if cfg.upstreamConnMaxLifetime != 2*time.Minute {
		t.Fatalf("configured max lifetime = %s, want 2m", cfg.upstreamConnMaxLifetime)
	}
}
