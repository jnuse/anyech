package main

import (
	"context"
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func mustURL(t *testing.T, raw string) *url.URL {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	return u
}

func urlParse(raw string) (*url.URL, error) { return url.Parse(raw) }

// TestExtendedConfigFileSettings checks that the expanded config surface is
// parsed and validated from the config file.
func TestExtendedConfigFileSettings(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "anyech.conf")
	content := `
upstream = https://a.example
ech-from-dns = true
tls-min-version = 1.2
read-header-timeout = 7s
read-timeout = 8s
write-timeout = 9s
idle-timeout = 10s
max-header-bytes = 4096
shutdown-timeout = 11s
upstream-dial-timeout = 2s
upstream-tls-handshake-timeout = 3s
upstream-response-header-timeout = 4s
upstream-idle-conn-timeout = 5s
upstream-max-idle-conns = 20
upstream-max-idle-conns-per-host = 4
upstream-keepalive = 6s
upstream-expect-continue-timeout = 7s
upstream-http2 = false
upstream-server-name = sni.example
doh-timeout = 8s
doh-max-idle-conns = 2
doh-idle-conn-timeout = 9s
doh-tls-handshake-timeout = 10s
access-log = true
upstream-addrs = 192.0.2.1:443, 192.0.2.2:443
hosts-file = /tmp/custom-hosts
`
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}

	cfg := parseFileConfig(t, path)
	if cfg.tlsMinVersion != tls.VersionTLS12 {
		t.Errorf("tlsMinVersion = %x, want TLS1.2", cfg.tlsMinVersion)
	}
	if cfg.readHeaderTimeout != 7*time.Second || cfg.readTimeout != 8*time.Second ||
		cfg.writeTimeout != 9*time.Second || cfg.idleTimeout != 10*time.Second ||
		cfg.shutdownTimeout != 11*time.Second {
		t.Errorf("server timeouts not applied: %+v", cfg)
	}
	if cfg.maxHeaderBytes != 4096 {
		t.Errorf("maxHeaderBytes = %d, want 4096", cfg.maxHeaderBytes)
	}
	if cfg.upstreamDialTimeout != 2*time.Second ||
		cfg.upstreamTLSHandshakeTimeout != 3*time.Second ||
		cfg.upstreamResponseHeaderTimeout != 4*time.Second ||
		cfg.upstreamIdleConnTimeout != 5*time.Second ||
		cfg.upstreamKeepAlive != 6*time.Second ||
		cfg.upstreamExpectContinueTimeout != 7*time.Second {
		t.Errorf("upstream timeouts not applied: %+v", cfg)
	}
	if cfg.upstreamMaxIdleConns != 20 || cfg.upstreamMaxIdleConnsPerHost != 4 {
		t.Errorf("upstream idle conns = %d/%d, want 20/4", cfg.upstreamMaxIdleConns, cfg.upstreamMaxIdleConnsPerHost)
	}
	if cfg.upstreamHTTP2 {
		t.Error("upstreamHTTP2 should be false")
	}
	if cfg.upstreamServerName != "sni.example" {
		t.Errorf("upstreamServerName = %q", cfg.upstreamServerName)
	}
	if cfg.dohTimeout != 8*time.Second || cfg.dohMaxIdleConns != 2 ||
		cfg.dohIdleConnTimeout != 9*time.Second || cfg.dohTLSHandshakeTimeout != 10*time.Second {
		t.Errorf("doh settings not applied: %+v", cfg)
	}
	if !cfg.accessLog {
		t.Error("accessLog should be true")
	}
	if len(cfg.upstreamAddrs) != 2 || cfg.upstreamAddrs[0] != "192.0.2.1:443" || cfg.upstreamAddrs[1] != "192.0.2.2:443" {
		t.Errorf("upstreamAddrs = %v", cfg.upstreamAddrs)
	}
	if len(cfg.hostsPaths) != 1 || cfg.hostsPaths[0] != "/tmp/custom-hosts" {
		t.Errorf("hostsPaths = %v", cfg.hostsPaths)
	}

	// The config file is the only configuration source: invalid values must fail
	// validation instead of silently falling back.
	bad := filepath.Join(dir, "bad.conf")
	if err := os.WriteFile(bad, []byte("upstream = https://a.example\nech-from-dns = true\nupstream-http2 = false\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	fc, err := loadConfigFile(bad)
	if err != nil {
		t.Fatal(err)
	}
	cfg2, err := configFromFile(fc, bad)
	if err != nil {
		t.Fatal(err)
	}
	if cfg2.upstreamHTTP2 {
		t.Error("upstream-http2 = false was not applied")
	}
	if cfg2.accessLog {
		t.Error("access-log should default to false")
	}
}

func TestParseTLSMinVersion(t *testing.T) {
	for _, in := range []string{"1.2", "TLS1.2", "1.3", "TLS1.3"} {
		if _, err := parseTLSMinVersion(in); err != nil {
			t.Errorf("parseTLSMinVersion(%q) = %v", in, err)
		}
	}
	if _, err := parseTLSMinVersion("1.1"); err == nil {
		t.Error("TLS 1.1 should be rejected")
	}
}

func TestResolveConnectAddrsExplicitList(t *testing.T) {
	addrs, src := resolveConnectAddrsWithList("pinned.example", "443", "", []string{"192.0.2.1:443", "192.0.2.2:443"}, []string{"/nonexistent"})
	if src != "upstream-addrs" || len(addrs) != 2 || addrs[0] != "192.0.2.1:443" {
		t.Fatalf("addrs=%v src=%q, want explicit list", addrs, src)
	}
}

func TestCanceledContextStopsAddressWalk(t *testing.T) {
	u, _ := urlParse("https://upstream.example/")
	rt := newECHTransport(u, nil, func(string, ...any) {})
	rt.connectAddrs = []string{"192.0.2.1:443", "192.0.2.2:443"}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := rt.dialTLS(ctx, "tcp", "upstream.example:443")
	if err == nil {
		t.Fatal("expected an error for a canceled context")
	}
	if !strings.Contains(err.Error(), "context canceled") {
		t.Fatalf("err = %v, want context canceled", err)
	}
}

func TestAccessLogRecordsStatusAndCancel(t *testing.T) {
	// Build a handler with a fake transport and a canceled request; verify it
	// logs without panicking and does not try to write a 502.
	cfg := &config{upstream: mustURL(t, "https://upstream.example/"), accessLog: true}
	var logs []string
	h := newProxyHandler(cfg, roundTripFunc(func(r *http.Request) (*http.Response, error) {
		return nil, r.Context().Err()
	}), func(f string, a ...any) { logs = append(logs, sprintf(f, a...)) })

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	req := httptest.NewRequest(http.MethodGet, "http://inbound/x", nil).WithContext(ctx)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code == http.StatusBadGateway {
		t.Fatalf("canceled request should not write 502, got %d", w.Code)
	}
	if len(logs) == 0 || !strings.Contains(strings.Join(logs, "\n"), "access:") {
		t.Fatalf("expected access log line, got %v", logs)
	}
}

func TestConfigRejectsNegativeTimeouts(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "anyech.conf")
	if err := os.WriteFile(path, []byte("upstream = https://a.example\nech-from-dns = true\nupstream-dial-timeout = -1s\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	fc, err := loadConfigFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := configFromFile(fc, path); err == nil {
		t.Fatal("negative timeout should be rejected")
	}
}

func TestValidateConfigInputsChecksTLSAndECH(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "anyech.conf")
	if err := os.WriteFile(path, []byte("upstream = https://a.example\nech-from-dns = true\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg := parseFileConfig(t, path)
	if err := validateConfigInputs(cfg); err == nil {
		t.Fatal("expected validation to fail when ECH DNS is unreachable")
	}
}

// TestDialHedgeLegacyAlias checks that the old upstream-dial-stagger key still
// parses as the hedge setting.
func TestDialHedgeLegacyAlias(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "anyech.conf")
	if err := os.WriteFile(path, []byte("upstream = https://a.example\nech-from-dns = true\nupstream-dial-stagger = 750ms\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg := parseFileConfig(t, path)
	if cfg.upstreamDialHedge != 750*time.Millisecond {
		t.Fatalf("upstreamDialHedge = %s, want 750ms", cfg.upstreamDialHedge)
	}
}
