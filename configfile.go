package main

import (
	"bufio"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// configFileName is looked up next to the executable, so a deployment is just
// "anyech + anyech.conf" in a folder.
const configFileName = "anyech.conf"

// fileConfig holds the values a config file can set. Fields are pointers so an
// unset key is distinguishable from an explicit zero value.
type fileConfig struct {
	Listen         *string
	Upstream       *string
	UpstreamPath   *string
	UpstreamAddr   *string
	UpstreamAddrs  *string
	HostsFile      *string
	EchFromDNS     *bool
	EchConfigList  *string
	EchDNSName     *string
	EchRefresh     *time.Duration
	Doh            *string
	OuterSNI       *string
	HpkePublicKey  *string
	TLSCert        *string
	TLSKey         *string
	SNIAllow       *string
	TrustedProxies *string

	// Inbound server and TLS tuning.
	TLSMinVersion     *string
	ReadHeaderTimeout *time.Duration
	ReadTimeout       *time.Duration
	WriteTimeout      *time.Duration
	IdleTimeout       *time.Duration
	MaxHeaderBytes    *int
	ShutdownTimeout   *time.Duration

	// Upstream transport tuning.
	UpstreamDialTimeout           *time.Duration
	UpstreamTLSHandshakeTimeout   *time.Duration
	UpstreamResponseHeaderTimeout *time.Duration
	UpstreamIdleConnTimeout       *time.Duration
	UpstreamMaxIdleConns          *int
	UpstreamMaxIdleConnsPerHost   *int
	UpstreamKeepAlive             *time.Duration
	UpstreamExpectContinueTimeout *time.Duration
	UpstreamHTTP2                 *bool
	UpstreamServerName            *string
	UpstreamFailoverCooldown      *time.Duration
	UpstreamFailoverMaxCooldown   *time.Duration
	UpstreamDialHedge             *time.Duration
	UpstreamH2PingInterval        *time.Duration
	UpstreamH2PingTimeout         *time.Duration
	UpstreamH2WriteByteTimeout    *time.Duration
	UpstreamConnMaxLifetime       *time.Duration

	// Health checking.
	HealthCheckEnabled  *bool
	HealthCheckInterval *time.Duration
	HealthCheckTimeout  *time.Duration

	// Continuous runtime tracing.
	TraceLog           *bool
	TraceLogDir        *string
	TraceLogMaxSize    *string
	TraceLogMaxFiles   *int
	TraceLogFlush      *time.Duration
	TraceLogHeaders    *bool
	TraceLogCategories *string

	// DoH client tuning.
	DohTimeout             *time.Duration
	DohMaxIdleConns        *int
	DohIdleConnTimeout     *time.Duration
	DohTLSHandshakeTimeout *time.Duration

	// Persistent optimistic DoH answer cache.
	DohCache              *bool
	DohCacheFile          *string
	DohCacheOptimisticTTL *time.Duration
	DohCacheEmptyTTL      *time.Duration
	DohCacheMaxEntries    *int

	AccessLog *bool
}

// defaultConfigPath returns the config file next to the executable.
func defaultConfigPath() (string, error) {
	exe, err := os.Executable()
	if err != nil {
		return "", err
	}
	// Resolve symlinks so a symlinked binary still finds its sibling config.
	if resolved, err := filepath.EvalSymlinks(exe); err == nil {
		exe = resolved
	}
	return filepath.Join(filepath.Dir(exe), configFileName), nil
}

// loadConfigFile parses a key/value config file. The format is deliberately
// trivial: "key = value" per line, "#" comments, blank lines ignored.
func loadConfigFile(path string) (*fileConfig, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	fc := &fileConfig{}
	sc := bufio.NewScanner(f)
	lineNo := 0
	for sc.Scan() {
		lineNo++
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		key, val, ok := strings.Cut(line, "=")
		if !ok {
			return nil, fmt.Errorf("%s:%d: expected \"key = value\", got %q", path, lineNo, line)
		}
		key = strings.TrimSpace(key)
		val = strings.TrimSpace(val)
		// Allow quoting so values may contain spaces or a leading/trailing "=".
		if len(val) >= 2 && val[0] == '"' && val[len(val)-1] == '"' {
			val = val[1 : len(val)-1]
		}
		if err := fc.set(key, val); err != nil {
			return nil, fmt.Errorf("%s:%d: %w", path, lineNo, err)
		}
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	return fc, nil
}

func (fc *fileConfig) set(key, val string) error {
	str := func(dst **string) { *dst = &val }
	boolean := func(dst **bool) error {
		b, err := strconv.ParseBool(val)
		if err != nil {
			return fmt.Errorf("%s: expected true/false, got %q", key, val)
		}
		*dst = &b
		return nil
	}

	duration := func(dst **time.Duration) error {
		d, err := time.ParseDuration(val)
		if err != nil {
			return fmt.Errorf("%s: %w", key, err)
		}
		*dst = &d
		return nil
	}
	integer := func(dst **int) error {
		n, err := strconv.Atoi(val)
		if err != nil {
			return fmt.Errorf("%s: expected integer, got %q", key, val)
		}
		*dst = &n
		return nil
	}

	switch key {
	case "listen":
		str(&fc.Listen)
	case "upstream":
		str(&fc.Upstream)
	case "upstream-path":
		str(&fc.UpstreamPath)
	case "upstream-addr":
		str(&fc.UpstreamAddr)
	case "upstream-addrs":
		str(&fc.UpstreamAddrs)
	case "hosts-file":
		str(&fc.HostsFile)
	case "ech-from-dns":
		return boolean(&fc.EchFromDNS)
	case "ech-config-list":
		str(&fc.EchConfigList)
	case "ech-dns-name":
		str(&fc.EchDNSName)
	case "ech-refresh":
		return duration(&fc.EchRefresh)
	case "doh":
		str(&fc.Doh)
	case "outer-sni":
		str(&fc.OuterSNI)
	case "hpke-public-key":
		str(&fc.HpkePublicKey)
	case "tls-cert":
		str(&fc.TLSCert)
	case "tls-key":
		str(&fc.TLSKey)
	case "sni-allow":
		str(&fc.SNIAllow)
	case "trusted-proxies":
		str(&fc.TrustedProxies)
	case "tls-min-version":
		str(&fc.TLSMinVersion)
	case "read-header-timeout":
		return duration(&fc.ReadHeaderTimeout)
	case "read-timeout":
		return duration(&fc.ReadTimeout)
	case "write-timeout":
		return duration(&fc.WriteTimeout)
	case "idle-timeout":
		return duration(&fc.IdleTimeout)
	case "max-header-bytes":
		return integer(&fc.MaxHeaderBytes)
	case "shutdown-timeout":
		return duration(&fc.ShutdownTimeout)
	case "upstream-dial-timeout":
		return duration(&fc.UpstreamDialTimeout)
	case "upstream-tls-handshake-timeout":
		return duration(&fc.UpstreamTLSHandshakeTimeout)
	case "upstream-response-header-timeout":
		return duration(&fc.UpstreamResponseHeaderTimeout)
	case "upstream-idle-conn-timeout":
		return duration(&fc.UpstreamIdleConnTimeout)
	case "upstream-max-idle-conns":
		return integer(&fc.UpstreamMaxIdleConns)
	case "upstream-max-idle-conns-per-host":
		return integer(&fc.UpstreamMaxIdleConnsPerHost)
	case "upstream-keepalive":
		return duration(&fc.UpstreamKeepAlive)
	case "upstream-expect-continue-timeout":
		return duration(&fc.UpstreamExpectContinueTimeout)
	case "upstream-http2":
		return boolean(&fc.UpstreamHTTP2)
	case "upstream-server-name":
		str(&fc.UpstreamServerName)
	case "upstream-failover-cooldown":
		return duration(&fc.UpstreamFailoverCooldown)
	case "upstream-failover-max-cooldown":
		return duration(&fc.UpstreamFailoverMaxCooldown)
	case "upstream-dial-hedge":
		return duration(&fc.UpstreamDialHedge)
	case "upstream-dial-stagger":
		// Backwards-compatible alias for the old fixed-stagger key.
		return duration(&fc.UpstreamDialHedge)
	case "upstream-h2-ping-interval":
		return duration(&fc.UpstreamH2PingInterval)
	case "upstream-h2-ping-timeout":
		return duration(&fc.UpstreamH2PingTimeout)
	case "upstream-h2-write-byte-timeout":
		return duration(&fc.UpstreamH2WriteByteTimeout)
	case "upstream-conn-max-lifetime":
		return duration(&fc.UpstreamConnMaxLifetime)
	case "health-check-enabled":
		return boolean(&fc.HealthCheckEnabled)
	case "health-check-interval":
		return duration(&fc.HealthCheckInterval)
	case "health-check-timeout":
		return duration(&fc.HealthCheckTimeout)
	case "trace-log":
		return boolean(&fc.TraceLog)
	case "trace-log-dir":
		str(&fc.TraceLogDir)
	case "trace-log-max-size":
		str(&fc.TraceLogMaxSize)
	case "trace-log-max-files":
		return integer(&fc.TraceLogMaxFiles)
	case "trace-log-flush-interval":
		return duration(&fc.TraceLogFlush)
	case "trace-log-headers":
		return boolean(&fc.TraceLogHeaders)
	case "trace-log-categories":
		str(&fc.TraceLogCategories)
	case "doh-timeout":
		return duration(&fc.DohTimeout)
	case "doh-max-idle-conns":
		return integer(&fc.DohMaxIdleConns)
	case "doh-idle-conn-timeout":
		return duration(&fc.DohIdleConnTimeout)
	case "doh-tls-handshake-timeout":
		return duration(&fc.DohTLSHandshakeTimeout)
	case "doh-cache":
		return boolean(&fc.DohCache)
	case "doh-cache-file":
		str(&fc.DohCacheFile)
	case "doh-cache-optimistic-ttl":
		return duration(&fc.DohCacheOptimisticTTL)
	case "doh-cache-empty-ttl":
		return duration(&fc.DohCacheEmptyTTL)
	case "doh-cache-max-entries":
		return integer(&fc.DohCacheMaxEntries)
	case "access-log":
		return boolean(&fc.AccessLog)
	default:
		return fmt.Errorf("unknown config key %q", key)
	}
	return nil
}

// parseTrustedProxies turns a comma-separated CIDR list into networks.
func parseTrustedProxies(s string) ([]*net.IPNet, error) {
	var out []*net.IPNet
	for _, part := range strings.Split(s, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		_, n, err := net.ParseCIDR(part)
		if err != nil {
			return nil, fmt.Errorf("invalid CIDR %q: %w", part, err)
		}
		out = append(out, n)
	}
	return out, nil
}

// validateUpstreamAddr checks a -upstream-addr value is host:port or ip:port.
func validateUpstreamAddr(s string) (string, error) {
	if s == "" {
		return "", nil
	}
	host, port, err := net.SplitHostPort(s)
	if err != nil {
		return "", fmt.Errorf("expected host:port, got %q: %w", s, err)
	}
	if host == "" {
		return "", fmt.Errorf("missing host in %q", s)
	}
	if _, err := strconv.Atoi(port); err != nil {
		return "", fmt.Errorf("invalid port in %q", s)
	}
	return s, nil
}

// resolveUpstreamHost is a helper used by tests and logging.
func resolveUpstreamHost(u *url.URL) string {
	if u == nil {
		return ""
	}
	return u.Hostname()
}

// The accessors below keep parseConfig readable: they tolerate a nil *fileConfig
// so "no config file" needs no branching at every call site.

func (fc *fileConfig) field(get func(*fileConfig) *string) *string {
	if fc == nil {
		return nil
	}
	return get(fc)
}

func (fc *fileConfig) bool(get func(*fileConfig) *bool) bool {
	if v := fc.boolPtr(get); v != nil {
		return *v
	}
	return false
}

func (fc *fileConfig) dur(get func(*fileConfig) *time.Duration) time.Duration {
	if v := fc.durPtr(get); v != nil {
		return *v
	}
	return 0
}

func (fc *fileConfig) boolPtr(get func(*fileConfig) *bool) *bool {
	if fc == nil {
		return nil
	}
	return get(fc)
}

func (fc *fileConfig) durPtr(get func(*fileConfig) *time.Duration) *time.Duration {
	if fc == nil {
		return nil
	}
	return get(fc)
}

func (fc *fileConfig) intPtr(get func(*fileConfig) *int) *int {
	if fc == nil {
		return nil
	}
	return get(fc)
}

func fileExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}
