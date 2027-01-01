// Command anyech is a reverse proxy that forwards all HTTP requests to a fixed
// upstream over TLS with mandatory Encrypted Client Hello (ECH). The outer SNI
// (ECH public_name) and the HPKE public key are independently overridable.
package main

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

// version is the release version, overridden at build time via
// -ldflags "-X main.version=...".
var version = "dev"

// defaultListen binds loopback only: anyech forwards everything to a single
// upstream, so exposing it on all interfaces by default would hand the network
// an open relay.
const defaultListen = "127.0.0.1:8080"

type config struct {
	listen        string
	upstream      *url.URL
	upstreamPath  string // fixed upstream path; "" keeps the inbound path
	upstreamAddr  string // explicit host:port to dial; "" resolves name
	upstreamAddrs []string
	hostsPaths    []string
	configPath    string // config file in use, for reload
	echConfigList []echConfig
	overrides     echOverrides
	fetchFromDNS  bool   // fetch the source list from a DNS HTTPS record
	dohURL        string // DNS-over-HTTPS resolver endpoint
	echDNSName    string // name whose HTTPS record is queried
	echRefresh    time.Duration
	// Raw config strings are kept so reload diffing can report changes to the
	// source ECH config without re-encoding parsed structures.
	echListRaw string
	hpkeKeyRaw string

	// Inbound TLS termination and HTTP server tuning.
	tlsCert           string
	tlsKey            string
	tlsMinVersion     uint16
	sniAllow          []string
	trustedProxies    []*net.IPNet
	readHeaderTimeout time.Duration
	readTimeout       time.Duration
	writeTimeout      time.Duration
	idleTimeout       time.Duration
	maxHeaderBytes    int
	shutdownTimeout   time.Duration
	accessLog         bool

	// Upstream transport tuning.
	upstreamDialTimeout           time.Duration
	upstreamTLSHandshakeTimeout   time.Duration
	upstreamResponseHeaderTimeout time.Duration
	upstreamIdleConnTimeout       time.Duration
	upstreamMaxIdleConns          int
	upstreamMaxIdleConnsPerHost   int
	upstreamKeepAlive             time.Duration
	upstreamExpectContinueTimeout time.Duration
	upstreamHTTP2                 bool
	upstreamServerName            string
	upstreamFailoverCooldown      time.Duration
	upstreamFailoverMaxCooldown   time.Duration
	upstreamDialHedge             time.Duration
	upstreamH2PingInterval        time.Duration
	upstreamH2PingTimeout         time.Duration
	upstreamH2WriteByteTimeout    time.Duration
	upstreamConnMaxLifetime       time.Duration
	healthCheckEnabled            bool
	healthCheckInterval           time.Duration
	healthCheckTimeout            time.Duration

	// Continuous runtime tracing.
	trace *traceConfig

	// DoH client tuning.
	dohTimeout             time.Duration
	dohMaxIdleConns        int
	dohIdleConnTimeout     time.Duration
	dohTLSHandshakeTimeout time.Duration

	// Persistent optimistic DoH answer cache.
	dohCache *dohCacheConfig
}

const (
	defaultTLSMinVersion               = "1.3"
	defaultReadHeaderTimeout           = 15 * time.Second
	defaultReadTimeout                 = 0
	defaultWriteTimeout                = 0
	defaultIdleTimeout                 = 120 * time.Second
	defaultMaxHeaderBytes              = 1 << 20
	defaultShutdownTimeout             = 15 * time.Second
	defaultUpstreamDialTimeout         = 10 * time.Second
	defaultUpstreamTLSHandshakeTimeout = 10 * time.Second
	// A non-zero default is a safety net: with 0, a request that reaches the
	// upstream but never gets a response headers frame blocks forever (or until
	// the client gives up), pinning a stream and a goroutine. 30s is well above
	// any healthy first-byte latency and well below a user's patience.
	defaultUpstreamResponseHeaderTimeout = 30 * time.Second
	defaultUpstreamIdleConnTimeout       = 90 * time.Second
	defaultUpstreamMaxIdleConns          = 100
	defaultUpstreamMaxIdleConnsPerHost   = 16
	defaultUpstreamKeepAlive             = 30 * time.Second
	defaultUpstreamExpectContinueTimeout = time.Second
	defaultUpstreamFailoverCooldown      = 30 * time.Second
	defaultUpstreamFailoverMaxCooldown   = 10 * time.Minute
	defaultUpstreamDialHedge             = 500 * time.Millisecond
	defaultUpstreamH2PingInterval        = 15 * time.Second
	defaultUpstreamH2PingTimeout         = 15 * time.Second
	defaultUpstreamH2WriteByteTimeout    = 10 * time.Second
	// Retire an upstream connection after 2 minutes even if it is busy, so a
	// path that passes pings but misbehaves at the application layer cannot hold
	// traffic forever. A trace showed long-lived HTTP/2 connections silently
	// stop forwarding after a few minutes; retiring them early bounds how much
	// traffic a dead connection can take down with it. 0 disables.
	defaultUpstreamConnMaxLifetime = 2 * time.Minute
	defaultHealthCheckEnabled      = false
	defaultHealthCheckInterval     = 30 * time.Second
	defaultHealthCheckTimeout      = 5 * time.Second
	defaultTraceLogEnabled         = false
	defaultTraceLogHeaders         = false
	defaultTraceLogCategories      = "all"
	defaultDohTimeout              = 10 * time.Second
	defaultDohMaxIdleConns         = 4
	defaultDohIdleConnTimeout      = 60 * time.Second
	defaultDohTLSHandshakeTimeout  = 10 * time.Second
)

func main() {
	log.SetFlags(log.LstdFlags | log.Lmsgprefix)
	log.SetPrefix("anyech: ")

	// Subcommands: "anyech reload" asks a running instance to re-read its
	// config file. Everything else is the server itself.
	if len(os.Args) > 1 && os.Args[1] == "reload" {
		if len(os.Args) != 2 {
			fmt.Fprintf(os.Stderr, "anyech: unexpected arguments: %s\n", strings.Join(os.Args[1:], " "))
			os.Exit(2)
		}
		if err := sendReload(); err != nil {
			fmt.Fprintf(os.Stderr, "anyech: %v\n", err)
			os.Exit(1)
		}
		fmt.Println("anyech: reload requested")
		return
	}

	if len(os.Args) == 2 && (os.Args[1] == "version" || os.Args[1] == "--version") {
		fmt.Printf("anyech %s\n", version)
		return
	}
	if len(os.Args) == 2 && os.Args[1] == "check" {
		if err := checkConfig(); err != nil {
			fmt.Fprintf(os.Stderr, "anyech: %v\n", err)
			os.Exit(1)
		}
		fmt.Println("anyech: configuration is valid")
		return
	}
	if len(os.Args) > 1 {
		fmt.Fprintf(os.Stderr, "anyech: unexpected arguments: %s\n", strings.Join(os.Args[1:], " "))
		os.Exit(2)
	}
	path, err := defaultConfigPath()
	if err != nil {
		log.Fatal(err)
	}
	cfg, err := loadConfig(path)
	if err != nil {
		log.Fatal(err)
	}
	if err := run(cfg); err != nil {
		log.Fatal(err)
	}
}

// loadConfig loads and validates the config file next to the executable. The
// file is required: anyech is configured exclusively through it.
func loadConfig(path string) (*config, error) {
	fc, err := loadConfigFile(path)
	if err != nil {
		return nil, fmt.Errorf("load config file: %w", err)
	}
	log.Printf("loaded config from %s", path)
	return configFromFile(fc, path)
}

// checkConfig validates the config file and every referenced input without
// binding a listener or changing any running state. It is intended for
// `anyech check` before restarting/reloading.
func checkConfig() error {
	path, err := defaultConfigPath()
	if err != nil {
		return err
	}
	cfg, err := loadConfig(path)
	if err != nil {
		return err
	}
	if err := validateConfigInputs(cfg); err != nil {
		return err
	}
	return nil
}

// validateConfigInputs performs the expensive/optional validation that startup
// and reload also perform: TLS material, SNI allow list, ECH material, and (when
// configured) DoH fetching. It does not bind a port.
func validateConfigInputs(cfg *config) error {
	if cfg.tlsCert != "" {
		if _, err := loadInboundPolicyWithMinVersion(cfg.tlsCert, cfg.tlsKey, cfg.sniAllow, cfg.tlsMinVersion); err != nil {
			return fmt.Errorf("inbound TLS: %w", err)
		}
	}
	source := cfg.echConfigList
	if cfg.fetchFromDNS {
		list, err := fetchECHSourceWithOptions(cfg.dohURL, cfg.echDNSName, cfg.dohOptions())
		if err != nil {
			return err
		}
		source = list
	}
	if _, err := buildECHConfigList(source, cfg.overrides); err != nil {
		return err
	}
	if err := checkTraceWritable(cfg.trace); err != nil {
		return err
	}
	if err := checkDohCacheWritable(cfg.dohCache); err != nil {
		return err
	}
	return nil
}

// configFromFile validates the raw file values and resolves defaults.
func configFromFile(fc *fileConfig, path string) (*config, error) {
	str := func(v *string, def string) string {
		if v != nil {
			return *v
		}
		return def
	}
	dur := func(v *time.Duration, def time.Duration) time.Duration {
		if v != nil {
			return *v
		}
		return def
	}
	num := func(v *int, def int) int {
		if v != nil {
			return *v
		}
		return def
	}
	boolean := func(v *bool, def bool) bool {
		if v != nil {
			return *v
		}
		return def
	}

	upstreamRes := str(fc.Upstream, "")
	if upstreamRes == "" {
		return nil, errors.New("upstream is required")
	}
	u, err := url.Parse(upstreamRes)
	if err != nil {
		return nil, fmt.Errorf("invalid upstream: %w", err)
	}
	if u.Scheme != "https" {
		return nil, fmt.Errorf("upstream must use https (ECH requires TLS), got %q", u.Scheme)
	}
	if u.Hostname() == "" {
		return nil, errors.New("upstream must include a host")
	}

	tlsMin, err := parseTLSMinVersion(str(fc.TLSMinVersion, defaultTLSMinVersion))
	if err != nil {
		return nil, fmt.Errorf("tls-min-version: %w", err)
	}

	cfg := &config{
		listen:       str(fc.Listen, defaultListen),
		upstream:     u,
		upstreamPath: str(fc.UpstreamPath, ""),
		upstreamAddr: str(fc.UpstreamAddr, ""),
		overrides: echOverrides{
			outerSNI: str(fc.OuterSNI, ""),
		},
		hostsPaths:    defaultHostsPaths(),
		tlsMinVersion: tlsMin,
		configPath:    path,
	}
	if cfg.upstreamPath != "" && !strings.HasPrefix(cfg.upstreamPath, "/") {
		return nil, fmt.Errorf("upstream-path must start with /, got %q", cfg.upstreamPath)
	}
	if v := str(fc.UpstreamAddrs, ""); v != "" {
		for _, part := range splitList(v) {
			addr, err := validateUpstreamAddr(part)
			if err != nil {
				return nil, fmt.Errorf("upstream-addrs: %w", err)
			}
			cfg.upstreamAddrs = append(cfg.upstreamAddrs, addr)
		}
	}
	if cfg.upstreamAddr != "" {
		addr, err := validateUpstreamAddr(cfg.upstreamAddr)
		if err != nil {
			return nil, fmt.Errorf("upstream-addr: %w", err)
		}
		cfg.upstreamAddr = addr
	}
	if v := str(fc.HostsFile, ""); v != "" {
		cfg.hostsPaths = []string{v}
	}

	cfg.tlsCert = str(fc.TLSCert, "")
	cfg.tlsKey = str(fc.TLSKey, "")
	if (cfg.tlsCert == "") != (cfg.tlsKey == "") {
		return nil, errors.New("tls-cert and tls-key must be given together")
	}

	cfg.readHeaderTimeout = dur(fc.ReadHeaderTimeout, defaultReadHeaderTimeout)
	cfg.readTimeout = dur(fc.ReadTimeout, defaultReadTimeout)
	cfg.writeTimeout = dur(fc.WriteTimeout, defaultWriteTimeout)
	cfg.idleTimeout = dur(fc.IdleTimeout, defaultIdleTimeout)
	cfg.shutdownTimeout = dur(fc.ShutdownTimeout, defaultShutdownTimeout)
	cfg.maxHeaderBytes = num(fc.MaxHeaderBytes, defaultMaxHeaderBytes)
	cfg.accessLog = boolean(fc.AccessLog, false)

	cfg.upstreamDialTimeout = dur(fc.UpstreamDialTimeout, defaultUpstreamDialTimeout)
	cfg.upstreamTLSHandshakeTimeout = dur(fc.UpstreamTLSHandshakeTimeout, defaultUpstreamTLSHandshakeTimeout)
	cfg.upstreamResponseHeaderTimeout = dur(fc.UpstreamResponseHeaderTimeout, defaultUpstreamResponseHeaderTimeout)
	cfg.upstreamIdleConnTimeout = dur(fc.UpstreamIdleConnTimeout, defaultUpstreamIdleConnTimeout)
	cfg.upstreamMaxIdleConns = num(fc.UpstreamMaxIdleConns, defaultUpstreamMaxIdleConns)
	cfg.upstreamMaxIdleConnsPerHost = num(fc.UpstreamMaxIdleConnsPerHost, defaultUpstreamMaxIdleConnsPerHost)
	cfg.upstreamKeepAlive = dur(fc.UpstreamKeepAlive, defaultUpstreamKeepAlive)
	cfg.upstreamExpectContinueTimeout = dur(fc.UpstreamExpectContinueTimeout, defaultUpstreamExpectContinueTimeout)
	cfg.upstreamHTTP2 = boolean(fc.UpstreamHTTP2, true)
	cfg.upstreamServerName = str(fc.UpstreamServerName, "")
	cfg.upstreamFailoverCooldown = dur(fc.UpstreamFailoverCooldown, defaultUpstreamFailoverCooldown)
	cfg.upstreamFailoverMaxCooldown = dur(fc.UpstreamFailoverMaxCooldown, defaultUpstreamFailoverMaxCooldown)
	cfg.upstreamDialHedge = dur(fc.UpstreamDialHedge, defaultUpstreamDialHedge)
	cfg.upstreamH2PingInterval = dur(fc.UpstreamH2PingInterval, defaultUpstreamH2PingInterval)
	cfg.upstreamH2PingTimeout = dur(fc.UpstreamH2PingTimeout, defaultUpstreamH2PingTimeout)
	cfg.upstreamH2WriteByteTimeout = dur(fc.UpstreamH2WriteByteTimeout, defaultUpstreamH2WriteByteTimeout)
	cfg.upstreamConnMaxLifetime = dur(fc.UpstreamConnMaxLifetime, defaultUpstreamConnMaxLifetime)
	cfg.healthCheckEnabled = boolean(fc.HealthCheckEnabled, defaultHealthCheckEnabled)
	cfg.healthCheckInterval = dur(fc.HealthCheckInterval, defaultHealthCheckInterval)
	cfg.healthCheckTimeout = dur(fc.HealthCheckTimeout, defaultHealthCheckTimeout)

	traceMaxSize := int64(defaultTraceMaxSize)
	if v := str(fc.TraceLogMaxSize, ""); v != "" {
		n, err := parseByteSize(v)
		if err != nil {
			return nil, fmt.Errorf("trace-log-max-size: %w", err)
		}
		traceMaxSize = n
	}
	cats, err := parseTraceCategories(str(fc.TraceLogCategories, defaultTraceLogCategories))
	if err != nil {
		return nil, err
	}
	cfg.trace = &traceConfig{
		enabled:        boolean(fc.TraceLog, defaultTraceLogEnabled),
		dir:            str(fc.TraceLogDir, ""),
		maxSize:        traceMaxSize,
		maxFiles:       num(fc.TraceLogMaxFiles, defaultTraceMaxFiles),
		flushInterval:  dur(fc.TraceLogFlush, defaultTraceFlushEvery),
		includeHeaders: boolean(fc.TraceLogHeaders, defaultTraceLogHeaders),
		categories:     cats,
		samplePeriod:   defaultTraceSamplePeriod,
	}

	cfg.dohTimeout = dur(fc.DohTimeout, defaultDohTimeout)
	cfg.dohMaxIdleConns = num(fc.DohMaxIdleConns, defaultDohMaxIdleConns)
	cfg.dohIdleConnTimeout = dur(fc.DohIdleConnTimeout, defaultDohIdleConnTimeout)
	cfg.dohTLSHandshakeTimeout = dur(fc.DohTLSHandshakeTimeout, defaultDohTLSHandshakeTimeout)
	cfg.dohCache = &dohCacheConfig{
		enabled:       boolean(fc.DohCache, defaultDohCacheEnabled),
		file:          str(fc.DohCacheFile, ""),
		optimisticTTL: dur(fc.DohCacheOptimisticTTL, defaultDohCacheOptimisticTTL),
		emptyTTL:      dur(fc.DohCacheEmptyTTL, defaultDohCacheEmptyTTL),
		maxEntries:    num(fc.DohCacheMaxEntries, defaultDohCacheMaxEntries),
	}

	if v := str(fc.SNIAllow, ""); v != "" {
		// splitList returns an empty (non-nil) slice when the value holds only
		// separators, which must fail rather than mean "allow everything".
		cfg.sniAllow = splitList(v)
	}
	if v := str(fc.TrustedProxies, ""); v != "" {
		nets, err := parseTrustedProxies(v)
		if err != nil {
			return nil, fmt.Errorf("trusted-proxies: %w", err)
		}
		cfg.trustedProxies = nets
	}

	if v := str(fc.EchConfigList, ""); v != "" {
		cfg.echListRaw = v
		raw, err := decodeBase64(v)
		if err != nil {
			return nil, fmt.Errorf("invalid ech-config-list: %w", err)
		}
		list, err := parseECHConfigList(raw)
		if err != nil {
			return nil, fmt.Errorf("invalid ech-config-list: %w", err)
		}
		if len(list) == 0 {
			return nil, errors.New("ech-config-list contains no supported ECH configs")
		}
		cfg.echConfigList = list
	}

	if v := str(fc.HpkePublicKey, ""); v != "" {
		cfg.hpkeKeyRaw = v
		key, err := decodeBase64(v)
		if err != nil {
			return nil, fmt.Errorf("invalid hpke-public-key: %w", err)
		}
		cfg.overrides.publicKey = key
	}

	fetchFromDNS := boolean(fc.EchFromDNS, false)
	dohRes := str(fc.Doh, defaultDoHURL)
	echRefresh := dur(fc.EchRefresh, 0)

	if echRefresh != 0 && !fetchFromDNS {
		return nil, errors.New("ech-refresh requires ech-from-dns")
	}
	if fetchFromDNS {
		if cfg.echConfigList != nil {
			return nil, errors.New("ech-from-dns cannot be combined with ech-config-list")
		}
		dohU, err := url.Parse(dohRes)
		if err != nil || dohU.Scheme != "https" {
			return nil, fmt.Errorf("doh must be an https URL, got %q", dohRes)
		}
		cfg.fetchFromDNS = true
		cfg.dohURL = dohRes
		cfg.echRefresh = echRefresh
		cfg.echDNSName = str(fc.EchDNSName, "")
		if cfg.echDNSName == "" {
			cfg.echDNSName = u.Hostname()
		}
	}

	// Without a config list or DNS fetch, synthesizing a config from scratch
	// needs both the key and the outer SNI; surface that before binding.
	if !cfg.fetchFromDNS && cfg.echConfigList == nil && cfg.overrides.empty() {
		return nil, errors.New("no ECH configuration: provide ech-from-dns, ech-config-list, or outer-sni and hpke-public-key")
	}
	if err := validateNumericSettings(cfg); err != nil {
		return nil, err
	}
	return cfg, nil
}

func validateNumericSettings(c *config) error {
	if c.readHeaderTimeout < 0 {
		return errors.New("read-header-timeout must not be negative")
	}
	if c.readTimeout < 0 {
		return errors.New("read-timeout must not be negative")
	}
	if c.writeTimeout < 0 {
		return errors.New("write-timeout must not be negative")
	}
	if c.idleTimeout < 0 {
		return errors.New("idle-timeout must not be negative")
	}
	if c.maxHeaderBytes <= 0 {
		return errors.New("max-header-bytes must be positive")
	}
	if c.shutdownTimeout < 0 {
		return errors.New("shutdown-timeout must not be negative")
	}
	if c.upstreamDialTimeout <= 0 {
		return errors.New("upstream-dial-timeout must be positive")
	}
	if c.upstreamTLSHandshakeTimeout <= 0 {
		return errors.New("upstream-tls-handshake-timeout must be positive")
	}
	if c.upstreamResponseHeaderTimeout < 0 {
		return errors.New("upstream-response-header-timeout must not be negative")
	}
	if c.upstreamIdleConnTimeout <= 0 {
		return errors.New("upstream-idle-conn-timeout must be positive")
	}
	if c.upstreamMaxIdleConns <= 0 {
		return errors.New("upstream-max-idle-conns must be positive")
	}
	if c.upstreamMaxIdleConnsPerHost <= 0 {
		return errors.New("upstream-max-idle-conns-per-host must be positive")
	}
	if c.upstreamKeepAlive <= 0 {
		return errors.New("upstream-keepalive must be positive")
	}
	if c.upstreamExpectContinueTimeout < 0 {
		return errors.New("upstream-expect-continue-timeout must not be negative")
	}
	if c.upstreamFailoverCooldown < 0 {
		return errors.New("upstream-failover-cooldown must not be negative")
	}
	if c.upstreamFailoverMaxCooldown < 0 {
		return errors.New("upstream-failover-max-cooldown must not be negative")
	}
	if c.upstreamDialHedge < 0 {
		return errors.New("upstream-dial-hedge must not be negative")
	}
	if c.upstreamH2PingInterval < 0 {
		return errors.New("upstream-h2-ping-interval must not be negative (0 disables the health check)")
	}
	if c.upstreamH2PingTimeout <= 0 {
		return errors.New("upstream-h2-ping-timeout must be positive")
	}
	if c.upstreamH2WriteByteTimeout < 0 {
		return errors.New("upstream-h2-write-byte-timeout must not be negative")
	}
	if c.upstreamConnMaxLifetime < 0 {
		return errors.New("upstream-conn-max-lifetime must not be negative")
	}
	if c.healthCheckInterval <= 0 {
		return errors.New("health-check-interval must be positive")
	}
	if c.healthCheckTimeout <= 0 {
		return errors.New("health-check-timeout must be positive")
	}
	if c.dohTimeout <= 0 {
		return errors.New("doh-timeout must be positive")
	}
	if c.dohMaxIdleConns <= 0 {
		return errors.New("doh-max-idle-conns must be positive")
	}
	if c.dohIdleConnTimeout <= 0 {
		return errors.New("doh-idle-conn-timeout must be positive")
	}
	if c.trace != nil {
		if c.trace.maxSize <= 0 {
			return errors.New("trace-log-max-size must be positive")
		}
		if c.trace.maxFiles <= 0 {
			return errors.New("trace-log-max-files must be positive")
		}
		if c.trace.flushInterval <= 0 {
			return errors.New("trace-log-flush-interval must be positive")
		}
	}
	if c.dohTLSHandshakeTimeout <= 0 {
		return errors.New("doh-tls-handshake-timeout must be positive")
	}
	if c.dohCache != nil {
		if c.dohCache.optimisticTTL < 0 {
			return errors.New("doh-cache-optimistic-ttl must not be negative")
		}
		if c.dohCache.emptyTTL < 0 {
			return errors.New("doh-cache-empty-ttl must not be negative")
		}
		if c.dohCache.maxEntries <= 0 {
			return errors.New("doh-cache-max-entries must be positive")
		}
	}
	return nil
}

func parseTLSMinVersion(s string) (uint16, error) {
	switch strings.TrimSpace(s) {
	case "1.2", "12", "TLS1.2":
		return tls.VersionTLS12, nil
	case "1.3", "13", "TLS1.3":
		return tls.VersionTLS13, nil
	default:
		return 0, fmt.Errorf("expected 1.2 or 1.3, got %q", s)
	}
}

func (c *config) transportOptions() transportOptions {
	return transportOptions{
		dialTimeout:           c.upstreamDialTimeout,
		tlsHandshakeTimeout:   c.upstreamTLSHandshakeTimeout,
		responseHeaderTimeout: c.upstreamResponseHeaderTimeout,
		idleConnTimeout:       c.upstreamIdleConnTimeout,
		maxIdleConns:          c.upstreamMaxIdleConns,
		maxIdleConnsPerHost:   c.upstreamMaxIdleConnsPerHost,
		keepAlive:             c.upstreamKeepAlive,
		expectContinueTimeout: c.upstreamExpectContinueTimeout,
		http2:                 c.upstreamHTTP2,
		tlsServerName:         c.upstreamServerName,
		failoverCooldown:      c.upstreamFailoverCooldown,
		failoverMaxCooldown:   c.upstreamFailoverMaxCooldown,
		dialHedge:             c.upstreamDialHedge,
		h2PingInterval:        c.upstreamH2PingInterval,
		h2PingTimeout:         c.upstreamH2PingTimeout,
		h2WriteByteTimeout:    c.upstreamH2WriteByteTimeout,
		connMaxLifetime:       c.upstreamConnMaxLifetime,
		healthCheckEnabled:    c.healthCheckEnabled,
		healthCheckInterval:   c.healthCheckInterval,
		healthCheckTimeout:    c.healthCheckTimeout,
	}
}

func (c *config) dohOptions() dohOptions {
	return dohOptions{
		timeout:             c.dohTimeout,
		maxIdleConns:        c.dohMaxIdleConns,
		idleConnTimeout:     c.dohIdleConnTimeout,
		tlsHandshakeTimeout: c.dohTLSHandshakeTimeout,
	}
}

// cachePathOrEmpty renders the DoH cache path for the trace's process_start
// event, tolerating a disabled cache.
func cachePathOrEmpty(c *dohCache) string {
	if c == nil {
		return ""
	}
	return c.Path()
}

func splitList(s string) []string {
	out := []string{}
	for _, part := range strings.Split(s, ",") {
		if part = strings.TrimSpace(part); part != "" {
			out = append(out, part)
		}
	}
	return out
}

func run(cfg *config) error {
	source := cfg.echConfigList
	if cfg.fetchFromDNS {
		list, err := fetchECHSourceWithOptions(cfg.dohURL, cfg.echDNSName, cfg.dohOptions())
		if err != nil {
			return err
		}
		log.Printf("fetched ECHConfigList for %s via %s (%d config(s))", cfg.echDNSName, cfg.dohURL, len(list))
		source = list
	}

	echConfigList, err := buildECHConfigList(source, cfg.overrides)
	if err != nil {
		return err
	}

	tr, err := newTracer(*cfg.trace)
	if err != nil {
		// Tracing was asked for explicitly, so failing to open the file is an
		// error rather than a silent downgrade to no trace.
		return err
	}
	// state is created once the listener is up; until then the startup tracer is
	// the live one. Closing through this closure means an exit closes whichever
	// tracer a reload installed, not a stale one.
	var state *runtimeState
	if tr != nil {
		defer func() {
			if state != nil {
				state.tracer().Close()
				return
			}
			tr.Close()
		}()
		log.Printf("tracing to %s", tr.Path())
	}

	var cache *dohCache
	if cfg.dohCache != nil {
		cache, err = openDohCache(*cfg.dohCache, log.Printf)
	}
	if err != nil {
		if tr != nil {
			tr.Close()
		}
		return err
	}
	if cache != nil {
		defer func() {
			if state != nil {
				state.cache.Close()
				return
			}
			cache.Close()
		}()
		log.Printf("DoH cache at %s", cache.Path())
	}

	transport := newECHTransport(cfg.upstream, echConfigList, log.Printf)
	transport.trace = tr
	transport.Configure(cfg.transportOptions())
	connectAddrs, addrSource := resolveConnectAddrsWithList(
		cfg.upstream.Hostname(), upstreamPort(cfg.upstream), cfg.upstreamAddr, cfg.upstreamAddrs, cfg.hostsPaths)
	transport.connectAddrs = connectAddrs
	transport.addrSource = addrSource
	tr.traceProcessState(map[string]any{
		"version":        version,
		"config":         cfg.configPath,
		"listen":         cfg.listen,
		"upstream":       cfg.upstream.Redacted(),
		"upstream_path":  cfg.upstreamPath,
		"ech_from_dns":   cfg.fetchFromDNS,
		"ech_dns_name":   cfg.echDNSName,
		"doh":            cfg.dohURL,
		"ech_refresh":    durationString(cfg.echRefresh),
		"ech_configs":    len(cfg.echConfigList),
		"inbound_tls":    cfg.tlsCert != "",
		"sni_allow":      cfg.sniAllow,
		"addr_source":    addrSource,
		"addrs":          connectAddrs,
		"trace_file":     tr.Path(),
		"trace_headers":  cfg.trace.includeHeaders,
		"doh_cache_file": cachePathOrEmpty(cache),
	})
	handler := newProxyHandlerWithCache(cfg, transport, log.Printf, tr, cache)

	srv := &http.Server{
		Addr:              cfg.listen,
		Handler:           handler,
		ReadHeaderTimeout: cfg.readHeaderTimeout,
		ReadTimeout:       cfg.readTimeout,
		WriteTimeout:      cfg.writeTimeout,
		IdleTimeout:       cfg.idleTimeout,
		MaxHeaderBytes:    cfg.maxHeaderBytes,
	}

	ln, err := net.Listen("tcp", cfg.listen)
	if err != nil {
		return err
	}

	var inbound *inboundTLS
	if cfg.tlsCert != "" {
		in, err := newInboundTLSWithMinVersion(cfg.tlsCert, cfg.tlsKey, cfg.sniAllow, cfg.tlsMinVersion)
		if err != nil {
			ln.Close()
			return err
		}
		inbound = in
		srv.TLSConfig = in.config()
		// Handing the listener to ServeTLS (rather than wrapping it ourselves)
		// is what lets net/http install its HTTP/2 support; it clones TLSConfig
		// and adds "h2" to NextProtos. That clone is why a reload cannot assign
		// srv.TLSConfig and instead swaps the policy behind it.
		log.Printf("listening on %s (https), forwarding to %s with mandatory ECH", ln.Addr(), cfg.upstream.Redacted())
	} else {
		log.Printf("listening on %s (http), forwarding to %s with mandatory ECH", ln.Addr(), cfg.upstream.Redacted())
	}
	if sni := cfg.overrides.outerSNI; sni != "" {
		log.Printf("ECH outer SNI overridden to %q", sni)
	}
	if cfg.overrides.publicKey != nil {
		log.Printf("ECH HPKE public key overridden (%d bytes)", len(cfg.overrides.publicKey))
	}
	if len(cfg.sniAllow) > 0 {
		log.Printf("inbound SNI restricted to %s", strings.Join(cfg.sniAllow, ", "))
	}
	if len(cfg.trustedProxies) > 0 {
		log.Printf("trusting X-Forwarded-* from %d CIDR(s)", len(cfg.trustedProxies))
	}
	if cfg.echRefresh > 0 {
		log.Printf("refreshing ECHConfigList every %s", cfg.echRefresh)
	}
	log.Printf("upstream address %s (resolved via %s)", strings.Join(connectAddrs, ", "), describeAddrSource(addrSource))

	pidPath, err := writePIDFile()
	if err != nil {
		log.Printf("warning: cannot write %s, 'anyech reload' will not work: %v", pidFileName, err)
	} else {
		defer removePIDFile()
		log.Printf("wrote %s; run 'anyech reload' after editing %s",
			pidFileName, filepath.Base(cfg.configPath))
	}
	_ = pidPath

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if cfg.echRefresh > 0 {
		go refreshECHConfigs(ctx, cfg, transport)
	}
	transport.startHealthChecks(ctx)
	transport.startConnRecycle(ctx)

	// reloads rebuilds the upstream-side state from the config file. The inbound
	// listener keeps running so existing connections are not dropped; only new
	// upstream connections pick up the change. Settings that would require
	// rebinding the listener are reported as needing a restart.
	state = &runtimeState{transport: transport, handler: handler, cfg: cfg, inbound: inbound, trace: tr, cache: cache}
	reloadCh := watchReload()

	errCh := make(chan error, 1)
	go func() {
		if cfg.tlsCert != "" {
			errCh <- srv.ServeTLS(ln, "", "")
		} else {
			errCh <- srv.Serve(ln)
		}
	}()

	for {
		select {
		case err := <-errCh:
			state.tracer().Instant(traceCatLifecycle, "server_stopped", map[string]any{"err": errString(err)})
			if errors.Is(err, http.ErrServerClosed) {
				return nil
			}
			return err
		case <-ctx.Done():
			log.Printf("shutting down")
			state.tracer().Instant(traceCatLifecycle, "shutdown_begin", map[string]any{
				"timeout": durationString(state.cfg.shutdownTimeout),
			})
			shutdownCtx, cancel := context.WithTimeout(context.Background(), state.cfg.shutdownTimeout)
			if err := srv.Shutdown(shutdownCtx); err != nil {
				// Forcing the sockets closed drops whatever was still in flight,
				// so record that the graceful path ran out of time.
				state.tracer().Instant(traceCatLifecycle, "shutdown_forced", map[string]any{"err": err.Error()})
				srv.Close()
			}
			cancel()
			state.transport.stopHealthChecks()
			state.transport.stopConnRecycle()
			state.transport.CloseIdleConnections()
			state.tracer().Instant(traceCatLifecycle, "shutdown_done", nil)
			return nil
		case <-reloadCh:
			state.tracer().Instant(traceCatReload, "reload_requested", nil)
			switch err := state.reload(srv); {
			case err == nil:
				state.tracer().Instant(traceCatReload, "reload_applied", nil)
			case errors.Is(err, errNeedsRestart):
				// The hot settings were applied; only listener-bound ones were
				// refused, and reload already logged which and why.
				state.tracer().Instant(traceCatReload, "reload_needs_restart", nil)
				log.Printf("reload: done, but the settings above need a restart to take effect")
			default:
				state.tracer().Instant(traceCatReload, "reload_failed", map[string]any{"err": err.Error()})
				log.Printf("reload failed, keeping previous configuration: %v", err)
			}
		}
	}
}

// refreshECHConfigs periodically re-reads the ECHConfigList from DNS and installs
// it into the transport, so a rotated upstream key does not require a restart.
// Failures leave the current config in place: the upstream's own retry config
// (handled in echTransport.dialTLS) remains the last-resort recovery path.
func refreshECHConfigs(ctx context.Context, cfg *config, transport *echTransport) {
	ticker := time.NewTicker(cfg.echRefresh)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		start := time.Now()
		fetchID := transport.trace.Begin(traceCatECH, "ech_fetch", map[string]any{
			"name": cfg.echDNSName, "doh": cfg.dohURL,
		})
		source, err := fetchECHSourceWithOptions(cfg.dohURL, cfg.echDNSName, cfg.dohOptions())
		if err != nil {
			transport.trace.EndErr(traceCatECH, "ech_fetch", fetchID, map[string]any{"name": cfg.echDNSName}, err, start)
			log.Printf("ECH refresh failed, keeping current config: %v", err)
			continue
		}
		list, err := buildECHConfigList(source, cfg.overrides)
		if err != nil {
			transport.trace.EndErr(traceCatECH, "ech_fetch", fetchID, map[string]any{"name": cfg.echDNSName}, err, start)
			log.Printf("ECH refresh produced an unusable config, keeping current one: %v", err)
			continue
		}
		transport.trace.End(traceCatECH, "ech_fetch", fetchID, map[string]any{
			"name": cfg.echDNSName, "ok": true, "configs": len(source),
			"bytes": len(list), "elapsed": durationString(time.Since(start)),
		})
		if transport.SetECHConfig(list) {
			transport.trace.Instant(traceCatECH, "ech_installed", map[string]any{
				"name": cfg.echDNSName, "configs": len(source), "reason": "refresh",
			})
			log.Printf("installed refreshed ECHConfigList for %s", cfg.echDNSName)
		}
	}
}

// fetchECHSource fetches and parses the ECHConfigList published in name's DNS
// HTTPS record via the given DoH endpoint.
func fetchECHSource(dohURL, name string) ([]echConfig, error) {
	return fetchECHSourceWithOptions(dohURL, name, defaultDoHOptions())
}

func fetchECHSourceWithOptions(dohURL, name string, opts dohOptions) ([]echConfig, error) {
	timeout := opts.timeout
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	raw, err := fetchECHConfigListDNSWithOptions(ctx, dohURL, name, opts)
	if err != nil {
		return nil, fmt.Errorf("fetch ECH config from DNS for %s: %w", name, err)
	}
	list, err := parseECHConfigList(raw)
	if err != nil {
		return nil, fmt.Errorf("parse ECH config fetched for %s: %w", name, err)
	}
	if len(list) == 0 {
		return nil, fmt.Errorf("DNS HTTPS record for %s contained no supported ECH configs", name)
	}
	return list, nil
}

// decodeBase64 accepts standard and URL-safe base64, with or without padding,
// since ECH material is published in several of these forms.
func decodeBase64(s string) ([]byte, error) {
	s = strings.TrimSpace(s)
	for _, enc := range []*base64.Encoding{
		base64.StdEncoding,
		base64.RawStdEncoding,
		base64.URLEncoding,
		base64.RawURLEncoding,
	} {
		if b, err := enc.DecodeString(s); err == nil {
			return b, nil
		}
	}
	return nil, errors.New("not valid base64")
}

// errString renders an error for a trace field without turning a nil error into
// "<nil>".
func errString(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}
