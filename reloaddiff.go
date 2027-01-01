package main

import (
	"fmt"
	"reflect"
	"slices"
	"strings"
	"time"
)

// settingKind says how a reload treats a given setting.
type settingKind int

const (
	// settingHot can be applied in place: the upstream side is rebuilt and new
	// connections pick the change up. Existing inbound connections are untouched.
	settingHot settingKind = iota

	// settingRestart is baked into the listener (its socket, its certificate, or
	// the allow list consulted during the TLS handshake), so it only takes effect
	// after a restart. The running value is kept and reported.
	settingRestart
)

// setting is one comparable config field plus how a reload handles it.
type setting struct {
	name   string
	kind   settingKind
	get    func(*config) any
	reason string // why a restart is needed; only for settingRestart
}

// settingsForReload enumerates every option that can appear in the config file or
// on the command line. Keeping it in one place means a new option cannot be
// forgotten by reload: it either gets a diff entry here or it is invisible.
func settingsForReload() []setting {
	return []setting{
		// Listener-bound: the socket cannot change without rebinding it.
		{name: "listen", kind: settingRestart, reason: "the listening socket is already bound",
			get: func(c *config) any { return c.listen }},
		{name: "read-header-timeout", kind: settingRestart, reason: "the HTTP server is already serving",
			get: func(c *config) any { return c.readHeaderTimeout }},
		{name: "read-timeout", kind: settingRestart, reason: "the HTTP server is already serving",
			get: func(c *config) any { return c.readTimeout }},
		{name: "write-timeout", kind: settingRestart, reason: "the HTTP server is already serving",
			get: func(c *config) any { return c.writeTimeout }},
		{name: "idle-timeout", kind: settingRestart, reason: "the HTTP server is already serving",
			get: func(c *config) any { return c.idleTimeout }},
		{name: "max-header-bytes", kind: settingRestart, reason: "the HTTP server is already serving",
			get: func(c *config) any { return c.maxHeaderBytes }},

		// The inbound TLS settings are swapped in place: the listener keeps its
		// socket, and the certificate and allow list are published atomically for
		// the next handshake (see inboundTLS.Reload).
		{name: "tls-cert", kind: settingHot,
			get: func(c *config) any { return c.tlsCert }},
		{name: "tls-key", kind: settingHot,
			get: func(c *config) any { return c.tlsKey }},
		{name: "sni-allow", kind: settingHot,
			get: func(c *config) any { return c.sniAllow }},

		// Everything below is rebuilt from scratch on reload.
		{name: "upstream", kind: settingHot,
			get: func(c *config) any { return c.upstream.Redacted() }},
		{name: "upstream-path", kind: settingHot,
			get: func(c *config) any { return c.upstreamPath }},
		{name: "upstream-addr", kind: settingHot,
			get: func(c *config) any { return c.upstreamAddr }},
		{name: "ech-from-dns", kind: settingHot,
			get: func(c *config) any { return c.fetchFromDNS }},
		{name: "ech-config-list", kind: settingHot,
			get: func(c *config) any { return c.echListRaw }},
		{name: "ech-dns-name", kind: settingHot,
			get: func(c *config) any { return c.echDNSName }},
		{name: "ech-refresh", kind: settingHot,
			get: func(c *config) any { return c.echRefresh }},
		{name: "doh", kind: settingHot,
			get: func(c *config) any { return c.dohURL }},
		{name: "outer-sni", kind: settingHot,
			get: func(c *config) any { return c.overrides.outerSNI }},
		{name: "hpke-public-key", kind: settingHot,
			get: func(c *config) any {
				if c.overrides.publicKey == nil {
					return ""
				}
				return fmt.Sprintf("(%d bytes)", len(c.overrides.publicKey))
			}},
		{name: "trusted-proxies", kind: settingHot,
			get: func(c *config) any { return c.trustedProxies }},
		{name: "upstream-addrs", kind: settingHot,
			get: func(c *config) any { return c.upstreamAddrs }},
		{name: "hosts-file", kind: settingHot,
			get: func(c *config) any { return c.hostsPaths }},
		{name: "tls-min-version", kind: settingHot,
			get: func(c *config) any { return c.tlsMinVersion }},
		{name: "access-log", kind: settingHot,
			get: func(c *config) any { return c.accessLog }},
		{name: "shutdown-timeout", kind: settingHot,
			get: func(c *config) any { return c.shutdownTimeout }},
		{name: "upstream-dial-timeout", kind: settingHot,
			get: func(c *config) any { return c.upstreamDialTimeout }},
		{name: "upstream-tls-handshake-timeout", kind: settingHot,
			get: func(c *config) any { return c.upstreamTLSHandshakeTimeout }},
		{name: "upstream-response-header-timeout", kind: settingHot,
			get: func(c *config) any { return c.upstreamResponseHeaderTimeout }},
		{name: "upstream-idle-conn-timeout", kind: settingHot,
			get: func(c *config) any { return c.upstreamIdleConnTimeout }},
		{name: "upstream-max-idle-conns", kind: settingHot,
			get: func(c *config) any { return c.upstreamMaxIdleConns }},
		{name: "upstream-max-idle-conns-per-host", kind: settingHot,
			get: func(c *config) any { return c.upstreamMaxIdleConnsPerHost }},
		{name: "upstream-keepalive", kind: settingHot,
			get: func(c *config) any { return c.upstreamKeepAlive }},
		{name: "upstream-expect-continue-timeout", kind: settingHot,
			get: func(c *config) any { return c.upstreamExpectContinueTimeout }},
		{name: "upstream-http2", kind: settingHot,
			get: func(c *config) any { return c.upstreamHTTP2 }},
		{name: "upstream-server-name", kind: settingHot,
			get: func(c *config) any { return c.upstreamServerName }},
		{name: "upstream-failover-cooldown", kind: settingHot,
			get: func(c *config) any { return c.upstreamFailoverCooldown }},
		{name: "upstream-failover-max-cooldown", kind: settingHot,
			get: func(c *config) any { return c.upstreamFailoverMaxCooldown }},
		{name: "upstream-dial-hedge", kind: settingHot,
			get: func(c *config) any { return c.upstreamDialHedge }},
		{name: "upstream-h2-ping-interval", kind: settingHot,
			get: func(c *config) any { return c.upstreamH2PingInterval }},
		{name: "upstream-h2-ping-timeout", kind: settingHot,
			get: func(c *config) any { return c.upstreamH2PingTimeout }},
		{name: "upstream-h2-write-byte-timeout", kind: settingHot,
			get: func(c *config) any { return c.upstreamH2WriteByteTimeout }},
		{name: "upstream-conn-max-lifetime", kind: settingHot,
			get: func(c *config) any { return c.upstreamConnMaxLifetime }},
		{name: "health-check-enabled", kind: settingHot,
			get: func(c *config) any { return c.healthCheckEnabled }},
		{name: "health-check-interval", kind: settingHot,
			get: func(c *config) any { return c.healthCheckInterval }},
		{name: "health-check-timeout", kind: settingHot,
			get: func(c *config) any { return c.healthCheckTimeout }},
		{name: "trace-log", kind: settingHot,
			get: func(c *config) any { return c.trace.enabled }},
		{name: "trace-log-dir", kind: settingHot,
			get: func(c *config) any { return c.trace.dir }},
		{name: "trace-log-max-size", kind: settingHot,
			get: func(c *config) any { return c.trace.maxSize }},
		{name: "trace-log-max-files", kind: settingHot,
			get: func(c *config) any { return c.trace.maxFiles }},
		{name: "trace-log-flush-interval", kind: settingHot,
			get: func(c *config) any { return c.trace.flushInterval }},
		{name: "trace-log-headers", kind: settingHot,
			get: func(c *config) any { return c.trace.includeHeaders }},
		{name: "trace-log-categories", kind: settingHot,
			get: func(c *config) any { return c.trace.categories }},
		{name: "doh-timeout", kind: settingHot,
			get: func(c *config) any { return c.dohTimeout }},
		{name: "doh-max-idle-conns", kind: settingHot,
			get: func(c *config) any { return c.dohMaxIdleConns }},
		{name: "doh-idle-conn-timeout", kind: settingHot,
			get: func(c *config) any { return c.dohIdleConnTimeout }},
		{name: "doh-tls-handshake-timeout", kind: settingHot,
			get: func(c *config) any { return c.dohTLSHandshakeTimeout }},
		{name: "doh-cache", kind: settingHot,
			get: func(c *config) any { return c.dohCache.enabled }},
		{name: "doh-cache-file", kind: settingHot,
			get: func(c *config) any { return c.dohCache.file }},
		{name: "doh-cache-optimistic-ttl", kind: settingHot,
			get: func(c *config) any { return c.dohCache.optimisticTTL }},
		{name: "doh-cache-empty-ttl", kind: settingHot,
			get: func(c *config) any { return c.dohCache.emptyTTL }},
		{name: "doh-cache-max-entries", kind: settingHot,
			get: func(c *config) any { return c.dohCache.maxEntries }},
	}
}

// configDiff is the outcome of comparing a freshly parsed config with the live one.
type configDiff struct {
	applied []string // hot settings that were changed and are now live
	restart []string // restart-only settings that changed and were NOT applied
	notes   []string // human-readable lines explaining what happened
}

// hasApplied reports whether the named setting was changed and applied.
func (d configDiff) hasApplied(name string) bool {
	return slices.Contains(d.applied, name)
}

func diffConfigs(old, new *config) configDiff {
	var d configDiff
	for _, s := range settingsForReload() {
		o, n := s.get(old), s.get(new)
		if reflect.DeepEqual(o, n) {
			continue
		}
		switch s.kind {
		case settingRestart:
			d.restart = append(d.restart, s.name)
			d.notes = append(d.notes, fmt.Sprintf(
				"%s changed (%s -> %s) but was NOT applied: %s; restart anyech",
				s.name, formatSetting(o), formatSetting(n), s.reason))
		case settingHot:
			d.applied = append(d.applied, s.name)
			d.notes = append(d.notes, fmt.Sprintf("%s changed (%s -> %s), applied",
				s.name, formatSetting(o), formatSetting(n)))
		}
	}
	return d
}

func formatSetting(v any) string {
	switch x := v.(type) {
	case string:
		if x == "" {
			return "<unset>"
		}
		return fmt.Sprintf("%q", x)
	case bool:
		return fmt.Sprintf("%t", x)
	case int:
		return fmt.Sprintf("%d", x)
	case uint16:
		return fmt.Sprintf("%d", x)
	case time.Duration:
		return x.String()
	case nil:
		return "<unset>"
	case []string:
		if len(x) == 0 {
			return "<none>"
		}
		return strings.Join(x, ",")
	default:
		return fmt.Sprintf("%v", x)
	}
}

// pinnedConfig returns a copy of newCfg with every restart-only setting taken
// from cur. The result describes what the process is *actually* running, so the
// next reload compares against reality instead of against a value that was never
// applied. Without this a changed port would be reported once and then silently
// accepted forever, because the stored config had already moved to the new value.
func pinnedConfig(cur, new *config) *config {
	out := *new
	for _, s := range settingsForReload() {
		if s.kind != settingRestart {
			continue
		}
		switch s.name {
		case "listen":
			out.listen = cur.listen
		case "read-header-timeout":
			out.readHeaderTimeout = cur.readHeaderTimeout
		case "read-timeout":
			out.readTimeout = cur.readTimeout
		case "write-timeout":
			out.writeTimeout = cur.writeTimeout
		case "idle-timeout":
			out.idleTimeout = cur.idleTimeout
		case "max-header-bytes":
			out.maxHeaderBytes = cur.maxHeaderBytes
		}
	}
	return &out
}

// removeSetting returns names without the given setting.
func removeSetting(names []string, drop string) []string {
	return slices.DeleteFunc(slices.Clone(names), func(n string) bool { return n == drop })
}
