package main

import (
	"fmt"
	"reflect"
	"slices"
	"strings"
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
		}
	}
	return &out
}

// removeSetting returns names without the given setting.
func removeSetting(names []string, drop string) []string {
	return slices.DeleteFunc(slices.Clone(names), func(n string) bool { return n == drop })
}
