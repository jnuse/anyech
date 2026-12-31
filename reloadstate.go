package main

import (
	"errors"
	"flag"
	"fmt"
	"log"
	"net/http"
	"net/http/httputil"
	"strings"
)

// runtimeState is the part of the running server that "anyech reload" swaps out.
//
// The listening socket is deliberately outside it: rebinding a port would drop
// every open connection, so `listen` is the one setting a reload refuses. The
// inbound TLS policy *is* reloadable: it is published atomically for the next
// handshake without touching the socket (see inboundTLS.Reload).
type runtimeState struct {
	transport *echTransport
	handler   *httputil.ReverseProxy
	cfg       *config

	// inbound is nil when the listener is plain HTTP; then no inbound TLS
	// settings can change either.
	inbound *inboundTLS
}

// errNeedsRestart marks a reload that parsed fine but changed only settings the
// running process cannot adopt.
var errNeedsRestart = errors.New("restart required to apply the new configuration")

// reload re-reads the config file and rebuilds the upstream side.
func (rs *runtimeState) reload(srv *http.Server) error {
	if rs.cfg.configPath == "" {
		return fmt.Errorf("no config file in use; start anyech with -config to enable reload")
	}

	// Replay the original command line so flags keep their precedence over file
	// values: the second parse sees exactly the same inputs as the first.
	newCfg, oldFlagSet, err := parseConfigFlags(rs.cfg.origArgs)
	if err != nil {
		return err
	}

	// A flag always wins over the file, so a changed file value for a flag-pinned
	// setting can never take effect. Say so rather than dropping it silently.
	for _, s := range settingsForReload() {
		if flagWasSet(oldFlagSet, s.name) && s.kind == settingHot {
			if hasHotChange(s, rs.cfg, newCfg) {
				log.Printf("%s is set on the command line, which overrides %s; "+
					"the command-line value stays in effect", s.name, configFileName)
			}
		}
	}

	diff := diffConfigs(rs.cfg, newCfg)
	// Nothing hot changed: rebuild nothing, keep the live listener and config.
	if len(diff.applied) == 0 {
		for _, note := range diff.notes {
			log.Printf("%s", note)
		}
		if len(diff.restart) > 0 {
			return errNeedsRestart
		}
		log.Printf("reload: no changes")
		return nil
	}

	// A listener that terminates TLS is required for these to mean anything.
	if rs.inbound == nil {
		for _, name := range []string{"tls-cert", "tls-key", "sni-allow"} {
			if diff.hasApplied(name) {
				return fmt.Errorf("%s changed but the inbound listener is plain HTTP; restart with -tls-cert to terminate TLS", name)
			}
		}
	}

	source := newCfg.echConfigList
	if newCfg.fetchFromDNS {
		list, err := fetchECHSource(newCfg.dohURL, newCfg.echDNSName)
		if err != nil {
			return fmt.Errorf("fetch ECH config: %w", err)
		}
		source = list
	}
	echConfigList, err := buildECHConfigList(source, newCfg.overrides)
	if err != nil {
		return err
	}

	// Apply the inbound TLS change before the upstream side. A certificate or
	// allow list that cannot be loaded aborts the whole reload, leaving the
	// previous configuration serving; this must not happen after the proxy has
	// already been swapped.
	//
	// The "changed, applied" lines are logged only once every step has succeeded:
	// reporting a setting as applied and then failing would leave the operator
	// believing a change took effect.
	if rs.inbound != nil && (diff.hasApplied("tls-cert") || diff.hasApplied("tls-key") || diff.hasApplied("sni-allow")) {
		if err := rs.inbound.Reload(newCfg.tlsCert, newCfg.tlsKey, newCfg.sniAllow); err != nil {
			return fmt.Errorf("reload inbound TLS: %w", err)
		}
		// The certificate and key are reported separately but applied as one unit;
		// announcing "tls-key applied" after "tls-cert applied" is noise.
		diff.applied = removeSetting(diff.applied, "tls-key")
	}

	// Build the replacement before touching the live state, so a bad config
	// leaves the server exactly as it was.
	newTransport := newECHTransport(newCfg.upstream, echConfigList, log.Printf)
	connectAddrs, addrSource := resolveConnectAddrs(
		newCfg.upstream.Hostname(), upstreamPort(newCfg.upstream), newCfg.upstreamAddr, newCfg.hostsPaths)
	newTransport.connectAddrs = connectAddrs
	newTransport.addrSource = addrSource
	newHandler := newProxyHandler(newCfg, newTransport, log.Printf)

	oldTransport := rs.transport
	rs.transport = newTransport
	rs.handler = newHandler
	// Store a config that describes what is actually running: hot changes as
	// parsed, restart-only settings as they still are. Without the pinning, the
	// listen/tls-cert/sni-allow change would be recorded as applied and never
	// reported again.
	rs.cfg = pinnedConfig(rs.cfg, newCfg)
	srv.Handler = newHandler

	if oldTransport != nil {
		oldTransport.CloseIdleConnections()
	}

	// Everything succeeded: now say what changed.
	for _, note := range diff.notes {
		log.Printf("%s", note)
	}

	log.Printf("reloaded: forwarding to %s, upstream address %s (via %s)",
		newCfg.upstream.Redacted(), strings.Join(connectAddrs, ", "), describeAddrSource(addrSource))
	if len(diff.restart) > 0 {
		return errNeedsRestart
	}
	return nil
}

// hasHotChange reports whether a single setting differs between two configs.
func hasHotChange(s setting, old, new *config) bool {
	return formatSetting(s.get(old)) != formatSetting(s.get(new))
}

// flagWasSet reports whether the named option was given on the command line, as
// opposed to coming from the config file or its default.
func flagWasSet(fs *flag.FlagSet, name string) bool {
	if fs == nil {
		return false
	}
	found := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == name {
			found = true
		}
	})
	return found
}

// reloadArgs rebuilds the argument list used to re-parse the config. The original
// command line is replayed so flags keep their precedence over file values;
// the second parse sees the same inputs as the first.
func reloadArgs(cfg *config) []string {
	return cfg.origArgs
}
