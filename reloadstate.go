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
// The listener is deliberately outside it. Rebinding a port would drop every open
// connection, so settings that are baked into the listener (the listening
// address, the certificate, the inbound SNI allow list) cannot be applied by a
// reload at all. They are reported as needing a restart, and the live config
// keeps their old values so the report is not lost (see pinnedConfig).
type runtimeState struct {
	transport *echTransport
	handler   *httputil.ReverseProxy
	cfg       *config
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
	for _, note := range diff.notes {
		log.Printf("%s", note)
	}
	// Nothing hot changed: rebuild nothing, keep the live listener and config.
	if len(diff.applied) == 0 {
		if len(diff.restart) > 0 {
			return errNeedsRestart
		}
		log.Printf("reload: no changes")
		return nil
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
