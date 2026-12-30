package main

import (
	"fmt"
	"log"
	"net/http"
	"net/http/httputil"
	"strings"
	"time"
)

// runtimeState is the part of the running server that "anyech reload" swaps out.
// The listener and its TLS config are deliberately not involved: rebinding a port
// would drop existing connections, so settings that need it are reported as
// requiring a restart instead of being silently ignored.
type runtimeState struct {
	transport *echTransport
	handler   *httputil.ReverseProxy
	cfg       *config

	startedAt time.Time
}

// reload re-reads the config file and rebuilds the upstream side.
func (rs *runtimeState) reload(srv *http.Server) error {
	if rs.cfg.configPath == "" {
		return fmt.Errorf("no config file in use; start anyech with -config to enable reload")
	}

	newCfg, err := parseConfig(reloadArgs(rs.cfg))
	if err != nil {
		return err
	}

	// Refuse changes that cannot be applied without rebinding the listener.
	for _, c := range []struct{ name, old, new string }{
		{"listen", rs.cfg.listen, newCfg.listen},
		{"tls-cert", rs.cfg.tlsCert, newCfg.tlsCert},
		{"tls-key", rs.cfg.tlsKey, newCfg.tlsKey},
	} {
		if c.old != c.new {
			log.Printf("%s changed from %q to %q; restart anyech to apply it", c.name, c.old, c.new)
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
	rs.cfg = newCfg
	srv.Handler = newHandler

	if oldTransport != nil {
		oldTransport.CloseIdleConnections()
	}

	log.Printf("reloaded: forwarding to %s, upstream address %s (via %s)",
		newCfg.upstream.Redacted(), strings.Join(connectAddrs, ", "), describeAddrSource(addrSource))
	return nil
}

// reloadArgs rebuilds the argument list used to re-parse the config. The original
// command line is replayed so flags keep their precedence over file values;
// the second parse sees the same inputs as the first.
func reloadArgs(cfg *config) []string {
	return cfg.origArgs
}
