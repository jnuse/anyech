package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net/http"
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
	handler   http.Handler
	cfg       *config

	// inbound is nil when the listener is plain HTTP; then no inbound TLS
	// settings can change either.
	inbound *inboundTLS

	// trace is the live tracer. It is replaced on reload when tracing is switched
	// on or off, and reconfigured in place otherwise.
	trace *tracer

	// cache is the live persistent DoH answer cache. Like trace, it can be
	// switched on or off and reopened on a different file by a reload; tuning
	// values are updated in place.
	cache *dohCache
}

// tracer returns the runtime tracer, tolerating a state that has no transport
// yet (as in tests that exercise the config path only). A nil tracer is a valid
// disabled tracer.
func (rs *runtimeState) tracer() *tracer {
	if rs == nil {
		return nil
	}
	if rs.trace != nil {
		return rs.trace
	}
	if rs.transport != nil {
		return rs.transport.trace
	}
	return nil
}

// applyTraceConfig reconciles the live tracer with the newly parsed settings. It
// returns the tracer the rebuilt transport should use. Switching tracing off
// closes the file; switching it on opens one. Failing to open the file aborts the
// reload so the operator learns about it instead of silently tracing nothing.
func (rs *runtimeState) applyTraceConfig(cfg *traceConfig) (*tracer, error) {
	cur := rs.tracer()
	if cfg == nil || !cfg.enabled {
		if cur != nil {
			cur.Instant(traceCatTrace, "trace_stopped", map[string]any{"path": cur.Path()})
			cur.Close()
			rs.trace = nil
			log.Printf("runtime tracing stopped")
		}
		return nil, nil
	}
	if cur == nil {
		tr, err := newTracer(*cfg)
		if err != nil {
			return nil, err
		}
		rs.trace = tr
		log.Printf("tracing to %s", tr.Path())
		return tr, nil
	}
	if err := cur.Reconfigure(*cfg); err != nil {
		return nil, err
	}
	rs.trace = cur
	return cur, nil
}

// applyDohCacheConfig reconciles the live DoH cache with the newly parsed
// settings. Switching it off closes the database; changing the file opens the
// new one before closing the old; changing only tuning values updates them in
// place. Failing to open the database aborts the reload.
func (rs *runtimeState) applyDohCacheConfig(cfg *dohCacheConfig) (*dohCache, error) {
	cur := rs.cache
	if cfg == nil || !cfg.enabled {
		if cur != nil {
			cur.Close()
			rs.cache = nil
			log.Printf("DoH cache stopped")
		}
		return nil, nil
	}
	if cur != nil && cur.sameFile(*cfg) {
		cur.updateConfig(*cfg)
		rs.cache = cur
		return cur, nil
	}
	next, err := openDohCache(*cfg, log.Printf)
	if err != nil {
		return nil, err
	}
	if cur != nil {
		cur.Close()
	}
	rs.cache = next
	log.Printf("DoH cache at %s", next.Path())
	return next, nil
}

// errNeedsRestart marks a reload that parsed fine but changed only settings the
// running process cannot adopt.
var errNeedsRestart = errors.New("restart required to apply the new configuration")

// reload re-reads the config file and rebuilds the upstream side.
func (rs *runtimeState) reload(srv *http.Server) error {
	if rs.cfg.configPath == "" {
		return fmt.Errorf("no config file in use; cannot reload")
	}

	fc, err := loadConfigFile(rs.cfg.configPath)
	if err != nil {
		return fmt.Errorf("load config file: %w", err)
	}
	newCfg, err := configFromFile(fc, rs.cfg.configPath)
	if err != nil {
		return err
	}
	if err := validateConfigInputs(newCfg); err != nil {
		if strings.Contains(err.Error(), "inbound TLS") {
			return fmt.Errorf("reload %w", err)
		}
		return err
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
		for _, name := range []string{"tls-cert", "tls-key", "sni-allow", "tls-min-version"} {
			if diff.hasApplied(name) {
				return fmt.Errorf("%s changed but the inbound listener is plain HTTP; restart with -tls-cert to terminate TLS", name)
			}
		}
	}

	source := newCfg.echConfigList
	if newCfg.fetchFromDNS {
		list, err := fetchECHSourceWithOptions(newCfg.dohURL, newCfg.echDNSName, newCfg.dohOptions())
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
	if rs.inbound != nil && (diff.hasApplied("tls-cert") || diff.hasApplied("tls-key") || diff.hasApplied("sni-allow") || diff.hasApplied("tls-min-version")) {
		if err := rs.inbound.ReloadWithMinVersion(newCfg.tlsCert, newCfg.tlsKey, newCfg.sniAllow, newCfg.tlsMinVersion); err != nil {
			return fmt.Errorf("reload inbound TLS: %w", err)
		}
		// The certificate and key are reported separately but applied as one unit;
		// announcing "tls-key applied" after "tls-cert applied" is noise.
		diff.applied = removeSetting(diff.applied, "tls-key")
	}

	// Build the replacement before touching the live state, so a bad config
	// leaves the server exactly as it was.
	newTrace, err := rs.applyTraceConfig(newCfg.trace)
	if err != nil {
		return fmt.Errorf("reload trace log: %w", err)
	}
	newCache, err := rs.applyDohCacheConfig(newCfg.dohCache)
	if err != nil {
		return fmt.Errorf("reload doh cache: %w", err)
	}

	newTransport := newECHTransport(newCfg.upstream, echConfigList, log.Printf)
	newTransport.trace = newTrace
	newTransport.Configure(newCfg.transportOptions())
	connectAddrs, addrSource := resolveConnectAddrsWithList(
		newCfg.upstream.Hostname(), upstreamPort(newCfg.upstream), newCfg.upstreamAddr, newCfg.upstreamAddrs, newCfg.hostsPaths)
	newTransport.connectAddrs = connectAddrs
	newTransport.addrSource = addrSource
	newHandler := newProxyHandlerWithCache(newCfg, newTransport, log.Printf, newTransport.trace, newCache)

	oldTransport := rs.transport
	rs.transport = newTransport
	newTransport.startHealthChecks(context.Background())
	newTransport.startConnRecycle(context.Background())
	rs.handler = newHandler
	// Store a config that describes what is actually running: hot changes as
	// parsed, restart-only settings as they still are. Without the pinning, the
	// listen/tls-cert/sni-allow change would be recorded as applied and never
	// reported again.
	rs.cfg = pinnedConfig(rs.cfg, newCfg)
	srv.Handler = newHandler

	if oldTransport != nil {
		oldTransport.stopHealthChecks()
		oldTransport.stopConnRecycle()
		oldTransport.CloseIdleConnections()
	}

	// Everything succeeded: now say what changed.
	for _, note := range diff.notes {
		log.Printf("%s", note)
	}

	rs.tracer().Instant(traceCatReload, "reload_transport_swapped", map[string]any{
		"upstream":    newCfg.upstream.Redacted(),
		"addrs":       connectAddrs,
		"addr_source": addrSource,
		"applied":     diff.applied,
		"restart":     diff.restart,
	})

	log.Printf("reloaded: forwarding to %s, upstream address %s (via %s)",
		newCfg.upstream.Redacted(), strings.Join(connectAddrs, ", "), describeAddrSource(addrSource))
	if len(diff.restart) > 0 {
		return errNeedsRestart
	}
	return nil
}
