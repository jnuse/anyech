// Command anyech is a reverse proxy that forwards all HTTP requests to a fixed
// upstream over TLS with mandatory Encrypted Client Hello (ECH). The outer SNI
// (ECH public_name) and the HPKE public key are independently overridable.
package main

import (
	"context"
	"encoding/base64"
	"errors"
	"flag"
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
	hostsPaths    []string
	configPath    string   // config file in use, for reload
	origArgs      []string // original command line, replayed on reload
	echConfigList []echConfig
	overrides     echOverrides
	fetchFromDNS  bool   // fetch the source list from a DNS HTTPS record
	dohURL        string // DNS-over-HTTPS resolver endpoint
	echDNSName    string // name whose HTTPS record is queried
	echRefresh    time.Duration
	// Bytes are deliberately not stored: -ech-config-list/-hpke-public-key are
	// startup inputs, and a reload re-reading them would change what the ECH
	// config means in ways nothing else here tracks.
	echListRaw  string
	hpkeKeyRaw  string
	showVersion bool // print the version and exit

	// Inbound TLS termination.
	tlsCert        string
	tlsKey         string
	sniAllow       []string
	trustedProxies []*net.IPNet

	// file holds the raw config-file values, so reload can tell whether a
	// setting was changed in the file or pinned by a flag (flags win).
	file *fileConfig
}

func main() {
	log.SetFlags(log.LstdFlags | log.Lmsgprefix)
	log.SetPrefix("anyech: ")

	// Subcommands: "anyech reload" asks a running instance to re-read its
	// config file. Everything else is the server itself.
	if len(os.Args) > 1 && os.Args[1] == "reload" {
		if err := sendReload(); err != nil {
			fmt.Fprintf(os.Stderr, "anyech: %v\n", err)
			os.Exit(1)
		}
		fmt.Println("anyech: reload requested")
		return
	}

	cfg, err := parseConfig(os.Args[1:])
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			os.Exit(0)
		}
		fmt.Fprintf(os.Stderr, "anyech: %v\n", err)
		os.Exit(2)
	}
	if cfg.showVersion {
		fmt.Printf("anyech %s\n", version)
		return
	}
	if err := run(cfg); err != nil {
		log.Fatal(err)
	}
}

func parseConfig(args []string) (*config, error) {
	cfg, _, err := parseConfigFlags(args)
	return cfg, err
}

// parseConfigFlags is parseConfig plus the parsed flag set. Reload uses the flag
// set to rebuild the argument list it replays when re-reading the config file.
func parseConfigFlags(args []string) (*config, *flag.FlagSet, error) {
	fs := flag.NewFlagSet("anyech", flag.ContinueOnError)
	fs.Usage = func() {
		fmt.Fprintf(fs.Output(), "anyech: reverse proxy with mandatory Encrypted Client Hello.\n\n")
		fmt.Fprintf(fs.Output(), "Usage: anyech [-config file] -upstream https://host [flags]\n")
		fmt.Fprintf(fs.Output(), "       anyech reload\n\n")
		fmt.Fprintf(fs.Output(), "Flags override values from the config file, which defaults to\n")
		fmt.Fprintf(fs.Output(), "%s next to the executable.\n\n", configFileName)
		fs.PrintDefaults()
	}

	var fc *fileConfig
	configPath := fs.String("config", "", "config file path (default: "+configFileName+" next to the executable)")

	listen := fs.String("listen", "", "address to listen on for inbound requests (default "+defaultListen+")")
	upstreamStr := fs.String("upstream", "", "upstream URL to forward all requests to, e.g. https://example.com (required)")
	upstreamPath := fs.String("upstream-path", "", "fixed upstream request path, replacing the inbound path (e.g. /dns-query)")
	upstreamAddr := fs.String("upstream-addr", "", "connect to this host:port instead of resolving the upstream name (avoids a plaintext DNS lookup)")
	echListStr := fs.String("ech-config-list", "", "base64 ECHConfigList to use as the source config (optional)")
	fetchFromDNS := fs.Bool("ech-from-dns", false, "fetch the source ECHConfigList from the upstream's DNS HTTPS record")
	echRefresh := fs.Duration("ech-refresh", 0, "re-fetch the ECHConfigList from DNS at this interval (0 disables)")
	dohURL := fs.String("doh", "", "DNS-over-HTTPS resolver endpoint for -ech-from-dns (default "+defaultDoHURL+")")
	echDNSName := fs.String("ech-dns-name", "", "name to query for the HTTPS record (default: upstream host)")
	outerSNI := fs.String("outer-sni", "", "override the ECH outer SNI (public_name) sent in cleartext")
	hpkeKeyStr := fs.String("hpke-public-key", "", "override the ECH HPKE public key (base64)")
	tlsCert := fs.String("tls-cert", "", "PEM certificate for the inbound listener (enables HTTPS; requires -tls-key)")
	tlsKey := fs.String("tls-key", "", "PEM private key for the inbound listener (requires -tls-cert)")
	sniAllow := fs.String("sni-allow", "", "comma-separated SNI names accepted on the inbound listener (default: accept any)")
	trustedProxies := fs.String("trusted-proxies", "", "comma-separated CIDRs whose X-Forwarded-* headers are trusted")
	showVersion := fs.Bool("version", false, "print the version and exit")

	if err := fs.Parse(args); err != nil {
		return nil, fs, err
	}
	if extra := fs.Args(); len(extra) > 0 {
		return nil, fs, fmt.Errorf("unexpected arguments: %s", strings.Join(extra, " "))
	}
	if *showVersion {
		return &config{showVersion: true}, fs, nil
	}

	// Load the config file first so flags can override it. An explicitly named
	// file must exist; the default one is optional.
	path := *configPath
	if path == "" {
		if p, err := defaultConfigPath(); err == nil && fileExists(p) {
			path = p
		}
	}
	if path != "" {
		loaded, err := loadConfigFile(path)
		if err != nil {
			// Only a missing *default* file is tolerated. An explicitly named
			// file, or any other error, must stop startup: silently ignoring it
			// would run with values the user did not ask for.
			if !(errors.Is(err, os.ErrNotExist) && *configPath == "") {
				return nil, fs, fmt.Errorf("load config file: %w", err)
			}
		} else {
			fc = loaded
			log.Printf("loaded config from %s", path)
		}
	}

	// Resolve each setting: flag if given, else file, else default.
	pickStr := func(flagVal string, fileVal *string, def string) string {
		if flagVal != "" {
			return flagVal
		}
		if fileVal != nil {
			return *fileVal
		}
		return def
	}

	upstreamRes := pickStr(*upstreamStr, fc.field(func(f *fileConfig) *string { return f.Upstream }), "")
	if upstreamRes == "" {
		return nil, fs, errors.New("-upstream is required")
	}
	u, err := url.Parse(upstreamRes)
	if err != nil {
		return nil, fs, fmt.Errorf("invalid -upstream: %w", err)
	}
	if u.Scheme != "https" {
		return nil, fs, fmt.Errorf("-upstream must use https (ECH requires TLS), got %q", u.Scheme)
	}
	if u.Hostname() == "" {
		return nil, fs, errors.New("-upstream must include a host")
	}

	cfg := &config{
		listen:       pickStr(*listen, fc.field(func(f *fileConfig) *string { return f.Listen }), defaultListen),
		upstream:     u,
		upstreamPath: pickStr(*upstreamPath, fc.field(func(f *fileConfig) *string { return f.UpstreamPath }), ""),
		upstreamAddr: pickStr(*upstreamAddr, fc.field(func(f *fileConfig) *string { return f.UpstreamAddr }), ""),
		overrides: echOverrides{
			outerSNI: pickStr(*outerSNI, fc.field(func(f *fileConfig) *string { return f.OuterSNI }), ""),
		},
		hostsPaths: defaultHostsPaths(),
	}
	if cfg.upstreamPath != "" && !strings.HasPrefix(cfg.upstreamPath, "/") {
		return nil, fs, fmt.Errorf("-upstream-path must start with /, got %q", cfg.upstreamPath)
	}
	if cfg.upstreamAddr != "" {
		addr, err := validateUpstreamAddr(cfg.upstreamAddr)
		if err != nil {
			return nil, fs, fmt.Errorf("-upstream-addr: %w", err)
		}
		cfg.upstreamAddr = addr
	}

	tlsCertRes := pickStr(*tlsCert, fc.field(func(f *fileConfig) *string { return f.TLSCert }), "")
	tlsKeyRes := pickStr(*tlsKey, fc.field(func(f *fileConfig) *string { return f.TLSKey }), "")
	if (tlsCertRes == "") != (tlsKeyRes == "") {
		return nil, fs, errors.New("-tls-cert and -tls-key must be given together")
	}
	cfg.tlsCert, cfg.tlsKey = tlsCertRes, tlsKeyRes

	if v := pickStr(*sniAllow, fc.field(func(f *fileConfig) *string { return f.SNIAllow }), ""); v != "" {
		// splitList returns an empty (non-nil) slice when the value holds only
		// separators, which must fail rather than mean "allow everything".
		cfg.sniAllow = splitList(v)
	}
	if v := pickStr(*trustedProxies, fc.field(func(f *fileConfig) *string { return f.TrustedProxies }), ""); v != "" {
		nets, err := parseTrustedProxies(v)
		if err != nil {
			return nil, fs, fmt.Errorf("-trusted-proxies: %w", err)
		}
		cfg.trustedProxies = nets
	}

	if v := pickStr(*echListStr, fc.field(func(f *fileConfig) *string { return f.EchConfigList }), ""); v != "" {
		cfg.echListRaw = v
		raw, err := decodeBase64(v)
		if err != nil {
			return nil, fs, fmt.Errorf("invalid -ech-config-list: %w", err)
		}
		list, err := parseECHConfigList(raw)
		if err != nil {
			return nil, fs, fmt.Errorf("invalid -ech-config-list: %w", err)
		}
		if len(list) == 0 {
			return nil, fs, errors.New("-ech-config-list contains no supported ECH configs")
		}
		cfg.echConfigList = list
	}

	if v := pickStr(*hpkeKeyStr, fc.field(func(f *fileConfig) *string { return f.HpkePublicKey }), ""); v != "" {
		cfg.hpkeKeyRaw = v
		key, err := decodeBase64(v)
		if err != nil {
			return nil, fs, fmt.Errorf("invalid -hpke-public-key: %w", err)
		}
		cfg.overrides.publicKey = key
	}

	fetchFromDNSRes := *fetchFromDNS || fc.bool(func(f *fileConfig) *bool { return f.EchFromDNS })
	dohRes := pickStr(*dohURL, fc.field(func(f *fileConfig) *string { return f.Doh }), defaultDoHURL)
	echRefreshRes := *echRefresh
	if echRefreshRes == 0 {
		echRefreshRes = fc.dur(func(f *fileConfig) *time.Duration { return f.EchRefresh })
	}

	if echRefreshRes != 0 && !fetchFromDNSRes {
		return nil, fs, errors.New("-ech-refresh requires -ech-from-dns")
	}
	if fetchFromDNSRes {
		if cfg.echConfigList != nil {
			return nil, fs, errors.New("-ech-from-dns cannot be combined with -ech-config-list")
		}
		dohU, err := url.Parse(dohRes)
		if err != nil || dohU.Scheme != "https" {
			return nil, fs, fmt.Errorf("-doh must be an https URL, got %q", dohRes)
		}
		cfg.fetchFromDNS = true
		cfg.dohURL = dohRes
		cfg.echRefresh = echRefreshRes
		cfg.echDNSName = pickStr(*echDNSName, fc.field(func(f *fileConfig) *string { return f.EchDNSName }), "")
		if cfg.echDNSName == "" {
			cfg.echDNSName = u.Hostname()
		}
	}

	// Without a config list or DNS fetch, synthesizing a config from scratch
	// needs both the key and the outer SNI; surface that before binding.
	if !cfg.fetchFromDNS && cfg.echConfigList == nil && cfg.overrides.empty() {
		return nil, fs, errors.New("no ECH configuration: provide -ech-from-dns, -ech-config-list, or -outer-sni and -hpke-public-key")
	}

	cfg.configPath = path
	cfg.origArgs = args
	cfg.file = fc
	return cfg, fs, nil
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
		list, err := fetchECHSource(cfg.dohURL, cfg.echDNSName)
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

	transport := newECHTransport(cfg.upstream, echConfigList, log.Printf)
	connectAddrs, addrSource := resolveConnectAddrs(
		cfg.upstream.Hostname(), upstreamPort(cfg.upstream), cfg.upstreamAddr, cfg.hostsPaths)
	transport.connectAddrs = connectAddrs
	transport.addrSource = addrSource
	handler := newProxyHandler(cfg, transport, log.Printf)

	srv := &http.Server{
		Addr:              cfg.listen,
		Handler:           handler,
		ReadHeaderTimeout: 15 * time.Second,
		IdleTimeout:       120 * time.Second,
	}

	ln, err := net.Listen("tcp", cfg.listen)
	if err != nil {
		return err
	}

	var inbound *inboundTLS
	if cfg.tlsCert != "" {
		in, err := newInboundTLS(cfg.tlsCert, cfg.tlsKey, cfg.sniAllow)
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

	// reloads rebuilds the upstream-side state from the config file. The inbound
	// listener keeps running so existing connections are not dropped; only new
	// upstream connections pick up the change. Settings that would require
	// rebinding the listener are reported as needing a restart.
	state := &runtimeState{transport: transport, handler: handler, cfg: cfg, inbound: inbound}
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
			if errors.Is(err, http.ErrServerClosed) {
				return nil
			}
			return err
		case <-ctx.Done():
			log.Printf("shutting down")
			shutdownCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			if err := srv.Shutdown(shutdownCtx); err != nil {
				srv.Close()
			}
			cancel()
			state.transport.CloseIdleConnections()
			return nil
		case <-reloadCh:
			switch err := state.reload(srv); {
			case err == nil:
			case errors.Is(err, errNeedsRestart):
				// The hot settings were applied; only listener-bound ones were
				// refused, and reload already logged which and why.
				log.Printf("reload: done, but the settings above need a restart to take effect")
			default:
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
		source, err := fetchECHSource(cfg.dohURL, cfg.echDNSName)
		if err != nil {
			log.Printf("ECH refresh failed, keeping current config: %v", err)
			continue
		}
		list, err := buildECHConfigList(source, cfg.overrides)
		if err != nil {
			log.Printf("ECH refresh produced an unusable config, keeping current one: %v", err)
			continue
		}
		if transport.SetECHConfig(list) {
			log.Printf("installed refreshed ECHConfigList for %s", cfg.echDNSName)
		}
	}
}

// fetchECHSource fetches and parses the ECHConfigList published in name's DNS
// HTTPS record via the given DoH endpoint.
func fetchECHSource(dohURL, name string) ([]echConfig, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	raw, err := fetchECHConfigListDNS(ctx, dohURL, name)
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
