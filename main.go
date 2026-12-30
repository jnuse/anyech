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
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

// version is the release version, overridden at build time via
// -ldflags "-X main.version=...".
var version = "dev"

type config struct {
	listen        string
	upstream      *url.URL
	echConfigList []echConfig // source list (from -ech-config-list), may be nil
	overrides     echOverrides
	fetchFromDNS  bool   // fetch the source list from a DNS HTTPS record
	dohURL        string // DNS-over-HTTPS resolver endpoint
	echDNSName    string // name whose HTTPS record is queried
	showVersion   bool   // print the version and exit
}

func main() {
	log.SetFlags(log.LstdFlags | log.Lmsgprefix)
	log.SetPrefix("anyech: ")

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
	fs := flag.NewFlagSet("anyech", flag.ContinueOnError)
	fs.Usage = func() {
		fmt.Fprintf(fs.Output(), "anyech: reverse proxy with mandatory Encrypted Client Hello.\n\n")
		fmt.Fprintf(fs.Output(), "Usage: anyech -upstream https://host [flags]\n\n")
		fs.PrintDefaults()
	}

	listen := fs.String("listen", ":8080", "address to listen on for inbound HTTP requests")
	upstreamStr := fs.String("upstream", "", "upstream URL to forward all requests to, e.g. https://example.com (required)")
	echListStr := fs.String("ech-config-list", "", "base64 ECHConfigList to use as the source config (optional)")
	fetchFromDNS := fs.Bool("ech-from-dns", false, "fetch the source ECHConfigList from the upstream's DNS HTTPS record")
	dohURL := fs.String("doh", defaultDoHURL, "DNS-over-HTTPS resolver endpoint for -ech-from-dns")
	echDNSName := fs.String("ech-dns-name", "", "name to query for the HTTPS record (default: upstream host)")
	outerSNI := fs.String("outer-sni", "", "override the ECH outer SNI (public_name) sent in cleartext")
	hpkeKeyStr := fs.String("hpke-public-key", "", "override the ECH HPKE public key (base64)")
	showVersion := fs.Bool("version", false, "print the version and exit")

	if err := fs.Parse(args); err != nil {
		return nil, err
	}
	if extra := fs.Args(); len(extra) > 0 {
		return nil, fmt.Errorf("unexpected arguments: %s", strings.Join(extra, " "))
	}
	if *showVersion {
		return &config{showVersion: true}, nil
	}

	if *upstreamStr == "" {
		return nil, errors.New("-upstream is required")
	}
	u, err := url.Parse(*upstreamStr)
	if err != nil {
		return nil, fmt.Errorf("invalid -upstream: %w", err)
	}
	if u.Scheme != "https" {
		return nil, fmt.Errorf("-upstream must use https (ECH requires TLS), got %q", u.Scheme)
	}
	if u.Hostname() == "" {
		return nil, errors.New("-upstream must include a host")
	}

	cfg := &config{
		listen:    *listen,
		upstream:  u,
		overrides: echOverrides{outerSNI: *outerSNI},
	}

	if *echListStr != "" {
		raw, err := decodeBase64(*echListStr)
		if err != nil {
			return nil, fmt.Errorf("invalid -ech-config-list: %w", err)
		}
		list, err := parseECHConfigList(raw)
		if err != nil {
			return nil, fmt.Errorf("invalid -ech-config-list: %w", err)
		}
		if len(list) == 0 {
			return nil, errors.New("-ech-config-list contains no supported ECH configs")
		}
		cfg.echConfigList = list
	}

	if *hpkeKeyStr != "" {
		key, err := decodeBase64(*hpkeKeyStr)
		if err != nil {
			return nil, fmt.Errorf("invalid -hpke-public-key: %w", err)
		}
		cfg.overrides.publicKey = key
	}

	if *fetchFromDNS {
		if cfg.echConfigList != nil {
			return nil, errors.New("-ech-from-dns cannot be combined with -ech-config-list")
		}
		dohU, err := url.Parse(*dohURL)
		if err != nil || dohU.Scheme != "https" {
			return nil, fmt.Errorf("-doh must be an https URL, got %q", *dohURL)
		}
		cfg.fetchFromDNS = true
		cfg.dohURL = *dohURL
		cfg.echDNSName = *echDNSName
		if cfg.echDNSName == "" {
			cfg.echDNSName = u.Hostname()
		}
	}

	// Without a config list or DNS fetch, synthesizing a config from scratch
	// needs both the key and the outer SNI; surface that before binding.
	if !cfg.fetchFromDNS && cfg.echConfigList == nil && cfg.overrides.empty() {
		return nil, errors.New("no ECH configuration: provide -ech-from-dns, -ech-config-list, or -outer-sni and -hpke-public-key")
	}

	return cfg, nil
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

	proxy := newProxy(cfg.upstream, echConfigList)
	srv := &http.Server{
		Addr:              cfg.listen,
		Handler:           proxy,
		ReadHeaderTimeout: 15 * time.Second,
	}

	log.Printf("listening on %s, forwarding to %s with mandatory ECH", cfg.listen, cfg.upstream.Redacted())
	if sni := cfg.overrides.outerSNI; sni != "" {
		log.Printf("ECH outer SNI overridden to %q", sni)
	}
	if cfg.overrides.publicKey != nil {
		log.Printf("ECH HPKE public key overridden (%d bytes)", len(cfg.overrides.publicKey))
	}
	return srv.ListenAndServe()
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
