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

// configFileName is looked up next to the executable when no -config flag is
// given, so a Windows deployment is just "anyech.exe + anyech.conf" in a folder.
const configFileName = "anyech.conf"

// fileConfig holds the values a config file can set. Fields are pointers so an
// unset key is distinguishable from a zero value: a zero value in the file must
// still override a non-zero flag default.
type fileConfig struct {
	Listen         *string
	Upstream       *string
	UpstreamPath   *string
	UpstreamAddr   *string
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
// trivial: "key = value" per line, "#" comments, blank lines ignored. Keys are
// the long flag names without the leading dash.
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

	switch key {
	case "listen":
		str(&fc.Listen)
	case "upstream":
		str(&fc.Upstream)
	case "upstream-path":
		str(&fc.UpstreamPath)
	case "upstream-addr":
		str(&fc.UpstreamAddr)
	case "ech-from-dns":
		return boolean(&fc.EchFromDNS)
	case "ech-config-list":
		str(&fc.EchConfigList)
	case "ech-dns-name":
		str(&fc.EchDNSName)
	case "ech-refresh":
		d, err := time.ParseDuration(val)
		if err != nil {
			return fmt.Errorf("ech-refresh: %w", err)
		}
		fc.EchRefresh = &d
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
	case "version":
		// Accepted for symmetry but meaningless in a file.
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
	if fc == nil {
		return false
	}
	if v := get(fc); v != nil {
		return *v
	}
	return false
}

func (fc *fileConfig) dur(get func(*fileConfig) *time.Duration) time.Duration {
	if fc == nil {
		return 0
	}
	if v := get(fc); v != nil {
		return *v
	}
	return 0
}

func fileExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}
