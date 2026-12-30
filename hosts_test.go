package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLookupHosts(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "hosts")
	content := `# comment line
127.0.0.1 localhost
10.1.2.3 pinned.example pinned2.example   # trailing comment
2001:db8::1 pinned.example
10.9.9.9   other.example
`
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}

	// IPv4 must win over IPv6 even though IPv6 appears later.
	if ip, ok := lookupHosts("pinned.example", []string{path}); !ok || ip != "10.1.2.3" {
		t.Errorf("pinned.example = %q,%v; want 10.1.2.3,true", ip, ok)
	}
	// Multiple names may share a line.
	if ip, ok := lookupHosts("pinned2.example", []string{path}); !ok || ip != "10.1.2.3" {
		t.Errorf("pinned2.example = %q,%v; want 10.1.2.3,true", ip, ok)
	}
	// Case-insensitive and tolerant of a trailing dot.
	if ip, ok := lookupHosts("PINNED.EXAMPLE.", []string{path}); !ok || ip != "10.1.2.3" {
		t.Errorf("uppercase lookup = %q,%v; want 10.1.2.3,true", ip, ok)
	}
	// Unknown names are reported as missing so the caller falls back to DNS.
	if _, ok := lookupHosts("absent.example", []string{path}); ok {
		t.Error("absent.example should not resolve")
	}
	// A missing file is not an error.
	if _, ok := lookupHosts("pinned.example", []string{filepath.Join(dir, "nope")}); ok {
		t.Error("missing hosts file should not resolve anything")
	}
}

func TestLookupHostsIPv6Only(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "hosts")
	if err := os.WriteFile(path, []byte("2001:db8::5 v6only.example\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	ip, ok := lookupHosts("v6only.example", []string{path})
	if !ok || ip != "2001:db8::5" {
		t.Errorf("v6only.example = %q,%v; want 2001:db8::5,true", ip, ok)
	}
}

func TestResolveConnectAddrs(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "hosts")
	if err := os.WriteFile(path, []byte("10.0.0.1 pinned.example\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	// An explicit override always wins, even over hosts.
	addrs, src := resolveConnectAddrs("pinned.example", "443", "192.0.2.9:8443", []string{path})
	if len(addrs) != 1 || addrs[0] != "192.0.2.9:8443" || src != "upstream-addr" {
		t.Errorf("override = %v,%q; want [192.0.2.9:8443],upstream-addr", addrs, src)
	}

	// hosts beats DNS.
	addrs, src = resolveConnectAddrs("pinned.example", "443", "", []string{path})
	if len(addrs) != 1 || addrs[0] != "10.0.0.1:443" || src != "hosts" {
		t.Errorf("hosts = %v,%q; want [10.0.0.1:443],hosts", addrs, src)
	}

	// Unknown name falls through to the system resolver, name intact.
	addrs, src = resolveConnectAddrs("unpinned.example", "443", "", []string{path})
	if len(addrs) != 1 || addrs[0] != "unpinned.example:443" || src != "dns" {
		t.Errorf("dns = %v,%q; want [unpinned.example:443],dns", addrs, src)
	}
}

// TestResolveConnectAddrsMultiple ensures every pinned address is kept and
// dialled in order, with IPv4 ahead of IPv6, so a multi-homed hosts entry gives
// failover instead of a single point of failure.
func TestResolveConnectAddrsMultiple(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "hosts")
	content := `2001:db8::3 multi.example
203.0.113.1 multi.example
198.51.100.2 multi.example
203.0.113.1 multi.example
`
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}

	addrs, src := resolveConnectAddrs("multi.example", "443", "", []string{path})
	if src != "hosts" {
		t.Fatalf("source = %q, want hosts", src)
	}
	want := []string{"203.0.113.1:443", "198.51.100.2:443", "[2001:db8::3]:443"}
	if len(addrs) != len(want) {
		t.Fatalf("addrs = %v, want %v", addrs, want)
	}
	for i := range want {
		if addrs[i] != want[i] {
			t.Fatalf("addrs = %v, want %v (IPv4 first, duplicates removed)", addrs, want)
		}
	}
}

func TestLookupHostsAll(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "hosts")
	content := `127.0.0.1 localhost
10.1.2.3 pinned.example pinned2.example
2001:db8::1 pinned.example
10.9.9.9 other.example
`
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}

	got := lookupHostsAll("pinned.example", []string{path})
	if len(got) != 2 || got[0] != "10.1.2.3" || got[1] != "2001:db8::1" {
		t.Errorf("pinned.example = %v; want [10.1.2.3 2001:db8::1]", got)
	}
	// Case-insensitive and tolerant of a trailing dot.
	if got := lookupHostsAll("PINNED.EXAMPLE.", []string{path}); len(got) != 2 {
		t.Errorf("uppercase lookup = %v; want 2 addresses", got)
	}
	if got := lookupHostsAll("absent.example", []string{path}); len(got) != 0 {
		t.Errorf("absent.example = %v; want none", got)
	}
}

func TestLoadConfigFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "anyech.conf")
	content := `# a comment
listen = 127.0.0.1:9090
upstream = https://example.com
ech-from-dns = true
ech-refresh = 5m

sni-allow = "a.example, b.example"
`
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}

	fc, err := loadConfigFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if fc.Listen == nil || *fc.Listen != "127.0.0.1:9090" {
		t.Errorf("listen = %v", fc.Listen)
	}
	if fc.Upstream == nil || *fc.Upstream != "https://example.com" {
		t.Errorf("upstream = %v", fc.Upstream)
	}
	if fc.EchFromDNS == nil || !*fc.EchFromDNS {
		t.Errorf("ech-from-dns = %v", fc.EchFromDNS)
	}
	if fc.EchRefresh == nil || fc.EchRefresh.String() != "5m0s" {
		t.Errorf("ech-refresh = %v", fc.EchRefresh)
	}
	// Quoted values keep their inner spaces.
	if fc.SNIAllow == nil || *fc.SNIAllow != "a.example, b.example" {
		t.Errorf("sni-allow = %v", fc.SNIAllow)
	}
}

func TestLoadConfigFileErrors(t *testing.T) {
	dir := t.TempDir()
	for _, tt := range []struct {
		name    string
		content string
	}{
		{"no equals", "listen 127.0.0.1:9090\n"},
		{"unknown key", "bogus = 1\n"},
		{"bad bool", "ech-from-dns = maybe\n"},
		{"bad duration", "ech-refresh = soon\n"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			path := filepath.Join(dir, tt.name+".conf")
			if err := os.WriteFile(path, []byte(tt.content), 0o644); err != nil {
				t.Fatal(err)
			}
			if _, err := loadConfigFile(path); err == nil {
				t.Errorf("%s: expected an error", tt.name)
			}
		})
	}
}

func TestValidateUpstreamAddr(t *testing.T) {
	for _, ok := range []string{"", "1.2.3.4:443", "host.example:8443", "[::1]:443"} {
		if _, err := validateUpstreamAddr(ok); err != nil {
			t.Errorf("validateUpstreamAddr(%q) = %v, want nil", ok, err)
		}
	}
	for _, bad := range []string{"1.2.3.4", ":443", "host:port", "noport:"} {
		if _, err := validateUpstreamAddr(bad); err == nil {
			t.Errorf("validateUpstreamAddr(%q) = nil, want error", bad)
		}
	}
}
