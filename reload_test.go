package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// writeConfig writes a config file into dir and returns its path.
func writeConfig(t *testing.T, dir, body string) string {
	t.Helper()
	path := filepath.Join(dir, "anyech.conf")
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

// parseFileConfig parses a config the way the server does, from the config file.
func parseFileConfig(t *testing.T, path string) *config {
	t.Helper()
	fc, err := loadConfigFile(path)
	if err != nil {
		t.Fatalf("loadConfigFile: %v", err)
	}
	cfg, err := configFromFile(fc, path)
	if err != nil {
		t.Fatalf("configFromFile: %v", err)
	}
	return cfg
}

// TestDiffConfigsClassifiesSettings pins which settings are hot and which need a
// restart. This is the table the documentation promises, so it is asserted here
// rather than left to drift.
func TestDiffConfigsClassifiesSettings(t *testing.T) {
	base := "listen = 127.0.0.1:8080\nupstream = https://a.example\nech-from-dns = true\n"
	dir := t.TempDir()

	oldCfg := parseFileConfig(t, writeConfig(t, dir, base))

	tests := []struct {
		name        string
		mutate      string
		wantApplied []string
		wantRestart []string
	}{
		{
			name:        "listen is restart-only",
			mutate:      "listen = 127.0.0.1:9090\nupstream = https://a.example\nech-from-dns = true\n",
			wantRestart: []string{"listen"},
		},
		{
			name:   "upstream is hot",
			mutate: "listen = 127.0.0.1:8080\nupstream = https://b.example\nech-from-dns = true\n",
			// ech-dns-name defaults to the upstream host, so it follows along.
			wantApplied: []string{"upstream", "ech-dns-name"},
		},
		{
			name:        "upstream-path is hot",
			mutate:      base + "upstream-path = /dns-query\n",
			wantApplied: []string{"upstream-path"},
		},
		{
			name:        "upstream-addr is hot",
			mutate:      base + "upstream-addr = 192.0.2.5:443\n",
			wantApplied: []string{"upstream-addr"},
		},
		{
			name:        "doh is hot",
			mutate:      base + "doh = https://223.5.5.5/dns-query\n",
			wantApplied: []string{"doh"},
		},
		{
			name:        "ech-refresh is hot",
			mutate:      base + "ech-refresh = 5m\n",
			wantApplied: []string{"ech-refresh"},
		},
		{
			name:        "ech-dns-name is hot",
			mutate:      base + "ech-dns-name = other.example\n",
			wantApplied: []string{"ech-dns-name"},
		},
		{
			// The inbound TLS policy is swapped in place, so these are hot.
			name:        "tls-cert is hot",
			mutate:      base + "tls-cert = c.pem\ntls-key = k.pem\n",
			wantApplied: []string{"tls-cert", "tls-key"},
		},
		{
			name:        "sni-allow is hot",
			mutate:      base + "sni-allow = anyech.example\n",
			wantApplied: []string{"sni-allow"},
		},
		{
			name:        "trusted-proxies is hot",
			mutate:      base + "trusted-proxies = 127.0.0.0/8\n",
			wantApplied: []string{"trusted-proxies"},
		},
		{
			name:   "no change",
			mutate: base,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			newCfg := parseFileConfig(t, writeConfig(t, t.TempDir(), tt.mutate))
			d := diffConfigs(oldCfg, newCfg)
			if got := strings.Join(d.applied, ","); got != strings.Join(tt.wantApplied, ",") {
				t.Errorf("applied = %q, want %q", got, strings.Join(tt.wantApplied, ","))
			}
			if got := strings.Join(d.restart, ","); got != strings.Join(tt.wantRestart, ",") {
				t.Errorf("restart = %q, want %q", got, strings.Join(tt.wantRestart, ","))
			}
		})
	}
}

// TestPinnedConfigKeepsRestartSettings is the regression test for the reported
// bug: after a reload that could not apply a new listen port, the stored config
// must keep the OLD port. Otherwise the next reload compares the new port with
// itself, reports "no changes", and the user is never told again that their edit
// never took effect.
func TestPinnedConfigKeepsRestartSettings(t *testing.T) {
	dir := t.TempDir()
	oldCfg := parseFileConfig(t, writeConfig(t, dir, "listen = 127.0.0.1:8080\nupstream = https://a.example\nech-from-dns = true\n"))

	newCfg := parseFileConfig(t, writeConfig(t, dir, "listen = 127.0.0.1:9090\nupstream = https://b.example\nech-from-dns = true\n"))

	live := pinnedConfig(oldCfg, newCfg)
	if live.listen != "127.0.0.1:8080" {
		t.Errorf("live listen = %q, want the old 127.0.0.1:8080", live.listen)
	}
	// Hot settings must still be adopted, or the next reload would redo them.
	if live.upstream.Host != "b.example" {
		t.Errorf("live upstream = %q, want b.example", live.upstream.Host)
	}

	// Reloading again with the same file must report the port change again.
	d := diffConfigs(live, newCfg)
	if len(d.restart) != 1 || d.restart[0] != "listen" {
		t.Fatalf("restart = %v, want [listen]: the unapplied change was forgotten", d.restart)
	}
	// And it must not be mistaken for a hot change.
	if len(d.applied) != 0 {
		t.Errorf("applied = %v, want none", d.applied)
	}
}

// TestPinnedConfigAdoptsInboundTLS is the counterpart to the test above: the
// inbound TLS settings are reloadable now, so they must be taken from the new
// config while `listen` alone stays pinned.
func TestPinnedConfigAdoptsInboundTLS(t *testing.T) {
	dir := t.TempDir()
	oldCfg := parseFileConfig(t, writeConfig(t, dir, "upstream = https://a.example\nech-from-dns = true\n"))
	newCfg := parseFileConfig(t, writeConfig(t, dir,
		"upstream = https://a.example\nech-from-dns = true\ntls-cert = c.pem\ntls-key = k.pem\nsni-allow = new.example\n"))

	live := pinnedConfig(oldCfg, newCfg)
	if live.tlsCert != "c.pem" || live.tlsKey != "k.pem" {
		t.Errorf("tls cert/key = %q/%q, want c.pem/k.pem (applied)", live.tlsCert, live.tlsKey)
	}
	if len(live.sniAllow) != 1 || live.sniAllow[0] != "new.example" {
		t.Errorf("sniAllow = %v, want [new.example] (applied)", live.sniAllow)
	}
	// Only the socket is still restart-bound.
	if d := diffConfigs(live, newCfg); len(d.restart) != 0 {
		t.Errorf("restart = %v, want none", d.restart)
	}
}

// TestRestartOnlySettings pins the listener-bound contract. Only socket and
// HTTP-server construction settings require a restart; everything else is hot.
func TestRestartOnlySettings(t *testing.T) {
	var restart []string
	for _, s := range settingsForReload() {
		if s.kind == settingRestart {
			restart = append(restart, s.name)
		}
	}
	want := []string{"listen", "read-header-timeout", "read-timeout", "write-timeout", "idle-timeout", "max-header-bytes"}
	if strings.Join(restart, ",") != strings.Join(want, ",") {
		t.Fatalf("restart-only settings = %v, want %v", restart, want)
	}
}
