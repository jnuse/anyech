package main

import (
	"bytes"
	"encoding/base64"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// reloadFixture is a config file plus the state a reload would act on.
type reloadFixture struct {
	dir     string
	path    string
	state   *runtimeState
	certA   string
	keyA    string
	certB   string
	keyB    string
	handler *http.Server
}

func newReloadFixture(t *testing.T, initial string) *reloadFixture {
	t.Helper()
	dir := t.TempDir()

	certA, _ := selfSignedCert(t, "a.test")
	certB, _ := selfSignedCert(t, "b.test")
	certAPath, keyAPath := writePEMPair(t, dir, "a", certA)
	certBPath, keyBPath := writePEMPair(t, dir, "b", certB)

	path := writeConfig(t, dir, initial)
	cfg := parseFileConfig(t, path)

	in, err := newInboundTLS(certAPath, keyAPath, []string{"a.test"})
	if err != nil {
		t.Fatal(err)
	}

	return &reloadFixture{
		dir: dir, path: path,
		state: &runtimeState{cfg: cfg, inbound: in},
		certA: certAPath, keyA: keyAPath,
		certB: certBPath, keyB: keyBPath,
		handler: &http.Server{},
	}
}

// rewrite replaces the config file, as an operator editing it would.
func (f *reloadFixture) rewrite(t *testing.T, body string) {
	t.Helper()
	if err := os.WriteFile(f.path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}

// TestReloadAppliesCertificateAndAllowList drives the whole reload path with an
// inbound TLS change: the listener is untouched, but the next handshake must use
// the new certificate and the new allow list.
func TestReloadAppliesCertificateAndAllowList(t *testing.T) {
	base := "upstream = https://a.example\nech-config-list = " + testECHList(t) + "\ntls-cert = %s\ntls-key = %s\nsni-allow = a.test\n"
	f := newReloadFixture(t, sprintf(base, "", ""))

	// Start from the real on-disk pair so the fixture matches production.
	f.rewrite(t, sprintf(base, f.certA, f.keyA))
	if err := f.state.reload(f.handler); err != nil {
		t.Fatalf("initial reload: %v", err)
	}

	// Serve what the fixture's inboundTLS believes, then relieve it.
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	srv.TLS = f.state.inbound.config()
	srv.StartTLS()
	defer srv.Close()
	addr := srv.Listener.Addr().String()

	if st, err := dialSNI(addr, "a.test"); err != nil {
		t.Fatalf("a.test should handshake before reload: %v", err)
	} else if cn := st.PeerCertificates[0].Subject.CommonName; cn != "a.test" {
		t.Fatalf("CN = %q, want a.test", cn)
	}

	// Reload onto certificate B and allow only b.test.
	f.rewrite(t, sprintf("upstream = https://a.example\nech-config-list = "+testECHList(t)+"\ntls-cert = %s\ntls-key = %s\nsni-allow = b.test\n",
		f.certB, f.keyB))
	if err := f.state.reload(f.handler); err != nil {
		t.Fatalf("reload: %v", err)
	}

	st, err := dialSNI(addr, "b.test")
	if err != nil {
		t.Fatalf("b.test should handshake after reload: %v", err)
	}
	if cn := st.PeerCertificates[0].Subject.CommonName; cn != "b.test" {
		t.Fatalf("CN = %q, want b.test (old certificate still served)", cn)
	}
	if _, err := dialSNI(addr, "a.test"); err == nil {
		t.Fatal("a.test must be refused after the allow list changed")
	}
}

// TestReloadBadCertificateKeepsServing checks the all-or-nothing property at the
// state level: a reload whose certificate cannot be loaded must fail and leave the
// previous policy serving.
func TestReloadBadCertificateKeepsServing(t *testing.T) {
	base := "upstream = https://a.example\nech-config-list = " + testECHList(t) + "\ntls-cert = %s\ntls-key = %s\nsni-allow = a.test\n"
	f := newReloadFixture(t, sprintf(base, "", ""))
	f.rewrite(t, sprintf(base, f.certA, f.keyA))
	if err := f.state.reload(f.handler); err != nil {
		t.Fatalf("initial reload: %v", err)
	}

	missing := filepath.Join(f.dir, "gone.pem")
	f.rewrite(t, sprintf(base, f.certA, missing))
	if err := f.state.reload(f.handler); err == nil {
		t.Fatal("reload should fail when the key file is missing")
	}

	// The live policy is unchanged.
	if !f.state.inbound.current().allowed("a.test") {
		t.Fatal("a.test should still be allowed after a failed reload")
	}
	if f.state.inbound.current().allowed("b.test") {
		t.Fatal("b.test must not have become allowed")
	}
}

// TestReloadInboundTLSWithoutTermination ensures a TLS setting in the file is
// reported as an error, not silently ignored, when the listener is plain HTTP.
func TestReloadInboundTLSWithoutTermination(t *testing.T) {
	dir := t.TempDir()
	list := testECHList(t)
	path := writeConfig(t, dir, "upstream = https://a.example\nech-config-list = "+list+"\n")
	cfg := parseFileConfig(t, path)

	state := &runtimeState{cfg: cfg} // inbound == nil: plain HTTP
	if err := os.WriteFile(path, []byte("upstream = https://a.example\nech-config-list = "+list+"\nsni-allow = x.test\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	err := state.reload(&http.Server{})
	if err == nil {
		t.Fatal("reload should refuse an inbound TLS setting when the listener is plain HTTP")
	}
}

// TestReloadStickyAddressResetsOnUpstreamChange documents an intentional
// consequence: reload builds a fresh transport, so the sticky address index starts
// over at the top of the list.
func TestReloadStickyAddressResetsOnUpstreamChange(t *testing.T) {
	dir := t.TempDir()
	list := testECHList(t)
	path := writeConfig(t, dir, "upstream = https://a.example\nech-config-list = "+list+"\n")
	cfg := parseFileConfig(t, path)

	old := newECHTransport(cfg.upstream, nil, func(string, ...any) {})
	old.connectAddrs = []string{"192.0.2.1:443", "192.0.2.2:443"}
	old.active = 1

	state := &runtimeState{cfg: cfg, transport: old}
	if err := os.WriteFile(path, []byte("upstream = https://b.example\nech-config-list = "+list+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := state.reload(&http.Server{}); err != nil {
		t.Fatal(err)
	}

	state.transport.mu.Lock()
	active := state.transport.active
	state.transport.mu.Unlock()
	if active != -1 {
		t.Fatalf("fresh transport active = %d, want -1 (start at the top)", active)
	}
}

// testECHList returns a self-consistent base64 ECHConfigList so reload tests can
// exercise the ECH path without reaching for DNS.
func testECHList(t *testing.T) string {
	t.Helper()
	priv := genX25519(t)
	list := marshalECHConfigList([]echConfig{{
		ConfigID:     1,
		KEMID:        hpkeKEM_X25519_HKDF_SHA256,
		PublicKey:    priv.PublicKey().Bytes(),
		CipherSuites: defaultCipherSuites(),
		PublicName:   []byte("public.example"),
	}})
	return base64.StdEncoding.EncodeToString(list)
}

// TestReloadFailureDoesNotClaimApplied guards the log ordering: a reload whose
// certificate cannot be loaded must not have already announced the change as
// applied, or the operator will believe a broken setting is live.
func TestReloadFailureDoesNotClaimApplied(t *testing.T) {
	base := "upstream = https://a.example\nech-config-list = " + testECHList(t) + "\ntls-cert = %s\ntls-key = %s\nsni-allow = a.test\n"
	f := newReloadFixture(t, sprintf(base, "", ""))
	f.rewrite(t, sprintf(base, f.certA, f.keyA))
	if err := f.state.reload(f.handler); err != nil {
		t.Fatalf("initial reload: %v", err)
	}

	// Swap in a new certificate path with a key that does not exist.
	f.rewrite(t, sprintf(base, f.certB, filepath.Join(f.dir, "missing.pem")))

	var buf bytes.Buffer
	log.SetOutput(&buf)
	defer log.SetOutput(os.Stderr)

	err := f.state.reload(f.handler)
	if err == nil {
		t.Fatal("reload should fail when the key file is missing")
	}
	if !strings.Contains(err.Error(), "reload inbound TLS") {
		t.Fatalf("expected the failure to name the inbound TLS step, got: %v", err)
	}

	// Nothing may have been announced as applied before the failure.
	if out := buf.String(); strings.Contains(out, "applied") {
		t.Fatalf("failed reload must not report anything as applied, got:\n%s", out)
	}
}
