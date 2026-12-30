package main

import (
	"crypto/ecdh"
	"crypto/rand"
	"crypto/tls"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
)

// TestECHTransportAdoptsRetryConfig proves the self-healing path: the transport
// starts with an ECHConfigList the server does not recognise, the server rejects
// it and returns a retry config, and the transport must adopt that config and
// reconnect instead of failing the request.
func TestECHTransportAdoptsRetryConfig(t *testing.T) {
	priv := genX25519(t)
	const publicName = "public.example"
	const innerName = "secret.example"

	serverCert, roots := selfSignedCertNames(t, innerName, publicName)

	var handshakes atomic.Int32
	serverECHConfig := marshalECHConfig(echConfig{
		ConfigID:     42,
		KEMID:        hpkeKEM_X25519_HKDF_SHA256,
		PublicKey:    priv.PublicKey().Bytes(),
		CipherSuites: defaultCipherSuites(),
		PublicName:   []byte(publicName),
	})

	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("hello from upstream"))
	}))
	srv.TLS = &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{serverCert},
		EncryptedClientHelloKeys: []tls.EncryptedClientHelloKey{{
			Config:     serverECHConfig,
			PrivateKey: priv.Bytes(),
			// SendAsRetry makes the server advertise this config to a client
			// whose ECH it rejected, enabling client-side self-healing.
			SendAsRetry: true,
		}},
		GetConfigForClient: func(*tls.ClientHelloInfo) (*tls.Config, error) {
			handshakes.Add(1)
			return nil, nil
		},
	}
	srv.StartTLS()
	defer srv.Close()

	// The proxy reaches the upstream at its public name, but the test server
	// listens on loopback; point the transport straight at it.
	upstreamURL, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}

	// A config with a key the server does not have: the first handshake is
	// guaranteed to be rejected.
	wrongKey, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	staleList := marshalECHConfigList([]echConfig{{
		ConfigID:     9,
		KEMID:        hpkeKEM_X25519_HKDF_SHA256,
		PublicKey:    wrongKey.PublicKey().Bytes(),
		CipherSuites: defaultCipherSuites(),
		PublicName:   []byte(publicName),
	}})

	var logs []string
	rt := newECHTransport(upstreamURL, staleList, func(f string, a ...any) {
		logs = append(logs, strings.TrimSpace(sprintf(f, a...)))
	})
	rt.SetTLSBase(&tls.Config{ServerName: innerName, RootCAs: roots})

	req, err := http.NewRequest(http.MethodGet, srv.URL+"/", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := rt.RoundTrip(req)
	if err != nil {
		var rej *tls.ECHRejectionError
		if errors.As(err, &rej) {
			t.Fatalf("transport failed to adopt the server's retry config: %v", err)
		}
		t.Fatalf("RoundTrip: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
	if got := handshakes.Load(); got < 2 {
		t.Fatalf("expected rejection then retry, saw %d handshake(s)", got)
	}
	if !rt.ListAdopted(staleList) {
		t.Fatal("transport should have replaced the stale ECH config")
	}
	if !strings.Contains(strings.Join(logs, "\n"), "retry config") {
		t.Fatalf("expected a log line about the retry config, got %v", logs)
	}
}

// TestECHTransportRejectsEmptyRetryConfig checks the fail-closed branch: a server
// that rejects ECH without offering a retry config must produce an error, not a
// silent downgrade, and the transport must not retry.
func TestECHTransportRejectsEmptyRetryConfig(t *testing.T) {
	priv := genX25519(t)
	const publicName = "public.example"
	const innerName = "secret.example"

	serverCert, roots := selfSignedCertNames(t, innerName, publicName)
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	srv.TLS = &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{serverCert},
		EncryptedClientHelloKeys: []tls.EncryptedClientHelloKey{{
			Config: marshalECHConfig(echConfig{
				ConfigID:     42,
				KEMID:        hpkeKEM_X25519_HKDF_SHA256,
				PublicKey:    priv.PublicKey().Bytes(),
				CipherSuites: defaultCipherSuites(),
				PublicName:   []byte(publicName),
			}),
			PrivateKey: priv.Bytes(),
			// SendAsRetry deliberately false: no retry config is advertised.
		}},
	}
	srv.StartTLS()
	defer srv.Close()

	upstreamURL, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}

	wrongKey, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	staleList := marshalECHConfigList([]echConfig{{
		ConfigID:     9,
		KEMID:        hpkeKEM_X25519_HKDF_SHA256,
		PublicKey:    wrongKey.PublicKey().Bytes(),
		CipherSuites: defaultCipherSuites(),
		PublicName:   []byte(publicName),
	}})

	rt := newECHTransport(upstreamURL, staleList, func(string, ...any) {})
	rt.SetTLSBase(&tls.Config{ServerName: innerName, RootCAs: roots})

	req, _ := http.NewRequest(http.MethodGet, srv.URL+"/", nil)
	_, err = rt.RoundTrip(req)
	if err == nil {
		t.Fatal("expected the request to fail closed when ECH is rejected without a retry config")
	}
	if rt.ListAdopted(staleList) {
		t.Fatal("transport must not change its config when no retry config is offered")
	}
}
