package main

import (
	"crypto/tls"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
)

// TestAddrOrderRoundRobin pins the sticky order: the list is walked from the last
// address that worked, advancing one step per failure and wrapping around, and
// every address appears exactly once so an all-dead round terminates.
func TestAddrOrderRoundRobin(t *testing.T) {
	u, err := url.Parse("https://upstream.example/")
	if err != nil {
		t.Fatal(err)
	}
	rt := newECHTransport(u, nil, func(string, ...any) {})
	rt.connectAddrs = []string{"a", "b", "c"}

	want := func(active int, expected ...int) {
		t.Helper()
		got := rt.addrOrder(3)
		if len(got) != len(expected) {
			t.Fatalf("active=%d: order = %v, want %v", active, got, expected)
		}
		for i := range expected {
			if got[i] != expected[i] {
				t.Fatalf("active=%d: order = %v, want %v", active, got, expected)
			}
		}
	}

	// Nothing has worked yet: start at the top.
	want(-1, 0, 1, 2)
	rt.active = 1
	want(1, 1, 2, 0)
	rt.active = 2
	want(2, 2, 0, 1)

	// An out-of-range index (e.g. after the address list shrank) restarts at 0
	// rather than panicking.
	rt.active = 7
	want(7, 0, 1, 2)
}

// TestStickyFailoverKeepsWorkingAddress covers the desired behaviour end to end:
// with the first pinned address dead and the second alive, the dead one is tried
// once, then the working one is reused for every subsequent connection.
func TestStickyFailoverKeepsWorkingAddress(t *testing.T) {
	priv := genX25519(t)
	const publicName = "public.example"
	const innerName = "secret.example"

	serverCert, roots := selfSignedCertNames(t, innerName, publicName)
	serverECHConfig := marshalECHConfig(echConfig{
		ConfigID:     42,
		KEMID:        hpkeKEM_X25519_HKDF_SHA256,
		PublicKey:    priv.PublicKey().Bytes(),
		CipherSuites: defaultCipherSuites(),
		PublicName:   []byte(publicName),
	})

	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	srv.TLS = &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{serverCert},
		EncryptedClientHelloKeys: []tls.EncryptedClientHelloKey{{
			Config:     serverECHConfig,
			PrivateKey: priv.Bytes(),
		}},
	}
	srv.StartTLS()
	defer srv.Close()
	liveAddr := srv.Listener.Addr().String()

	// Reserve a port and close it, so connecting there is refused immediately
	// rather than timing out.
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	deadAddr := l.Addr().String()
	l.Close()

	upstreamURL, err := url.Parse("https://" + innerName + "/")
	if err != nil {
		t.Fatal(err)
	}

	var mu sync.Mutex
	var logs []string
	rt := newECHTransport(upstreamURL, marshalECHConfigList([]echConfig{{
		ConfigID:     42,
		KEMID:        hpkeKEM_X25519_HKDF_SHA256,
		PublicKey:    priv.PublicKey().Bytes(),
		CipherSuites: defaultCipherSuites(),
		PublicName:   []byte(publicName),
	}}), func(f string, a ...any) {
		mu.Lock()
		logs = append(logs, strings.TrimSpace(sprintf(f, a...)))
		mu.Unlock()
	})
	rt.connectAddrs = []string{deadAddr, liveAddr}
	rt.SetTLSBase(&tls.Config{ServerName: innerName, RootCAs: roots})

	failureLogs := func() int {
		mu.Lock()
		defer mu.Unlock()
		n := 0
		for _, line := range logs {
			if strings.Contains(line, deadAddr) && strings.Contains(line, "failed") {
				n++
			}
		}
		return n
	}

	// Three separate connections: the dead address must only cost one attempt.
	for i := 0; i < 3; i++ {
		req, err := http.NewRequest(http.MethodGet, "https://"+innerName+"/", nil)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := rt.RoundTrip(req)
		if err != nil {
			t.Fatalf("request %d: %v", i, err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("request %d: status = %d, want 200", i, resp.StatusCode)
		}
		// Force the next RoundTrip to open a new connection so the dial path runs.
		rt.CloseIdleConnections()
	}

	if got := failureLogs(); got != 1 {
		t.Fatalf("dead address attempted %d time(s), want 1 (sticky failover should abandon it)", got)
	}

	rt.mu.Lock()
	active := rt.active
	rt.mu.Unlock()
	if active != 1 {
		t.Fatalf("active index = %d, want 1 (the working address)", active)
	}
}
