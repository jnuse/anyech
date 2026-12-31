package main

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"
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

func TestAddrOrderDeprioritizesCoolingAddress(t *testing.T) {
	u, err := url.Parse("https://upstream.example/")
	if err != nil {
		t.Fatal(err)
	}
	rt := newECHTransport(u, nil, func(string, ...any) {})
	rt.connectAddrs = []string{"a", "b", "c"}
	rt.failoverCooldown = time.Hour
	rt.active = 0
	rt.failedAt = []time.Time{time.Now(), time.Time{}, time.Time{}}

	got := rt.addrOrder(3)
	// Address 0 is cooling, so healthy 1 and 2 come first; 0 is not removed.
	want := []int{1, 2, 0}
	if len(got) != len(want) {
		t.Fatalf("order = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("order = %v, want %v", got, want)
		}
	}

	// After the cooldown the address rejoins the normal rotation.
	rt.failedAt[0] = time.Now().Add(-2 * time.Hour)
	got = rt.addrOrder(3)
	want = []int{0, 1, 2}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("after cooldown order = %v, want %v", got, want)
		}
	}
}

func TestRecordAddrFailureAdvancesActive(t *testing.T) {
	u, err := url.Parse("https://upstream.example/")
	if err != nil {
		t.Fatal(err)
	}
	rt := newECHTransport(u, nil, func(string, ...any) {})
	rt.connectAddrs = []string{"a", "b", "c"}
	rt.active = 0

	rt.recordAddrFailure(0, "a", errors.New("timeout"))
	rt.mu.Lock()
	active := rt.active
	failed := !rt.failedAt[0].IsZero()
	rt.mu.Unlock()
	if active != 1 {
		t.Fatalf("active = %d, want 1 after active address failed", active)
	}
	if !failed {
		t.Fatal("failed address should be marked")
	}

	// Success clears the failure mark.
	rt.setActiveAddr(0)
	rt.mu.Lock()
	cleared := rt.failedAt[0].IsZero()
	rt.mu.Unlock()
	if !cleared {
		t.Fatal("successful handshake should clear the failure mark")
	}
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

// TestParallelDialUsesFastAddressWhileSlowHangs verifies adaptive hedging:
// the first (hanging) address must not hold the request for its full timeout
// when a later address is healthy.
func TestParallelDialUsesFastAddressWhileSlowHangs(t *testing.T) {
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

	// A listener that accepts TCP but never speaks TLS, emulating a hung peer.
	hangLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer hangLn.Close()
	go func() {
		for {
			c, err := hangLn.Accept()
			if err != nil {
				return
			}
			defer c.Close()
		}
	}()

	upstreamURL, _ := url.Parse("https://" + innerName + "/")
	rt := newECHTransport(upstreamURL, marshalECHConfigList([]echConfig{{
		ConfigID:     42,
		KEMID:        hpkeKEM_X25519_HKDF_SHA256,
		PublicKey:    priv.PublicKey().Bytes(),
		CipherSuites: defaultCipherSuites(),
		PublicName:   []byte(publicName),
	}}), func(string, ...any) {})
	rt.connectAddrs = []string{hangLn.Addr().String(), liveAddr}
	rt.dialTimeout = 3 * time.Second
	rt.tlsHandshakeTimeout = 3 * time.Second
	rt.dialHedge = 50 * time.Millisecond
	rt.SetTLSBase(&tls.Config{ServerName: innerName, RootCAs: roots})

	start := time.Now()
	req, _ := http.NewRequest(http.MethodGet, "https://"+innerName+"/", nil)
	resp, err := rt.RoundTrip(req)
	if err != nil {
		t.Fatalf("RoundTrip: %v", err)
	}
	resp.Body.Close()
	if elapsed := time.Since(start); elapsed > 1*time.Second {
		t.Fatalf("dial took %s; healthy address was not tried in parallel", elapsed)
	}
}

func TestCooldownExponentialBackoff(t *testing.T) {
	u, _ := url.Parse("https://upstream.example/")
	rt := newECHTransport(u, nil, func(string, ...any) {})
	rt.connectAddrs = []string{"a", "b"}
	rt.failoverCooldown = 10 * time.Second
	rt.failoverMaxCooldown = 100 * time.Second
	rt.active = 0

	want := []time.Duration{10 * time.Second, 20 * time.Second, 40 * time.Second, 80 * time.Second, 100 * time.Second}
	for i, w := range want {
		rt.recordAddrFailure(0, "a", errors.New("fail"))
		rt.mu.Lock()
		got := rt.cooldownUntil[0].Sub(rt.failedAt[0])
		rt.mu.Unlock()
		if got != w {
			t.Fatalf("failure %d: cooldown = %s, want %s", i+1, got, w)
		}
	}
	// Success resets failure count and cooldown.
	rt.markAddrHealthy(0)
	rt.mu.Lock()
	count := rt.failCount[0]
	until := rt.cooldownUntil[0]
	rt.mu.Unlock()
	if count != 0 || !until.IsZero() {
		t.Fatalf("healthy reset: count=%d until=%v", count, until)
	}
}

func TestHealthProbeClearsFailure(t *testing.T) {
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
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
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

	u, _ := url.Parse("https://" + innerName + "/")
	rt := newECHTransport(u, marshalECHConfigList([]echConfig{{
		ConfigID:     42,
		KEMID:        hpkeKEM_X25519_HKDF_SHA256,
		PublicKey:    priv.PublicKey().Bytes(),
		CipherSuites: defaultCipherSuites(),
		PublicName:   []byte(publicName),
	}}), func(string, ...any) {})
	rt.connectAddrs = []string{"127.0.0.1:1", srv.Listener.Addr().String()}
	rt.SetTLSBase(&tls.Config{ServerName: innerName, RootCAs: roots})
	rt.recordAddrFailure(0, rt.connectAddrs[0], errors.New("dead"))
	rt.recordAddrFailure(1, rt.connectAddrs[1], errors.New("dead"))

	rt.probeAllAddrs(context.Background(), 2*time.Second)
	// Probe is asynchronous; wait briefly for the healthy probe to clear index 1.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		rt.mu.Lock()
		ok := rt.failCount[1] == 0 && rt.cooldownUntil[1].IsZero()
		rt.mu.Unlock()
		if ok {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("healthy address failure state was not cleared by health probe")
}

// TestHealthyPrimaryDoesNotHedge verifies that a fast, healthy primary is
// dialled alone: backups are never started when the primary completes within
// the hedge delay.
func TestHealthyPrimaryDoesNotHedge(t *testing.T) {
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

	// A second live address that would also succeed if a backup were started.
	u, _ := url.Parse("https://" + innerName + "/")
	rt := newECHTransport(u, marshalECHConfigList([]echConfig{{
		ConfigID:     42,
		KEMID:        hpkeKEM_X25519_HKDF_SHA256,
		PublicKey:    priv.PublicKey().Bytes(),
		CipherSuites: defaultCipherSuites(),
		PublicName:   []byte(publicName),
	}}), func(string, ...any) {})
	rt.connectAddrs = []string{srv.Listener.Addr().String(), srv.Listener.Addr().String()}
	rt.dialHedge = 5 * time.Second
	rt.SetTLSBase(&tls.Config{ServerName: innerName, RootCAs: roots})

	start := time.Now()
	req, _ := http.NewRequest(http.MethodGet, "https://"+innerName+"/", nil)
	resp, err := rt.RoundTrip(req)
	if err != nil {
		t.Fatalf("RoundTrip: %v", err)
	}
	resp.Body.Close()
	if elapsed := time.Since(start); elapsed > 1*time.Second {
		t.Fatalf("healthy primary took %s; should not wait for hedge", elapsed)
	}
}

// TestAdaptiveHedgeUsesLearnedHandshakeTime checks the hedge delay grows with a
// slow but successful primary, and stays at the configured minimum for an
// unknown/fast one.
func TestAdaptiveHedgeUsesLearnedHandshakeTime(t *testing.T) {
	u, _ := url.Parse("https://upstream.example/")
	rt := newECHTransport(u, nil, func(string, ...any) {})
	rt.connectAddrs = []string{"a", "b"}
	rt.dialHedge = 500 * time.Millisecond
	rt.growAddrStateLocked(2)
	rt.dialEWMA[0] = 100 * time.Millisecond
	if got := rt.hedgeDelay(0); got != 500*time.Millisecond {
		t.Fatalf("fast primary hedge = %s, want 500ms minimum", got)
	}
	rt.dialEWMA[0] = 800 * time.Millisecond
	if got := rt.hedgeDelay(0); got != 1600*time.Millisecond {
		t.Fatalf("slow primary hedge = %s, want 1.6s", got)
	}
}

// TestImmediateFailureStartsBackupImmediately checks that an error (rather than
// a hang) advances to the next candidate without waiting for the hedge timer.
func TestImmediateFailureStartsBackupImmediately(t *testing.T) {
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
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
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

	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	dead := l.Addr().String()
	l.Close()

	u, _ := url.Parse("https://" + innerName + "/")
	rt := newECHTransport(u, marshalECHConfigList([]echConfig{{
		ConfigID:     42,
		KEMID:        hpkeKEM_X25519_HKDF_SHA256,
		PublicKey:    priv.PublicKey().Bytes(),
		CipherSuites: defaultCipherSuites(),
		PublicName:   []byte(publicName),
	}}), func(string, ...any) {})
	rt.connectAddrs = []string{dead, srv.Listener.Addr().String()}
	rt.dialHedge = 5 * time.Second
	rt.SetTLSBase(&tls.Config{ServerName: innerName, RootCAs: roots})

	start := time.Now()
	req, _ := http.NewRequest(http.MethodGet, "https://"+innerName+"/", nil)
	resp, err := rt.RoundTrip(req)
	if err != nil {
		t.Fatalf("RoundTrip: %v", err)
	}
	resp.Body.Close()
	if elapsed := time.Since(start); elapsed > 1*time.Second {
		t.Fatalf("immediate failure took %s; backup should start immediately", elapsed)
	}
}
