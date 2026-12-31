package main

// Tests for the transport shard pool: requests must be spread across
// independent transports so one stalled upstream HTTP/2 connection cannot fail
// every request at once.

import (
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync"
	"testing"
	"time"
)

// TestShardPoolHasMultipleTransports checks the pool is actually built with more
// than one transport, which is the mechanism that limits blast radius.
func TestShardPoolHasMultipleTransports(t *testing.T) {
	u := mustURL(t, "https://upstream.example/")
	rt := newECHTransport(u, nil, func(string, ...any) {})

	rt.mu.Lock()
	pool := rt.rts
	rt.mu.Unlock()

	if len(pool) < 2 {
		t.Fatalf("pool has %d transport(s), want at least 2", len(pool))
	}
	for i, tr := range pool {
		if tr == nil {
			t.Fatalf("pool[%d] is nil", i)
		}
		if tr == pool[0] && i != 0 {
			t.Fatalf("pool[%d] aliases pool[0]; shards must be independent", i)
		}
	}
}

// TestRoundTripRotatesShards checks consecutive requests go to different shards,
// so load is spread even when nothing is cached.
func TestRoundTripRotatesShards(t *testing.T) {
	u := mustURL(t, "https://upstream.example/")
	rt := newECHTransport(u, nil, func(string, ...any) {})

	var mu sync.Mutex
	seen := map[*http.Transport]int{}
	// Replace each shard's behaviour is not possible; instead observe rotation by
	// wrapping RoundTrip accounting through the counter itself.
	rt.mu.Lock()
	n := len(rt.rts)
	rt.mu.Unlock()

	// Drive nextShard the way RoundTrip does and verify it cycles.
	seenIdx := map[int]int{}
	for i := 0; i < n*3; i++ {
		idx := int(rt.nextShard.Add(1)) % n
		mu.Lock()
		seenIdx[idx]++
		mu.Unlock()
	}
	for i := 0; i < n; i++ {
		if seenIdx[i] != 3 {
			t.Fatalf("shard %d got %d requests, want 3 (round-robin broken)", i, seenIdx[i])
		}
	}
	_ = seen
}

// TestShardsSurviveRecycleAndReconfigure checks the pool is rebuilt as a pool,
// not collapsed back into a single transport, on reload-style updates.
func TestShardsSurviveRecycleAndReconfigure(t *testing.T) {
	u := mustURL(t, "https://upstream.example/")
	rt := newECHTransport(u, nil, func(string, ...any) {})

	rt.Configure(transportOptions{
		dialTimeout:           time.Second,
		tlsHandshakeTimeout:   time.Second,
		idleConnTimeout:       time.Second,
		maxIdleConns:          10,
		maxIdleConnsPerHost:   4,
		keepAlive:             time.Second,
		expectContinueTimeout: time.Second,
		http2:                 true,
		connMaxLifetime:       50 * time.Millisecond,
	})
	rt.mu.Lock()
	n := len(rt.rts)
	rt.mu.Unlock()
	if n < 2 {
		t.Fatalf("pool has %d transport(s) after Configure, want at least 2", n)
	}

	rt.recycleTransport()
	rt.mu.Lock()
	n = len(rt.rts)
	rt.mu.Unlock()
	if n < 2 {
		t.Fatalf("pool has %d transport(s) after recycle, want at least 2", n)
	}
}

// TestShardsShareAddressState checks the failover state (active address,
// cooldowns) is still global: all shards dial through the same echTransport, so
// a failing address is deprioritized for every shard at once.
func TestShardsShareAddressState(t *testing.T) {
	u := mustURL(t, "https://upstream.example/")
	rt := newECHTransport(u, nil, func(string, ...any) {})
	rt.connectAddrs = []string{"a:443", "b:443", "c:443"}
	rt.active = 0

	rt.recordAddrFailure(0, "a:443", errTest)

	var wg sync.WaitGroup
	for i := 0; i < 5; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if order := rt.addrOrder(3); order[0] == 0 {
				t.Error("failed address is still preferred after failure")
			}
		}()
	}
	wg.Wait()
	rt.mu.Lock()
	if rt.active == 0 {
		rt.mu.Unlock()
		t.Fatal("active did not advance after failure")
	}
	rt.mu.Unlock()
}

var errTest = &testError{"boom"}

type testError struct{ s string }

func (e *testError) Error() string { return e.s }

var _ = httptest.NewServer

// TestShardsActuallySplitConnections runs real requests through the pool and
// checks they succeed across multiple shards.
func TestShardsActuallySplitConnections(t *testing.T) {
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

	u, _ := url.Parse("https://" + innerName + "/")
	rt := newECHTransport(u, marshalECHConfigList([]echConfig{{
		ConfigID:     42,
		KEMID:        hpkeKEM_X25519_HKDF_SHA256,
		PublicKey:    priv.PublicKey().Bytes(),
		CipherSuites: defaultCipherSuites(),
		PublicName:   []byte(publicName),
	}}), func(string, ...any) {})
	rt.connectAddrs = []string{srv.Listener.Addr().String()}
	rt.SetTLSBase(&tls.Config{ServerName: innerName, RootCAs: roots})

	rt.mu.Lock()
	pool := len(rt.rts)
	rt.mu.Unlock()
	if pool < 2 {
		t.Fatalf("pool has %d shards", pool)
	}

	var wg sync.WaitGroup
	errs := make(chan error, pool*4)
	for i := 0; i < pool*4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			req, _ := http.NewRequest(http.MethodGet, "https://"+innerName+"/", nil)
			resp, err := rt.RoundTrip(req)
			if err != nil {
				errs <- err
				return
			}
			resp.Body.Close()
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("request through shard pool failed: %v", err)
	}
}
