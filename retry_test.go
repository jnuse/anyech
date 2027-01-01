package main

// Tests for idempotent request replay on connection-level failures.

import (
	"bytes"
	"crypto/tls"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
)

// TestIsRetryableError checks which errors trigger a retry.
func TestIsRetryableError(t *testing.T) {
	cases := map[string]bool{
		"http2: client connection lost":             true,
		"http2: timeout awaiting response headers":  true,
		"http2: no cached connection was available": true,
		"dial tcp 1.2.3.4:443: connection refused":  false,
		"context canceled":                          false,
		"some other upstream 500 reason":            false,
	}
	for msg, want := range cases {
		if got := isRetryableError(ioError(msg)); got != want {
			t.Fatalf("isRetryableError(%q) = %v, want %v", msg, got, want)
		}
	}
	if isRetryableError(nil) {
		t.Fatal("nil error must not be retryable")
	}
}

type ioError string

func (e ioError) Error() string { return string(e) }

// TestCanReplayMethodsAndBodies checks the replay policy: only idempotent
// requests whose body is small or absent may be resent.
func TestCanReplayMethodsAndBodies(t *testing.T) {
	u := mustURL(t, "https://upstream.example/")
	rt := newECHTransport(u, nil, func(string, ...any) {})

	cases := []struct {
		name string
		req  *http.Request
		want bool
	}{
		{"get no body", &http.Request{Method: "GET", Body: nil, ContentLength: 0}, true},
		{"get with nil body", &http.Request{Method: "HEAD"}, true},
		{"post no body", &http.Request{Method: "POST", ContentLength: 0}, false},
		{"doh post small", func() *http.Request {
			r, _ := http.NewRequest("POST", "https://upstream.example/", bytes.NewReader([]byte("dnspayload")))
			r.Header.Set("Content-Type", "application/dns-message")
			return r
		}(), true},
		{"doh post with charset", func() *http.Request {
			r, _ := http.NewRequest("POST", "https://upstream.example/", bytes.NewReader([]byte("dnspayload")))
			r.Header.Set("Content-Type", "application/dns-message; charset=binary")
			return r
		}(), true},
		{"normal post small", func() *http.Request {
			r, _ := http.NewRequest("POST", "https://upstream.example/", bytes.NewReader([]byte("formdata")))
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			return r
		}(), false},
		{"doh post huge", func() *http.Request {
			r, _ := http.NewRequest("POST", "https://upstream.example/", bytes.NewReader(make([]byte, maxReplayBody+1)))
			r.Header.Set("Content-Type", "application/dns-message")
			return r
		}(), false},
		{"doh post unknown length", func() *http.Request {
			r, _ := http.NewRequest("POST", "https://upstream.example/", bytes.NewReader([]byte("x")))
			r.Header.Set("Content-Type", "application/dns-message")
			r.ContentLength = -1
			return r
		}(), true},
		{"doh with GetBody", func() *http.Request {
			r, _ := http.NewRequest("POST", "https://upstream.example/", bytes.NewReader([]byte("x")))
			r.Header.Set("Content-Type", "application/dns-message")
			r.GetBody = func() (io.ReadCloser, error) {
				return io.NopCloser(bytes.NewReader([]byte("x"))), nil
			}
			return r
		}(), true},
	}
	for _, tc := range cases {
		if got := rt.canReplay(tc.req); got != tc.want {
			t.Fatalf("%s: canReplay = %v, want %v", tc.name, got, tc.want)
		}
	}
}

// TestDoHRequestIsRetriedOnAnotherShard is the core behaviour: a DoH POST whose
// first attempt fails with a connection-level error is resent and succeeds.
func TestDoHRequestIsRetriedOnAnotherShard(t *testing.T) {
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

	var hits atomic.Int32
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write([]byte("dns-answer"))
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

	// Replace the shard pool with one shard that always fails with a retryable
	// error and a healthy one, so the retry path is deterministic.
	rt.mu.Lock()
	rt.rts = []*http.Transport{
		newErrorTransport("http2: client connection lost"),
		rt.newTransportLocked(rt.list),
	}
	rt.mu.Unlock()

	q := dnsQueryBody("example.com")
	req, _ := http.NewRequest(http.MethodPost, "https://"+innerName+"/", bytes.NewReader(q))
	req.Header.Set("Content-Type", "application/dns-message")
	req.ContentLength = int64(len(q))

	// Ensure the first shard is chosen: nextShard starts at 0 and Add(1) = 1,
	// so with two shards it lands on index 1 (healthy). Set it so the first
	// attempt lands on shard 0 next.
	rt.nextShard.Store(1)
	resp, err := rt.RoundTrip(req)
	if err != nil {
		t.Fatalf("RoundTrip: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
	if hits.Load() != 1 {
		t.Fatalf("upstream saw %d requests, want 1 (retry succeeded)", hits.Load())
	}
}

// newErrorTransport returns a transport whose RoundTrip always fails with the
// given message, used to force the retry path.
func newErrorTransport(msg string) *http.Transport {
	tr := &http.Transport{}
	tr.RegisterProtocol("https", roundTripFunc(func(*http.Request) (*http.Response, error) {
		return nil, ioError(msg)
	}))
	return tr
}

// dnsQueryBody builds a minimal DNS query message for name.
func dnsQueryBody(name string) []byte {
	msg := make([]byte, 12)
	binary.BigEndian.PutUint16(msg[0:], 0x1234)
	binary.BigEndian.PutUint16(msg[2:], 0x0100) // RD
	binary.BigEndian.PutUint16(msg[4:], 1)      // QDCOUNT
	binary.BigEndian.PutUint16(msg[10:], 0)
	for _, label := range strings.Split(name, ".") {
		msg = append(msg, byte(len(label)))
		msg = append(msg, label...)
	}
	msg = append(msg, 0, 0, 1, 0, 1) // root, QTYPE A, QCLASS IN
	return msg
}

// TestBufferForReplayPreservesBody checks that buffering a small body makes it
// replayable without changing the bytes the first attempt sends, and that an
// oversized body is still forwarded intact (not truncated).
func TestBufferForReplayPreservesBody(t *testing.T) {
	u := mustURL(t, "https://upstream.example/")
	rt := newECHTransport(u, nil, func(string, ...any) {})

	original := []byte("dns-question-bytes")
	req, _ := http.NewRequest("POST", "https://upstream.example/", bytes.NewReader(original))
	req.Header.Set("Content-Type", "application/dns-message")
	req.ContentLength = int64(len(original))

	out, err := rt.bufferForReplay(req)
	if err != nil {
		t.Fatal(err)
	}
	got, _ := io.ReadAll(out.Body)
	if !bytes.Equal(got, original) {
		t.Fatalf("body changed after buffering: got %q, want %q", got, original)
	}
	if out.GetBody == nil {
		t.Fatal("GetBody is nil; request cannot be replayed")
	}
	again, _ := out.GetBody()
	got2, _ := io.ReadAll(again)
	if !bytes.Equal(got2, original) {
		t.Fatalf("replayed body = %q, want %q", got2, original)
	}

	// Oversized: must not be truncated.
	big := bytes.Repeat([]byte("z"), maxReplayBody+100)
	req2, _ := http.NewRequest("POST", "https://upstream.example/", bytes.NewReader(big))
	req2.Header.Set("Content-Type", "application/dns-message")
	req2.ContentLength = int64(len(big))
	req2.GetBody = nil // simulate a streamed body with no replay source
	out2, err := rt.bufferForReplay(req2)
	if err != nil {
		t.Fatal(err)
	}
	if out2.GetBody != nil {
		t.Fatal("oversized body got a GetBody; it should not be retryable")
	}
	got3, err := io.ReadAll(out2.Body)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got3, big) {
		t.Fatalf("oversized body was modified: got %d bytes, want %d", len(got3), len(big))
	}
}

// TestNonDoHPostIsNotRetried checks that a normal POST is never replayed, even
// if it fails with a connection error.
func TestNonDoHPostIsNotRetried(t *testing.T) {
	u := mustURL(t, "https://upstream.example/")
	rt := newECHTransport(u, nil, func(string, ...any) {})

	body := []byte("form=value")
	req, _ := http.NewRequest("POST", "https://upstream.example/", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.ContentLength = int64(len(body))

	if rt.canReplay(req) {
		t.Fatal("a form POST must not be considered replayable")
	}
	// And RoundTrip must surface the failure without a second attempt.
	rt.mu.Lock()
	rt.rts = []*http.Transport{newErrorTransport("http2: client connection lost")}
	rt.mu.Unlock()
	if _, err := rt.RoundTrip(req); err == nil {
		t.Fatal("expected an error")
	}
}

// TestRetryUsesFreshConnection checks that a replayable request whose first
// attempt fails on a connection-level error is retried on a freshly built
// transport, not on the pooled (possibly equally dead) connection that caused
// the failure.
func TestRetryUsesFreshConnection(t *testing.T) {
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

	var conns atomic.Int32
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write([]byte("dns-answer"))
	})
	srv := httptest.NewUnstartedServer(handler)
	srv.Config.ConnState = func(_ net.Conn, st http.ConnState) {
		if st == http.StateNew {
			conns.Add(1)
		}
	}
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

	bad := newErrorTransport("http2: client connection lost")
	rt.mu.Lock()
	rt.rts = []*http.Transport{bad, rt.newTransportLocked(rt.list), rt.newTransportLocked(rt.list)}
	rt.mu.Unlock()

	q := dnsQueryBody("example.com")
	req, _ := http.NewRequest(http.MethodPost, "https://"+innerName+"/", bytes.NewReader(q))
	req.Header.Set("Content-Type", "application/dns-message")
	req.ContentLength = int64(len(q))

	// Land the first attempt on shard 0 (the failing one).
	rt.nextShard.Store(2)
	resp, err := rt.RoundTrip(req)
	if err != nil {
		t.Fatalf("RoundTrip: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}

	rt.mu.Lock()
	now := rt.rts[0]
	rt.mu.Unlock()
	if now == bad {
		t.Fatal("the failed shard was not retired")
	}
	if conns.Load() != 1 {
		t.Fatalf("upstream saw %d new connections, want exactly 1 (the fresh retry connection)", conns.Load())
	}
}

// TestRetiringOneShardLeavesOthersAlone checks that retiring a failed shard does
// not rebuild the whole pool, so healthy shards keep their connections.
func TestRetiringOneShardLeavesOthersAlone(t *testing.T) {
	u := mustURL(t, "https://upstream.example/")
	rt := newECHTransport(u, nil, func(string, ...any) {})
	rt.mu.Lock()
	before1, before2 := rt.rts[1], rt.rts[2]
	bad := rt.rts[0]
	rt.mu.Unlock()

	fresh := rt.retireShard(0, bad)
	if fresh == nil || fresh == bad {
		t.Fatal("retireShard did not return a new transport")
	}
	rt.mu.Lock()
	defer rt.mu.Unlock()
	if rt.rts[0] != fresh {
		t.Fatal("shard 0 was not replaced with the fresh transport")
	}
	if rt.rts[1] != before1 || rt.rts[2] != before2 {
		t.Fatal("healthy shards were altered")
	}
}

// TestNonRetryableErrorDoesNotRetireShard checks that a plain upstream error
// (not a connection-level fault) leaves the shard pool untouched.
func TestNonRetryableErrorDoesNotRetireShard(t *testing.T) {
	u := mustURL(t, "https://upstream.example/")
	rt := newECHTransport(u, nil, func(string, ...any) {})
	rt.mu.Lock()
	rt.rts = []*http.Transport{newErrorTransport("some upstream error")}
	before := rt.rts[0]
	rt.mu.Unlock()

	req, _ := http.NewRequest("GET", "https://upstream.example/", nil)
	if _, err := rt.RoundTrip(req); err == nil {
		t.Fatal("expected an error")
	}
	rt.mu.Lock()
	defer rt.mu.Unlock()
	if rt.rts[0] != before {
		t.Fatal("shard was retired for a non-connection-level error")
	}
}
