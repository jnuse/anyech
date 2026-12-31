package main

import (
	"crypto/tls"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"testing"
	"time"
)

// TestInboundTLSSNIAllowList verifies the inbound listener rejects handshakes for
// names it was not configured for, so it cannot be used as an open TLS terminator.
func TestInboundTLSSNIAllowList(t *testing.T) {
	cert, _ := selfSignedCert(t, "anyech.test")
	in := newInboundTLSFromPolicy(&inboundPolicy{
		cert:  &cert,
		allow: map[string]bool{"anyech.test": true},
	})

	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	srv.TLS = in.config()
	srv.StartTLS()
	defer srv.Close()

	addr := srv.Listener.Addr().String()

	dial := func(sni string) error {
		d := &net.Dialer{Timeout: 5 * time.Second}
		c, err := tls.DialWithDialer(d, "tcp", addr, &tls.Config{
			ServerName:         sni,
			InsecureSkipVerify: true,
		})
		if err != nil {
			return err
		}
		c.Close()
		return nil
	}

	if err := dial("anyech.test"); err != nil {
		t.Fatalf("allowed SNI should handshake, got %v", err)
	}
	if err := dial("evil.test"); err == nil {
		t.Fatal("disallowed SNI should be rejected")
	}
	// A name-only allow list must still reject connections that carry no SNI:
	// otherwise the list would not actually pin anything.
	if err := dial(""); err == nil {
		t.Fatal("empty SNI should be rejected when only names are allowed")
	}
}

// TestInboundTLSAllowListWithIPAcceptsEmptySNI covers the IP-literal case:
// clients dialling an IP never send SNI, so an allow list containing that IP has
// to accept an empty ServerName or "https://127.0.0.1" could never work.
func TestInboundTLSAllowListWithIPAcceptsEmptySNI(t *testing.T) {
	cert, _ := selfSignedCertNames(t, "localhost", "127.0.0.1")
	in := newInboundTLSFromPolicy(&inboundPolicy{
		cert:          &cert,
		allow:         map[string]bool{"localhost": true, "127.0.0.1": true},
		allowEmptySNI: true,
	})

	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	srv.TLS = in.config()
	srv.StartTLS()
	defer srv.Close()
	addr := srv.Listener.Addr().String()

	// No SNI, as a client dialling the IP would do.
	c, err := tls.Dial("tcp", addr, &tls.Config{InsecureSkipVerify: true})
	if err != nil {
		t.Fatalf("empty SNI should be allowed when an IP is in the allow list: %v", err)
	}
	c.Close()

	// A disallowed name is still rejected.
	if _, err := tls.Dial("tcp", addr, &tls.Config{
		ServerName: "evil.test", InsecureSkipVerify: true,
	}); err == nil {
		t.Fatal("disallowed SNI should still be rejected")
	}
}

// TestInboundTLSNoAllowListAcceptsAny checks that omitting -sni-allow keeps the
// historical permissive behaviour.
func TestInboundTLSNoAllowListAcceptsAny(t *testing.T) {
	cert, _ := selfSignedCert(t, "anyech.test")
	in := newInboundTLSFromPolicy(&inboundPolicy{cert: &cert})

	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	srv.TLS = in.config()
	srv.StartTLS()
	defer srv.Close()

	c, err := tls.Dial("tcp", srv.Listener.Addr().String(), &tls.Config{
		ServerName:         "whatever.test",
		InsecureSkipVerify: true,
	})
	if err != nil {
		t.Fatalf("handshake with no allow list should succeed: %v", err)
	}
	c.Close()
}

// TestSetForwardedHeaders covers the two-hop accounting: the original scheme must
// survive, and a client must not be able to forge X-Forwarded-For unless it is
// itself a trusted peer.
func TestSetForwardedHeaders(t *testing.T) {
	_, loopback, _ := net.ParseCIDR("127.0.0.0/8")

	tests := []struct {
		name       string
		remoteAddr string
		trusted    []*net.IPNet
		tls        bool
		inHeader   map[string]string
		wantProto  string
		wantXFF    string
		wantNoFwd  bool // Forwarded header must be dropped
	}{
		{
			name:       "untrusted client keeps its own ip and gets derived scheme",
			remoteAddr: "203.0.113.9:1234",
			inHeader:   map[string]string{"X-Forwarded-For": "1.2.3.4", "X-Forwarded-Proto": "https"},
			tls:        false,
			wantProto:  "http",
			wantXFF:    "203.0.113.9",
			wantNoFwd:  true,
		},
		{
			name:       "trusted peer's proto is inherited",
			remoteAddr: "127.0.0.1:1234",
			trusted:    []*net.IPNet{loopback},
			inHeader:   map[string]string{"X-Forwarded-For": "198.51.100.7", "X-Forwarded-Proto": "https"},
			wantProto:  "https",
			wantXFF:    "198.51.100.7, 127.0.0.1",
		},
		{
			name:       "trusted peer without proto header",
			remoteAddr: "127.0.0.1:1234",
			trusted:    []*net.IPNet{loopback},
			tls:        true,
			wantProto:  "https",
			wantXFF:    "127.0.0.1",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			in := httptest.NewRequest(http.MethodGet, "http://inbound.test/x", nil)
			in.RemoteAddr = tt.remoteAddr
			in.Host = "inbound.test"
			if tt.tls {
				in.TLS = &tls.ConnectionState{HandshakeComplete: true}
			}
			for k, v := range tt.inHeader {
				in.Header.Set(k, v)
			}

			out := httptest.NewRequest(http.MethodGet, "https://upstream.test/x", nil)
			for k, v := range tt.inHeader {
				out.Header.Set(k, v)
			}
			out.Header.Set("Forwarded", "for=1.2.3.4")

			setForwardedHeaders(&httputil.ProxyRequest{In: in, Out: out}, tt.trusted)

			if got := out.Header.Get("X-Forwarded-Proto"); got != tt.wantProto {
				t.Errorf("X-Forwarded-Proto = %q, want %q", got, tt.wantProto)
			}
			if got := out.Header.Get("X-Forwarded-For"); got != tt.wantXFF {
				t.Errorf("X-Forwarded-For = %q, want %q", got, tt.wantXFF)
			}
			if tt.wantNoFwd && out.Header.Get("Forwarded") != "" {
				t.Errorf("Forwarded should have been dropped, got %q", out.Header.Get("Forwarded"))
			}
		})
	}
}

// httputilProxyRequest builds the minimal ProxyRequest that setForwardedHeaders
// needs (it only touches In and Out).
