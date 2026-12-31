package main

import (
	"crypto/ecdsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// pemEncode wraps DER in a PEM block.
func pemEncode(kind string, der []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: der})
}

// marshalECPrivateKey re-encodes the test certificate's ECDSA key so it can be
// written to a key file and reloaded through tls.LoadX509KeyPair.
func marshalECPrivateKey(key any) ([]byte, error) {
	priv, ok := key.(*ecdsa.PrivateKey)
	if !ok {
		return nil, errors.New("test key is not ECDSA")
	}
	return x509.MarshalECPrivateKey(priv)
}

// isSNIRejection reports whether err is the listener refusing an SNI, as opposed
// to any other handshake failure.
func isSNIRejection(err error) bool {
	return err != nil && errors.Is(err, errSNINotAllowed) ||
		(err != nil && strings.Contains(err.Error(), "not allowed"))
}

// writePEMPair writes a certificate and key to disk so they can be reloaded the
// way the server does, from files.
func writePEMPair(t *testing.T, dir, name string, cert tls.Certificate) (certPath, keyPath string) {
	t.Helper()
	leaf := cert.Leaf
	if leaf == nil {
		t.Fatal("test certificate has no parsed leaf")
	}
	certPath = filepath.Join(dir, name+".pem")
	keyPath = filepath.Join(dir, name+"-key.pem")

	certPEM := pemEncode("CERTIFICATE", cert.Certificate[0])
	keyDER, err := marshalECPrivateKey(cert.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	keyPEM := pemEncode("EC PRIVATE KEY", keyDER)

	if err := os.WriteFile(certPath, certPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, keyPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	return certPath, keyPath
}

// dialSNI performs a handshake against addr with the given SNI and reports the
// certificate offered, or the error.
func dialSNI(addr, sni string) (*tls.ConnectionState, error) {
	c, err := tls.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second}, "tcp", addr, &tls.Config{
		ServerName:         sni,
		InsecureSkipVerify: true,
	})
	if err != nil {
		return nil, err
	}
	defer c.Close()
	st := c.ConnectionState()
	return &st, nil
}

// TestInboundTLSReloadSwapsCertificateAndAllowList is the core requirement: a
// reload must change both the served certificate and the accepted SNI set,
// without rebinding the listener.
func TestInboundTLSReloadSwapsCertificateAndAllowList(t *testing.T) {
	certA, _ := selfSignedCert(t, "a.test")
	certB, _ := selfSignedCert(t, "b.test")
	dir := t.TempDir()
	aCert, aKey := writePEMPair(t, dir, "a", certA)
	bCert, bKey := writePEMPair(t, dir, "b", certB)

	in, err := newInboundTLS(aCert, aKey, []string{"a.test"})
	if err != nil {
		t.Fatal(err)
	}

	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	srv.TLS = in.config()
	srv.StartTLS()
	defer srv.Close()
	addr := srv.Listener.Addr().String()

	// Before reload: a.test is served, b.test is refused.
	if st, err := dialSNI(addr, "a.test"); err != nil {
		t.Fatalf("a.test should handshake before reload: %v", err)
	} else if cn := st.PeerCertificates[0].Subject.CommonName; cn != "a.test" {
		t.Fatalf("served certificate CN = %q, want a.test", cn)
	}
	if _, err := dialSNI(addr, "b.test"); err == nil {
		t.Fatal("b.test should be refused before reload")
	}

	// Reload: new certificate, new allow list. The listener is untouched.
	if err := in.Reload(bCert, bKey, []string{"b.test"}); err != nil {
		t.Fatalf("Reload: %v", err)
	}

	// After reload: b.test is served with the new certificate, a.test is refused.
	st, err := dialSNI(addr, "b.test")
	if err != nil {
		t.Fatalf("b.test should handshake after reload: %v", err)
	}
	if cn := st.PeerCertificates[0].Subject.CommonName; cn != "b.test" {
		t.Fatalf("served certificate CN = %q, want b.test (old certificate still in use)", cn)
	}
	if _, err := dialSNI(addr, "a.test"); err == nil {
		t.Fatal("a.test must be refused after the allow list changed")
	}
	// The reason is server-side only (the client just sees "tls: internal
	// error"), so assert it directly against the policy.
	if in.current().allowed("a.test") {
		t.Fatal("a.test should no longer be in the allow list")
	}
}

// TestInboundTLSReloadRejectsBadInput ensures a reload with an unreadable
// certificate leaves the previous, working configuration in place. Reload must be
// all-or-nothing: a typo in a path must not take the listener down.
func TestInboundTLSReloadRejectsBadInput(t *testing.T) {
	cert, _ := selfSignedCert(t, "a.test")
	dir := t.TempDir()
	aCert, aKey := writePEMPair(t, dir, "a", cert)

	in, err := newInboundTLS(aCert, aKey, []string{"a.test"})
	if err != nil {
		t.Fatal(err)
	}

	// Missing key file.
	if err := in.Reload(aCert, filepath.Join(dir, "nope.pem"), []string{"b.test"}); err == nil {
		t.Fatal("Reload should fail when the key cannot be read")
	}
	// A list that yields no usable names is a configuration error, exactly as at
	// startup. (A nil list is a legitimate "accept any name", matching startup.)
	// Mirror the real call path, which splits the config value before reloading.
	if err := in.Reload(aCert, aKey, splitList("  , ,")); err == nil {
		t.Fatal("Reload should fail when the allow list has no usable names")
	}

	// The original policy must still be fully intact.
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	srv.TLS = in.config()
	srv.StartTLS()
	defer srv.Close()
	addr := srv.Listener.Addr().String()

	if _, err := dialSNI(addr, "a.test"); err != nil {
		t.Fatalf("a.test should still handshake after failed reloads: %v", err)
	}
	if _, err := dialSNI(addr, "b.test"); err == nil {
		t.Fatal("b.test must not be allowed: no failed reload may have taken effect")
	}
}

// TestInboundTLSReloadConcurrent hammers handshakes while the policy is swapped.
// Run under -race, this covers the atomic swap: a reader must always see one
// complete policy, never a half-installed set of fields.
func TestInboundTLSReloadConcurrent(t *testing.T) {
	certA, _ := selfSignedCert(t, "a.test")
	certB, _ := selfSignedCert(t, "b.test")
	dir := t.TempDir()
	aCert, aKey := writePEMPair(t, dir, "a", certA)
	bCert, bKey := writePEMPair(t, dir, "b", certB)

	in, err := newInboundTLS(aCert, aKey, []string{"a.test"})
	if err != nil {
		t.Fatal(err)
	}

	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	srv.TLS = in.config()
	srv.StartTLS()
	defer srv.Close()
	addr := srv.Listener.Addr().String()

	var wg sync.WaitGroup
	stop := make(chan struct{})

	// Readers: every handshake must succeed or fail cleanly; none may see a
	// certificate that does not match the name being allowed.
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				st, err := dialSNI(addr, "a.test")
				if err != nil {
					continue // rejected while the other policy was live: fine
				}
				if cn := st.PeerCertificates[0].Subject.CommonName; cn != "a.test" {
					t.Errorf("a.test accepted but certificate CN was %q", cn)
					return
				}
			}
		}()
	}

	// Writer: keep flipping the policy.
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < 40; i++ {
			if i%2 == 0 {
				if err := in.Reload(bCert, bKey, []string{"b.test"}); err != nil {
					t.Errorf("Reload: %v", err)
					return
				}
			} else {
				if err := in.Reload(aCert, aKey, []string{"a.test"}); err != nil {
					t.Errorf("Reload: %v", err)
					return
				}
			}
		}
		close(stop)
	}()

	wg.Wait()
}
