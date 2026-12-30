package main

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"reflect"
	"testing"
	"time"
)

func TestECHConfigListRoundTrip(t *testing.T) {
	in := echConfig{
		ConfigID:  7,
		KEMID:     hpkeKEM_X25519_HKDF_SHA256,
		PublicKey: bytes.Repeat([]byte{0xAB}, x25519PublicKeyLen),
		CipherSuites: []echCipherSuite{
			{KDFID: hpkeKDF_HKDF_SHA256, AEADID: hpkeAEAD_AES_128_GCM},
			{KDFID: hpkeKDF_HKDF_SHA256, AEADID: hpkeAEAD_ChaCha20Poly1305},
		},
		MaxNameLength: 42,
		PublicName:    []byte("public.example"),
	}

	got, err := parseECHConfigList(marshalECHConfigList([]echConfig{in}))
	if err != nil {
		t.Fatalf("parseECHConfigList: %v", err)
	}
	if len(got) != 1 {
		t.Fatalf("got %d configs, want 1", len(got))
	}
	if !reflect.DeepEqual(got[0], in) {
		t.Fatalf("round trip mismatch:\n got %+v\nwant %+v", got[0], in)
	}
}

func TestParseSkipsUnsupportedVersion(t *testing.T) {
	supported := echConfig{
		ConfigID:     1,
		KEMID:        hpkeKEM_X25519_HKDF_SHA256,
		PublicKey:    bytes.Repeat([]byte{0x01}, x25519PublicKeyLen),
		CipherSuites: defaultCipherSuites(),
		PublicName:   []byte("public.example"),
	}

	// Hand-build a list: one config with an unknown version, then a supported one.
	b := &tlsBuilder{}
	b.u16Prefixed(func(list *tlsBuilder) {
		list.u16(0xff00) // unsupported version
		list.u16Prefixed(func(c *tlsBuilder) { c.bytes([]byte("ignored contents")) })
		list.bytes(marshalECHConfig(supported))
	})

	got, err := parseECHConfigList(b.buf)
	if err != nil {
		t.Fatalf("parseECHConfigList: %v", err)
	}
	if len(got) != 1 || got[0].ConfigID != 1 {
		t.Fatalf("expected only the supported config, got %+v", got)
	}
}

func TestBuildECHConfigListValidation(t *testing.T) {
	tests := []struct {
		name    string
		source  []echConfig
		ov      echOverrides
		wantErr bool
	}{
		{name: "scratch needs key and sni", wantErr: true},
		{name: "scratch needs key", ov: echOverrides{outerSNI: "public.example"}, wantErr: true},
		{name: "scratch needs sni", ov: echOverrides{publicKey: bytes.Repeat([]byte{1}, 32)}, wantErr: true},
		{
			name:    "scratch ok",
			ov:      echOverrides{outerSNI: "public.example", publicKey: bytes.Repeat([]byte{1}, 32)},
			wantErr: false,
		},
		{
			name:    "wrong x25519 key length",
			ov:      echOverrides{outerSNI: "public.example", publicKey: []byte{1, 2, 3}},
			wantErr: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := buildECHConfigList(tt.source, tt.ov)
			if (err != nil) != tt.wantErr {
				t.Fatalf("buildECHConfigList err=%v, wantErr=%v", err, tt.wantErr)
			}
		})
	}
}

// TestECHHandshakeFromScratch proves that a config synthesized purely from the
// overridable outer SNI and HPKE public key is accepted by crypto/tls and that
// ECH is actually negotiated end-to-end.
func TestECHHandshakeFromScratch(t *testing.T) {
	priv := genX25519(t)

	list, err := buildECHConfigList(nil, echOverrides{
		outerSNI:  "public.example",
		publicKey: priv.PublicKey().Bytes(),
	})
	if err != nil {
		t.Fatalf("buildECHConfigList: %v", err)
	}

	assertECHHandshake(t, list, priv, "public.example")
}

// TestECHHandshakeWithKeyOverride proves the overrides actually replace the
// fields of a provided source config: the source carries the wrong key and
// public_name, and only the overrides make the handshake succeed.
func TestECHHandshakeWithKeyOverride(t *testing.T) {
	priv := genX25519(t)

	source := []echConfig{{
		ConfigID:     0,
		KEMID:        hpkeKEM_X25519_HKDF_SHA256,
		PublicKey:    bytes.Repeat([]byte{0x00}, x25519PublicKeyLen), // wrong key
		CipherSuites: defaultCipherSuites(),
		PublicName:   []byte("stale.example"), // wrong name
	}}

	list, err := buildECHConfigList(source, echOverrides{
		outerSNI:  "public.example",
		publicKey: priv.PublicKey().Bytes(),
	})
	if err != nil {
		t.Fatalf("buildECHConfigList: %v", err)
	}

	assertECHHandshake(t, list, priv, "public.example")
}

// assertECHHandshake runs a TLS 1.3 handshake over an in-memory pipe with the
// server configured to accept ECH using priv/publicName, and the client using
// the given serialized ECHConfigList. It fails unless ECH is accepted.
func assertECHHandshake(t *testing.T, clientECHList []byte, priv *ecdh.PrivateKey, publicName string) {
	t.Helper()

	const innerName = "secret.example"
	serverCert, rootCAs := selfSignedCert(t, innerName)

	// The server's ECH key config must match the client's config byte-for-byte.
	serverECHConfig := marshalECHConfig(echConfig{
		ConfigID:     0,
		KEMID:        hpkeKEM_X25519_HKDF_SHA256,
		PublicKey:    priv.PublicKey().Bytes(),
		CipherSuites: defaultCipherSuites(),
		PublicName:   []byte(publicName),
	})

	serverCfg := &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{serverCert},
		// Session tickets are post-handshake writes that would block forever on
		// the synchronous in-memory pipe; they are irrelevant to ECH here.
		SessionTicketsDisabled: true,
		EncryptedClientHelloKeys: []tls.EncryptedClientHelloKey{{
			Config:     serverECHConfig,
			PrivateKey: priv.Bytes(),
		}},
	}
	clientCfg := &tls.Config{
		MinVersion:                     tls.VersionTLS13,
		ServerName:                     innerName,
		RootCAs:                        rootCAs,
		EncryptedClientHelloConfigList: clientECHList,
	}

	clientConn, serverConn := net.Pipe()
	deadline := time.Now().Add(10 * time.Second)
	clientConn.SetDeadline(deadline)
	serverConn.SetDeadline(deadline)

	server := tls.Server(serverConn, serverCfg)
	client := tls.Client(clientConn, clientCfg)

	serverErr := make(chan error, 1)
	go func() { serverErr <- server.Handshake() }()

	if err := client.Handshake(); err != nil {
		t.Fatalf("client handshake: %v", err)
	}
	if err := <-serverErr; err != nil {
		t.Fatalf("server handshake: %v", err)
	}
	if !client.ConnectionState().ECHAccepted {
		t.Fatal("ECH was not accepted")
	}
	// Close the raw pipe ends directly. tls.Conn.Close sends a close_notify
	// alert with a 5s write deadline, which would block here because neither
	// side is reading the synchronous pipe after the handshake.
	clientConn.Close()
	serverConn.Close()
}

func genX25519(t *testing.T) *ecdh.PrivateKey {
	t.Helper()
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate X25519 key: %v", err)
	}
	return priv
}

func selfSignedCert(t *testing.T, name string) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	return selfSignedCertNames(t, name)
}

// selfSignedCertNames issues a self-signed certificate valid for every given
// name. ECH needs this: the outer handshake verifies the certificate against the
// ECH public_name, while the accepted inner handshake verifies it against the
// real name.
func selfSignedCertNames(t *testing.T, names ...string) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate cert key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: names[0]},
		DNSNames:              names,
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("create certificate: %v", err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse certificate: %v", err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(leaf)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv, Leaf: leaf}, pool
}
