package main

import (
	"crypto/tls"
	"errors"
	"fmt"
	"strings"
)

// inboundTLS holds the TLS config for the listener facing the browser. The
// browser reaches anyech with a *plaintext* SNI (that is the whole point: the hop
// into anyech reveals nothing but a public name), so the listener must accept
// only the names it was configured for. Otherwise anyech is an open proxy that
// will terminate TLS for any domain pointed at it.
type inboundTLS struct {
	allow map[string]bool // lowercased allowed SNI values; nil means "any"
	cert  *tls.Certificate
}

var errSNINotAllowed = errors.New("inbound SNI not allowed")

func newInboundTLS(certFile, keyFile string, allow []string) (*inboundTLS, error) {
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return nil, fmt.Errorf("load inbound certificate: %w", err)
	}
	t := &inboundTLS{cert: &cert}
	if len(allow) > 0 {
		t.allow = make(map[string]bool, len(allow))
		for _, name := range allow {
			if name = normalizeSNI(name); name != "" {
				t.allow[name] = true
			}
		}
		if len(t.allow) == 0 {
			return nil, errors.New("-sni-allow was given but contained no usable names")
		}
	}
	return t, nil
}

// config returns the server TLS config.
//
// The SNI check lives in GetConfigForClient because that callback is invoked on
// every handshake, including ones that carry no SNI at all. GetCertificate is
// not sufficient on its own: crypto/tls skips it when ServerName is empty and a
// static certificate is configured, which would let a no-SNI client through.
func (t *inboundTLS) config() *tls.Config {
	return &tls.Config{
		MinVersion: tls.VersionTLS13,
		// "h2" must be listed explicitly: net/http only wires up HTTP/2 for a
		// Server that has a TLSConfig when NextProtos contains it.
		NextProtos: []string{"h2", "http/1.1"},
		GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
			if !t.allowed(hello.ServerName) {
				return nil, fmt.Errorf("%w: %q", errSNINotAllowed, hello.ServerName)
			}
			return nil, nil // keep the original config
		},
		GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
			if !t.allowed(hello.ServerName) {
				return nil, fmt.Errorf("%w: %q", errSNINotAllowed, hello.ServerName)
			}
			return t.cert, nil
		},
	}
}

func (t *inboundTLS) allowed(serverName string) bool {
	if t.allow == nil {
		return true
	}
	return t.allow[normalizeSNI(serverName)]
}

func normalizeSNI(name string) string {
	return strings.ToLower(strings.TrimSuffix(name, "."))
}
