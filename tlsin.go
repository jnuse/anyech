package main

import (
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync/atomic"
)

// inboundTLS holds the TLS config for the listener facing the browser. The
// browser reaches anyech with a *plaintext* SNI (that is the whole point: the hop
// into anyech reveals nothing but a public name), so the listener must accept
// only the names it was configured for. Otherwise anyech is an open proxy that
// will terminate TLS for any domain pointed at it.
//
// The certificate and the allow list live in an immutable inboundPolicy behind an
// atomic pointer, so a reload can swap both while handshakes are in flight.
//
// This indirection is not optional. http.Server.ServeTLS clones srv.TLSConfig and
// hands the clone to tls.NewListener, which uses that clone for every Accept, so
// assigning srv.TLSConfig during a reload never reaches the listener. The config
// returned from GetConfigForClient is the one place a live handshake can still be
// influenced, and the closures installed here read the pointer, which the clone
// shares.
type inboundTLS struct {
	policy atomic.Pointer[inboundPolicy]
}

// inboundPolicy is one complete, immutable snapshot of the inbound TLS settings.
// Every field must be treated as read-only once published, since handshakes read
// it concurrently.
type inboundPolicy struct {
	cert *tls.Certificate

	// minVersion is the minimum TLS version accepted on the inbound listener.
	minVersion uint16

	// allow holds lowercased allowed SNI values. nil means "any".
	allow map[string]bool

	// allowEmptySNI permits handshakes that carry no SNI. This is required for
	// clients dialling an IP literal, which never send one.
	allowEmptySNI bool
}

var errSNINotAllowed = errors.New("inbound SNI not allowed")

func newInboundTLS(certFile, keyFile string, allow []string) (*inboundTLS, error) {
	return newInboundTLSWithMinVersion(certFile, keyFile, allow, tls.VersionTLS13)
}

func newInboundTLSWithMinVersion(certFile, keyFile string, allow []string, minVersion uint16) (*inboundTLS, error) {
	p, err := loadInboundPolicyWithMinVersion(certFile, keyFile, allow, minVersion)
	if err != nil {
		return nil, err
	}
	t := &inboundTLS{}
	t.policy.Store(p)
	return t, nil
}

// newInboundTLSFromPolicy builds an inboundTLS from an already-resolved policy.
// Production code loads policies from files; tests use this to avoid touching
// disk.
func newInboundTLSFromPolicy(p *inboundPolicy) *inboundTLS {
	t := &inboundTLS{}
	t.policy.Store(p)
	return t
}

// loadInboundPolicy validates the inputs and builds a policy. It is the single
// place the allow list is interpreted, so a reload cannot accept something
// startup would have rejected.
func loadInboundPolicy(certFile, keyFile string, allow []string) (*inboundPolicy, error) {
	return loadInboundPolicyWithMinVersion(certFile, keyFile, allow, tls.VersionTLS13)
}

func loadInboundPolicyWithMinVersion(certFile, keyFile string, allow []string, minVersion uint16) (*inboundPolicy, error) {
	if minVersion == 0 {
		minVersion = tls.VersionTLS13
	}
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return nil, fmt.Errorf("load inbound certificate: %w", err)
	}
	p := &inboundPolicy{cert: &cert, minVersion: minVersion}
	// nil means "no allow list was configured, accept any name". A non-nil but
	// empty list means one *was* configured and yielded nothing usable, which
	// must be an error: treating it as "accept any" would silently turn a
	// mangled sni-allow into an open TLS terminator.
	if allow != nil {
		p.allow = make(map[string]bool, len(allow))
		for _, name := range allow {
			if name = normalizeSNI(name); name != "" {
				p.allow[name] = true
				// Accepting an IP in the allow list implies clients will dial that
				// IP, and such clients send no SNI.
				if net.ParseIP(name) != nil {
					p.allowEmptySNI = true
				}
			}
		}
		if len(p.allow) == 0 {
			return nil, errors.New("-sni-allow was given but contained no usable names")
		}
	}
	return p, nil
}

// Reload installs a new certificate and allow list, leaving the listener and its
// bound socket untouched. Existing connections keep the certificate they
// negotiated; the next handshake uses the new one.
//
// Nothing is published unless the inputs are valid, so a bad reload (a typo in a
// certificate path, an allow list with no usable names) leaves the previous
// configuration serving traffic rather than failing open or closed.
func (t *inboundTLS) Reload(certFile, keyFile string, allow []string) error {
	return t.ReloadWithMinVersion(certFile, keyFile, allow, tls.VersionTLS13)
}

func (t *inboundTLS) ReloadWithMinVersion(certFile, keyFile string, allow []string, minVersion uint16) error {
	p, err := loadInboundPolicyWithMinVersion(certFile, keyFile, allow, minVersion)
	if err != nil {
		return err
	}
	t.policy.Store(p)
	return nil
}

// current returns the live policy. It is never nil once the server is running.
func (t *inboundTLS) current() *inboundPolicy { return t.policy.Load() }

// config returns the server TLS config.
//
// The SNI check lives in GetConfigForClient because that callback is invoked on
// every handshake, including ones that carry no SNI at all. GetCertificate is
// not sufficient on its own: crypto/tls skips it when ServerName is empty and a
// static certificate is configured, which would let a no-SNI client through.
//
// GetConfigForClient returns a config rather than (nil, nil) so the certificate
// comes from the same snapshot the allow list was read from: a reload between the
// two callbacks cannot produce a handshake that was authorised under one policy
// and served under another.
func (t *inboundTLS) config() *tls.Config {
	minVersion := uint16(tls.VersionTLS13)
	if p := t.current(); p != nil && p.minVersion != 0 {
		minVersion = p.minVersion
	}
	return &tls.Config{
		MinVersion: minVersion,
		// "h2" must be listed explicitly: net/http only wires up HTTP/2 for a
		// Server that has a TLSConfig when NextProtos contains it.
		NextProtos: []string{"h2", "http/1.1"},
		GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
			p := t.current()
			if !p.allowed(hello.ServerName) {
				return nil, fmt.Errorf("%w: %q", errSNINotAllowed, hello.ServerName)
			}
			return &tls.Config{
				MinVersion:   p.minVersion,
				NextProtos:   []string{"h2", "http/1.1"},
				Certificates: []tls.Certificate{*p.cert},
			}, nil
		},
	}
}

// allowed reports whether a handshake for serverName may proceed.
//
// A client connecting to an IP literal sends no SNI at all (RFC 6066 forbids IP
// addresses in server_name), so an empty ServerName is accepted as long as one of
// the configured names is itself an IP. Otherwise refusing empty SNI would make
// "https://127.0.0.1" impossible to use while adding no real protection: the
// certificate still has to match the address the client dialled.
func (p *inboundPolicy) allowed(serverName string) bool {
	if p.allow == nil {
		return true
	}
	if serverName == "" {
		return p.allowEmptySNI
	}
	return p.allow[normalizeSNI(serverName)]
}

func normalizeSNI(name string) string {
	// Trim space as well as a trailing dot: names arrive both from the command
	// line and from the config file, and the allow list must not silently gain a
	// member that can never match a real SNI.
	return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(name), "."))
}
