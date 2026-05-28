package main

import (
	"crypto/tls"
	"errors"
	"log"
	"net/http"
	"net/http/httputil"
	"net/url"
	"time"
)

// errECHNotAccepted is returned from VerifyConnection if a handshake somehow
// completes without ECH. crypto/tls already fails the handshake when ECH is
// rejected (it returns an *tls.ECHRejectionError), so this is a belt-and-braces
// assertion that makes the "mandatory ECH" guarantee explicit and local.
var errECHNotAccepted = errors.New("upstream did not accept Encrypted Client Hello")

// newProxy builds a reverse proxy that forwards every request to upstream over a
// TLS connection that must use ECH with the provided serialized ECHConfigList.
func newProxy(upstream *url.URL, echConfigList []byte) *httputil.ReverseProxy {
	transport := &http.Transport{
		Proxy:                 http.ProxyFromEnvironment,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          100,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: time.Second,
		TLSClientConfig: &tls.Config{
			// EncryptedClientHelloConfigList makes ECH mandatory: crypto/tls
			// only completes the handshake if ECH is negotiated, otherwise it
			// returns an error. MinVersion must be TLS 1.3 when ECH is set.
			MinVersion:                     tls.VersionTLS13,
			ServerName:                     upstream.Hostname(), // inner (real) SNI
			EncryptedClientHelloConfigList: echConfigList,
			VerifyConnection: func(cs tls.ConnectionState) error {
				if !cs.ECHAccepted {
					return errECHNotAccepted
				}
				return nil
			},
		},
	}

	return &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(upstream)
			pr.Out.Host = upstream.Host // route the upstream by its real authority
			pr.SetXForwarded()
		},
		Transport: transport,
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			log.Printf("proxy error: %s %s: %v", r.Method, r.URL.Path, err)
			http.Error(w, "anyech: upstream request failed", http.StatusBadGateway)
		},
	}
}
