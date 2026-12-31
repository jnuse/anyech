package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// dnsTypeHTTPS is the RR type code for HTTPS (SVCB-compatible) records.
const dnsTypeHTTPS = 65

// svcParamKeyECH is the SvcParamKey for "ech" (the ECHConfigList).
const svcParamKeyECH = 5

const defaultDoHURL = "https://cloudflare-dns.com/dns-query"

// dohOptions tunes the DNS-over-HTTPS client used for ECH config lookups.
type dohOptions struct {
	timeout             time.Duration
	maxIdleConns        int
	idleConnTimeout     time.Duration
	tlsHandshakeTimeout time.Duration
}

func defaultDoHOptions() dohOptions {
	return dohOptions{
		timeout:             10 * time.Second,
		maxIdleConns:        4,
		idleConnTimeout:     60 * time.Second,
		tlsHandshakeTimeout: 10 * time.Second,
	}
}

// newDoHClient builds the client used for ECH config lookups. It deliberately
// does not use http.DefaultClient: that one honours ProxyFromEnvironment, so in
// an environment with an HTTP proxy configured the DoH query (and therefore the
// real upstream name) would be sent through the proxy instead of straight to
// the resolver.
func newDoHClient(opts dohOptions) *http.Client {
	if opts.timeout <= 0 {
		opts.timeout = 10 * time.Second
	}
	if opts.maxIdleConns <= 0 {
		opts.maxIdleConns = 4
	}
	if opts.idleConnTimeout <= 0 {
		opts.idleConnTimeout = 60 * time.Second
	}
	if opts.tlsHandshakeTimeout <= 0 {
		opts.tlsHandshakeTimeout = 10 * time.Second
	}
	return &http.Client{
		Timeout: opts.timeout,
		Transport: &http.Transport{
			Proxy:                 nil,
			ForceAttemptHTTP2:     true,
			MaxIdleConns:          opts.maxIdleConns,
			IdleConnTimeout:       opts.idleConnTimeout,
			TLSHandshakeTimeout:   opts.tlsHandshakeTimeout,
			ExpectContinueTimeout: time.Second,
		},
	}
}

var errDNSParse = errors.New("malformed DNS message")

// fetchECHConfigListDNS resolves the HTTPS (type 65) record for name using the
// given DNS-over-HTTPS endpoint and returns the serialized ECHConfigList carried
// in its "ech" SvcParam.
func fetchECHConfigListDNS(ctx context.Context, dohURL, name string) ([]byte, error) {
	return fetchECHConfigListDNSWithOptions(ctx, dohURL, name, defaultDoHOptions())
}

func fetchECHConfigListDNSWithOptions(ctx context.Context, dohURL, name string, opts dohOptions) ([]byte, error) {
	query, err := buildHTTPSQuery(name)
	if err != nil {
		return nil, err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, dohURL, bytes.NewReader(query))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/dns-message")
	req.Header.Set("Accept", "application/dns-message")
	req.Header.Set("User-Agent", "anyech")

	client := newDoHClient(opts)
	defer client.CloseIdleConnections()
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("DoH resolver returned HTTP %d", resp.StatusCode)
	}
	msg, err := io.ReadAll(io.LimitReader(resp.Body, 65535))
	if err != nil {
		return nil, err
	}
	return parseHTTPSResponseECH(msg)
}

// buildHTTPSQuery encodes a DNS query message for the HTTPS record of name.
func buildHTTPSQuery(name string) ([]byte, error) {
	qname, err := encodeDNSName(name)
	if err != nil {
		return nil, err
	}
	msg := []byte{
		0x00, 0x00, // ID (0 is recommended for DoH cache friendliness)
		0x01, 0x00, // flags: RD=1
		0x00, 0x01, // QDCOUNT
		0x00, 0x00, // ANCOUNT
		0x00, 0x00, // NSCOUNT
		0x00, 0x00, // ARCOUNT
	}
	msg = append(msg, qname...)
	msg = append(msg, byte(dnsTypeHTTPS>>8), byte(dnsTypeHTTPS)) // QTYPE
	msg = append(msg, 0x00, 0x01)                                // QCLASS = IN
	return msg, nil
}

// encodeDNSName encodes a domain name into the DNS label wire format.
func encodeDNSName(name string) ([]byte, error) {
	name = strings.TrimSuffix(name, ".")
	var out []byte
	if name != "" {
		for _, label := range strings.Split(name, ".") {
			if len(label) == 0 || len(label) > 63 {
				return nil, fmt.Errorf("invalid DNS label in %q", name)
			}
			out = append(out, byte(len(label)))
			out = append(out, label...)
		}
	}
	return append(out, 0x00), nil
}

// parseHTTPSResponseECH parses a DNS response message and returns the ECHConfigList
// from the first HTTPS answer that carries an "ech" SvcParam.
func parseHTTPSResponseECH(msg []byte) ([]byte, error) {
	if len(msg) < 12 {
		return nil, errDNSParse
	}
	if rcode := msg[3] & 0x0F; rcode != 0 {
		return nil, fmt.Errorf("DNS query failed: RCODE %d", rcode)
	}
	qdCount := int(msg[4])<<8 | int(msg[5])
	anCount := int(msg[6])<<8 | int(msg[7])

	off := 12
	var err error
	for i := 0; i < qdCount; i++ {
		if off, err = skipName(msg, off); err != nil {
			return nil, err
		}
		off += 4 // QTYPE + QCLASS
		if off > len(msg) {
			return nil, errDNSParse
		}
	}

	for i := 0; i < anCount; i++ {
		if off, err = skipName(msg, off); err != nil {
			return nil, err
		}
		if off+10 > len(msg) {
			return nil, errDNSParse
		}
		rtype := uint16(msg[off])<<8 | uint16(msg[off+1])
		rdLen := int(msg[off+8])<<8 | int(msg[off+9])
		off += 10
		if off+rdLen > len(msg) {
			return nil, errDNSParse
		}
		rdata := msg[off : off+rdLen]
		off += rdLen
		if rtype != dnsTypeHTTPS {
			continue
		}
		if ech, ok := echFromSVCB(rdata); ok {
			return ech, nil
		}
	}
	return nil, errors.New("no ech SvcParam found in HTTPS DNS record")
}

// echFromSVCB extracts the "ech" SvcParam value from SVCB/HTTPS RDATA, which is
// SvcPriority (2 bytes), TargetName, then a sequence of SvcParams. Per RFC 9460
// the TargetName is uncompressed.
func echFromSVCB(rdata []byte) ([]byte, bool) {
	if len(rdata) < 2 {
		return nil, false
	}
	off, err := skipName(rdata, 2) // skip SvcPriority + TargetName
	if err != nil {
		return nil, false
	}
	for off+4 <= len(rdata) {
		key := uint16(rdata[off])<<8 | uint16(rdata[off+1])
		valLen := int(rdata[off+2])<<8 | int(rdata[off+3])
		off += 4
		if off+valLen > len(rdata) {
			return nil, false
		}
		val := rdata[off : off+valLen]
		off += valLen
		if key == svcParamKeyECH {
			return append([]byte(nil), val...), true
		}
	}
	return nil, false
}

// skipName advances past a DNS name (a sequence of length-prefixed labels ending
// in a zero octet, or a compression pointer) and returns the offset just after
// it. It does not follow pointers, which is sufficient for skipping.
func skipName(msg []byte, off int) (int, error) {
	for {
		if off >= len(msg) {
			return 0, errDNSParse
		}
		b := msg[off]
		switch {
		case b == 0:
			return off + 1, nil
		case b&0xC0 == 0xC0: // compression pointer: ends the name after 2 bytes
			if off+1 >= len(msg) {
				return 0, errDNSParse
			}
			return off + 2, nil
		case b&0xC0 != 0: // reserved label type
			return 0, errDNSParse
		default:
			off += int(b) + 1
		}
	}
}
