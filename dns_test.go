package main

import (
	"bytes"
	"reflect"
	"testing"
)

func TestEncodeDNSName(t *testing.T) {
	tests := []struct {
		name string
		want []byte
	}{
		{"tls-ech.dev", []byte{7, 't', 'l', 's', '-', 'e', 'c', 'h', 3, 'd', 'e', 'v', 0}},
		{"tls-ech.dev.", []byte{7, 't', 'l', 's', '-', 'e', 'c', 'h', 3, 'd', 'e', 'v', 0}},
		{"", []byte{0}},
	}
	for _, tt := range tests {
		got, err := encodeDNSName(tt.name)
		if err != nil {
			t.Fatalf("encodeDNSName(%q): %v", tt.name, err)
		}
		if !bytes.Equal(got, tt.want) {
			t.Fatalf("encodeDNSName(%q) = %v, want %v", tt.name, got, tt.want)
		}
	}
	if _, err := encodeDNSName(".."); err == nil {
		t.Fatal("expected error for empty label")
	}
}

// buildSVCBRDATA wraps an ECHConfigList into SVCB/HTTPS RDATA with priority 1,
// root TargetName, and (optionally) a preceding alpn SvcParam to exercise
// skipping earlier params. Mirrors the wire format anyech must parse.
func buildSVCBRDATA(ech []byte, withAlpn bool) []byte {
	var b []byte
	b = append(b, 0x00, 0x01) // SvcPriority
	b = append(b, 0x00)       // TargetName = "." (root)
	if withAlpn {
		alpn := []byte{0x02, 'h', '2'} // one alpn-id "h2"
		b = append(b, 0x00, 0x01)      // key 1 (alpn)
		b = append(b, byte(len(alpn)>>8), byte(len(alpn)))
		b = append(b, alpn...)
	}
	b = append(b, 0x00, byte(svcParamKeyECH)) // key 5 (ech)
	b = append(b, byte(len(ech)>>8), byte(len(ech)))
	b = append(b, ech...)
	return b
}

// buildDNSResponse builds a minimal DNS response: header (1 question, n answers),
// the echoed question, and one answer RR carrying rdata of the given type.
func buildDNSResponse(qname string, rtype uint16, rdata []byte) []byte {
	q, _ := encodeDNSName(qname)
	msg := []byte{
		0x00, 0x00, // ID
		0x81, 0x80, // flags: QR=1, RD=1, RA=1, RCODE=0
		0x00, 0x01, // QDCOUNT
		0x00, 0x01, // ANCOUNT
		0x00, 0x00, 0x00, 0x00,
	}
	msg = append(msg, q...)
	msg = append(msg, byte(rtype>>8), byte(rtype), 0x00, 0x01) // QTYPE, QCLASS
	// Answer: NAME via compression pointer to the question name at offset 12.
	msg = append(msg, 0xC0, 0x0C)
	msg = append(msg, byte(rtype>>8), byte(rtype)) // TYPE
	msg = append(msg, 0x00, 0x01)                  // CLASS IN
	msg = append(msg, 0x00, 0x00, 0x01, 0x2C)      // TTL 300
	msg = append(msg, byte(len(rdata)>>8), byte(len(rdata)))
	msg = append(msg, rdata...)
	return msg
}

func TestParseHTTPSResponseECH(t *testing.T) {
	// A representative ECHConfigList (tls-ech.dev's published value).
	ech, err := decodeBase64("AEn+DQBFKwAgACABWIHUGj4u+PIggYXcR5JF0gYk3dCRioBW8uJq9H4mKAAIAAEAAQABAANAEnB1YmxpYy50bHMtZWNoLmRldgAA")
	if err != nil {
		t.Fatalf("decode fixture: %v", err)
	}

	for _, withAlpn := range []bool{false, true} {
		rdata := buildSVCBRDATA(ech, withAlpn)
		if got, ok := echFromSVCB(rdata); !ok || !bytes.Equal(got, ech) {
			t.Fatalf("echFromSVCB(withAlpn=%v) ok=%v match=%v", withAlpn, ok, bytes.Equal(got, ech))
		}
		msg := buildDNSResponse("tls-ech.dev", dnsTypeHTTPS, rdata)
		got, err := parseHTTPSResponseECH(msg)
		if err != nil {
			t.Fatalf("parseHTTPSResponseECH(withAlpn=%v): %v", withAlpn, err)
		}
		if !bytes.Equal(got, ech) {
			t.Fatalf("parsed ECH mismatch (withAlpn=%v)", withAlpn)
		}
		// The fetched bytes must be a valid ECHConfigList our parser accepts.
		if _, err := parseECHConfigList(got); err != nil {
			t.Fatalf("parseECHConfigList on fetched bytes: %v", err)
		}
	}
}

func TestParseHTTPSResponseErrors(t *testing.T) {
	ech := []byte{0x00, 0x03, 0xfe, 0x0d, 0x00} // contents irrelevant for these cases

	t.Run("servfail rcode", func(t *testing.T) {
		msg := buildDNSResponse("x.test", dnsTypeHTTPS, buildSVCBRDATA(ech, false))
		msg[3] = 0x82 // RCODE 2 = SERVFAIL
		if _, err := parseHTTPSResponseECH(msg); err == nil {
			t.Fatal("expected error on SERVFAIL")
		}
	})

	t.Run("no ech param", func(t *testing.T) {
		// SVCB RDATA with only an alpn param, no ech.
		rdata := []byte{0x00, 0x01, 0x00, 0x00, 0x01, 0x00, 0x03, 0x02, 'h', '2'}
		msg := buildDNSResponse("x.test", dnsTypeHTTPS, rdata)
		if _, err := parseHTTPSResponseECH(msg); err == nil {
			t.Fatal("expected error when no ech SvcParam present")
		}
	})

	t.Run("wrong rr type ignored", func(t *testing.T) {
		// Answer is type A (1), not HTTPS — should report no ech found.
		msg := buildDNSResponse("x.test", 1, []byte{1, 2, 3, 4})
		if _, err := parseHTTPSResponseECH(msg); err == nil {
			t.Fatal("expected error when no HTTPS answer present")
		}
	})

	t.Run("truncated", func(t *testing.T) {
		if _, err := parseHTTPSResponseECH([]byte{0x00, 0x00}); err == nil {
			t.Fatal("expected error on short message")
		}
	})
}

func TestBuildHTTPSQuery(t *testing.T) {
	q, err := buildHTTPSQuery("tls-ech.dev")
	if err != nil {
		t.Fatalf("buildHTTPSQuery: %v", err)
	}
	want := append([]byte{
		0x00, 0x00, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	}, []byte{7, 't', 'l', 's', '-', 'e', 'c', 'h', 3, 'd', 'e', 'v', 0}...)
	want = append(want, 0x00, 0x41, 0x00, 0x01) // QTYPE=65, QCLASS=IN
	if !reflect.DeepEqual(q, want) {
		t.Fatalf("buildHTTPSQuery mismatch:\n got %v\nwant %v", q, want)
	}
}
