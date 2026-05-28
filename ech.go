package main

import (
	"errors"
	"fmt"
)

// ECH wire constants. The only ECHConfig version supported by crypto/tls is the
// final Encrypted Client Hello codepoint (0xfe0d). The HPKE primitives below are
// the ones crypto/tls implements for client-side ECH.
const (
	echVersion = 0xfe0d // draft-ietf-tls-esni-final / RFC ECH version

	hpkeKEM_X25519_HKDF_SHA256 = 0x0020
	hpkeKDF_HKDF_SHA256        = 0x0001
	hpkeAEAD_AES_128_GCM       = 0x0001
	hpkeAEAD_ChaCha20Poly1305  = 0x0003

	x25519PublicKeyLen = 32
)

// echCipherSuite is an HPKE symmetric cipher suite (a KDF + AEAD pair).
type echCipherSuite struct {
	KDFID  uint16
	AEADID uint16
}

// echConfig is the decoded contents of a single ECHConfig within an
// ECHConfigList. Only version 0xfe0d is represented; other versions are dropped
// during parsing because crypto/tls cannot use them.
type echConfig struct {
	ConfigID      uint8
	KEMID         uint16
	PublicKey     []byte
	CipherSuites  []echCipherSuite
	MaxNameLength uint8
	PublicName    []byte
	// RawExtensions is the serialized extensions block, preserved verbatim so a
	// parsed config re-marshals byte-for-byte.
	RawExtensions []byte
}

// defaultCipherSuites are advertised when synthesizing a config from scratch.
func defaultCipherSuites() []echCipherSuite {
	return []echCipherSuite{
		{KDFID: hpkeKDF_HKDF_SHA256, AEADID: hpkeAEAD_AES_128_GCM},
		{KDFID: hpkeKDF_HKDF_SHA256, AEADID: hpkeAEAD_ChaCha20Poly1305},
	}
}

// parseECHConfigList decodes a serialized ECHConfigList, returning the configs
// of a supported version in order. Configs of other versions are skipped.
func parseECHConfigList(data []byte) ([]echConfig, error) {
	r := &tlsReader{buf: data}
	body, ok := r.readU16Prefixed()
	if !ok || !r.empty() {
		return nil, errMalformedECHConfigList
	}
	var configs []echConfig
	cr := &tlsReader{buf: body}
	for !cr.empty() {
		version, ok := cr.readU16()
		if !ok {
			return nil, errMalformedECHConfigList
		}
		contents, ok := cr.readU16Prefixed()
		if !ok {
			return nil, errMalformedECHConfigList
		}
		if version != echVersion {
			continue // unsupported version: keep the rest of the list usable
		}
		ec, err := parseECHConfigContents(contents)
		if err != nil {
			return nil, err
		}
		configs = append(configs, ec)
	}
	return configs, nil
}

func parseECHConfigContents(contents []byte) (echConfig, error) {
	var ec echConfig
	r := &tlsReader{buf: contents}
	var ok bool
	if ec.ConfigID, ok = r.readU8(); !ok {
		return ec, fieldErr("config_id")
	}
	if ec.KEMID, ok = r.readU16(); !ok {
		return ec, fieldErr("kem_id")
	}
	if ec.PublicKey, ok = r.readU16Prefixed(); !ok {
		return ec, fieldErr("public_key")
	}
	cs, ok := r.readU16Prefixed()
	if !ok {
		return ec, fieldErr("cipher_suites")
	}
	csr := &tlsReader{buf: cs}
	for !csr.empty() {
		var suite echCipherSuite
		if suite.KDFID, ok = csr.readU16(); !ok {
			return ec, fieldErr("cipher_suites.kdf_id")
		}
		if suite.AEADID, ok = csr.readU16(); !ok {
			return ec, fieldErr("cipher_suites.aead_id")
		}
		ec.CipherSuites = append(ec.CipherSuites, suite)
	}
	if ec.MaxNameLength, ok = r.readU8(); !ok {
		return ec, fieldErr("maximum_name_length")
	}
	if ec.PublicName, ok = r.readU8Prefixed(); !ok {
		return ec, fieldErr("public_name")
	}
	if ec.RawExtensions, ok = r.readU16Prefixed(); !ok {
		return ec, fieldErr("extensions")
	}
	if !r.empty() {
		return ec, fieldErr("trailing data")
	}
	return ec, nil
}

// echOverrides carries the user-supplied overrides applied to every config.
type echOverrides struct {
	outerSNI  string // public_name; "" means leave unchanged
	publicKey []byte // HPKE public key; nil means leave unchanged
}

func (o echOverrides) empty() bool {
	return o.outerSNI == "" && o.publicKey == nil
}

// buildECHConfigList assembles the effective serialized ECHConfigList offered to
// the upstream. When source is empty a single config is synthesized from
// defaults, in which case the overrides must supply both the outer SNI and the
// HPKE public key. When source is non-empty, the overrides replace the
// corresponding field in every config.
func buildECHConfigList(source []echConfig, ov echOverrides) ([]byte, error) {
	configs := source
	if len(configs) == 0 {
		configs = []echConfig{{
			ConfigID:     0,
			KEMID:        hpkeKEM_X25519_HKDF_SHA256,
			CipherSuites: defaultCipherSuites(),
		}}
	}

	out := make([]echConfig, len(configs))
	for i, ec := range configs {
		if ov.outerSNI != "" {
			ec.PublicName = []byte(ov.outerSNI)
		}
		if ov.publicKey != nil {
			ec.PublicKey = ov.publicKey
		}
		if err := validateECHConfig(ec); err != nil {
			return nil, err
		}
		out[i] = ec
	}
	return marshalECHConfigList(out), nil
}

func validateECHConfig(ec echConfig) error {
	if len(ec.PublicName) == 0 {
		return errors.New("ECH outer SNI (public_name) is required; set -outer-sni")
	}
	if len(ec.PublicName) > 255 {
		return fmt.Errorf("ECH outer SNI is too long (%d bytes, max 255)", len(ec.PublicName))
	}
	if len(ec.PublicKey) == 0 {
		return errors.New("ECH HPKE public key is required; set -hpke-public-key")
	}
	if ec.KEMID == hpkeKEM_X25519_HKDF_SHA256 && len(ec.PublicKey) != x25519PublicKeyLen {
		return fmt.Errorf("ECH HPKE public key for X25519 must be %d bytes, got %d", x25519PublicKeyLen, len(ec.PublicKey))
	}
	if len(ec.CipherSuites) == 0 {
		return errors.New("ECH config has no HPKE cipher suites")
	}
	return nil
}

// marshalECHConfig serializes a single ECHConfig (version, length, contents).
func marshalECHConfig(ec echConfig) []byte {
	b := &tlsBuilder{}
	b.u16(echVersion)
	b.u16Prefixed(func(c *tlsBuilder) {
		c.u8(ec.ConfigID)
		c.u16(ec.KEMID)
		c.u16Prefixed(func(pk *tlsBuilder) { pk.bytes(ec.PublicKey) })
		c.u16Prefixed(func(cs *tlsBuilder) {
			for _, s := range ec.CipherSuites {
				cs.u16(s.KDFID)
				cs.u16(s.AEADID)
			}
		})
		c.u8(ec.MaxNameLength)
		c.u8Prefixed(func(pn *tlsBuilder) { pn.bytes(ec.PublicName) })
		c.u16Prefixed(func(ext *tlsBuilder) { ext.bytes(ec.RawExtensions) })
	})
	return b.buf
}

// marshalECHConfigList serializes a list of ECHConfigs into the wire format
// accepted by tls.Config.EncryptedClientHelloConfigList.
func marshalECHConfigList(configs []echConfig) []byte {
	b := &tlsBuilder{}
	b.u16Prefixed(func(list *tlsBuilder) {
		for _, ec := range configs {
			list.bytes(marshalECHConfig(ec))
		}
	})
	return b.buf
}

var errMalformedECHConfigList = errors.New("malformed ECHConfigList")

func fieldErr(field string) error {
	return fmt.Errorf("malformed ECHConfig: invalid %s field", field)
}
