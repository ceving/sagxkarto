// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"time"
)

// newKey generates the only kind of key sagxkarto supports: RSA 2048, which
// the OpenPGP application of the Nitrokey 3 is set to from the factory.
func newKey() (*rsa.PrivateKey, error) {
	return rsa.GenerateKey(rand.Reader, 2048)
}

func toPem(kind string, der []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: der})
}

func fromPem(kind string, b []byte) ([]byte, error) {
	block, _ := pem.Decode(b)
	if block == nil || block.Type != kind {
		return nil, fmt.Errorf("no PEM block %s", kind)
	}
	return block.Bytes, nil
}

// Short names from RFC 4514 and others common in certificates.
var attributeTypes = map[string]asn1.ObjectIdentifier{
	"CN":           {2, 5, 4, 3},
	"SERIALNUMBER": {2, 5, 4, 5},
	"C":            {2, 5, 4, 6},
	"L":            {2, 5, 4, 7},
	"ST":           {2, 5, 4, 8},
	"STREET":       {2, 5, 4, 9},
	"O":            {2, 5, 4, 10},
	"OU":           {2, 5, 4, 11},
	"T":            {2, 5, 4, 12},
	"DC":           {0, 9, 2342, 19200300, 100, 1, 25},
	"UID":          {0, 9, 2342, 19200300, 100, 1, 1},
	"EMAILADDRESS": {1, 2, 840, 113549, 1, 9, 1},
}

// parseSubject reads a name in the notation of RFC 4514, e.g. "CN=Komenco".
// The order in the text is the reverse of the order in the certificate.
func parseSubject(text string) (pkix.RDNSequence, error) {
	if strings.HasPrefix(text, "/") {
		return nil, fmt.Errorf("write the subject as CN=Name, not %s", text)
	}
	invalid := func(reason string) error { return fmt.Errorf("invalid subject %s: %s", text, reason) }
	var sequence pkix.RDNSequence
	var rdn pkix.RelativeDistinguishedNameSET
	var attr, value strings.Builder
	inValue := false
	finish := func() error {
		name := strings.TrimSpace(attr.String())
		oid, ok := attributeTypes[strings.ToUpper(name)]
		if !ok {
			return invalid("unknown attribute type " + name)
		}
		if !inValue {
			return invalid("missing = after " + name)
		}
		rdn = append(rdn, pkix.AttributeTypeAndValue{Type: oid, Value: strings.TrimSpace(value.String())})
		attr.Reset()
		value.Reset()
		inValue = false
		return nil
	}
	for i := 0; i < len(text); i++ {
		c := text[i]
		switch {
		case c == '\\' && inValue:
			if i+1 >= len(text) {
				return nil, invalid("trailing backslash")
			}
			if i+2 < len(text) && isHex(text[i+1]) && isHex(text[i+2]) {
				var b [1]byte
				fmt.Sscanf(text[i+1:i+3], "%02x", &b[0])
				value.WriteByte(b[0])
				i += 2
			} else {
				value.WriteByte(text[i+1])
				i++
			}
		case c == '=' && !inValue:
			inValue = true
		case (c == ',' || c == '+') && inValue:
			if err := finish(); err != nil {
				return nil, err
			}
			if c == ',' {
				sequence = append(pkix.RDNSequence{rdn}, sequence...)
				rdn = nil
			}
		case inValue:
			value.WriteByte(c)
		default:
			attr.WriteByte(c)
		}
	}
	if err := finish(); err != nil {
		return nil, err
	}
	return append(pkix.RDNSequence{rdn}, sequence...), nil
}

func isHex(c byte) bool {
	return strings.IndexByte("0123456789abcdefABCDEF", c) >= 0
}

func commonName(name string) pkix.RDNSequence {
	return pkix.RDNSequence{{{Type: attributeTypes["CN"], Value: name}}}
}

// unlimited: RFC 5280, 4.1.2.5, 99991231235959Z means the certificate does not expire.
var unlimited = time.Date(9999, 12, 31, 23, 59, 59, 0, time.UTC)

// certify creates a self-signed certificate like keytool: serial number from
// 159 random bits (positive and at most 20 bytes, RFC 5280, 4.1.2.2), the
// subject key identifier as the only extension (SHA-1 of the key, RFC 5280,
// 4.2.1.2) and signed with SHA-256.
func certify(key *rsa.PrivateKey, name pkix.RDNSequence, days int) (*x509.Certificate, error) {
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 159))
	if err != nil {
		return nil, err
	}
	if serial.Sign() == 0 {
		serial.SetInt64(1)
	}
	rawName, err := asn1.Marshal(name)
	if err != nil {
		return nil, err
	}
	public, err := x509.MarshalPKIXPublicKey(key.Public())
	if err != nil {
		return nil, err
	}
	var spki struct {
		Algorithm pkix.AlgorithmIdentifier
		Key       asn1.BitString
	}
	if _, err := asn1.Unmarshal(public, &spki); err != nil {
		return nil, err
	}
	keyID := sha1.Sum(spki.Key.Bytes)
	now := time.Now().UTC().Truncate(time.Second)
	end := unlimited
	if days > 0 {
		end = now.AddDate(0, 0, days)
	}
	template := &x509.Certificate{
		SerialNumber:       serial,
		RawSubject:         rawName,
		NotBefore:          now,
		NotAfter:           end,
		SubjectKeyId:       keyID[:],
		SignatureAlgorithm: x509.SHA256WithRSA,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	if err != nil {
		return nil, err
	}
	return x509.ParseCertificate(der)
}

func describe(cert *x509.Certificate) string {
	var kind string
	switch k := cert.PublicKey.(type) {
	case *rsa.PublicKey:
		kind = fmt.Sprintf("RSA %d", k.N.BitLen())
	case *ecdsa.PublicKey:
		kind = fmt.Sprintf("EC %d", k.Curve.Params().BitSize)
	case ed25519.PublicKey:
		kind = "Ed25519"
	default:
		kind = cert.PublicKeyAlgorithm.String()
	}
	return fmt.Sprintf("%s, %s, valid until %s", kind, cert.Subject, cert.NotAfter.UTC().Format("2006-01-02"))
}

func fingerprint(cert *x509.Certificate) string {
	s := sha256.Sum256(cert.Raw)
	parts := make([]string, len(s))
	for i, b := range s {
		parts[i] = fmt.Sprintf("%02X", b)
	}
	return strings.Join(parts, ":")
}

func certificateFromPem(b []byte) (*x509.Certificate, error) {
	der, err := fromPem("CERTIFICATE", b)
	if err != nil {
		return nil, err
	}
	return x509.ParseCertificate(der)
}

// rsa2048FromPem reads the key (PKCS #8) and checks that it matches the certificate.
func rsa2048FromPem(b []byte, cert *x509.Certificate) (*rsa.PrivateKey, error) {
	public, ok := cert.PublicKey.(*rsa.PublicKey)
	if !ok || public.N.BitLen() != 2048 {
		return nil, fmt.Errorf("only RSA 2048 can be exported to the Nitrokey, the entry contains: %s", describe(cert))
	}
	der, err := fromPem("PRIVATE KEY", b)
	if err != nil {
		return nil, err
	}
	k, err := x509.ParsePKCS8PrivateKey(der)
	if err != nil {
		return nil, err
	}
	r, ok := k.(*rsa.PrivateKey)
	if !ok || r.N.Cmp(public.N) != 0 || len(r.Primes) != 2 {
		return nil, errors.New("key and certificate do not match")
	}
	return r, nil
}
