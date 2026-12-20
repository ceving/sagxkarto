// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"sort"
	"strings"
	"time"

	"codeberg.org/ceving/sagxkarto/internal/pcsc"
)

// --- BER-TLV ---------------------------------------------------------------

// tlv is a BER-TLV element; the responses of both applications are built from them.
type tlv struct {
	tag   int
	value []byte
}

type tlvList []tlv

// parseTlv splits a sequence of elements. Broken lengths are cut down to what
// is there instead of crashing.
func parseTlv(b []byte) tlvList {
	var list tlvList
	for i := 0; i < len(b); {
		tag := int(b[i])
		i++
		if tag&0x1f == 0x1f && i < len(b) {
			tag = tag<<8 | int(b[i])
			i++
		}
		if i >= len(b) {
			break
		}
		length := int(b[i])
		i++
		if length >= 0x80 {
			n := length & 0x7f
			length = 0
			for k := 0; k < n && i < len(b); k++ {
				length = length<<8 | int(b[i])
				i++
			}
		}
		end := min(i+length, len(b))
		list = append(list, tlv{tag, b[i:end]})
		i = end
	}
	return list
}

// buildTlv builds an element; tags above 0xFF take two bytes.
func buildTlv(tag int, value []byte) []byte {
	n := len(value)
	var length []byte
	switch {
	case n < 0x80:
		length = []byte{byte(n)}
	case n < 0x100:
		length = []byte{0x81, byte(n)}
	default:
		length = []byte{0x82, byte(n >> 8), byte(n)}
	}
	t := []byte{byte(tag)}
	if tag > 0xff {
		t = []byte{byte(tag >> 8), byte(tag)}
	}
	return append(append(t, length...), value...)
}

func (l tlvList) value(tag int) ([]byte, bool) {
	for _, e := range l {
		if e.tag == tag {
			return e.value, true
		}
	}
	return nil, false
}

func hexBytes(s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		panic(err)
	}
	return b
}

// --- Card ------------------------------------------------------------------

type card struct {
	transmit func([]byte) ([]byte, error)
}

// apdu builds a command APDU like javax.smartcardio does for Ne = 256: short if
// the data length fits into one byte, extended otherwise.
func apdu(ins, p1, p2 int, data []byte) []byte {
	b := []byte{0x00, byte(ins), byte(p1), byte(p2)}
	switch {
	case len(data) == 0:
		return append(b, 0x00)
	case len(data) <= 255:
		b = append(b, byte(len(data)))
		return append(append(b, data...), 0x00)
	default:
		b = append(b, 0x00, byte(len(data)>>8), byte(len(data)))
		return append(append(b, data...), 0x01, 0x00)
	}
}

// response sends a command and fetches the rest with GET RESPONSE as long as
// the card answers 61xx.
func (c card) response(ins, p1, p2 int, data []byte) ([]byte, int, error) {
	var all []byte
	command := apdu(ins, p1, p2, data)
	for {
		r, err := c.transmit(command)
		if err != nil {
			return nil, 0, err
		}
		if len(r) < 2 {
			return nil, 0, errors.New("response without status word")
		}
		all = append(all, r[:len(r)-2]...)
		sw := int(r[len(r)-2])<<8 | int(r[len(r)-1])
		if sw>>8 != 0x61 {
			return all, sw, nil
		}
		command = []byte{0x00, 0xc0, 0x00, 0x00, byte(sw)}
	}
}

func (c card) command(what string, ins, p1, p2 int, data []byte) ([]byte, error) {
	r, sw, err := c.response(ins, p1, p2, data)
	if err != nil {
		return nil, err
	}
	if sw != 0x9000 {
		return nil, fmt.Errorf("%s failed: %04X", what, sw)
	}
	return r, nil
}

func (c card) selectApp(aid string) error {
	_, sw, err := c.response(0xa4, 0x04, 0x00, hexBytes(aid))
	if err != nil {
		return err
	}
	if sw != 0x9000 {
		return fmt.Errorf("cannot select application %s: %04X", aid, sw)
	}
	return nil
}

// object is GET DATA; nil without an error means the object does not exist.
func (c card) object(ins, p1, p2 int, data []byte) ([]byte, error) {
	r, sw, err := c.response(ins, p1, p2, data)
	switch {
	case err != nil:
		return nil, err
	case sw == 0x9000:
		return r, nil
	case sw == 0x6a82 || sw == 0x6a88:
		return nil, nil
	default:
		return nil, fmt.Errorf("read failed: %04X", sw)
	}
}

// --- OpenPGP card (specification 3.4) -------------------------------------

// sagxkarto uses only the authentication key of the OpenPGP application,
// because its user PIN stays valid for the whole session: apksigner signs two
// or three times per APK, but the signature key wants the PIN for each
// signature. The PIV application of the Nitrokey 3 cannot be used, because it
// imports keys only into slot 9A and cannot sign with them (firmware 2.0.0).
const (
	openPgpAid = "D27600012401"
	slotName   = "OPENPGP.3"
	userPin    = 0x82 // PW1 for INTERNAL AUTHENTICATE
	adminPin   = 0x83 // PW3
	userPinRef = 0x81 // PW1 for CHANGE REFERENCE DATA
)

// The factory defaults of the PINs.
const (
	defaultUserPin  = "123456"
	defaultAdminPin = "12345678"
)

// openPgpSlot is one of the three key slots: OPENPGP.1 signs, .2 decrypts and
// .3 authenticates.
type openPgpSlot struct {
	algorithm   []byte // algorithm attributes (C1, C2, C3)
	fingerprint []byte // all zero if there is no key
}

func (k openPgpSlot) empty() bool { return bytes.Equal(k.fingerprint, make([]byte, 20)) }

func (k openPgpSlot) String() string {
	if k.empty() {
		return "no key"
	}
	return fmt.Sprintf("%s, fingerprint %X", openPgpAlgorithm(k.algorithm), k.fingerprint)
}

// status is what the application data tells about the Nitrokey.
type status struct {
	serial                string
	slots                 [3]openPgpSlot
	userTries, adminTries int
}

// key is OPENPGP.3, the slot sagxkarto uses.
func (s status) key() openPgpSlot { return s.slots[2] }

// readStatus selects the OpenPGP application and reads its application data.
func readStatus(c card) (status, error) {
	var s status
	if err := c.selectApp(openPgpAid); err != nil {
		return s, err
	}
	raw, err := c.object(0xca, 0x00, 0x6e, nil)
	if err != nil {
		return s, err
	}
	application := parseTlv(raw)
	if inner, ok := application.value(0x6e); ok {
		application = parseTlv(inner)
	}
	aid, _ := application.value(0x4f)
	inner, _ := application.value(0x73)
	data := parseTlv(inner)
	fingerprints, _ := data.value(0xc5)
	pw, _ := data.value(0xc4)
	if len(aid) < 14 || len(fingerprints) < 60 || len(pw) < 7 {
		return s, errors.New("unexpected OpenPGP application data")
	}
	s.serial = fmt.Sprintf("%X", aid[10:14]) // as GnuPG shows it
	for i := range s.slots {
		s.slots[i].algorithm, _ = data.value(0xc1 + i)
		s.slots[i].fingerprint = fingerprints[20*i : 20*(i+1)]
	}
	s.userTries, s.adminTries = int(pw[4]), int(pw[6])
	return s, nil
}

func openPgpAlgorithm(a []byte) string {
	if len(a) >= 3 && a[0] == 0x01 {
		return fmt.Sprintf("RSA %d", int(a[1])<<8|int(a[2]))
	}
	return fmt.Sprintf("algorithm %X", a)
}

// selectCertificate makes the next GET DATA or PUT DATA of 7F21 refer to the
// certificate of OPENPGP.3, which is the first of the three.
func selectCertificate(c card) error {
	_, err := c.command("Selecting the certificate", 0xa5, 0x00, 0x04, hexBytes("60045C027F21"))
	return err
}

// readCertificate returns nil without an error if there is no certificate.
func readCertificate(c card) (*x509.Certificate, error) {
	if err := selectCertificate(c); err != nil {
		return nil, err
	}
	raw, err := c.object(0xca, 0x7f, 0x21, nil)
	if err != nil || len(raw) == 0 {
		return nil, err
	}
	return x509.ParseCertificate(raw)
}

func verify(c card, reference int, name, pin string) error {
	_, sw, err := c.response(0x20, 0x00, reference, []byte(pin))
	switch {
	case err != nil:
		return err
	case sw == 0x9000:
		return nil
	case sw&0xfff0 == 0x63c0:
		return fmt.Errorf("wrong %s, %d tries left", name, sw&0x0f)
	case sw == 0x6982:
		return fmt.Errorf("wrong %s", name)
	case sw == 0x6983:
		return fmt.Errorf("the %s is blocked", name)
	default:
		return fmt.Errorf("checking the %s failed: %04X", name, sw)
	}
}

// openPgpFingerprint is the version 4 fingerprint (RFC 4880, 12.2) of the
// public key packet that GnuPG builds for the key.
func openPgpFingerprint(key *rsa.PublicKey, created time.Time) []byte {
	mpi := func(n *big.Int) []byte {
		return append([]byte{byte(n.BitLen() >> 8), byte(n.BitLen())}, n.Bytes()...)
	}
	packet := binary.BigEndian.AppendUint32([]byte{4}, uint32(created.Unix()))
	packet = append(packet, 1) // RSA
	packet = append(packet, mpi(key.N)...)
	packet = append(packet, mpi(big.NewInt(int64(key.E)))...)
	h := sha1.New()
	h.Write([]byte{0x99, byte(len(packet) >> 8), byte(len(packet))})
	h.Write(packet)
	return h.Sum(nil)
}

// keyTemplate is the extended header list (4D) that imports the key into
// OPENPGP.3 (A4) in the standard format: e, p and q.
func keyTemplate(algorithm []byte, key *rsa.PrivateKey) ([]byte, error) {
	a := algorithm
	if len(a) < 6 || a[0] != 0x01 || int(a[1])<<8|int(a[2]) != 2048 {
		return nil, fmt.Errorf("%s is set to %s, but only RSA 2048 is supported", slotName, openPgpAlgorithm(a))
	}
	if a[5] != 0x00 {
		return nil, fmt.Errorf("%s expects the import format %02X, but only 00 is supported", slotName, a[5])
	}
	exponentBits := int(a[3])<<8 | int(a[4])
	e := big.NewInt(int64(key.E))
	// The larger prime goes first, as usual for PKCS #1.
	p, q := key.Primes[0], key.Primes[1]
	if p.Cmp(q) < 0 {
		p, q = q, p
	}
	if e.BitLen() > exponentBits || p.BitLen() > 1024 || q.BitLen() > 1024 {
		return nil, errors.New("the key does not fit into the Nitrokey")
	}
	values := [][]byte{
		e.FillBytes(make([]byte, (exponentBits+7)/8)),
		p.FillBytes(make([]byte, 128)),
		q.FillBytes(make([]byte, 128)),
	}
	var header, content []byte
	for i, v := range values {
		element := buildTlv(0x91+i, v)
		header = append(header, element[:len(element)-len(v)]...)
		content = append(content, v...)
	}
	body := append(buildTlv(0xa4, nil), buildTlv(0x7f48, header)...)
	body = append(body, buildTlv(0x5f48, content)...)
	return buildTlv(0x4d, body), nil
}

// writeKey imports key and certificate into OPENPGP.3 and sets fingerprint and
// creation time, without which OpenSC does not show the key. The creation time
// is the start of the certificate's validity, so that the fingerprint is the
// same on every Nitrokey. Requires the admin PIN.
func writeKey(c card, s status, key *rsa.PrivateKey, cert *x509.Certificate) error {
	template, err := keyTemplate(s.key().algorithm, key)
	if err != nil {
		return err
	}
	_, sw, err := c.response(0xdb, 0x3f, 0xff, template)
	if err != nil {
		return err
	}
	if sw == 0x6400 {
		return errRefused
	}
	if sw != 0x9000 {
		return fmt.Errorf("Writing the key failed: %04X", sw)
	}
	if err := selectCertificate(c); err != nil {
		return err
	}
	if _, err := c.command("Writing the certificate", 0xda, 0x7f, 0x21, cert.Raw); err != nil {
		return err
	}
	stored, err := readCertificate(c)
	if err != nil {
		return err
	}
	if stored == nil || !stored.Equal(cert) {
		return errors.New("the certificate was not stored correctly")
	}
	created := cert.NotBefore
	if _, err := c.command("Writing the fingerprint", 0xda, 0x00, 0xc9,
		openPgpFingerprint(&key.PublicKey, created)); err != nil {
		return err
	}
	_, err = c.command("Writing the creation time", 0xda, 0x00, 0xd0,
		binary.BigEndian.AppendUint32(nil, uint32(created.Unix())))
	return err
}

// resetApplication deletes all keys and data of the OpenPGP application and
// sets the PINs to the factory defaults, like factory-reset in gpg
// --card-edit. Requires the admin PIN unless it is blocked.
func resetApplication(c card) error {
	if _, err := c.command("Resetting the OpenPGP application", 0xe6, 0x00, 0x00, nil); err != nil {
		return err
	}
	_, err := c.command("Activating the OpenPGP application", 0x44, 0x00, 0x00, nil)
	return err
}

// changePin changes a PIN and checks the new one by logging in with it.
func changePin(c card, reference int, name, old, new string) error {
	if _, err := c.command("Changing the "+name, 0x24, 0x00, reference, []byte(old+new)); err != nil {
		return err
	}
	if reference == userPinRef {
		reference = userPin
	}
	return verify(c, reference, "new "+name, new)
}

// errRefused is the 6400 with which our test device (firmware 2.0.0 with
// opcard.use_se050_backend) refused every key import for a while after the
// user PIN had been changed; after unplugging and plugging it in again the
// same imports worked. The failed import left the slot unusable.
var errRefused = errors.New("the Nitrokey refused the key (6400)")

// pins are the PINs for exportKey: the current ones, which are not needed
// after a reset (admin may be empty then, if it is blocked), and new ones,
// which stay empty to keep a PIN as it is.
type pins struct {
	admin, user       string
	newAdmin, newUser string
}

// exportKey imports key and certificate into OPENPGP.3, tests a signature,
// sets the new PINs and tests again. With reset, the OpenPGP application is
// reset first, which deletes all three keys and sets the factory default PINs.
func exportKey(c card, reset bool, p pins, key *rsa.PrivateKey, cert *x509.Certificate) (status, error) {
	if reset {
		if p.admin != "" {
			if err := verify(c, adminPin, "admin PIN", p.admin); err != nil {
				return status{}, err
			}
		}
		if err := resetApplication(c); err != nil {
			return status{}, err
		}
		p.admin, p.user = defaultAdminPin, defaultUserPin
	}
	s, err := readStatus(c)
	if err != nil {
		return s, err
	}
	if err := verify(c, adminPin, "admin PIN", p.admin); err != nil {
		return s, err
	}
	if err := verify(c, userPin, "user PIN", p.user); err != nil {
		return s, err
	}
	if err := writeKey(c, s, key, cert); err != nil {
		return s, err
	}
	if err := testSignature(c, cert); err != nil {
		return s, err
	}
	if p.newUser != "" {
		if err := changePin(c, userPinRef, "user PIN", p.user, p.newUser); err != nil {
			return s, err
		}
		if err := testSignature(c, cert); err != nil {
			return s, err
		}
	}
	if p.newAdmin != "" {
		if err := changePin(c, adminPin, "admin PIN", p.admin, p.newAdmin); err != nil {
			return s, err
		}
	}
	return readStatus(c)
}

// testSignature lets OPENPGP.3 sign a random challenge the way apksigner does
// through OpenSC and checks the signature against the certificate. Requires
// the user PIN.
func testSignature(c card, cert *x509.Certificate) error {
	public, ok := cert.PublicKey.(*rsa.PublicKey)
	if !ok {
		return errors.New("the certificate does not contain an RSA key")
	}
	challenge := make([]byte, 32)
	if _, err := rand.Read(challenge); err != nil {
		return err
	}
	digest := sha256.Sum256(challenge)
	digestInfo := append(hexBytes("3031300D060960864801650304020105000420"), digest[:]...)
	signature, err := c.command("The test signature", 0x88, 0x00, 0x00, digestInfo)
	if err != nil {
		return err
	}
	if err := rsa.VerifyPKCS1v15(public, crypto.SHA256, digest[:], signature); err != nil {
		return fmt.Errorf("the test signature does not match the certificate: %v", err)
	}
	return nil
}

// --- Connection ------------------------------------------------------------

// eachNitrokey connects exclusively to every Nitrokey plugged in, one after the
// other, and reads its status.
func eachNitrokey(do func(card, status) error) error {
	context, err := pcsc.Connect()
	if err != nil {
		return err
	}
	defer context.Close()
	readers, err := context.Readers()
	if err != nil {
		return err
	}
	var names []string
	for name, present := range readers {
		if present && strings.Contains(name, "Nitrokey") {
			names = append(names, name)
		}
	}
	if len(names) == 0 {
		return errors.New("no Nitrokey found")
	}
	sort.Strings(names)
	for _, name := range names {
		if err := withReader(context, name, do); err != nil {
			return err
		}
	}
	return nil
}

func withReader(context *pcsc.Context, name string, do func(card, status) error) error {
	connection, err := context.Connect(name)
	if errors.Is(err, pcsc.SharingViolation) {
		return errors.New("the Nitrokey is in use by another program, usually GnuPG's scdaemon.\n" +
			"Stop it with: gpgconf --kill scdaemon")
	}
	if err != nil {
		return err
	}
	defer connection.Disconnect()
	c := card{connection.Transmit}
	s, err := readStatus(c)
	if err != nil {
		return fmt.Errorf("%s: %v", name, err)
	}
	return do(c, s)
}

// withNitrokey connects to the Nitrokey with the serial number or, without
// one, to the only Nitrokey plugged in.
func withNitrokey(serial string, do func(card, status) error) error {
	if serial == "" {
		var serials []string
		err := eachNitrokey(func(_ card, s status) error {
			serials = append(serials, s.serial)
			return nil
		})
		if err != nil {
			return err
		}
		if len(serials) > 1 {
			return fmt.Errorf("several Nitrokeys found (%s), choose one with --serial", strings.Join(serials, ", "))
		}
		serial = serials[0]
	}
	found := false
	err := eachNitrokey(func(c card, s status) error {
		if !strings.EqualFold(s.serial, serial) {
			return nil
		}
		found = true
		return do(c, s)
	})
	if err == nil && !found {
		err = fmt.Errorf("no Nitrokey with serial number %s found", serial)
	}
	return err
}
