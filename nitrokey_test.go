// SPDX-License-Identifier: AGPL-3.0-only

//go:build nitrokey

// Tests on a real Nitrokey 3. They are only built with
//
//	go test -tags nitrokey ./...
//
// so that a plain go test never touches a connected device.

package main

import (
	"bytes"
	"crypto/rsa"
	"crypto/x509"
	"fmt"
	"os"
	"testing"
)

// The serial number of a Nitrokey whose OpenPGP application may be reset and
// which still has the factory default admin PIN.
const testSerial = "SAGXKARTO_TEST_SERIAL"

// list reads without changing anything.
func TestNitrokeyList(t *testing.T) {
	err := eachNitrokey(func(c card, s status) error {
		cert, err := readCertificate(c)
		if err != nil {
			return err
		}
		t.Logf("%s: %s, certificate %v", s.serial, s.slots, cert != nil)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func throwawayKey(t *testing.T, name string) (*rsa.PrivateKey, *x509.Certificate) {
	key, err := newKey()
	if err != nil {
		t.Fatal(err)
	}
	cert, err := certify(key, commonName(name), 1)
	if err != nil {
		t.Fatal(err)
	}
	return key, cert
}

// Exports three times: with a reset and new PINs, without a reset under the
// changed PINs (where our device once refused every import with 6400), and
// with a reset back to the factory defaults.
func TestNitrokeyExport(t *testing.T) {
	serial := os.Getenv(testSerial)
	if serial == "" {
		t.Skipf("set %s to the serial number of a Nitrokey whose OpenPGP application "+
			"may be reset and which still has the factory default admin PIN", testSerial)
	}
	const user, admin = "654321", "87654321"
	for i, e := range []struct {
		reset bool
		pins  pins
	}{
		{true, pins{admin: defaultAdminPin, newUser: user, newAdmin: admin}},
		{false, pins{admin: admin, user: user}},
		{true, pins{admin: admin}},
	} {
		key, cert := throwawayKey(t, fmt.Sprintf("sagxkarto test %d", i+1))
		err := withNitrokey(serial, func(c card, s status) error {
			written, err := exportKey(c, e.reset, e.pins, key, cert)
			if err != nil {
				return err
			}
			want := openPgpFingerprint(&key.PublicKey, cert.NotBefore)
			if !bytes.Equal(written.key().fingerprint, want) {
				t.Errorf("fingerprint %X", written.key().fingerprint)
			}
			stored, err := readCertificate(c)
			if err != nil || stored == nil || !stored.Equal(cert) {
				t.Errorf("certificate %v", err)
			}
			return nil
		})
		if err != nil {
			t.Fatalf("export %d: %v", i+1, err)
		}
	}
}
