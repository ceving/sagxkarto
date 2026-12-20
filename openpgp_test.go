// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"encoding/hex"
	"strings"
	"testing"
	"time"
)

// applicationData is the answer of a factory reset Nitrokey 3 (firmware
// 2.0.0) to GET DATA 6E, with a made-up serial number.
var applicationData = "4F10D276000124010304000F1234ABCD00005F520A0031F573C00160059000" +
	"7F660802021DB902021DB97F740381012073" + "81CB" + "C00A3F001000100010000001" +
	"C106010800002000C206010800002000C306010800002000C407007F7F7F030003" +
	"C53C" + strings.Repeat("00", 60) + "C63C" + strings.Repeat("00", 60) +
	"CD0C" + strings.Repeat("00", 12) + "DE0601000200030000D6020020D7020020D8020020"

// fakeCard answers every command with the same data.
func fakeCard(t *testing.T, answer string) card {
	data, err := hex.DecodeString(answer)
	if err != nil {
		t.Fatal(err)
	}
	return card{func([]byte) ([]byte, error) { return append(data, 0x90, 0x00), nil }}
}

func TestReadStatus(t *testing.T) {
	s, err := readStatus(fakeCard(t, applicationData))
	if err != nil {
		t.Fatal(err)
	}
	if s.serial != "1234ABCD" || s.userTries != 3 || s.adminTries != 3 {
		t.Errorf("%+v", s)
	}
	for i, k := range s.slots {
		if !k.empty() || k.String() != "no key" || openPgpAlgorithm(k.algorithm) != "RSA 2048" {
			t.Errorf("OPENPGP.%d: %+v", i+1, k)
		}
	}
}

// The key is given with p < q, the template must have the larger prime first.
func TestKeyTemplate(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	b, err := keyTemplate(hexBytes("010800002000"), key)
	if err != nil {
		t.Fatal(err)
	}
	outer, _ := parseTlv(b).value(0x4d)
	l := parseTlv(outer)
	if crt, ok := l.value(0xa4); !ok || len(crt) != 0 {
		t.Error("the template does not refer to OPENPGP.3")
	}
	header, _ := l.value(0x7f48)
	if !bytes.Equal(header, hexBytes("9104928180938180")) {
		t.Errorf("header %X", header)
	}
	content, _ := l.value(0x5f48)
	if key.Primes[0].Cmp(key.Primes[1]) > 0 {
		key.Primes[0], key.Primes[1] = key.Primes[1], key.Primes[0]
	}
	p, q := key.Primes[1].FillBytes(make([]byte, 128)), key.Primes[0].FillBytes(make([]byte, 128))
	want := append(append(hexBytes("00010001"), p...), q...)
	if !bytes.Equal(content, want) {
		t.Error("wrong key content")
	}
	for _, a := range []string{"010C00002000", "010800002002", "13082A8648CE3D030107"} {
		if _, err := keyTemplate(hexBytes(a), key); err == nil {
			t.Errorf("attributes %s accepted", a)
		}
	}
}

// The fingerprint depends only on the public key and the creation time, so
// every Nitrokey gets the same one.
func TestOpenPgpFingerprint(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	a := openPgpFingerprint(&key.PublicKey, now)
	if len(a) != 20 || !bytes.Equal(a, openPgpFingerprint(&key.PublicKey, now)) ||
		bytes.Equal(a, openPgpFingerprint(&key.PublicKey, now.Add(time.Second))) {
		t.Errorf("fingerprint %X", a)
	}
}
