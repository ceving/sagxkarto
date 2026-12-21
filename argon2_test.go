// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bytes"
	"testing"

	tobischo "github.com/tobischo/argon2"
	"golang.org/x/crypto/argon2"
)

// gokeepasslib computes Argon2id with the fork github.com/tobischo/argon2. It
// must derive the same keys as the reference in golang.org/x/crypto, or
// databases of KeePassXC that use Argon2id do not open.
func TestArgon2idForkSameAsXCrypto(t *testing.T) {
	salt := bytes.Repeat([]byte{0x5a}, 32)
	for _, c := range []struct {
		password     string
		time, memory uint32
		threads      uint8
	}{
		{"", 1, 8, 1},
		{"throwaway", 1, 1024, 1},
		{"throwaway", 3, 4096, 4},
		{"äöü ☃", 2, 64 * 1024, 8},
	} {
		got := tobischo.IDKey([]byte(c.password), salt, c.time, c.memory, c.threads, 32)
		want := argon2.IDKey([]byte(c.password), salt, c.time, c.memory, c.threads, 32)
		if !bytes.Equal(got, want) {
			t.Errorf("%+v: %x instead of %x", c, got, want)
		}
	}
}
