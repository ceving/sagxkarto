# Saĝkarto

Generates keys in a KeePassXC database and writes them from there to a
Nitrokey 3. The database is the original: any number of Nitrokeys can
be filled the same way from it, because a key can never be extracted
from a Nitrokey.

## Requirements

Saĝkarto runs on Linux and needs Go 1.27.5 or later; Go 1.21 and later fetch that
version by themselves. The database must be on a file system that supports
`O_TMPFILE`, which ext4, Btrfs, XFS and tmpfs do, but FAT does not. `list` and
`export` also need a running `pcscd` and, of course, a Nitrokey 3.

Saĝkarto does not need cgo. It uses an internal
[patched](internal/gokeepasslib) version of [gokeepasslib][1] to read
and write KDBX files. It generates keys and certificates with the Go
standard library and talks to `pcscd` directly through its socket with
a minimal internal [client](internal/pcsc).

## Installation

~~~
go run codeberg.org/ceving/sagxkarto@latest list
go run codeberg.org/ceving/sagxkarto@latest create Keys.kdbx
go run codeberg.org/ceving/sagxkarto@latest generate Keys.kdbx Android/Komenco
go run codeberg.org/ceving/sagxkarto@latest export Keys.kdbx Android/Komenco
~~~

Or install it once with `go install codeberg.org/ceving/sagxkarto@latest`
and then run `sagxkarto list` and so on.

## Limitations

Saĝkarto supports only KDBX files which are protected by a password
alone, not by a key file or a hardware key (challenge-response).

Keys are always RSA 2048, which the OpenPGP application of the Nitrokey 3
is set to from the factory. `export` writes only to `OPENPGP.3`, the
authentication key of the OpenPGP application, so it cannot share a Nitrokey
with a GnuPG key for SSH. The signature and decryption keys of GnuPG in
`OPENPGP.1` and `OPENPGP.2` are kept, unless the Nitrokey refuses the import
and only `export --reset` helps (see [below](#export-into-nitrokey-export)),
which deletes them.

## Usage

### KDBX File Creation (create)

Creates an empty database: KDBX 4.0, AES-256 and Argon2id with 64 MiB of memory,
100 iterations and 8 threads. Opening takes about one second on a current desktop
computer with at least 8 threads, and several seconds on weaker devices.

`--memory MIB`, `--iterations N` and `--threads N` change the costs.

`--name NAME` sets the name of the database, which KeePassXC shows in the window title
and in the database settings. Without it, the name is the file name without `.kdbx`.
`--root NAME` names the root group, which holds all other groups and entries; the
default is `Root` as in the KeePassXC GUI. Entries such as `Android/Komenco` are given
below the root group, whatever its name.

KDBX 4.0 is what KeePassXC itself writes for such a database: when saving, it takes the
lowest version that can hold the content. Argon2 needs KDBX 4, because the header of
KDBX 3.1 has room only for the parameters of AES-KDF; KDBX 4.1 is only needed for its
new elements such as tags on groups.

### Key and Certificate Generation (generate)

Generates an RSA 2048 key and stores the attachments `private-key.pem` and
`certificate.pem` in the entry; missing
groups and the entry itself are created. The private key is encrypted by the database
only. Existing keys are not overwritten.

The certificate is self-signed as with `keytool`: serial number from 159 random bits,
the subject key identifier as the only extension, signed with SHA-256. Without `--days`
it never expires (RFC 5280: 99991231235959Z).

The name in the certificate is just `CN=` and the last part of the entry, so
`CN=Komenco` for `Android/Komenco`. `--subject` sets a different name in the notation
of RFC 4514, for example `--subject CN=Komenco`. Further parts such as organization or
country are only included if they are appended there, separated by commas.

The database must not be open in KeePassXC with unsaved changes in the meantime.

### Export into Nitrokey (export)

Writes key and certificate to `OPENPGP.3`, the authentication key of the
OpenPGP application. Its user PIN stays valid for the whole session, which
`apksigner` needs, because it signs two or three times per APK; the signature
key `OPENPGP.1` would want the PIN for each signature. The PIV application of
the Nitrokey 3 is not used: it accepts imported keys only in slot 9A and cannot
sign with them (firmware 2.0.0).

`export` works like this:

1. It shows the OpenPGP keys of the Nitrokey and asks before going on.
2. It asks for the current admin and user PINs. If one of them is still the
   factory default, see the table below, it asks for a new one, twice. All
   input comes before the Nitrokey is changed.
3. It imports key and certificate, together with an OpenPGP fingerprint and
   creation time, without which OpenSC does not show the key. The creation time
   is the start of the certificate's validity, so the same key gets the same
   fingerprint on every Nitrokey. `OPENPGP.1` and `OPENPGP.2` are not touched.
4. It signs a random challenge with the user PIN and checks the signature
   against the certificate.
5. It sets the new PINs, if any, and signs again with the new user PIN.

On our test device (firmware 2.0.0 with the keys in the secure element), there
was a time when every import after a change of the user PIN failed with `6400`,
and the failed import left the slot unusable. A reset of the OpenPGP application
helped only until the user PIN was changed again. After the Nitrokey had been
unplugged and plugged in again, the same imports worked, and the error has not
come back since. If `export` meets it, it says so: unplug the Nitrokey, plug it in
again and repeat the export.

`export --reset` resets the OpenPGP application first, like `factory-reset` in
`gpg --card-edit`. This deletes all three OpenPGP keys and sets both PINs to the
factory defaults; PIV and FIDO2 are not affected. `export` then asks for new
PINs in any case. This is the way out if the import is refused again after
plugging the Nitrokey in anew, or if the user or admin PIN is blocked: the reset
works without the admin PIN if it is blocked, and the key comes from the database
again.

If several Nitrokeys are plugged in, `--serial` chooses one by the serial number
that `list` and GnuPG show.

The factory defaults are documented by [Nitrokey][2]:

| PIN   | Default    | New PIN             |
|-------|------------|---------------------|
| User  | `123456`   | 6 to 127 characters |
| Admin | `12345678` | 8 to 127 characters |

New PINs may contain printable ASCII characters only. sagxkarto would send other
characters as UTF-8, but `apksigner` may send them differently, so a PIN with a
character such as `ü` might not match.

### Listing Nitrokey Contents (list)

Shows for every Nitrokey plugged in its serial number, the three OpenPGP keys with
algorithm and fingerprint, the certificate of `OPENPGP.3` with its SHA-256
fingerprint, and how many tries are left for both PINs. It changes nothing.

### Version (--version)

`sagxkarto --version` shows the version, which is kept in the file
[`VERSION`](VERSION) and built into the program.

## Implementation

### Saving

`create` and `generate` first write the database to a new, unnamed file, read it back
as a check and only then put it in place of the old one. If anything fails or the
program is interrupted before, the unnamed file disappears and the old one is
unchanged. `create` never replaces an existing file. sagxkarto makes no backups; that
is up to the user.

### Access to the Nitrokey

`list` and `export` need exclusive access to the device. If another program holds it,
usually GnuPG's `scdaemon` after a `gpg --card-status`, sagxkarto stops with a hint.
`gpgconf --kill scdaemon` ends it; GnuPG starts it again when needed.

## Signing an APK

`apksigner` reaches the key through the PKCS#11 module of OpenSC. OpenSC treats a
Nitrokey 3 as a PIV card unless `OPENSC_DRIVER` tells it otherwise. `pkcs11.cfg`:

~~~
name = OpenSC
library = /usr/lib/x86_64-linux-gnu/opensc-pkcs11.so
slotListIndex = 0
~~~

Slot 0 of OpenSC holds `OPENPGP.2` and `OPENPGP.3` and asks for the user PIN.
Without `-J-add-exports`, `apksigner` fails on the module protection of Java 17
and later; `-J-enable-native-access` silences warnings of Java 24 and later. The
`apksigner` script adds the leading dash of each Java option itself.

~~~
OPENSC_DRIVER=openpgp apksigner \
  -J-enable-native-access=ALL-UNNAMED \
  -J-add-exports=jdk.crypto.cryptoki/sun.security.pkcs11=ALL-UNNAMED sign \
  --ks NONE --ks-type PKCS11 \
  --provider-class sun.security.pkcs11.SunPKCS11 --provider-arg pkcs11.cfg \
  --out signed.apk app.apk
apksigner -J-enable-native-access=ALL-UNNAMED verify --print-certs signed.apk
~~~

`verify` shows the SHA-256 fingerprint of the certificate, which `generate`,
`export` and `list` show as well.

## Built-in libraries

`go run` with an address refuses modules whose `go.mod` contains `replace`. Modified
libraries are therefore copied to [`internal/`](internal).

[`internal/gokeepasslib`](internal/gokeepasslib) is gokeepasslib
(github.com/tobischo/gokeepasslib, MIT license) with three changes, see
[`internal/gokeepasslib/ORIGIN.md`](internal/gokeepasslib/ORIGIN.md): Argon2id, a fix
for a bug that made KeePassXC read new attachments in KDBX 3.1 as empty, and a fix for
attachments in KDBX 4 that were read back wrong if they happened to be valid base64.
Once upstream contains all of them, the regular dependency replaces the copy.

[`internal/pcsc`](internal/pcsc) is a small client of its own for `pcscd`. The
well-known pure-Go library go-libpcsclite knows only protocols 4.3 and 4.4; `pcscd` 2.3
from Debian 13 insists on 4.5. The alternative github.com/ebfe/scard would need cgo and
with it a C compiler and the headers of libpcsclite.

## Test

~~~
go test ./...
~~~

Tests that need a Nitrokey 3 are only built with the tag `nitrokey`, so a plain
`go test` never touches a connected device:

~~~
go test -tags nitrokey ./...
~~~

Only reading is tested then. The export test resets the OpenPGP application of a
Nitrokey and imports under changed PINs, so it runs only on a Nitrokey named by
its serial number which still has the factory default admin PIN:

~~~
SAGXKARTO_TEST_SERIAL=SERIAL go test -tags nitrokey ./...
~~~

The round-trip test is the only part that needs `keepassxc-cli` and `openssl`, and it
is skipped without them, because it checks the interplay with KeePassXC. It creates
throwaway databases as KDBX 3.1 and 4.1 (with attachments, history, tags, a custom
icon, custom fields and CustomData), reads and writes them with gokeepasslib and
compares the content through the XML export of KeePassXC. It also checks that KeePassXC
reads what `create` and `generate` write. Repeat it after every update of KeePassXC or
gokeepasslib.

## License

Saĝkarto is licensed under the GNU Affero General Public License, version 3 only
([AGPL-3.0-only](LICENSE)). The copy of gokeepasslib in
[`internal/gokeepasslib`](internal/gokeepasslib), including the changes made to it,
stays under its MIT license, see
[`internal/gokeepasslib/LICENSE.md`](internal/gokeepasslib/LICENSE.md).

## References

- [gokeepasslib][1]
- [Nitrokey: Change User and Admin PIN][2]

[1]: https://github.com/tobischo/gokeepasslib
[2]: https://docs.nitrokey.com/nitrokeys/features/openpgp-card/change-pins
