# Origin

Copy of gokeepasslib, https://github.com/tobischo/gokeepasslib, at
`95fd6e983f40d0b23ac36bf884feba8cccc52c21` (branch `master` of 2026-12-14),
MIT license, see `LICENSE.md`.

Only the sources are copied, without tests, examples and `vendor`. The import path
`github.com/tobischo/gokeepasslib/v3` is replaced by
`codeberg.org/ceving/sagxkarto/internal/gokeepasslib`.

Changes:

- `header.go`, `credentials.go`: Argon2id as key derivation function (`KdfArgon2id`).
  A file using Argon2id was treated like one using AES-KDF and could not be opened.
  Argon2id is computed with `golang.org/x/crypto/argon2`; the fork
  `github.com/tobischo/argon2` is used only for Argon2d, which `x/crypto` does not offer.
- `binary.go`: for compressed binaries in KDBX 3.1, `SetContent` also closes the
  base64 encoder. Otherwise up to two bytes at the end were missing; gokeepasslib read
  them anyway, but KeePassXC saw an empty attachment.
- `binary.go`: in KDBX 4, `GetContentBytes` returns the content as it is. It tried to
  decode every content as base64 first, so an attachment that happened to be valid
  base64, such as `test`, was read back wrong.

All changes are meant as pull requests for gokeepasslib. Once they are released
there, the regular dependency replaces this copy.
