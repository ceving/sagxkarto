// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	mathrand "math/rand/v2"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	kp "codeberg.org/ceving/sagxkarto/internal/gokeepasslib"
	w "codeberg.org/ceving/sagxkarto/internal/gokeepasslib/wrappers"
	"golang.org/x/sys/unix"
)

const (
	attachmentKey         = "private-key.pem"
	attachmentCertificate = "certificate.pem"
	mebibyte              = 1024 * 1024
	argon2Version         = 0x13
	aesIvLength           = 16
	defaultRoot           = "Root" // as in the KeePassXC GUI
	folderIcon            = 48
	randomSlug            = "KPXC_RANDOM_SLUG"
	lastModified          = "_LAST_MODIFIED"
)

// argon2id holds the costs of the key derivation.
type argon2id struct {
	mebibytes, iterations, threads int
}

var argon2idDefault = argon2id{mebibytes: 64, iterations: 100, threads: 8}

func (a argon2id) String() string {
	return fmt.Sprintf("Argon2id with %d MiB, %d iteration(s), %d thread(s)", a.mebibytes, a.iterations, a.threads)
}

// kdbx is a database protected by a password only. Entries are given as in
// KeePassXC as a path of groups and title, e.g. Android/Komenco.
type kdbx struct {
	path, password string
	db             *kp.Database
	// digest is the SHA-256 of the file as open read it, so that save can tell
	// whether another program changed it in the meantime.
	digest [sha256.Size]byte
}

// open reads and unlocks a database. Symbolic links are resolved, so that save
// replaces the file they point to.
func open(path, password string) (*kdbx, error) {
	target, err := filepath.EvalSymlinks(path)
	if err != nil {
		return nil, fmt.Errorf("cannot read %s", path)
	}
	file, err := os.Open(target)
	if err != nil {
		return nil, fmt.Errorf("cannot read %s", path)
	}
	defer file.Close()
	content, err := io.ReadAll(file)
	if err != nil {
		return nil, fmt.Errorf("cannot read %s", path)
	}
	k, err := decode(bytes.NewReader(content), target, password)
	if err != nil {
		return nil, err
	}
	k.digest = sha256.Sum256(content)
	return k, nil
}

// decode reads and unlocks the database at path from r.
func decode(r io.Reader, path, password string) (*kdbx, error) {
	db := kp.NewDatabase()
	db.Credentials = kp.NewPasswordCredentials(password)
	if err := kp.NewDecoder(r).Decode(db); err != nil {
		return nil, fmt.Errorf("cannot open %s, check the password (%v)", path, err)
	}
	if err := db.UnlockProtectedEntries(); err != nil {
		return nil, fmt.Errorf("cannot open %s: %v", path, err)
	}
	if db.Content.Root == nil || len(db.Content.Root.Groups) != 1 {
		return nil, fmt.Errorf("%s has no single root group", path)
	}
	return &kdbx{path: path, password: password, db: db}, nil
}

// write encrypts the database into a file without a name in the directory of
// k.path and reads it back through the same handle. check, unless nil, then
// inspects what was read. The caller either names the file with link or closes
// it, which discards it. If the program ends before, the file disappears as
// well, so nothing is ever left behind.
func (k *kdbx) write(check func(written *kdbx) error) (file *os.File, err error) {
	dir := filepath.Dir(k.path)
	file, err = os.OpenFile(dir, unix.O_TMPFILE|os.O_RDWR, 0o600)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, fmt.Errorf("the directory of %s does not exist", k.path)
		}
		return nil, fmt.Errorf("cannot write into %s: %v", dir, err)
	}
	defer func() {
		if err != nil {
			file.Close()
		}
	}()
	pad(k.db.Content.Meta)
	k.db.Credentials = kp.NewPasswordCredentials(k.password)
	if err = k.db.LockProtectedEntries(); err != nil {
		return nil, err
	}
	err = kp.NewEncoder(file).Encode(k.db)
	if e := k.db.UnlockProtectedEntries(); err == nil {
		err = e
	}
	if err == nil {
		err = file.Sync()
	}
	if err != nil {
		return nil, fmt.Errorf("not written: %w", err)
	}
	if _, err = file.Seek(0, io.SeekStart); err != nil {
		return nil, err
	}
	written, err := decode(file, k.path, k.password)
	if err != nil {
		return nil, err
	}
	if check != nil {
		if err = check(written); err != nil {
			return nil, err
		}
	}
	return file, nil
}

// link gives the file from write the name path. It fails if path exists, even
// as a symbolic link pointing nowhere, so it never replaces anything.
func link(file *os.File, path string) error {
	err := unix.Linkat(unix.AT_FDCWD, "/proc/self/fd/"+strconv.Itoa(int(file.Fd())), unix.AT_FDCWD, path, unix.AT_SYMLINK_FOLLOW)
	if err != nil {
		return &fs.PathError{Op: "link", Path: path, Err: err}
	}
	return nil
}

// save writes the database and puts it in place of the old file, if check,
// unless nil, accepts what was written. A file can only take the place of
// another under a name, so it gets a temporary one just for the rename.
//
// If another program changed the file since open, save stops instead of
// discarding that change, as KeePassXC does. The check happens right before
// the rename; only a change in between goes unnoticed, which no file system
// lets a program rule out without the other program taking part. After the
// rename the directory is synced as well, so that the new file survives a
// crash under its name.
func (k *kdbx) save(check func(written *kdbx) error) error {
	file, err := k.write(check)
	if err != nil {
		return err
	}
	defer file.Close()
	random := make([]byte, 8)
	for {
		rand.Read(random)
		temporary := filepath.Join(filepath.Dir(k.path), "."+filepath.Base(k.path)+"."+hex.EncodeToString(random)+".new")
		err := link(file, temporary)
		if errors.Is(err, fs.ErrExist) {
			continue
		}
		if err != nil {
			return err
		}
		now, err := k.unchanged()
		if err == nil {
			err = file.Chmod(now.Mode().Perm())
		}
		if err != nil {
			os.Remove(temporary)
			return err
		}
		if err := os.Rename(temporary, k.path); err != nil {
			os.Remove(temporary)
			return err
		}
		return syncDirectory(k.path)
	}
}

// syncDirectory writes the directory entries of the directory of path to disk.
func syncDirectory(path string) error {
	dir, err := os.Open(filepath.Dir(path))
	if err != nil {
		return err
	}
	defer dir.Close()
	return dir.Sync()
}

// unchanged makes sure that the content of the file is still the one that
// open read, and returns how the file is now. KeePassXC compares the MD5 of
// the beginning of the file; the SHA-256 of all of it is the stricter check.
func (k *kdbx) unchanged() (fs.FileInfo, error) {
	changed := fmt.Errorf("%s was changed by another program in the meantime, nothing is written", k.path)
	file, err := os.Open(k.path)
	if err != nil {
		return nil, changed
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return nil, err
	}
	content, err := io.ReadAll(file)
	if err != nil {
		return nil, err
	}
	if sha256.Sum256(content) != k.digest {
		return nil, changed
	}
	return info, nil
}

// newGroup creates a group as KeePassXC does: folder icon, expanded, Auto-Type
// and searching inherited from the parent group.
func newGroup(name string) kp.Group {
	g := kp.NewGroup()
	g.Name = name
	g.IconID = folderIcon
	g.IsExpanded = w.NewBoolWrapper(true)
	g.EnableAutoType = w.NullableBoolWrapper{}
	g.EnableSearching = w.NullableBoolWrapper{}
	return g
}

// newEntry creates an entry as KeePassXC does: with the standard fields, the
// password protected, and Auto-Type enabled.
func newEntry(title string) kp.Entry {
	e := kp.NewEntry()
	for _, key := range []string{"Notes", "Password", "Title", "URL", "UserName"} {
		v := kp.ValueData{Key: key}
		switch key {
		case "Password":
			v.Value.Protected = w.NewBoolWrapper(true)
		case "Title":
			v.Value.Content = title
		}
		e.Values = append(e.Values, v)
	}
	e.AutoType.Enabled = w.NewBoolWrapper(true)
	return e
}

// keepHistory adds the current state of the entry to its history before it is
// changed, and then shortens the history to the limits of the database, as
// KeePassXC does.
func (k *kdbx) keepHistory(e *kp.Entry) {
	before := e.Clone()
	before.UUID = e.UUID
	before.Histories = nil
	var items []kp.Entry
	for _, h := range e.Histories {
		items = append(items, h.Entries...)
	}
	items = append(items, before)

	meta := k.db.Content.Meta
	if limit := int(meta.HistoryMaxItems); limit > -1 && len(items) > limit {
		items = items[len(items)-limit:]
	}
	if limit := int(meta.HistoryMaxSize); limit > -1 {
		size, keep := 0, len(items)
		for keep > 0 && size+k.size(&items[keep-1]) <= limit {
			size += k.size(&items[keep-1])
			keep--
		}
		items = items[keep:]
	}
	e.Histories = []kp.History{{Entries: items}}
}

// size counts an entry for the size limit of the history as KeePassXC does:
// the bytes of fields, Auto-Type associations, attachments with their names,
// custom data and tags.
func (k *kdbx) size(e *kp.Entry) int {
	n := 0
	for _, v := range e.Values {
		n += len(v.Key) + len(v.Value.Content)
	}
	for _, a := range e.AutoType.Associations {
		n += len(a.Window) + len(a.KeystrokeSequence)
	}
	for _, b := range e.Binaries {
		n += len(b.Name)
		if binary := k.db.FindBinary(b.Value.ID); binary != nil {
			if content, err := binary.GetContentBytes(); err == nil {
				n += len(content)
			}
		}
	}
	for _, c := range e.CustomData {
		n += len(c.Key) + len(c.Value)
	}
	for _, tag := range strings.FieldsFunc(e.Tags, func(r rune) bool { return r == ',' || r == ';' }) {
		n += len(tag)
	}
	return n
}

// pad sets the custom data that KeePassXC sets on every save: random data of
// random length, so that the size of the file reveals little about its
// content, and the time of this change.
func pad(meta *kp.MetaData) {
	random := make([]byte, 64+mathrand.IntN(512-64+1))
	rand.Read(random)
	setCustomData(meta, randomSlug, hex.EncodeToString(random))
	setCustomData(meta, lastModified, time.Now().UTC().Format("Mon Jan 2 15:04:05 2006 GMT"))
}

func setCustomData(meta *kp.MetaData, key, value string) {
	for i := range meta.CustomData {
		if meta.CustomData[i].Key == key {
			meta.CustomData[i].Value = value
			return
		}
	}
	meta.CustomData = append(meta.CustomData, kp.CustomData{Key: key, Value: value})
}

// splitPath splits the path of an entry like Android/Komenco into the names of
// the groups below the root group (Android) and the title of the entry
// (Komenco). Empty parts are dropped, so leading, trailing and doubled slashes
// do not matter.
func splitPath(path string) ([]string, string, error) {
	var parts []string
	for _, s := range strings.Split(path, "/") {
		if s != "" {
			parts = append(parts, s)
		}
	}
	if len(parts) == 0 {
		return nil, "", errors.New("the entry name must not be empty")
	}
	return parts[:len(parts)-1], parts[len(parts)-1], nil
}

// group looks up a group by its path below the root group, e.g.
// [Android Komenco]. Missing groups on the path are created if create is set;
// otherwise the result is nil. Several groups with the same name on the path
// are an error.
func (k *kdbx) group(names []string, create bool) (*kp.Group, error) {
	g := &k.db.Content.Root.Groups[0]
	for _, name := range names {
		var matches []int
		for i := range g.Groups {
			if g.Groups[i].Name == name {
				matches = append(matches, i)
			}
		}
		switch len(matches) {
		case 1:
			g = &g.Groups[matches[0]]
		case 0:
			if !create {
				return nil, nil
			}
			g.Groups = append(g.Groups, newGroup(name))
			g = &g.Groups[len(g.Groups)-1]
		default:
			return nil, fmt.Errorf("several groups named %s", name)
		}
	}
	return g, nil
}

func (k *kdbx) find(entry string) (*kp.Entry, error) {
	groups, title, err := splitPath(entry)
	if err != nil {
		return nil, err
	}
	g, err := k.group(groups, false)
	if err != nil || g == nil {
		return nil, err
	}
	var e *kp.Entry
	for i := range g.Entries {
		if g.Entries[i].GetTitle() == title {
			if e != nil {
				return nil, fmt.Errorf("several entries named %s", entry)
			}
			e = &g.Entries[i]
		}
	}
	return e, nil
}

// attachment returns the content of an attachment; nil without an error means
// it does not exist.
func (k *kdbx) attachment(entry, name string) ([]byte, error) {
	e, err := k.find(entry)
	if err != nil || e == nil {
		return nil, err
	}
	for _, r := range e.Binaries {
		if r.Name == name {
			b := k.db.FindBinary(r.Value.ID)
			if b == nil {
				return nil, fmt.Errorf("attachment %s of %s is missing in the database", name, entry)
			}
			return b.GetContentBytes()
		}
	}
	return nil, nil
}

type blob struct {
	name    string
	content []byte
}

// store attaches the files to the entry, creates entry and groups if needed and
// saves. Before replacing the database, the new file is compared with what was
// intended.
func (k *kdbx) store(entry string, attachments []blob) error {
	e, err := k.find(entry)
	if err != nil {
		return err
	}
	if e == nil {
		groups, title, _ := splitPath(entry)
		g, err := k.group(groups, true)
		if err != nil {
			return err
		}
		added := newEntry(title)
		g.Entries = append(g.Entries, added)
		e = &g.Entries[len(g.Entries)-1]
	} else {
		k.keepHistory(e)
	}
	for _, a := range attachments {
		e.Binaries = append(e.Binaries, k.db.AddBinary(a.content).CreateReference(a.name))
	}
	now := w.Now()
	e.Times.LastModificationTime = &now
	return k.save(func(written *kdbx) error {
		for _, a := range attachments {
			if b, err := written.attachment(entry, a.name); err != nil || !bytes.Equal(b, a.content) {
				return fmt.Errorf("%s was not stored correctly, the database is unchanged", a.name)
			}
		}
		return nil
	})
}

// checkNew tells before the password is asked for whether create will fail
// because path exists or its directory is missing. It is only a courtesy: that
// nothing is replaced is ensured by link.
func checkNew(path string) error {
	if _, err := os.Lstat(path); err == nil {
		return fmt.Errorf("%s already exists", path)
	}
	if s, err := os.Stat(filepath.Dir(path)); err != nil || !s.IsDir() {
		return fmt.Errorf("the directory of %s does not exist", path)
	}
	return nil
}

// createDatabase creates an empty database like KeePassXC at path, which must
// not exist: KDBX 4.0, AES-256, GZip, ChaCha20 for protected fields and
// Argon2id with the given costs. KDBX 4.0 is what KeePassXC writes for such a
// database: Argon2 needs KDBX 4, and 4.1 is only needed for its new elements
// such as tags on groups. name is the name of the database, root the
// name of its root group.
func createDatabase(path, name, root, password string, costs argon2id) error {
	db := kp.NewDatabase(kp.WithDatabaseKDBXVersion40())
	header := db.Header.FileHeaders
	header.CipherID = kp.CipherAES
	header.EncryptionIV = make([]byte, aesIvLength)
	if _, err := rand.Read(header.EncryptionIV); err != nil {
		return err
	}
	kdf := header.KdfParameters
	kdf.UUID = kp.KdfArgon2id
	kdf.Memory = uint64(costs.mebibytes) * mebibyte
	kdf.Iterations = uint64(costs.iterations)
	kdf.Parallelism = uint32(costs.threads)
	kdf.Version = argon2Version

	meta := db.Content.Meta
	meta.Generator = "sagxkarto"
	meta.DatabaseName = name
	now := w.Now()
	meta.DatabaseNameChanged = &now
	meta.DatabaseDescriptionChanged = &now
	meta.DefaultUserNameChanged = &now
	meta.RecycleBinChanged = &now
	meta.EntryTemplatesGroupChanged = &now
	meta.RecycleBinEnabled = w.NewBoolWrapper(true)
	meta.MemoryProtection.ProtectPassword = w.NewBoolWrapper(true)
	// The root group of NewDatabase contains a sample entry, so it is replaced.
	db.Content.Root = &kp.RootData{Groups: []kp.Group{newGroup(root)}}

	k := &kdbx{path: path, password: password, db: db}
	file, err := k.write(nil)
	if err != nil {
		return err
	}
	defer file.Close()
	if err := link(file, path); errors.Is(err, fs.ErrExist) {
		return fmt.Errorf("%s already exists", path)
	} else if err != nil {
		return err
	}
	return syncDirectory(path)
}
