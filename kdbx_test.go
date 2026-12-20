// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	kp "codeberg.org/ceving/sagxkarto/internal/gokeepasslib"
)

var cheap = argon2id{mebibytes: 1, iterations: 1, threads: 1}

// create creates an empty database at path with the password throwaway.
func create(t *testing.T, path string, costs argon2id) {
	t.Helper()
	if err := createDatabase(path, "create", defaultRoot, throwaway, costs); err != nil {
		t.Fatal(err)
	}
}

// names returns the names in dir, to see that nothing is left over.
func names(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var n []string
	for _, e := range entries {
		n = append(n, e.Name())
	}
	return n
}

// createDatabase must not touch what exists and leave nothing behind; store
// must replace the database without leftovers either.
func TestCreateAndStore(t *testing.T) {
	dir := t.TempDir()
	db := filepath.Join(dir, "new.kdbx")
	create(t, db, cheap)
	k, err := open(db, throwaway)
	if err != nil {
		t.Fatal(err)
	}
	root := k.db.Content.Root.Groups[0]
	if root.Name != defaultRoot || len(root.Entries) != 0 || len(root.Groups) != 0 {
		t.Errorf("root group %q with %d entries and %d groups", root.Name, len(root.Entries), len(root.Groups))
	}
	if root.IconID != folderIcon || !root.IsExpanded.Bool || root.EnableAutoType.Valid || root.EnableSearching.Valid {
		t.Errorf("root group not as in KeePassXC: %+v", root)
	}
	slug := customData(t, k, randomSlug)
	if len(slug) < 2*64 || len(slug) > 2*512 {
		t.Errorf("random slug of %d hex digits", len(slug))
	}
	customData(t, k, lastModified)
	if info, err := os.Stat(db); err != nil || info.Mode().Perm() != 0o600 {
		t.Errorf("mode of the new database: %v %v", info.Mode(), err)
	}

	existing := filepath.Join(dir, "existing.kdbx")
	content := []byte("was there before")
	if err := os.WriteFile(existing, content, 0o600); err != nil {
		t.Fatal(err)
	}
	dangling := filepath.Join(dir, "dangling.kdbx")
	if err := os.Symlink(filepath.Join(dir, "nowhere"), dangling); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{existing, dangling, db} {
		if err := createDatabase(path, "x", defaultRoot, throwaway, cheap); err == nil || !strings.Contains(err.Error(), "already exists") {
			t.Errorf("%s: %v", filepath.Base(path), err)
		}
	}
	if b, _ := os.ReadFile(existing); !bytes.Equal(b, content) {
		t.Error("the existing file was changed")
	}
	if err := createDatabase(filepath.Join(dir, "missing", "x.kdbx"), "x", defaultRoot, throwaway, cheap); err == nil || !strings.Contains(err.Error(), "directory") {
		t.Errorf("missing directory: %v", err)
	}
	if n := names(t, dir); len(n) != 3 {
		t.Errorf("left over after create: %v", n)
	}

	if err := os.Chmod(db, 0o640); err != nil {
		t.Fatal(err)
	}
	if err := k.store("A/B", []blob{{"x", []byte("y")}}); err != nil {
		t.Fatal(err)
	}
	if n := names(t, dir); len(n) != 3 {
		t.Errorf("left over after store: %v", n)
	}
	if info, _ := os.Stat(db); info.Mode().Perm() != 0o640 {
		t.Errorf("store changed the mode to %v", info.Mode())
	}
	stored, err := open(db, throwaway)
	if err != nil {
		t.Fatal(err)
	}
	if b, err := stored.attachment("A/B", "x"); err != nil || string(b) != "y" {
		t.Errorf("attachment after store: %q %v", b, err)
	}
	if customData(t, stored, randomSlug) == slug {
		t.Error("the random slug did not change on saving")
	}
	group := stored.db.Content.Root.Groups[0].Groups[0]
	if group.IconID != folderIcon || !group.IsExpanded.Bool || group.EnableAutoType.Valid {
		t.Errorf("new group not as in KeePassXC: %+v", group)
	}
	e, _ := stored.find("A/B")
	var keys []string
	for _, v := range e.Values {
		keys = append(keys, v.Key)
	}
	if strings.Join(keys, " ") != "Notes Password Title URL UserName" || !e.AutoType.Enabled.Bool {
		t.Errorf("new entry not as in KeePassXC: fields %v, Auto-Type %v", keys, e.AutoType.Enabled.Bool)
	}
}

// customData returns the value of key in the custom data of the database.
func customData(t *testing.T, k *kdbx, key string) string {
	t.Helper()
	for _, c := range k.db.Content.Meta.CustomData {
		if c.Key == key {
			return c.Value
		}
	}
	t.Errorf("no %s in the custom data", key)
	return ""
}

// store must not discard what another program saved after open.
func TestStoreKeepsForeignChange(t *testing.T) {
	dir := t.TempDir()
	db := filepath.Join(dir, "db.kdbx")
	create(t, db, cheap)
	mine, err := open(db, throwaway)
	if err != nil {
		t.Fatal(err)
	}
	other, err := open(db, throwaway)
	if err != nil {
		t.Fatal(err)
	}
	if err := other.store("Other", []blob{{"a", []byte("other")}}); err != nil {
		t.Fatal(err)
	}
	saved, _ := os.ReadFile(db)
	if err := mine.store("Mine", []blob{{"a", []byte("mine")}}); err == nil || !strings.Contains(err.Error(), "changed by another program") {
		t.Errorf("store over a foreign change: %v", err)
	}
	if now, _ := os.ReadFile(db); !bytes.Equal(now, saved) {
		t.Error("the foreign change was overwritten")
	}
	if n := names(t, dir); len(n) != 1 {
		t.Errorf("left over: %v", n)
	}
}

// Changing an existing entry keeps its former state in the history, within
// the limits of the database, as KeePassXC does.
func TestStoreKeepsHistory(t *testing.T) {
	db := filepath.Join(t.TempDir(), "db.kdbx")
	create(t, db, cheap)
	k, err := open(db, throwaway)
	if err != nil {
		t.Fatal(err)
	}
	if err := k.store("A/E", nil); err != nil {
		t.Fatal(err)
	}
	history := func() []kp.Entry {
		t.Helper()
		k, err = open(db, throwaway)
		if err != nil {
			t.Fatal(err)
		}
		e, _ := k.find("A/E")
		var items []kp.Entry
		for _, h := range e.Histories {
			items = append(items, h.Entries...)
		}
		if len(e.Histories) > 1 {
			t.Errorf("%d History elements instead of one", len(e.Histories))
		}
		for _, item := range items {
			if item.UUID != e.UUID || len(item.Histories) != 0 {
				t.Error("history item with another UUID or a history of its own")
			}
		}
		return items
	}
	if n := len(history()); n != 0 {
		t.Errorf("new entry with %d history items", n)
	}
	for i, name := range []string{"1", "2", "3"} {
		if err := k.store("A/E", []blob{{name, []byte(name)}}); err != nil {
			t.Fatal(err)
		}
		items := history()
		if len(items) != i+1 || len(items[i].Binaries) != i {
			t.Fatalf("after change %d: %d history items, the last with %d attachments", i+1, len(items), len(items[len(items)-1].Binaries))
		}
	}

	k.db.Content.Meta.HistoryMaxItems = 2
	if err := k.store("A/E", []blob{{"4", []byte("4")}}); err != nil {
		t.Fatal(err)
	}
	if items := history(); len(items) != 2 || len(items[1].Binaries) != 3 {
		t.Errorf("item limit: %d history items", len(items))
	}

	k.db.Content.Meta.HistoryMaxSize = 0
	if err := k.store("A/E", []blob{{"5", []byte("5")}}); err != nil {
		t.Fatal(err)
	}
	if items := history(); len(items) != 0 {
		t.Errorf("size limit: %d history items", len(items))
	}
}

// Attachments that happen to be valid base64 must come back unchanged.
func TestBase64LikeAttachment(t *testing.T) {
	db := filepath.Join(t.TempDir(), "db.kdbx")
	create(t, db, cheap)
	k, err := open(db, throwaway)
	if err != nil {
		t.Fatal(err)
	}
	contents := []string{"test", "AAAA", "mine", "QUJD"}
	var blobs []blob
	for _, c := range contents {
		blobs = append(blobs, blob{c, []byte(c)})
	}
	if err := k.store("E", blobs); err != nil {
		t.Fatal(err)
	}
	k, err = open(db, throwaway)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range contents {
		if b, err := k.attachment("E", c); err != nil || string(b) != c {
			t.Errorf("%q read back as %q (%v)", c, b, err)
		}
	}
}
