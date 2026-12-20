// SPDX-License-Identifier: AGPL-3.0-only

package main

// Checks the interplay with KeePassXC, which serves only as a touchstone here:
// Does gokeepasslib read and write databases of KeePassXC without losses? Does
// KeePassXC open what create makes, and read what generate stores?
// Everything happens with throwaway databases in a temporary directory.
//
//	go test ./...
//
// keepassxc-cli and openssl are needed, otherwise the test is skipped.

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/xml"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

const throwaway = "throwaway"

func execute(t *testing.T, input string, command ...string) []byte {
	t.Helper()
	c := exec.Command(command[0], command[1:]...)
	c.Stdin = strings.NewReader(input)
	var stderr bytes.Buffer
	c.Stderr = &stderr
	out, err := c.Output()
	if err != nil {
		t.Fatalf("%s: %v\n%s", strings.Join(command, " "), err, stderr.String())
	}
	return out
}

func cli(t *testing.T, command, db string, rest ...string) []byte {
	t.Helper()
	return execute(t, throwaway+"\n", append([]string{"keepassxc-cli", command, "-q", db}, rest...)...)
}

// version reads the version number from the unencrypted file header, e.g. "4.1".
func version(t *testing.T, db string) string {
	t.Helper()
	b, err := os.ReadFile(db)
	if err != nil {
		t.Fatal(err)
	}
	return string(rune('0'+int(b[10]))) + "." + string(rune('0'+int(b[8])))
}

func kdf(t *testing.T, db string) string {
	for _, l := range strings.Split(string(cli(t, "db-info", db)), "\n") {
		if strings.HasPrefix(l, "KDF") {
			return l
		}
	}
	return "?"
}

// --- XML as a tree ---------------------------------------------------------------

type node struct {
	name     string
	attr     []xml.Attr
	children []*node
	text     string
}

func parseXml(t *testing.T, b []byte) *node {
	t.Helper()
	d := xml.NewDecoder(bytes.NewReader(b))
	root := &node{}
	stack := []*node{root}
	for {
		tok, err := d.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		top := stack[len(stack)-1]
		switch e := tok.(type) {
		case xml.StartElement:
			n := &node{name: e.Name.Local, attr: e.Attr}
			top.children = append(top.children, n)
			stack = append(stack, n)
		case xml.EndElement:
			stack = stack[:len(stack)-1]
		case xml.CharData:
			top.text += string(e)
		}
	}
	return root
}

// write prints the tree without whitespace between elements.
func (n *node) write(b *bytes.Buffer) {
	for _, c := range n.children {
		b.WriteString("<" + c.name)
		for _, a := range c.attr {
			b.WriteString(" " + a.Name.Local + `="`)
			xml.EscapeText(b, []byte(a.Value))
			b.WriteString(`"`)
		}
		b.WriteString(">")
		if len(c.children) == 0 {
			xml.EscapeText(b, []byte(c.text))
		}
		c.write(b)
		b.WriteString("</" + c.name + ">")
	}
}

func (n *node) String() string {
	var b bytes.Buffer
	n.write(&b)
	return b.String()
}

func (n *node) child(name string) *node {
	for _, c := range n.children {
		if c.name == name {
			return c
		}
	}
	return nil
}

func (n *node) all(name string) []*node {
	var l []*node
	for _, c := range n.children {
		if c.name == name {
			l = append(l, c)
		}
		l = append(l, c.all(name)...)
	}
	return l
}

func (n *node) add(name, text string) *node {
	c := &node{name: name, text: text}
	n.children = append(n.children, c)
	return c
}

// insertAfter puts a new element directly behind the given child.
func (n *node) insertAfter(after *node, c *node) {
	for i, x := range n.children {
		if x == after {
			n.children = append(n.children[:i+1], append([]*node{c}, n.children[i+1:]...)...)
			return
		}
	}
}

// normalized returns the XML export of KeePassXC, unified so that only content
// is compared: no generator, no whitespace, CustomData sorted and without the
// items KeePassXC sets by itself when opening.
func normalized(t *testing.T, db string) string {
	d := parseXml(t, cli(t, "export", db, "-f", "xml"))
	for _, g := range d.all("Generator") {
		g.text = ""
	}
	key := func(i *node) string {
		if k := i.child("Key"); k != nil {
			return k.text
		}
		return ""
	}
	for _, cd := range d.all("CustomData") {
		var items []*node
		for _, i := range cd.children {
			if i.name == "Item" && key(i) != "KPXC_RANDOM_SLUG" && key(i) != "_LAST_MODIFIED" {
				items = append(items, i)
			}
		}
		sort.SliceStable(items, func(a, b int) bool { return key(items[a]) < key(items[b]) })
		cd.children = items
	}
	return d.String()
}

// enrich adds elements that require KDBX 4.1, as the user interface of
// KeePassXC creates them.
func enrich(t *testing.T, x []byte) string {
	d := parseXml(t, x)
	png := "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNkYPhfDwAChwGA60e6kgAAAABJRU5ErkJggg=="
	icon := base64.StdEncoding.EncodeToString([]byte{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15})
	meta := d.all("Meta")[0]
	ic := meta.child("CustomIcons").add("Icon", "")
	ic.add("UUID", icon)
	ic.add("Data", png)
	ic.add("Name", "Red pixel")
	ic.add("LastModificationTime", "2026-12-01T10:00:00Z")
	mi := meta.child("CustomData").add("Item", "")
	mi.add("Key", "Meta-own")
	mi.add("Value", "meta-value")
	groups := d.all("Group")
	var group *node
	for _, g := range groups {
		if g.child("Name").text == "Komenco" {
			group = g
		}
	}
	group.add("CustomIconUUID", icon)
	group.add("Tags", "grouptag")
	gi := group.add("CustomData", "").add("Item", "")
	gi.add("Key", "Group-own")
	gi.add("Value", "group-value")
	gi.add("LastModificationTime", "2026-12-01T10:00:00Z")
	for _, e := range d.all("Entry") {
		if k := e.child("Tags"); k != nil {
			k.text = "android;signature"
		}
		if k := e.child("ForegroundColor"); k != nil {
			k.text = "#FF0000"
		}
		times := e.child("Times")
		e.insertAfter(times, &node{name: "QualityCheck", text: "False"})
		e.insertAfter(times, &node{name: "PreviousParentGroup", text: groups[1].child("UUID").text})
		var first int
		for i, c := range e.children {
			if c.name == "String" {
				first = i
				break
			}
		}
		var fields []*node
		for _, f := range []struct {
			k, v      string
			protected bool
		}{{"Own field", "open", false}, {"Secret field", "hidden", true}} {
			s := &node{name: "String"}
			s.add("Key", f.k)
			v := s.add("Value", f.v)
			if f.protected {
				v.attr = []xml.Attr{{Name: xml.Name{Local: "ProtectInMemory"}, Value: "True"}}
			}
			fields = append(fields, s)
		}
		e.children = append(e.children[:first], append(fields, e.children[first:]...)...)
	}
	return `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>` + d.String()
}

// --- Databases ---------------------------------------------------------------

func basic(t *testing.T, dir string) string {
	db := filepath.Join(dir, "basic.kdbx")
	execute(t, throwaway+"\n"+throwaway+"\n", "keepassxc-cli", "db-create", "-q", "-p", db)
	cli(t, "mkdir", db, "Android")
	cli(t, "mkdir", db, "Android/Komenco")
	cli(t, "add", db, "-u", "me", "--url", "https://codeberg.org", "--notes", "Line 1\nLine 2 äöü ☃", "Android/Komenco/Signature")
	key := filepath.Join(dir, "k.pem")
	execute(t, "", "openssl", "genpkey", "-algorithm", "ED25519", "-out", key)
	random := make([]byte, 5000)
	rand.Read(random)
	if err := os.WriteFile(filepath.Join(dir, "bin.dat"), random, 0o600); err != nil {
		t.Fatal(err)
	}
	cli(t, "attachment-import", db, "Android/Komenco/Signature", "private-key.pem", key)
	cli(t, "attachment-import", db, "Android/Komenco/Signature", "bin.dat", filepath.Join(dir, "bin.dat"))
	cli(t, "edit", db, "-u", "me2", "Android/Komenco/Signature")
	cli(t, "edit", db, "--notes", "changed", "Android/Komenco/Signature")
	return db
}

func rich(t *testing.T, dir, basic string) string {
	x := filepath.Join(dir, "rich.xml")
	if err := os.WriteFile(x, []byte(enrich(t, cli(t, "export", basic, "-f", "xml"))), 0o600); err != nil {
		t.Fatal(err)
	}
	db := filepath.Join(dir, "rich.kdbx")
	execute(t, throwaway+"\n"+throwaway+"\n", "keepassxc-cli", "import", "-q", "-p", x, db)
	return db
}

func exportAttachment(t *testing.T, db, entry, name string) []byte {
	t.Helper()
	out := filepath.Join(t.TempDir(), "attachment.out")
	cli(t, "attachment-export", db, entry, name, out)
	b, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func copyFile(t *testing.T, from, to string) {
	b, err := os.ReadFile(from)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(to, b, 0o600); err != nil {
		t.Fatal(err)
	}
}

// roundtrip reads with gokeepasslib and writes back, optionally with a new entry.
func roundtrip(t *testing.T, in, out string, newEntry bool) {
	copyFile(t, in, out)
	d, err := open(out, throwaway)
	if err != nil {
		t.Fatal(err)
	}
	if newEntry {
		err = d.store("Android/Komenco/New", []blob{{"private-key.pem", []byte("NEW KEY\n")}})
	} else {
		err = d.save(nil)
	}
	if err != nil {
		t.Fatal(err)
	}
}

func TestRoundtrip(t *testing.T) {
	for _, p := range []string{"keepassxc-cli", "openssl"} {
		if _, err := exec.LookPath(p); err != nil {
			t.Skipf("%s is missing", p)
		}
	}
	dir := t.TempDir()
	b := basic(t, dir)
	r := rich(t, dir, b)
	if v := version(t, b); v != "3.1" {
		t.Errorf("KeePassXC creates the basic database as KDBX 3.1, not %s", v)
	}
	if v := version(t, r); v != "4.1" {
		t.Errorf("KeePassXC creates the enriched database as KDBX 4.1, not %s", v)
	}
	if normalized(t, b) == normalized(t, r) {
		t.Errorf("Counter check: the comparison does not detect differences")
	}
	for _, db := range []string{b, r} {
		n := strings.TrimSuffix(filepath.Base(db), ".kdbx")
		t.Run(n, func(t *testing.T) {
			same := filepath.Join(dir, n+"-same.kdbx")
			more := filepath.Join(dir, n+"-new.kdbx")
			roundtrip(t, db, same, false)
			roundtrip(t, db, more, true)
			if version(t, same) != version(t, db) || version(t, more) != version(t, db) {
				t.Errorf("version %s not kept: %s, %s", version(t, db), version(t, same), version(t, more))
			}
			if kdf(t, same) != kdf(t, db) {
				t.Errorf("key derivation not kept: %s instead of %s", kdf(t, same), kdf(t, db))
			}
			if a, e := normalized(t, same), normalized(t, db); a != e {
				t.Errorf("content changed by reading and writing:\n%s", difference(e, a))
			}
			for _, a := range [][2]string{{"private-key.pem", "k.pem"}, {"bin.dat", "bin.dat"}} {
				expected, _ := os.ReadFile(filepath.Join(dir, a[1]))
				for _, d := range []string{same, more} {
					if !bytes.Equal(exportAttachment(t, d, "Android/Komenco/Signature", a[0]), expected) {
						t.Errorf("attachment %s in %s not byte for byte equal", a[0], filepath.Base(d))
					}
				}
			}
			if string(exportAttachment(t, more, "Android/Komenco/New", "private-key.pem")) != "NEW KEY\n" {
				t.Errorf("new entry without the right attachment")
			}
		})
	}

	c := filepath.Join(dir, "create.kdbx")
	create(t, c, argon2idDefault)
	if v := version(t, c); v != "4.0" {
		t.Errorf("create: KDBX %s instead of 4.0", v)
	}
	if k := kdf(t, c); !strings.Contains(k, "Argon2id") || !strings.Contains(k, "(100 ") || !strings.Contains(k, "65536") {
		t.Errorf("create: %s instead of Argon2id with 64 MiB and 100 iterations", k)
	}

	// generate writes into databases created by KeePassXC and into the one made
	// by create; KeePassXC must be able to read everything afterwards.
	for _, db := range []string{b, r, c} {
		n := strings.TrimSuffix(filepath.Base(db), ".kdbx")
		before := version(t, db)
		if err := generate(db, throwaway, "Android/New/App", commonName("App"), 0); err != nil {
			t.Fatalf("generate in %s: %v", n, err)
		}
		if v := version(t, db); v != before {
			t.Errorf("generate in %s: version %s instead of %s", n, v, before)
		}
		certFile := filepath.Join(dir, "cert.pem")
		keyFile := filepath.Join(dir, "key.pem")
		os.WriteFile(certFile, exportAttachment(t, db, "Android/New/App", "certificate.pem"), 0o600)
		os.WriteFile(keyFile, exportAttachment(t, db, "Android/New/App", "private-key.pem"), 0o600)
		if !bytes.Equal(execute(t, "", "openssl", "x509", "-noout", "-pubkey", "-in", certFile), execute(t, "", "openssl", "pkey", "-pubout", "-in", keyFile)) {
			t.Errorf("generate in %s: key and certificate do not match", n)
		}
		if db != c {
			expected, _ := os.ReadFile(filepath.Join(dir, "bin.dat"))
			if !bytes.Equal(exportAttachment(t, db, "Android/Komenco/Signature", "bin.dat"), expected) {
				t.Errorf("generate in %s: old attachment changed", n)
			}
		}
	}
}

// difference shows the surroundings of the first deviation.
func difference(a, b string) string {
	i := 0
	for i < len(a) && i < len(b) && a[i] == b[i] {
		i++
	}
	from := max(0, i-300)
	return "expected: ..." + a[from:min(len(a), i+300)] + "\nreceived: ..." + b[from:min(len(b), i+300)]
}
