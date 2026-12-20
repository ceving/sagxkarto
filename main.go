// SPDX-License-Identifier: AGPL-3.0-only

// sagxkarto creates KeePassXC databases, generates keys and certificates in
// them and writes them to the OpenPGP application of a Nitrokey 3.
//
//	go run codeberg.org/ceving/sagxkarto@latest
package main

import (
	"bufio"
	"crypto/x509"
	"crypto/x509/pkix"
	_ "embed"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"

	"golang.org/x/term"
)

// release is the version of sagxkarto, kept in the file VERSION.
//
//go:embed VERSION
var release string

// usage returns the help, with the defaults taken from the code.
func usage() string {
	d := argon2idDefault
	return fmt.Sprintf(`Usage:
  sagxkarto --version
      Show the version of sagxkarto
  sagxkarto list
      Show the serial number and the OpenPGP keys of every Nitrokey
  sagxkarto create DATABASE [--name NAME] [--root NAME] [--memory MIB] [--iterations N] [--threads N]
      Create an empty KeePassXC database: KDBX 4.0, AES-256, Argon2id
      --name         database name; default: file name without .kdbx
      --root         root group name; default: %[1]s
      --memory       Argon2id memory usage in MiB; default: %[2]d
      --iterations   Argon2id iterations; default: %[3]d
      --threads      Argon2id threads; default: %[4]d
  sagxkarto generate DATABASE ENTRY [--subject DN] [--days N]
      Generate an RSA 2048 key and a certificate and store them in the KeePassXC database
      --subject      certificate subject, e.g. "CN=Name, O=Org, C=DE";
                     default: CN= and the last part of ENTRY
      --days         validity of the certificate in days; default: no expiry
  sagxkarto export DATABASE ENTRY [--serial SERIAL] [--reset]
      Write key and certificate from KeePassXC to %[5]s of a Nitrokey;
      factory default PINs are replaced by new ones
      --serial       serial number of the Nitrokey as shown by list;
                     default: the only Nitrokey plugged in
      --reset        reset the OpenPGP application first, which deletes all
                     three OpenPGP keys and sets new PINs; for blocked PINs`,
		defaultRoot, d.mebibytes, d.iterations, d.threads,
		slotName)
}

// Input is hidden on a terminal, otherwise read line by line from standard input.
var lines = bufio.NewReader(os.Stdin)

func readLine() (string, error) {
	l, err := lines.ReadString('\n')
	if err != nil && l == "" {
		return "", errors.New("missing input")
	}
	return strings.TrimRight(l, "\r\n"), nil
}

// askSecret reads without echo on a terminal. If the program is interrupted
// meanwhile, the echo is switched on again, because ReadPassword cannot do that
// when the program ends.
func askSecret(question string) (string, error) {
	fd := int(os.Stdin.Fd())
	if !term.IsTerminal(fd) {
		return readLine()
	}
	state, err := term.GetState(fd)
	if err != nil {
		return "", err
	}
	signals := make(chan os.Signal, 1)
	signal.Notify(signals, os.Interrupt, syscall.SIGTERM)
	done := make(chan struct{})
	defer func() {
		signal.Stop(signals)
		close(done)
	}()
	go func() {
		select {
		case <-signals:
			term.Restore(fd, state)
			fmt.Fprintln(os.Stderr)
			os.Exit(130)
		case <-done:
		}
	}()
	fmt.Fprintf(os.Stderr, "%s: ", question)
	b, err := term.ReadPassword(fd)
	fmt.Fprintln(os.Stderr)
	return string(b), err
}

// newPin asks twice for a new PIN. It must not be the factory default and
// consists of printable ASCII characters only: other characters would be sent
// as UTF-8 here, but apksigner may send them differently.
func newPin(name string, minimum int, factory string) (string, error) {
	pin, err := askSecret(fmt.Sprintf("New %s (%d to 127 characters)", name, minimum))
	if err != nil {
		return "", err
	}
	if len(pin) < minimum || len(pin) > 127 {
		return "", fmt.Errorf("the %s needs %d to 127 characters", name, minimum)
	}
	for _, r := range pin {
		if r < 0x20 || r > 0x7e {
			return "", fmt.Errorf("the %s may contain printable ASCII characters only", name)
		}
	}
	if pin == factory {
		return "", fmt.Errorf("the %s must differ from the factory default", name)
	}
	if again, err := askSecret("Repeat the " + name); err != nil {
		return "", err
	} else if again != pin {
		return "", fmt.Errorf("the two entries of the %s differ", name)
	}
	return pin, nil
}

func ask(question string) (string, error) {
	fmt.Fprintf(os.Stderr, "%s ", question)
	return readLine()
}

// show prints the OpenPGP keys of a Nitrokey and the certificate of OPENPGP.3.
func show(c card, s status) error {
	cert, err := readCertificate(c)
	if err != nil {
		return err
	}
	fmt.Printf("Nitrokey %s\n", s.serial)
	for i, k := range s.slots {
		fmt.Printf("  %-12s %s\n", fmt.Sprintf("OPENPGP.%d", i+1), k)
	}
	if cert == nil {
		fmt.Printf("  %-12s none\n", "Certificate")
	} else {
		fmt.Printf("  %-12s %s\n  %-12s %s\n", "Certificate", describe(cert), "SHA-256", fingerprint(cert))
	}
	fmt.Printf("  %-12s user PIN %d, admin PIN %d\n", "Tries left", s.userTries, s.adminTries)
	return nil
}

func list() error {
	return eachNitrokey(show)
}

func generate(path, password, entry string, name pkix.RDNSequence, days int) error {
	d, err := open(path, password)
	if err != nil {
		return err
	}
	for _, n := range []string{attachmentKey, attachmentCertificate} {
		if b, err := d.attachment(entry, n); err != nil {
			return err
		} else if b != nil {
			return fmt.Errorf("%s already contains a key, refusing to overwrite it", entry)
		}
	}
	key, err := newKey()
	if err != nil {
		return err
	}
	cert, err := certify(key, name, days)
	if err != nil {
		return err
	}
	pkcs8, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return err
	}
	if err := d.store(entry, []blob{
		{attachmentKey, toPem("PRIVATE KEY", pkcs8)},
		{attachmentCertificate, toPem("CERTIFICATE", cert.Raw)},
	}); err != nil {
		return err
	}
	fmt.Printf("Stored in %s: %s\nSHA-256 %s\n", entry, describe(cert), fingerprint(cert))
	return nil
}

func export(path, entry, serial string, reset bool) error {
	password, err := askSecret("Database password")
	if err != nil {
		return err
	}
	d, err := open(path, password)
	if err != nil {
		return err
	}
	get := func(name string) ([]byte, error) {
		b, err := d.attachment(entry, name)
		if err == nil && b == nil {
			err = fmt.Errorf("%s has no attachment %s", entry, name)
		}
		return b, err
	}
	certPem, err := get(attachmentCertificate)
	if err != nil {
		return err
	}
	cert, err := certificateFromPem(certPem)
	if err != nil {
		return err
	}
	keyPem, err := get(attachmentKey)
	if err != nil {
		return err
	}
	key, err := rsa2048FromPem(keyPem, cert)
	if err != nil {
		return err
	}
	var written status
	var p pins
	err = withNitrokey(serial, func(c card, s status) error {
		if err := show(c, s); err != nil {
			return err
		}
		fmt.Printf("\nNew key for %s: %s\n\n", slotName, describe(cert))
		question := "Write? [yes/no]"
		if reset {
			fmt.Println("The OpenPGP application is reset first. This deletes all three OpenPGP keys;\n" +
				"both PINs are set anew. PIV and FIDO2 are not affected.")
			if !s.slots[0].empty() || !s.slots[1].empty() {
				fmt.Println("Keys without a backup are lost, and data encrypted to the key in OPENPGP.2\n" +
					"cannot be decrypted any more.")
			}
			question = "Reset and write? [yes/no]"
		} else {
			if !s.key().empty() {
				fmt.Printf("The key in %s is replaced. ", slotName)
			}
			fmt.Println("OPENPGP.1 and OPENPGP.2 are not affected.")
			for _, b := range []struct {
				name  string
				tries int
			}{{"user PIN", s.userTries}, {"admin PIN", s.adminTries}} {
				if b.tries == 0 {
					return fmt.Errorf("the %s is blocked; export --reset resets the OpenPGP "+
						"application, which deletes all three OpenPGP keys", b.name)
				}
			}
		}
		answer, err := ask(question)
		if err != nil {
			return err
		}
		if strings.TrimSpace(answer) != "yes" {
			return errors.New("aborted")
		}
		if reset {
			if s.adminTries == 0 {
				fmt.Println("The admin PIN is blocked, the reset works without it.")
			} else if p.admin, err = askSecret(fmt.Sprintf("Current admin PIN (%d tries left)", s.adminTries)); err != nil {
				return err
			}
			if p.newUser, err = newPin("user PIN", 6, defaultUserPin); err != nil {
				return err
			}
			if p.newAdmin, err = newPin("admin PIN", 8, defaultAdminPin); err != nil {
				return err
			}
		} else {
			if p.admin, err = askSecret(fmt.Sprintf("Current admin PIN (%d tries left)", s.adminTries)); err != nil {
				return err
			}
			if p.user, err = askSecret(fmt.Sprintf("Current user PIN (%d tries left)", s.userTries)); err != nil {
				return err
			}
			if p.user == defaultUserPin {
				fmt.Println("The user PIN is still the factory default.")
				if p.newUser, err = newPin("user PIN", 6, defaultUserPin); err != nil {
					return err
				}
			}
			if p.admin == defaultAdminPin {
				fmt.Println("The admin PIN is still the factory default.")
				if p.newAdmin, err = newPin("admin PIN", 8, defaultAdminPin); err != nil {
					return err
				}
			}
		}
		written, err = exportKey(c, reset, p, key, cert)
		if errors.Is(err, errRefused) {
			err = fmt.Errorf("%w, and %s may be unusable now. Unplug the Nitrokey, plug it in "+
				"again and repeat the export. If the Nitrokey refuses the key again, export "+
				"--reset resets the OpenPGP application first, which deletes all three OpenPGP keys",
				err, slotName)
		}
		return err
	})
	if err != nil {
		return err
	}
	done := "Written to %s of Nitrokey %s and tested"
	if p.newUser != "" || p.newAdmin != "" {
		done += ", new PINs set"
	}
	fmt.Printf(done+"\nOpenPGP fingerprint %X\nSHA-256 %s\n",
		slotName, written.serial, written.key().fingerprint, fingerprint(cert))
	return nil
}

// options reads pairs of option and value; only the allowed ones are accepted.
func options(rest []string, allowed ...string) (map[string]string, error) {
	o := map[string]string{}
	for i := 0; i < len(rest); i += 2 {
		valid := false
		for _, a := range allowed {
			valid = valid || rest[i] == a
		}
		if !valid || i+1 >= len(rest) {
			return nil, fmt.Errorf("unknown or incomplete option %s\n%s", rest[i], usage())
		}
		o[rest[i]] = rest[i+1]
	}
	return o, nil
}

func number(o map[string]string, option string, fallback int) (int, error) {
	t, ok := o[option]
	if !ok {
		return fallback, nil
	}
	n, err := strconv.Atoi(t)
	if err != nil || n <= 0 {
		return 0, fmt.Errorf("%s needs a positive number, not %s", option, t)
	}
	return n, nil
}

func run(args []string) error {
	if len(args) == 1 && args[0] == "--version" {
		fmt.Println("sagxkarto", strings.TrimSpace(release))
		return nil
	}
	if len(args) == 1 && args[0] == "list" {
		return list()
	}
	if len(args) >= 2 && args[0] == "create" {
		path := args[1]
		o, err := options(args[2:], "--name", "--root", "--memory", "--iterations", "--threads")
		if err != nil {
			return err
		}
		c := argon2idDefault
		if c.mebibytes, err = number(o, "--memory", c.mebibytes); err != nil {
			return err
		}
		if c.iterations, err = number(o, "--iterations", c.iterations); err != nil {
			return err
		}
		if c.threads, err = number(o, "--threads", c.threads); err != nil {
			return err
		}
		if c.threads > 255 {
			return errors.New("--threads must not exceed 255")
		}
		name, ok := o["--name"]
		if !ok {
			name = strings.TrimSuffix(filepath.Base(path), ".kdbx")
		}
		root, ok := o["--root"]
		if !ok {
			root = defaultRoot
		}
		if err := checkNew(path); err != nil {
			return err
		}
		password, err := askSecret("New database password")
		if err != nil {
			return err
		}
		if password == "" {
			return errors.New("the password must not be empty")
		}
		if again, err := askSecret("Repeat the password"); err != nil {
			return err
		} else if again != password {
			return errors.New("the passwords differ")
		}
		if err := createDatabase(path, name, root, password, c); err != nil {
			return err
		}
		fmt.Printf("Created %s: KDBX 4.0, AES-256, %s\n", path, c)
		return nil
	}
	if len(args) >= 3 && args[0] == "generate" {
		path, entry := args[1], args[2]
		o, err := options(args[3:], "--subject", "--days")
		if err != nil {
			return err
		}
		_, title, err := splitPath(entry)
		if err != nil {
			return err
		}
		name := commonName(title)
		if s, ok := o["--subject"]; ok {
			if name, err = parseSubject(s); err != nil {
				return err
			}
		}
		days, err := number(o, "--days", 0)
		if err != nil {
			return err
		}
		password, err := askSecret("Database password")
		if err != nil {
			return err
		}
		return generate(path, password, entry, name, days)
	}
	if len(args) >= 3 && args[0] == "export" {
		var rest []string
		reset := false
		for _, a := range args[3:] {
			if a == "--reset" {
				reset = true
			} else {
				rest = append(rest, a)
			}
		}
		o, err := options(rest, "--serial")
		if err != nil {
			return err
		}
		return export(args[1], args[2], o["--serial"], reset)
	}
	fmt.Println(usage())
	return nil
}

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		os.Exit(1)
	}
}
