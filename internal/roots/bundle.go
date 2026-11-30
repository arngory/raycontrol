package roots

import (
	"bytes"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"unicode"
)

// Bundle is the pool's roots as one PEM file: for the processes that take
// their roots from a file rather than from this package, the Xray
// processes (their DoH to the public resolvers), which rayd starts with
// SSL_CERT_FILE naming it (render.Paths.TLSRoots). The same roots as the
// pool, so they trust what rayd trusts and nothing of the image's store
// unless root added it. Its bytes are a function of the roots alone (a
// fixed header, then each root with its subject): a change restarts every
// Xray process, which cuts every user, so a pool rebuilt for nothing, or
// one whose settings broke (a typo in the JSON, settings that did not
// answer) with the same roots, must rewrite nothing. With a file or the
// system store added, broken settings drop those roots, for rayd too:
// other bytes, and the Xray processes restart.
func (p *Pool) Bundle() []byte { return p.bundle() }

// bundleOf writes the roots of a pool built from s: the embedded list,
// then the extra file's, then the system store's when s adds it (each
// root once).
func bundleOf(p *Pool, extra []*x509.Certificate, system func() []*x509.Certificate) []byte {
	var b bytes.Buffer
	b.WriteString("# The roots the node's own outbound TLS trusts (internal/roots), for the Xray processes\n")
	b.WriteString("# (SSL_CERT_FILE). Written by rayd from rayctl roots; changes are overwritten.\n")
	seen := map[string]bool{}
	add := func(cs []*x509.Certificate) {
		for _, c := range cs {
			if seen[string(c.Raw)] {
				continue
			}
			seen[string(c.Raw)] = true
			// The subject is the certificate's: no control character
			// may end the comment line or hide in it.
			fmt.Fprintf(&b, "\n# %s\n", strings.Map(func(r rune) rune {
				if unicode.IsControl(r) {
					return ' '
				}
				return r
			}, c.Subject.String()))
			_ = pem.Encode(&b, &pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})
		}
	}
	add(Embedded())
	if p.Err == nil {
		add(extra)
		if p.Settings.System {
			add(system())
		}
	}
	return b.Bytes()
}

// The image's store where crypto/x509 looks for it on Linux
// (root_linux.go): the first of the files there is, and every file of the
// directories.
var (
	systemFiles = []string{
		"/etc/ssl/certs/ca-certificates.crt",
		"/etc/pki/tls/certs/ca-bundle.crt",
		"/etc/ssl/ca-bundle.pem",
		"/etc/pki/tls/cacert.pem",
		"/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem",
		"/etc/ssl/cert.pem",
	}
	systemDirs = []string{"/etc/ssl/certs", "/etc/pki/tls/certs"}
)

// SystemCerts reads the image's store as crypto/x509 reads it on Linux
// (x509.SystemCertPool, which cannot list what it holds): SSL_CERT_FILE or
// the first of its files there is, then every file of SSL_CERT_DIR's
// directories or of its own. Unreadable files are passed over, as there.
func SystemCerts() []*x509.Certificate {
	files, dirs := systemFiles, systemDirs
	if f := os.Getenv("SSL_CERT_FILE"); f != "" {
		files = []string{f}
	}
	if d := os.Getenv("SSL_CERT_DIR"); d != "" {
		dirs = filepath.SplitList(d)
	}
	return storeCerts("", files, dirs)
}

// systemCerts is the store a bundle takes (tests: their own).
var systemCerts = SystemCerts

// SystemStore says where the image's store is under root ("" for this
// machine), by the default places alone, as a unit without SSL_CERT_FILE
// sees it, and how many roots it has: none is no store.
func SystemStore(root string) (where []string, n int) {
	seen := map[string]bool{}
	for _, f := range systemFiles {
		if cs, err := pemFile(filepath.Join(root, f)); err == nil {
			if len(cs) > 0 {
				where = append(where, f)
			}
			for _, c := range cs {
				seen[string(c.Raw)] = true
			}
			break
		}
	}
	for _, d := range systemDirs {
		cs := storeCerts(root, nil, []string{d})
		if len(cs) > 0 {
			where = append(where, d)
		}
		for _, c := range cs {
			seen[string(c.Raw)] = true
		}
	}
	return where, len(seen)
}

// storeCerts reads, under root, the first of files that reads and every
// file of dirs.
func storeCerts(root string, files, dirs []string) []*x509.Certificate {
	var out []*x509.Certificate
	for _, f := range files {
		if cs, err := pemFile(filepath.Join(root, f)); err == nil {
			out = append(out, cs...)
			break
		}
	}
	for _, d := range dirs {
		es, err := os.ReadDir(filepath.Join(root, d))
		if err != nil {
			continue
		}
		for _, e := range es {
			cs, _ := pemFile(filepath.Join(root, d, e.Name()))
			out = append(out, cs...)
		}
	}
	return out
}

// pemFile is the certificates of a PEM file that parse, as
// x509.CertPool.AppendCertsFromPEM takes them; an error for a file that is
// not there, not regular, or not readable.
func pemFile(path string) ([]*x509.Certificate, error) {
	b, err := readRegular(path, 16<<20)
	if err != nil {
		return nil, err
	}
	var out []*x509.Certificate
	for {
		var blk *pem.Block
		blk, b = pem.Decode(b)
		if blk == nil {
			return out, nil
		}
		if blk.Type != "CERTIFICATE" || len(blk.Headers) != 0 {
			continue
		}
		if c, err := x509.ParseCertificate(blk.Bytes); err == nil {
			out = append(out, c)
		}
	}
}
