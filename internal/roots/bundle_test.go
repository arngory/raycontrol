package roots_test

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unicode"

	"github.com/arngory/raycontrol/internal/roots"
	"github.com/arngory/raycontrol/internal/roots/rootstest"
	"github.com/arngory/raycontrol/internal/testca"
)

// bundleCerts parses a bundle as crypto/x509 reads SSL_CERT_FILE.
func bundleCerts(t *testing.T, b []byte) (*x509.CertPool, int) {
	t.Helper()
	n := 0
	for rest := b; ; {
		var blk *pem.Block
		blk, rest = pem.Decode(rest)
		if blk == nil {
			break
		}
		n++
	}
	p := x509.NewCertPool()
	if !p.AppendCertsFromPEM(b) {
		t.Fatal("no certificate in the bundle")
	}
	return p, n
}

// testRoot is a fresh test root.
func testRoot(t *testing.T) *x509.Certificate {
	t.Helper()
	ca, err := testca.NewCA(time.Now().Add(-time.Hour), time.Now().Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	cs, err := roots.ParsePEM(ca.RootPEM)
	if err != nil {
		t.Fatal(err)
	}
	return cs[0]
}

// TestBundle: the Xray processes' roots are the pool's: the embedded list
// by default, the extra file's and the system store's only when the
// settings add them, each root once, the embedded list alone when the
// settings are not followed; the same bytes for the same roots.
func TestBundle(t *testing.T) {
	cert, sysCert := testRoot(t), testRoot(t)
	verifies := func(pool *x509.CertPool, c *x509.Certificate) bool {
		_, err := c.Verify(x509.VerifyOptions{Roots: pool})
		return err == nil
	}
	// The system store as crypto/x509 finds it: SSL_CERT_FILE, and an
	// empty SSL_CERT_DIR so the host's own directories stay out.
	t.Setenv("SSL_CERT_FILE", rootstest.File(t, sysCert))
	t.Setenv("SSL_CERT_DIR", t.TempDir())
	file := rootstest.File(t, cert, roots.Embedded()[0]) // one root the list has too
	for _, tc := range []struct {
		name   string
		s      roots.Settings
		n      int
		extra  bool
		system bool
	}{
		{"default", roots.Settings{}, 91, false, false},
		{"file", roots.Settings{File: file}, 92, true, false},
		{"system", roots.Settings{System: true}, 92, false, true},
		{"both", roots.Settings{System: true, File: file}, 93, true, true},
		{"not followed", roots.Settings{System: true, File: filepath.Join(t.TempDir(), "none.pem")}, 91, false, false},
	} {
		p := roots.Build(tc.s, nil)
		b := p.Bundle()
		pool, n := bundleCerts(t, b)
		if n != tc.n || verifies(pool, cert) != tc.extra || verifies(pool, sysCert) != tc.system {
			t.Errorf("%s: %d roots, the extra file's %v, the system's %v", tc.name, n, verifies(pool, cert), verifies(pool, sysCert))
		}
		for _, c := range roots.Embedded() {
			if !bytes.Contains(b, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})) {
				t.Fatalf("%s: %s not in the bundle", tc.name, c.Subject)
			}
		}
		if again := roots.Build(tc.s, nil).Bundle(); !bytes.Equal(again, b) {
			t.Errorf("%s: a pool of the same settings gives other bytes", tc.name)
		}
	}
	// The same roots, whatever the settings said or why they were not
	// followed: the same bytes, so no Xray process restarts for a typo in
	// the settings file or settings that did not answer, with the same
	// roots. With a file or the system store added, the typo drops them,
	// for rayd too: other bytes, a restart.
	plain := roots.Build(roots.Settings{}, nil).Bundle()
	broken := roots.Build(roots.Settings{System: true, File: filepath.Join(t.TempDir(), "none.pem")}, nil)
	hung := roots.Build(roots.Settings{}, nil)
	hung.Err = errors.New("the settings (/etc/raycontrol/tls-roots.json) did not answer in 2s")
	typo := roots.Build(roots.Settings{}, nil)
	typo.Err = errors.New("/etc/raycontrol/tls-roots.json: invalid character '}' looking for beginning of object key string")
	for name, p := range map[string]*roots.Pool{"file missing": broken, "hung": hung, "typo": typo} {
		if p.Err == nil || !bytes.Equal(p.Bundle(), plain) {
			t.Errorf("%s (%v): other bytes than the embedded list's", name, p.Err)
		}
	}
	// Without SSL_CERT_FILE, crypto/x509's own places: none here.
	t.Setenv("SSL_CERT_FILE", filepath.Join(t.TempDir(), "none.pem"))
	if _, n := bundleCerts(t, roots.Build(roots.Settings{System: true}, nil).Bundle()); n != 91 {
		t.Errorf("no system store: %d roots", n)
	}
}

// TestSystemStore: the image's store where crypto/x509 looks for it, the
// first file there is and the directories; nothing is no store.
func TestSystemStore(t *testing.T) {
	root := t.TempDir()
	if where, n := roots.SystemStore(root); n != 0 || len(where) != 0 {
		t.Fatalf("empty root: %v, %d", where, n)
	}
	write := func(p string, cs ...*x509.Certificate) {
		var b []byte
		for _, c := range cs {
			b = append(b, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})...)
		}
		if err := os.MkdirAll(filepath.Join(root, filepath.Dir(p)), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root, p), b, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	e := roots.Embedded()
	// Alpine's file, last of the list; RHEL's directory.
	write("/etc/ssl/cert.pem", e[0], e[1])
	write("/etc/pki/tls/certs/one.pem", e[1], e[2])
	where, n := roots.SystemStore(root)
	if n != 3 || strings.Join(where, " ") != "/etc/ssl/cert.pem /etc/pki/tls/certs" {
		t.Fatalf("%v, %d", where, n)
	}
	// Only the first file there is counts, as crypto/x509 reads it.
	write("/etc/ssl/certs/ca-certificates.crt", e[3])
	where, n = roots.SystemStore(root)
	if n != 3 || strings.Join(where, " ") != "/etc/ssl/certs/ca-certificates.crt /etc/ssl/certs /etc/pki/tls/certs" {
		t.Fatalf("%v, %d", where, n)
	}
}

// TestBundleSubjectControl: a root's subject with control characters (from
// root's extra file) stays on its comment line, without them.
func TestBundleSubjectControl(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1),
		Subject:   pkix.Name{CommonName: "evil\r-----END CERTIFICATE-----\n\x00\x1b[2J\u0085\u009b31m", Organization: []string{"a\tb\vc\fd"}},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	b := roots.Build(roots.Settings{File: rootstest.File(t, cert)}, nil).Bundle()
	if _, n := bundleCerts(t, b); n != 92 {
		t.Fatalf("%d roots", n)
	}
	evil := 0
	for _, l := range strings.Split(string(b), "\n") {
		if strings.IndexFunc(l, unicode.IsControl) >= 0 {
			t.Errorf("a control character in %q", l)
		}
		if strings.Contains(l, "evil") {
			evil++
			if !strings.HasPrefix(l, "# ") || !strings.Contains(l, "END CERTIFICATE") || !strings.Contains(l, "a b c d") {
				t.Errorf("the subject's line: %q", l)
			}
		}
	}
	if evil != 1 {
		t.Errorf("%d lines of the subject", evil)
	}
}
