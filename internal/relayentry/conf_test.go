package relayentry

import (
	"encoding/pem"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
)

func testCert(t *testing.T) []byte {
	t.Helper()
	chain, _, err := NewCertificate(netip.MustParseAddr("198.51.100.20"), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	b, _ := pem.Decode(chain)
	return b.Bytes
}

// Root's settings: written and read back as they were, for root alone;
// what they may not say is neither written nor read.
func TestConf(t *testing.T) {
	path := filepath.Join(t.TempDir(), "entry.json")
	a, b, c := testCert(t), testCert(t), testCert(t)
	imported := CertDigest([]byte("list"))
	good := func() *Conf {
		return &Conf{V: ConfVersion, On: true, Port: 20443, PublicAddr: "198.51.100.20", Certs: []ConfCert{{DER: a}, {DER: b}, {DER: c, Until: 5}},
			Revoked: []Digest{CertDigest([]byte("leaked"))}, PatchAge: 24, BootKeys: []ConfBootKey{{SHA256: CertDigest([]byte("k")), Name: "a phone"}},
			ListImported: &imported}
	}
	if err := WriteConf(path, good()); err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Stat(path); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode: %v %v", fi, err)
	}
	got, err := ReadConf(path)
	if err != nil || !reflect.DeepEqual(got, good()) {
		t.Fatalf("read back: %+v %v", got, err)
	}
	if k := got.AttestBootKeys(); len(k) != 1 || k[0].SHA256 != CertDigest([]byte("k")) || k[0].Name != "a phone" {
		t.Fatalf("boot keys: %v", k)
	}
	// Off, it needs nothing.
	if err := (&Conf{V: ConfVersion}).Check(); err != nil {
		t.Fatal(err)
	}
	many := make([]Digest, MaxRevoked+1)
	for name, edit := range map[string]func(*Conf){
		"another version":        func(c *Conf) { c.V = 2 },
		"no port":                func(c *Conf) { c.Port = 0 },
		"port 443":               func(c *Conf) { c.Port = 443 },
		"port 80":                func(c *Conf) { c.Port = 80 },
		"no certificate":         func(c *Conf) { c.Certs = nil },
		"the current taken off":  func(c *Conf) { c.Certs[0].Until = 5 },
		"four certificates":      func(c *Conf) { c.Certs = append(c.Certs, ConfCert{DER: testCert(t)}) },
		"a certificate twice":    func(c *Conf) { c.Certs[1] = c.Certs[0] },
		"not a certificate":      func(c *Conf) { c.Certs[1].DER = []byte("x") },
		"a revoked one served":   func(c *Conf) { c.Revoked = append(c.Revoked, CertDigest(b)) },
		"too many revoked":       func(c *Conf) { c.Revoked = many },
		"a private address":      func(c *Conf) { c.PublicAddr = "10.0.0.1" },
		"patch age 37":           func(c *Conf) { c.PatchAge = 37 },
		"patch age -1":           func(c *Conf) { c.PatchAge = -1 },
		"a boot key's name":      func(c *Conf) { c.BootKeys[0].Name = "a\nb" },
		"a boot key's long name": func(c *Conf) { c.BootKeys[0].Name = strings.Repeat("x", 65) },
		"too many boot keys":     func(c *Conf) { c.BootKeys = make([]ConfBootKey, MaxBootKeys+1) },
	} {
		c := good()
		edit(c)
		if err := c.Check(); err == nil {
			t.Errorf("%s: passed", name)
		}
	}
	bad := good()
	bad.Port = 443
	bad.V = 0
	if err := WriteConf(path, bad); err == nil {
		t.Error("written with port 443")
	}
	if got, err := ReadConf(path); err != nil || got.Port != 20443 {
		t.Errorf("the file after a refused write: %v %v", got, err)
	}
	if err := os.WriteFile(path, make([]byte, maxConf+1), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadConf(path); err == nil || !strings.Contains(err.Error(), "over") {
		t.Errorf("a file too large: %v", err)
	}
}

// One taken off is published until its time, the others always.
func TestConfPublished(t *testing.T) {
	c := &Conf{Certs: []ConfCert{{DER: []byte("a")}, {DER: []byte("b")}, {DER: []byte("old"), Until: 100}}}
	if got := c.Published(time.Unix(99, 0)); len(got) != 3 || string(got[0]) != "a" || string(got[2]) != "old" {
		t.Errorf("before its time: %q", got)
	}
	if got := c.Published(time.Unix(100, 0)); len(got) != 2 {
		t.Errorf("past its time: %q", got)
	}
}

// rayd relay's state file, for rayctl.
func TestStateFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	want := &State{State: "on", Port: 20443, Country: "yy", At: 7, Taken: []Digest{CertDigest([]byte("a"))}}
	if err := WriteState(path, want); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	got, err := ParseState(b)
	if err != nil || got.State != "on" || got.At != 7 || !slices.Equal(got.Taken, want.Taken) {
		t.Fatalf("%+v %v", got, err)
	}
	if _, err := ParseState([]byte("{")); err == nil {
		t.Error("half a file read")
	}
	if _, err := ParseState([]byte(`{"taken":["zz"]}`)); err == nil {
		t.Error("a digest that is none read")
	}
}

// A report carries the last certificates taken back, as many as the exit
// takes.
func TestReportRevoked(t *testing.T) {
	d := make([]Digest, MaxRevokedReport+2)
	for i := range d {
		d[i][0] = byte(i)
	}
	if got := ReportRevoked(d); len(got) != MaxRevokedReport || got[0][0] != 2 || got[MaxRevokedReport-1][0] != MaxRevokedReport+1 {
		t.Fatalf("%v", got)
	}
	if got := ReportRevoked(d[:1]); len(got) != 1 {
		t.Fatalf("%v", got)
	}
}
