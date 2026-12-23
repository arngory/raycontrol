package render_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"slices"
	"testing"
	"time"

	"github.com/arngory/raycontrol/internal/naive"
	"github.com/arngory/raycontrol/internal/provision"
	"github.com/arngory/raycontrol/internal/render"
	"github.com/arngory/raycontrol/internal/store"
)

// app-attest-v1's state reaches each naive service in its own file, which
// naive reads again (no restart): the rayd's snapshot, with the bindings of
// that service's site's pins (none where its site has no pins), nothing
// but the mode while it is off, and no file at all without a snapshot.
func TestNaiveAttestFile(t *testing.T) {
	now := time.Unix(1767225600, 0)
	key := func() (*ecdsa.PrivateKey, []byte) {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		der, err := x509.MarshalPKCS8PrivateKey(k)
		if err != nil {
			t.Fatal(err)
		}
		return k, der
	}
	cur, curDER := key()
	_, nextDER := key()
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: []string{"*.example.com"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour)}
	leaf, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &cur.PublicKey, cur)
	if err != nil {
		t.Fatal(err)
	}
	pinned := map[string][]byte{provision.SecretTLSChain: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leaf}),
		provision.SecretTLSKey: curDER, provision.NextSecret(provision.SecretTLSKey): nextDER}
	unpinned := map[string][]byte{provision.SecretTLSChain: pinned[provision.SecretTLSChain], provision.SecretTLSKey: curDER}
	m := render.Model{FrontTCP: true, FrontUDP: true, Now: now,
		Services: []render.Service{
			{Service: store.Service{ID: 1, Kind: "site", Name: "www", Enabled: true, Settings: `{}`}, Secrets: pinned},
			{Service: store.Service{ID: 2, Kind: "site", Name: "own", Enabled: true, Settings: `{}`}, Secrets: unpinned},
			{Service: store.Service{ID: 3, Kind: "naive", Name: "nv", Enabled: true, Settings: `{"site":"www","sni":"n.example.com"}`}},
			{Service: store.Service{ID: 4, Kind: "naive", Name: "nw", Enabled: true, Settings: `{"site":"own","sni":"w.example.com"}`}},
		},
	}
	files := func() map[string]render.File {
		t.Helper()
		fs, _, err := render.Render(m, render.DefaultPaths)
		if err != nil {
			t.Fatal(err)
		}
		out := map[string]render.File{}
		for _, f := range fs {
			if path := f.Path; path == "/var/lib/raycontrol/rendered/nv/"+render.NaiveAttest || path == "/var/lib/raycontrol/rendered/nw/"+render.NaiveAttest {
				out[f.Service] = f
			}
		}
		return out
	}
	if got := files(); len(got) != 0 {
		t.Fatalf("no snapshot, and a file: %v", got)
	}

	spki := []byte("a key")
	m.Attest = &naive.AttestSnapshot{V: 1, Mode: "strict", NodeID: "a0a1a2a3a4a5a6a7a8a9aaabacadaeaf", ListsVersion: 7,
		Sets: map[string]naive.SetRule{"ads": naive.SetBlock}, Allow: []string{"ru-banks"}, Exempt: []int64{9},
		Keys: []naive.AttestSnapshotKey{{User: 5, SPKI: spki, Until: now.Add(time.Hour).Unix(), OK: true}}}
	got := files()
	if len(got) != 2 {
		t.Fatalf("files %v", got)
	}
	read := func(f render.File) naive.AttestSnapshot {
		t.Helper()
		if !f.Reload || f.Mode != 0o640 || f.Group != render.GroupName(f.Service) {
			t.Fatalf("%s: reload %v mode %o group %s", f.Service, f.Reload, f.Mode, f.Group)
		}
		var s naive.AttestSnapshot
		if err := json.Unmarshal(f.Content, &s); err != nil {
			t.Fatal(err)
		}
		return s
	}
	nv, nw := read(got["nv"]), read(got["nw"])
	want := provision.SiteAttestBindings(m.Services[0].Service, pinned, now)
	if len(want) != 1 || !slices.Equal(nv.Bindings, []string{hex.EncodeToString(want[0][:])}) {
		t.Fatalf("nv's bindings %v, want %x", nv.Bindings, want)
	}
	if nw.Bindings != nil {
		t.Fatalf("a site without pins: bindings %v", nw.Bindings)
	}
	if nv.Mode != "strict" || nv.ListsVersion != 7 || nv.Sets["ads"] != naive.SetBlock || len(nv.Keys) != 1 || string(nv.Keys[0].SPKI) != "a key" ||
		!slices.Equal(nv.Exempt, []int64{9}) || !slices.Equal(nv.Allow, []string{"ru-banks"}) {
		t.Fatalf("nv: %+v", nv)
	}
	if m.Attest.Bindings != nil {
		t.Fatal("the model's snapshot changed")
	}

	m.Attest = &naive.AttestSnapshot{V: 1, Mode: "off"}
	if s := read(files()["nv"]); s.Mode != "off" || s.Bindings != nil {
		t.Fatalf("off: %+v", s)
	}
}
