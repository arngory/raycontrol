package entryattest

import (
	"bytes"
	"crypto/sha256"
	"github.com/arngory/raycontrol/internal/attest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/arngory/raycontrol/internal/attest/attesttest"
)

// The input as rayd relay writes it reads back whole, 0640; the helper
// takes from it only keys and chains in shape, a chain only with its own
// digest, and a patch age only in 1-36; it reads no link, no other
// version, nothing over the bound.
func TestInput(t *testing.T) {
	now := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	ca := attesttest.NewCA()
	r := register(t, ca, 5, now)
	bad := r.chain
	bad.Chain = append([]byte{0x30, 0}, bad.Chain...)
	in := &Input{Mode: "consider", Allow: []string{"ru-inside-only"}, RKPOnly: true, PatchAge: 3,
		Keys: []InputKey{
			{ID: r.key.ID[:], User: 5, Registered: now.Unix(), Until: now.Add(time.Hour).Unix(), Digest: r.key.Digest[:]},
			{ID: []byte{1}, User: 5, Digest: r.key.Digest[:]},
			{ID: r.key.ID[:], User: 0, Digest: r.key.Digest[:]},
		},
		Chains: []InputChain{
			{Digest: r.chain.Digest[:], Chain: r.chain.Chain, Context: r.chain.Context},
			{Digest: bad.Digest[:], Chain: bad.Chain, Context: bad.Context},
			{Digest: r.chain.Digest[:], Chain: r.chain.Chain, Context: r.chain.Context[:10]},
		}}
	dir := t.TempDir()
	path := filepath.Join(dir, "entry-attest.json")
	if err := WriteInput(path, in); err != nil {
		t.Fatal(err)
	}
	if st, err := os.Stat(path); err != nil || st.Mode().Perm() != 0o640 {
		t.Fatalf("mode %v %v", st, err)
	}
	got, err := ReadInput(path)
	if err != nil {
		t.Fatal(err)
	}
	keys, chains, n := got.KeysAndChains()
	if len(keys) != 1 || keys[0].ID != r.key.ID || keys[0].User != 5 || !keys[0].Until.Equal(now.Add(time.Hour)) {
		t.Fatalf("keys %+v", keys)
	}
	if len(chains) != 1 || chains[0].Digest != r.chain.Digest {
		t.Fatalf("chains %d", len(chains))
	}
	if !n.RKPOnly || n.PatchAgeMonths != 3 || got.Mode != "consider" || len(got.Allow) != 1 {
		t.Fatalf("settings %+v %+v", n, got)
	}
	for _, age := range []int{0, -1, 37} {
		if _, _, n := (&Input{PatchAge: age}).KeysAndChains(); n.PatchAgeMonths != 0 {
			t.Errorf("patch age %d taken as %d", age, n.PatchAgeMonths)
		}
	}

	link := filepath.Join(dir, "link.json")
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadInput(link); err == nil {
		t.Fatal("read through a link")
	}
	other := filepath.Join(dir, "v2.json")
	if err := os.WriteFile(other, []byte(`{"v":2}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadInput(other); err == nil {
		t.Fatal("another version read")
	}
	big := filepath.Join(dir, "big.json")
	if err := os.WriteFile(big, make([]byte, MaxInput+1), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadInput(big); err == nil {
		t.Fatal("over the bound read")
	}
}

// What a proof signs here: the relay's node_id and the bindings of the
// entry's sets, current and previous, each of 1-4 certificates; none
// without a node_id or a set that reads.
func TestProofTarget(t *testing.T) {
	a, b, c := []byte("cert a"), []byte("cert b"), []byte("cert c")
	in := &Input{NodeID: bytes.Repeat([]byte{7}, 16), CertSets: [][][]byte{{a, b}, {a}, {c}}}
	id, bs, ok := in.ProofTarget()
	if !ok || id != [16]byte(bytes.Repeat([]byte{7}, 16)) || len(bs) != MaxCertSets {
		t.Fatalf("%x %d %v", id, len(bs), ok)
	}
	want, _ := attest.Binding(attest.BindingCerts, [][32]byte{sha256.Sum256(a), sha256.Sum256(b)})
	if bs[0] != want {
		t.Fatal("the current set's binding is not app-attest's kind 2 over its certificates")
	}
	for name, in := range map[string]*Input{
		"no node_id":       {CertSets: [][][]byte{{a}}},
		"short node_id":    {NodeID: []byte{1}, CertSets: [][][]byte{{a}}},
		"no set":           {NodeID: make([]byte, 16)},
		"empty set":        {NodeID: make([]byte, 16), CertSets: [][][]byte{{}}},
		"empty cert":       {NodeID: make([]byte, 16), CertSets: [][][]byte{{a, nil}}},
		"five certs":       {NodeID: make([]byte, 16), CertSets: [][][]byte{{a, b, c, a, b}}},
		"a cert too large": {NodeID: make([]byte, 16), CertSets: [][][]byte{{make([]byte, maxCertDER+1)}}},
	} {
		if _, _, ok := in.ProofTarget(); ok {
			t.Errorf("%s: a target", name)
		}
	}
}
