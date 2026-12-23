package naive

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/arngory/raycontrol/internal/attest/attesttest"
)

func writeSnapshot(t *testing.T, path string, s AttestSnapshot) {
	t.Helper()
	b, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(tmp, path); err != nil {
		t.Fatal(err)
	}
}

// The file rayd writes is the state naive enforces: its mode, sets,
// exempt users, bindings and keys; a key past its end, of another user,
// or gone from the next file is not found; no file is off; a file that
// does not read leaves the one before in force.
func TestAttestFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "attest.json")
	f := &AttestFile{Path: path}
	f.Load()
	if f.Mode().On || f.ModeName() != "off" {
		t.Fatalf("no file: %+v", f.Mode())
	}
	d, other := attesttest.NewDevice(), attesttest.NewDevice()
	until := time.Now().Add(time.Hour).Unix()
	snap := AttestSnapshot{V: 1, Mode: "consider", UnattestedDeny: true, NodeID: hex.EncodeToString(testNodeID[:]),
		Bindings: []string{hex.EncodeToString(bindCur[:]), hex.EncodeToString(bindPrev[:])}, ListsVersion: 42,
		Sets:  map[string]SetRule{"plain": 0, "blocked-x": SetBlock, "Bad Tag": SetBlock},
		Allow: []string{"plain"}, Exempt: []int64{7},
		Keys: []AttestSnapshotKey{{User: 5, SPKI: d.SPKI, Until: until, OK: true}, {User: 6, SPKI: other.SPKI, Until: time.Now().Add(-time.Second).Unix(), OK: true}}}
	writeSnapshot(t, path, snap)
	f.Load()
	if m := f.Mode(); !m.On || m.Strict || !m.Deny || f.ModeName() != "consider" {
		t.Fatalf("consider with unattested deny: %+v", m)
	}
	if f.NodeID() != testNodeID || len(f.Bindings()) != 2 || f.Bindings()[1] != bindPrev || f.ListsVersion() != 42 {
		t.Fatalf("node %x, bindings %x, version %d", f.NodeID(), f.Bindings(), f.ListsVersion())
	}
	if r, ok := f.Enforce("blocked-x"); !ok || r != SetBlock {
		t.Fatal("blocked-x")
	}
	if _, ok := f.Enforce("Bad Tag"); ok {
		t.Fatal("a tag that is none is a set")
	}
	if !f.Allowed("plain") || f.Allowed("blocked-x") || !f.Exempt(7) || f.Exempt(5) {
		t.Fatal("allowed or exempt")
	}
	if k, ok := f.Key(5, d.ID); k == nil || !ok || k.ID() != d.ID {
		t.Fatal("the key of user 5")
	}
	if k, _ := f.Key(6, d.ID); k != nil {
		t.Fatal("user 5's key found for user 6")
	}
	if k, _ := f.Key(6, other.ID); k != nil {
		t.Fatal("a key past its end found")
	}

	// A file that does not read: the state before stays.
	if err := os.WriteFile(path, []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	f.Load()
	if k, _ := f.Key(5, d.ID); k == nil || f.ModeName() != "consider" {
		t.Fatal("a broken file dropped the state in force")
	}

	// The key revoked, its verdict no longer taken, strict: the next file.
	snap.Mode, snap.Keys = "strict", []AttestSnapshotKey{{User: 5, SPKI: other.SPKI, Until: until, OK: false}}
	writeSnapshot(t, path, snap)
	f.Load()
	if m := f.Mode(); !m.Strict || !m.Deny {
		t.Fatalf("strict: %+v", m)
	}
	if k, _ := f.Key(5, d.ID); k != nil {
		t.Fatal("a key gone from the file is found")
	}
	if k, ok := f.Key(5, other.ID); k == nil || ok {
		t.Fatal("a key whose verdict the settings no longer take")
	}

	// Off: nothing else is read.
	writeSnapshot(t, path, AttestSnapshot{V: 1, Mode: "off"})
	f.Load()
	if f.Mode().On || f.Exempt(7) {
		t.Fatal("off")
	}
	// Another version is not read; no file is off.
	writeSnapshot(t, path, AttestSnapshot{V: 2, Mode: "strict"})
	f.Load()
	if f.Mode().On {
		t.Fatal("a file of another version taken")
	}
	if f.Problem() == "" {
		t.Fatal("a file of another version, and no problem said")
	}
}

// No file at the start: off, and said. Once a file was read, a file
// over the bound, one that does not read, or none at all leave the state
// in force and say why; the next good file is taken and the problem goes.
func TestAttestFileKeepsState(t *testing.T) {
	path := filepath.Join(t.TempDir(), "attest.json")
	f := &AttestFile{Path: path, max: 4 << 10}
	f.Load()
	if f.Mode().On || !strings.Contains(f.Problem(), "no file") || !strings.Contains(f.Problem(), "off here") {
		t.Fatalf("at the start without a file: %q", f.Problem())
	}
	d := attesttest.NewDevice()
	good := AttestSnapshot{V: 1, Mode: "strict", NodeID: hex.EncodeToString(testNodeID[:]),
		Keys: []AttestSnapshotKey{{User: 5, SPKI: d.SPKI, Until: time.Now().Add(time.Hour).Unix(), OK: true}}}
	writeSnapshot(t, path, good)
	f.Load()
	if !f.Mode().Strict || f.Problem() != "" {
		t.Fatalf("a good file: %+v %q", f.Mode(), f.Problem())
	}
	keep := func(what, want string) {
		t.Helper()
		f.Load()
		if k, _ := f.Key(5, d.ID); k == nil || !f.Mode().Strict {
			t.Fatalf("%s: the state in force dropped", what)
		}
		if p := f.Problem(); !strings.Contains(p, want) || !strings.Contains(p, "before stay") {
			t.Fatalf("%s: problem %q", what, p)
		}
		s := (&Server{Attest: f}).AttestStats()
		if s.Mode != "strict" || s.Problem != f.Problem() {
			t.Fatalf("%s: stats %q %q", what, s.Mode, s.Problem)
		}
	}
	big := good
	for range 40 {
		big.Keys = append(big.Keys, good.Keys[0])
	}
	writeSnapshot(t, path, big)
	keep("over the bound", "over")
	if err := os.WriteFile(path, []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	keep("not JSON", "not JSON")
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	keep("the file taken away", "no file")
	writeSnapshot(t, path, AttestSnapshot{V: 1, Mode: "off"})
	f.Load()
	if f.Mode().On || f.Problem() != "" {
		t.Fatalf("off written: %+v %q", f.Mode(), f.Problem())
	}
}

// What a key costs in the file as rayd writes it (compact JSON): the
// figure MaxAttestFile's note gives.
func TestAttestFileKeySize(t *testing.T) {
	base := AttestSnapshot{V: 1, Mode: "strict", NodeID: hex.EncodeToString(testNodeID[:])}
	with := base
	const n = 1000
	for i := range n {
		d := attesttest.NewDevice()
		with.Keys = append(with.Keys, AttestSnapshotKey{User: 100000 + int64(i), SPKI: d.SPKI, Until: 1767225600 + int64(i), OK: true})
	}
	a, _ := json.Marshal(base)
	b, _ := json.Marshal(with)
	per := (len(b) - len(a)) / n
	t.Logf("%d bytes a key; %d keys in MaxAttestFile", per, MaxAttestFile/per)
	if per < 170 || per > 200 || MaxAttestFile/per < 170000 {
		t.Fatalf("%d bytes a key", per)
	}
}

// The stats socket says the mode the process enforces, from the file.
func TestAttestFileStatsMode(t *testing.T) {
	path := filepath.Join(t.TempDir(), "attest.json")
	writeSnapshot(t, path, AttestSnapshot{V: 1, Mode: "strict", NodeID: hex.EncodeToString(testNodeID[:])})
	f := &AttestFile{Path: path}
	f.Load()
	s := &Server{Attest: f}
	if m := s.AttestStats().Mode; m != "strict" {
		t.Fatalf("mode %q", m)
	}
	if m := (&Server{Attest: &fakeAttest{}}).AttestStats().Mode; m != "" {
		t.Fatalf("a state without a file: mode %q", m)
	}
}
