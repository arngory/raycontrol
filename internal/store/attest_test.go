package store

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func attestFixture(t *testing.T) (*Store, string, time.Time) {
	t.Helper()
	ctx := context.Background()
	s, err := Open(ctx, filepath.Join(t.TempDir(), "rayd.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	if _, err := s.CreateUser(ctx, User{Name: "alice", Enabled: true}); err != nil {
		t.Fatal(err)
	}
	d, _, err := s.CreateDevice(ctx, "alice", "phone", "user")
	if err != nil {
		t.Fatal(err)
	}
	return s, d.ID, time.Now()
}

func newKey(t *testing.T, dev string, at time.Time) AttestKey {
	t.Helper()
	spki := make([]byte, 91)
	_, _ = rand.Read(spki)
	return AttestKey{KeyID: sha256.Sum256(spki), Device: dev, SPKI: spki, Level: "tee", Boot: "verified", Registered: at, Until: at.Add(AttestMaxLife)}
}

// A snapshot, the input of a backup, carries no registered key: not in its
// table and not in its free pages (R4-13). The database itself keeps them.
func TestSnapshotHasNoAttestKeys(t *testing.T) {
	ctx := context.Background()
	s, dev, now := attestFixture(t)
	// With its chain kept for a relay's entry: the chain goes neither.
	if _, err := s.CreateRelay(ctx, "r1", netip.MustParseAddr("203.0.113.7")); err != nil {
		t.Fatal(err)
	}
	if _, err := s.SetRelayEntry(ctx, "r1", true); err != nil {
		t.Fatal(err)
	}
	k := withChain(t, newKey(t, dev, now))
	if r, err := s.PutAttestKey(ctx, k); err != nil || !r.HasChain() {
		t.Fatalf("kept with its chain: %v %v", r.HasChain(), err)
	}
	if err := s.SetAttestExempt(ctx, []string{"alice"}, true); err != nil {
		t.Fatal(err)
	}
	b, err := s.Snapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(b, k.SPKI) || bytes.Contains(b, k.KeyID[:]) || bytes.Contains(b, k.Chain) || bytes.Contains(b, k.Context) {
		t.Fatal("a key is in the snapshot's bytes")
	}
	cp := filepath.Join(t.TempDir(), "copy.db")
	if err := os.WriteFile(cp, b, 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := Open(ctx, cp)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if keys, err := c.AttestKeys(ctx, now); err != nil || len(keys) != 0 {
		t.Fatalf("the copy's keys: %d %v", len(keys), err)
	}
	// The exemption is the administrator's decision, not a key: it goes
	// with the backup.
	if ex, err := c.AttestExempt(ctx); err != nil || len(ex) != 1 {
		t.Fatalf("the copy's exempt users: %v %v", ex, err)
	}
	if keys, err := s.AttestKeys(ctx, now); err != nil || len(keys) != 1 {
		t.Fatalf("the node's own keys: %d %v", len(keys), err)
	}
	if left, _ := filepath.Glob(filepath.Join(filepath.Dir(s.path), "*snapshot*")); len(left) != 0 {
		t.Fatalf("files left: %v", left)
	}
}

// withChain gives k a random chain and context, as a registration does.
func withChain(t *testing.T, k AttestKey) AttestKey {
	t.Helper()
	k.Chain, k.Context = make([]byte, 3000), make([]byte, ContextSize)
	_, _ = rand.Read(k.Chain)
	_, _ = rand.Read(k.Context)
	return k
}

// A registration's chain is kept only while a relay has its entry on
// (app-attest-v1 §3.7); the last entry off, its relay deleted or the
// mode off (ClearAttestChains) forget every kept chain, the keys stay.
// EntryChains gives a live key's chain by its digest, and nothing past
// the key's end.
func TestAttestChainsUnderEntry(t *testing.T) {
	ctx := context.Background()
	s, dev, now := attestFixture(t)
	put := func(k AttestKey) AttestKey {
		t.Helper()
		r, err := s.PutAttestKey(ctx, k)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	chains := func() int {
		t.Helper()
		keys, err := s.AttestKeys(ctx, now)
		if err != nil {
			t.Fatal(err)
		}
		n := 0
		for _, k := range keys {
			if k.HasChain() {
				n++
			}
		}
		return n
	}
	if r := put(withChain(t, newKey(t, dev, now))); r.HasChain() || chains() != 0 {
		t.Fatal("a chain kept with no relay's entry on")
	}
	for _, name := range []string{"r1", "r2"} {
		if _, err := s.CreateRelay(ctx, name, netip.MustParseAddr(map[string]string{"r1": "203.0.113.7", "r2": "203.0.113.8"}[name])); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := s.SetRelayEntry(ctx, "r1", true); err != nil {
		t.Fatal(err)
	}
	if changed, err := s.SetRelayEntry(ctx, "r1", true); err != nil || changed {
		t.Fatalf("the same switch again: changed %v, %v", changed, err)
	}
	if rs, _ := s.ListRelays(ctx); !rs[0].Entry || rs[1].Entry {
		t.Fatalf("relays' entry %v %v", rs[0].Entry, rs[1].Entry)
	}
	k := withChain(t, newKey(t, dev, now))
	r := put(k)
	if !r.HasChain() || r.ChainDigest != ChainDigest(k.Context, k.Chain) || chains() != 1 {
		t.Fatalf("the chain not kept under r1's entry: %x", r.ChainDigest)
	}
	got, err := s.EntryChains(ctx, [][32]byte{{1}, r.ChainDigest}, now)
	if err != nil || len(got) != 1 || got[0].UserID != r.UserID || !bytes.Equal(got[0].Chain, k.Chain) || !bytes.Equal(got[0].Context, k.Context) {
		t.Fatalf("EntryChains: %d %v", len(got), err)
	}
	if got, err := s.EntryChains(ctx, [][32]byte{r.ChainDigest}, k.Until); err != nil || len(got) != 0 {
		t.Fatalf("a chain past its key's end: %d %v", len(got), err)
	}
	if _, err := s.EntryChains(ctx, make([][32]byte, MaxEntryChains+1), now); !errors.Is(err, ErrInvalid) {
		t.Fatalf("%d digests: %v", MaxEntryChains+1, err)
	}
	// r2 on, r1 off: an entry is still on, the chain stays; r2 deleted:
	// none is, the chain goes and the key stays.
	if _, err := s.SetRelayEntry(ctx, "r2", true); err != nil {
		t.Fatal(err)
	}
	if _, err := s.SetRelayEntry(ctx, "r1", false); err != nil {
		t.Fatal(err)
	}
	if chains() != 1 {
		t.Fatal("the chain went with an entry still on")
	}
	if err := s.DeleteRelay(ctx, "r2"); err != nil {
		t.Fatal(err)
	}
	if keys, _ := s.AttestKeys(ctx, now); len(keys) != 2 || chains() != 0 {
		t.Fatalf("after the last entry: %d keys, %d chains", len(keys), chains())
	}
	if got, _ := s.EntryChains(ctx, [][32]byte{r.ChainDigest}, now); len(got) != 0 {
		t.Fatal("EntryChains gave a forgotten chain")
	}
	// The mode off: ClearAttestChains.
	if _, err := s.SetRelayEntry(ctx, "r1", true); err != nil {
		t.Fatal(err)
	}
	put(withChain(t, newKey(t, dev, now)))
	if chains() != 1 {
		t.Fatal("no chain under r1's entry again")
	}
	if err := s.ClearAttestChains(ctx); err != nil || chains() != 0 {
		t.Fatalf("ClearAttestChains: %d left, %v", chains(), err)
	}
	if _, err := s.SetRelayEntry(ctx, "nope", true); !errors.Is(err, ErrNotFound) {
		t.Fatalf("an unknown relay: %v", err)
	}
	// Bounds: a chain needs its context, of ContextSize bytes, and is at
	// most MaxChain.
	for name, bend := range map[string]func(*AttestKey){
		"no context":    func(k *AttestKey) { k.Context = nil },
		"short context": func(k *AttestKey) { k.Context = k.Context[:ContextSize-1] },
		"context alone": func(k *AttestKey) { k.Chain = nil },
		"long chain":    func(k *AttestKey) { k.Chain = make([]byte, MaxChain+1) },
	} {
		k := withChain(t, newKey(t, dev, now))
		bend(&k)
		if _, err := s.PutAttestKey(ctx, k); !errors.Is(err, ErrInvalid) {
			t.Fatalf("%s: %v", name, err)
		}
	}
}

func TestPruneAttestKeys(t *testing.T) {
	ctx := context.Background()
	s, dev, now := attestFixture(t)
	k := newKey(t, dev, now)
	if _, err := s.PutAttestKey(ctx, k); err != nil {
		t.Fatal(err)
	}
	if err := s.PruneAttestKeys(ctx, now.Add(AttestMaxLife-time.Second)); err != nil {
		t.Fatal(err)
	}
	if keys, _ := s.AttestKeys(ctx, now); len(keys) != 1 {
		t.Fatal("pruned before its end")
	}
	if err := s.PruneAttestKeys(ctx, now.Add(AttestMaxLife)); err != nil {
		t.Fatal(err)
	}
	if keys, _ := s.AttestKeys(ctx, now); len(keys) != 0 {
		t.Fatal("not pruned")
	}
}

// The hook runs when keys are deleted by a revocation, a disabling or a
// deletion, and not when nothing was.
func TestAttestGoneHook(t *testing.T) {
	ctx := context.Background()
	s, dev, now := attestFixture(t)
	n := 0
	s.OnAttestGone(func(context.Context) { n++ })
	if err := s.SetUserEnabled(ctx, "alice", false); err != nil || n != 0 {
		t.Fatalf("a disabling with no keys: %d %v", n, err)
	}
	if err := s.SetUserEnabled(ctx, "alice", true); err != nil {
		t.Fatal(err)
	}
	if _, err := s.PutAttestKey(ctx, newKey(t, dev, now)); err != nil || n != 0 {
		t.Fatalf("a first key: %d %v", n, err)
	}
	if _, err := s.RevokeDevice(ctx, dev); err != nil || n != 1 {
		t.Fatalf("a revocation: %d %v", n, err)
	}
	if _, err := s.RevokeDevice(ctx, dev); err != nil || n != 1 {
		t.Fatalf("a second revocation: %d %v", n, err)
	}
	if err := s.SetUserEnabled(ctx, "nobody", false); !errors.Is(err, ErrNotFound) {
		t.Fatalf("an unknown user: %v", err)
	}
	if err := s.SetAttestExempt(ctx, []string{"alice"}, true); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteUser(ctx, "alice"); err != nil || n != 2 {
		t.Fatalf("a deletion of an exempt user: %d %v", n, err)
	}
}
