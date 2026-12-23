package store

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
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
	k := newKey(t, dev, now)
	if _, err := s.PutAttestKey(ctx, k); err != nil {
		t.Fatal(err)
	}
	if err := s.SetAttestExempt(ctx, []string{"alice"}, true); err != nil {
		t.Fatal(err)
	}
	b, err := s.Snapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(b, k.SPKI) || bytes.Contains(b, k.KeyID[:]) {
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
