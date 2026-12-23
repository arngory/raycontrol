package store

import (
	"context"
	"crypto/sha256"
	"fmt"
	"path/filepath"
	"testing"
	"time"
)

// app-attest-v1 across a rollback (spec §3.7, §2.1): no registered key of
// the copy comes back, so a device revoked after the backup has none, and
// neither has a device that stays (it registers again); an exemption taken
// away after the backup stays taken away, one that stays stays, one of a
// user deleted and made again under the same name does not come back to
// the copy's user; the settings are the copy's.
func TestCarryAttest(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	saved, current := filepath.Join(dir, "saved.db"), filepath.Join(dir, "current.db")
	s, err := Open(ctx, current)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"alice", "bob", "carol", "dave"} {
		if _, err := s.CreateUser(ctx, User{Name: name, Enabled: true}); err != nil {
			t.Fatal(err)
		}
	}
	now := time.Now().Truncate(time.Second)
	key := func(dev string, n byte) {
		t.Helper()
		spki := []byte(fmt.Sprintf("spki %s %d", dev, n))
		if _, err := s.PutAttestKey(ctx, AttestKey{KeyID: sha256.Sum256(spki), Device: dev, SPKI: spki, Level: "tee", Boot: "verified",
			Registered: now, Until: now.Add(AttestMaxLife)}); err != nil {
			t.Fatal(err)
		}
	}
	revoked, _, _ := s.CreateDevice(ctx, "alice", "phone", "user")
	kept, _, _ := s.CreateDevice(ctx, "bob", "phone", "user")
	key(revoked.ID, 1)
	key(kept.ID, 1)
	must(t, s.SetAttestExempt(ctx, []string{"alice", "bob", "carol"}, true))
	must(t, s.SetSetting(ctx, "attest_settings", []byte(`{"mode":"strict","allow":["a"]}`)))
	s.Close()
	copyFile(t, current, saved)

	s, err = Open(ctx, current)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.RevokeDevice(ctx, revoked.ID); err != nil {
		t.Fatal(err)
	}
	key(kept.ID, 2)
	must(t, s.SetAttestExempt(ctx, []string{"alice"}, false))
	must(t, s.DeleteUser(ctx, "carol"))
	if _, err := s.CreateUser(ctx, User{Name: "carol", Enabled: true}); err != nil {
		t.Fatal(err)
	}
	must(t, s.SetAttestExempt(ctx, []string{"carol", "dave"}, true))
	must(t, s.SetSetting(ctx, "attest_settings", []byte(`{"mode":"off"}`)))
	s.Close()

	if err := CarryRevocations(ctx, saved, current); err != nil {
		t.Fatal(err)
	}
	s, err = Open(ctx, saved)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	keys, err := s.AttestKeys(ctx, now)
	if err != nil {
		t.Fatal(err)
	}
	if len(keys) != 0 {
		t.Fatalf("keys came back with the copy: %d", len(keys))
	}
	var n int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM attest_keys`).Scan(&n); err != nil || n != 0 {
		t.Fatalf("rows %d %v", n, err)
	}
	ex, err := s.AttestExempt(ctx)
	if err != nil {
		t.Fatal(err)
	}
	// bob stays; alice was taken off; carol of the copy is not the carol
	// made since; dave was exempted since, which does not come.
	if len(ex) != 1 || ex[0].Name != "bob" {
		t.Fatalf("exempt after the rollback: %+v", ex)
	}
	b, err := s.GetSetting(ctx, "attest_settings")
	if err != nil || string(b) != `{"mode":"strict","allow":["a"]}` {
		t.Fatalf("settings %s %v", b, err)
	}
}
