package store

import (
	"context"
	"path/filepath"
	"testing"
	"time"
)

// The secret of the relays' entries (relay-entry-v1 §5) is a credential
// as the services' are: made once a user, rotated on the schedule (the
// next one a lead before the switch, the previous one for the grace), a
// revocation renews it or rotates it with overlap, a deleted user's goes,
// and a rollback never brings back a secret a revoked device knew.
func TestEntryCredentials(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	current := filepath.Join(dir, "current.db")
	s, err := Open(ctx, current)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { s.Close() }()
	alice, err := s.CreateUser(ctx, User{Name: "alice", Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	bob, err := s.CreateUser(ctx, User{Name: "bob", Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	carol, err := s.CreateUser(ctx, User{Name: "carol", Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	gen := func() (string, error) { n++; return "secret-" + string(rune('a'+n)), nil }
	get := func(id int64) Credential {
		t.Helper()
		cs, err := s.EntryCredentials(ctx, []int64{id}, gen)
		if err != nil {
			t.Fatal(err)
		}
		c, ok := cs[id]
		if !ok || c.Current == "" {
			t.Fatalf("user %d: no entry credential", id)
		}
		return c
	}
	a1 := get(alice.ID)
	if again := get(alice.ID); again != a1 {
		t.Fatalf("made again: %+v, then %+v", a1, again)
	}
	if b := get(bob.ID); b.Current == a1.Current {
		t.Fatal("bob has alice's secret")
	}
	if cs, err := s.EntryCredentials(ctx, []int64{424242}, gen); err != nil || len(cs) != 0 {
		t.Fatalf("a user that does not exist: %v %v", cs, err)
	}

	// The schedule: next published a lead before the switch, then current,
	// the previous one for the grace.
	r := Rotation{Period: 30 * 24 * time.Hour, Lead: 3 * 24 * time.Hour, Grace: 2 * 24 * time.Hour}
	start := time.Now()
	if _, err := s.RotateCredentials(ctx, start.Add(r.Period-r.Lead+time.Hour), r, gen); err != nil {
		t.Fatal(err)
	}
	a2 := get(alice.ID)
	if a2.Current != a1.Current || a2.Next == "" || a2.NextFrom.IsZero() {
		t.Fatalf("no next a lead before the switch: %+v", a2)
	}
	if _, err := s.RotateCredentials(ctx, a2.NextFrom, r, gen); err != nil {
		t.Fatal(err)
	}
	a3 := get(alice.ID)
	if a3.Current != a2.Next || a3.Prev != a1.Current || !a3.PrevUntil.Equal(a2.NextFrom.Add(r.Grace)) {
		t.Fatalf("after the switch: %+v", a3)
	}

	// A revocation without overlap renews it; with overlap, a new next.
	d1, _, err := s.CreateDevice(ctx, "alice", "phone", "user")
	if err != nil {
		t.Fatal(err)
	}
	d2, _, err := s.CreateDevice(ctx, "alice", "tablet", "user")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.RevokeDevice(ctx, d1.ID); err != nil {
		t.Fatal(err)
	}
	a4 := get(alice.ID)
	if a4.Current == a3.Current || a4.Next != "" || a4.Prev != "" {
		t.Fatalf("after a revocation: %+v", a4)
	}
	c0 := get(carol.ID)
	s.Close()
	saved := filepath.Join(dir, "saved.db")
	copyFile(t, current, saved)
	if s, err = Open(ctx, current); err != nil {
		t.Fatal(err)
	}
	if _, err := s.RevokeDeviceOverlap(ctx, d2.ID); err != nil {
		t.Fatal(err)
	}
	a5 := get(alice.ID)
	if a5.Current != a4.Current || a5.Next == "" || a5.Next == a4.Current {
		t.Fatalf("after a revocation with overlap: %+v", a5)
	}

	// carol's rotation moves on after the copy (her next published).
	if _, err := s.RotateCredentials(ctx, a2.NextFrom.Add(r.Period-r.Lead+time.Hour), r, gen); err != nil {
		t.Fatal(err)
	}
	c1 := get(carol.ID)
	if c1 == c0 {
		t.Fatalf("carol's rotation did not move: %+v", c1)
	}
	// A rollback to the copy takes current's secrets and rotation.
	b1 := get(bob.ID)
	must(t, s.DeleteUser(ctx, "bob"))
	if cs, _ := s.EntryCredentials(ctx, nil, gen); len(cs) != 0 {
		t.Fatalf("a deleted user's entry credential stays: %v", cs)
	}
	s.Close()
	if err := CarryRevocations(ctx, saved, current); err != nil {
		t.Fatal(err)
	}
	c, err := Open(ctx, saved)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	cs, err := c.EntryCredentials(ctx, []int64{alice.ID, bob.ID, carol.ID}, gen)
	if err != nil {
		t.Fatal(err)
	}
	// alice's tablet was revoked since the copy: the carry renews her, as
	// it does her services' credentials; no secret either revoked device
	// knew is accepted.
	got := cs[alice.ID]
	for _, known := range []string{a1.Current, a3.Current, a4.Current, a5.Next} {
		for _, accepted := range got.Accepted(time.Now()) {
			if accepted == known {
				t.Fatalf("alice after the carry accepts a secret a revoked device knew: %+v", got)
			}
		}
	}
	if got := cs[carol.ID]; got != c1 {
		t.Fatalf("carol after the carry: %+v, want current's %+v", got, c1)
	}
	// bob was deleted since the copy: the copy's bob gets new secrets, not
	// the one his devices knew.
	if got := cs[bob.ID]; got.Current == b1.Current {
		t.Fatalf("bob's old entry secret came back with the copy")
	}
}
