package store

import (
	"errors"
	"net/netip"
	"testing"
)

// The country the exit expects of a relay's entry (relay-entry-v1 §7.3):
// two lower-case letters or none; changed says whether it was another.
func TestSetRelayEntryCountry(t *testing.T) {
	ctx := t.Context()
	s := openTest(t)
	if _, err := s.CreateRelay(ctx, "r1", netip.MustParseAddr("198.51.100.20")); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		cc      string
		changed bool
	}{{"ru", true}, {"ru", false}, {"kz", true}, {"", true}, {"", false}} {
		changed, err := s.SetRelayEntryCountry(ctx, "r1", c.cc)
		r, _ := s.RelayByName(ctx, "r1")
		if err != nil || changed != c.changed || r.EntryCountry != c.cc {
			t.Fatalf("%q: changed %v, %v, kept %q", c.cc, changed, err, r.EntryCountry)
		}
	}
	for _, bad := range []string{"RU", "r", "rus", "r1", "ру"} {
		if _, err := s.SetRelayEntryCountry(ctx, "r1", bad); !errors.Is(err, ErrInvalid) {
			t.Fatalf("%q: %v", bad, err)
		}
	}
	if _, err := s.SetRelayEntryCountry(ctx, "r2", "ru"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("no such relay: %v", err)
	}
	// The column's own check, below the store's.
	if _, err := s.db.ExecContext(ctx, `UPDATE relays SET entry_country = 'RU' WHERE name = 'r1'`); err == nil {
		t.Fatal("the column takes RU")
	}
}
