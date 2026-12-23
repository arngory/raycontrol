package rules

import (
	"context"
	"slices"
	"testing"
)

// The sets app-attest weighs a tag against: every set of the accepted
// manifest with its version, and the sets a published block rule names;
// nothing with the mirror off or before a manifest, nothing for a nil
// mirror (a rayd without one).
func TestAttestSets(t *testing.T) {
	ctx := context.Background()
	if v, known, blocked := (*Mirror)(nil).AttestSets(ctx); v != 0 || known != nil || blocked != nil {
		t.Fatal("a nil mirror")
	}
	r := newTestRepo(t, 1)
	r.publish(3)
	m, st := testMirror(t, r, "ads", "zz-blocked")
	if v, known, _ := m.AttestSets(ctx); v != 0 || known != nil {
		t.Fatalf("before a manifest: %d %v", v, known)
	}
	syncOK(t, m)
	if _, err := m.AddRule(ctx, Rule{Set: "ads", Action: ActionBlock}, 0, false); err != nil {
		t.Fatal(err)
	}
	if _, err := m.AddRule(ctx, Rule{Set: "zz-blocked", Action: ActionDirect}, 0, true); err != nil {
		t.Fatal(err)
	}
	v, known, blocked := m.AttestSets(ctx)
	var want []string
	for _, f := range m.Current().Files {
		if !slices.Contains(want, f.Tag()) {
			want = append(want, f.Tag())
		}
	}
	slices.Sort(want)
	if v != m.Current().Version || !slices.Equal(known, want) || !slices.Contains(known, "ads") || !slices.Equal(blocked, []string{"ads"}) {
		t.Fatalf("version %d, known %v, blocked %v", v, known, blocked)
	}
	// A relay rule keeps its set off the node too, unless the node is its
	// fallback.
	if _, err := m.SetSets(ctx, []string{"zz-inside-only"}, nil); err != nil {
		t.Fatal(err)
	}
	syncOK(t, m)
	for fallback, want := range map[string][]string{"none": {"ads", "zz-inside-only"}, "node": {"ads"}} {
		if _, err := m.AddRule(ctx, Rule{Set: "zz-inside-only", Action: ActionRelay, Relay: "r1", RelayCountry: "zz", Fallback: fallback}, 0, false); err != nil {
			t.Fatal(err)
		}
		if _, _, blocked := m.AttestSets(ctx); !slices.Equal(blocked, want) {
			t.Fatalf("relay, fallback %s: blocked %v", fallback, blocked)
		}
		if _, err := RemoveRule(ctx, st, 3); err != nil {
			t.Fatal(err)
		}
	}
	if err := st.SetSetting(ctx, settingMirror, []byte("off")); err != nil {
		t.Fatal(err)
	}
	if v, known, blocked := m.AttestSets(ctx); v != 0 || known != nil || blocked != nil {
		t.Fatalf("off: %d %v %v", v, known, blocked)
	}
}
