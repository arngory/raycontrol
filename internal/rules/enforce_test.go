package rules

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"testing"
)

func ruleSets(rs []Rule) []string {
	var out []string
	for _, r := range rs {
		out = append(out, r.Action+" "+r.Set)
	}
	return out
}

// A rule goes on a served set of the accepted manifest only; a direct rule
// is published only below rules all published (§6.1): a rule the node
// leaves out never lets the directs after it act.
func TestEnforce(t *testing.T) {
	ctx := context.Background()
	r := newTestRepo(t, 1)
	r.publish(3)
	m, st := testMirror(t, r, "zz-blocked", "zz-inside-only")
	syncOK(t, m)
	if _, err := m.AddRule(ctx, Rule{Set: "ads", Action: ActionBlock}, 0, false); err == nil || !strings.Contains(err.Error(), "not served") {
		t.Fatalf("a set not served: %v", err)
	}
	if _, err := m.SetSets(ctx, []string{"ads"}, nil); err != nil {
		t.Fatal(err)
	}
	syncOK(t, m)
	for _, x := range []struct {
		r   Rule
		yes bool
	}{{Rule{Set: "ads", Action: ActionBlock}, false}, {Rule{Set: "zz-blocked", Action: ActionDirect}, true}, {Rule{Set: "zz-inside-only", Action: ActionDirect}, true}} {
		if _, err := m.AddRule(ctx, x.r, 0, x.yes); err != nil {
			t.Fatal(err)
		}
	}
	all := []string{"block ads", "direct zz-blocked", "direct zz-inside-only"}
	if got := ruleSets(m.Field(ctx).Enforce); !slices.Equal(got, all) {
		t.Fatalf("published %v", got)
	}
	// A set named by a rule cannot be disabled: the rule goes first.
	if _, err := m.SetSets(ctx, nil, []string{"ads"}); err == nil || !strings.Contains(err.Error(), "rayctl rules enforce remove 1 first") {
		t.Fatalf("disable under a rule: %v", err)
	}
	// A new version without the first rule's set: that rule and every
	// direct rule after it are left out, and rayctl status says why.
	f4 := r.files(4, func(man map[string]any) {
		man["files"] = slices.DeleteFunc(man["files"].([]any), func(x any) bool {
			return strings.HasPrefix(x.(map[string]any)["name"].(string), "ads.")
		})
	})
	r.release(4, f4)
	r.timestamp(4, f4[ManifestName])
	syncOK(t, m)
	if m.Current().Version != 4 {
		t.Fatal("version 4 not taken")
	}
	if got := ruleSets(m.Field(ctx).Enforce); len(got) != 0 {
		t.Fatalf("published under a rule left out: %v", got)
	}
	rs, _ := Rules(ctx, st)
	tags, _ := EnabledSets(ctx, st)
	why := NotPublished(m.Current(), tags, nil, rs)
	if !strings.Contains(why[0], "not a set of manifest 4") || why[1] != HeldDirect || why[2] != HeldDirect {
		t.Fatalf("why %q", why)
	}
	if w := strings.Join(m.RuleWarnings(ctx), "\n"); !strings.Contains(w, "rules: enforce direct on zz-inside-only is not published: "+HeldDirect) {
		t.Fatalf("warnings %s", w)
	}
	// A block rule after a held one is still published: only direct waits.
	if _, err := RemoveRule(ctx, st, 3); err != nil {
		t.Fatal(err)
	}
	if _, err := m.AddRule(ctx, Rule{Set: "zz-inside-only", Action: ActionBlock}, 0, false); err != nil {
		t.Fatal(err)
	}
	if got := ruleSets(m.Field(ctx).Enforce); !slices.Equal(got, []string{"block zz-inside-only"}) {
		t.Fatalf("published %v", got)
	}
	// Without the rule above, the direct rule is published again; ads can
	// be disabled now, and no rule goes on it.
	if _, err := RemoveRule(ctx, st, 1); err != nil {
		t.Fatal(err)
	}
	if _, err := m.SetSets(ctx, nil, []string{"ads"}); err != nil {
		t.Fatal(err)
	}
	if _, err := m.AddRule(ctx, Rule{Set: "ads", Action: ActionDirect}, 1, true); err == nil {
		t.Fatal("a rule on a set not served")
	}
	if got := ruleSets(m.Field(ctx).Enforce); !slices.Equal(got, []string{"direct zz-blocked", "block zz-inside-only"}) {
		t.Fatalf("published %v", got)
	}
	// A position past one after the last is refused, not taken as last.
	if _, err := RemoveRule(ctx, st, 2); err != nil {
		t.Fatal(err)
	}
	if _, err := m.AddRule(ctx, Rule{Set: "zz-inside-only", Action: ActionBlock}, 3, false); err == nil || !strings.Contains(err.Error(), "position 3") {
		t.Fatalf("-at 3 of 1: %v", err)
	}
	if _, err := m.AddRule(ctx, Rule{Set: "zz-inside-only", Action: ActionBlock}, 2, false); err != nil {
		t.Fatal(err)
	}

	// The bounds: MaxSets enabled, MaxRules rules.
	many := make([]string, MaxSets+1)
	for i := range many {
		many[i] = fmt.Sprintf("s%03d", i)
	}
	m2, _ := testMirror(t, newTestRepo(t, 1))
	if _, err := m2.SetSets(ctx, []string{strings.Repeat("a", MaxTag+1)}, nil); err == nil {
		t.Fatal("a tag past MaxTag")
	}
	if _, err := m2.SetSets(ctx, many[:MaxSets], nil); err != nil {
		t.Fatal(err)
	}
	if _, err := m2.SetSets(ctx, many[MaxSets:], nil); err == nil || !strings.Contains(err.Error(), "more than the 256") {
		t.Fatalf("set %d: %v", MaxSets+1, err)
	}
	full := make([]Rule, MaxRules)
	for i := range full {
		full[i] = Rule{Set: many[i], Action: ActionBlock}
	}
	if err := saveRules(ctx, st, full); err != nil {
		t.Fatal(err)
	}
	if _, err := m.AddRule(ctx, Rule{Set: "zz-inside-only", Action: ActionNode}, 0, false); err == nil || !strings.Contains(err.Error(), "256 rules already") {
		t.Fatalf("past MaxRules: %v", err)
	}
}

// A relay rule (§6.2): on an inside-only set of the relay's country alone;
// the subscription carries the relay and a fallback that is not none; when
// the lists take the set for another kind it is left out, and holds the
// directs after it.
func TestEnforceRelay(t *testing.T) {
	ctx := context.Background()
	r := newTestRepo(t, 1)
	r.publish(3)
	m, st := testMirror(t, r, "ads", "zz-blocked", "zz-inside-only")
	syncOK(t, m)
	good := Rule{Set: "zz-inside-only", Action: ActionRelay, Relay: "r1", Country: "zz"}
	for want, edit := range map[string]func(*Rule){
		"names its relay":            func(r *Rule) { r.Relay = "" },
		"want none or node":          func(r *Rule) { r.Fallback = "direct" },
		"this one is blocked":        func(r *Rule) { r.Set = "zz-blocked" },
		`the relay r1 is in "yy"`:    func(r *Rule) { r.Country = "yy" },
		`the relay r1 is in ""`:      func(r *Rule) { r.Country = "" },
		"go with a relay rule only":  func(r *Rule) { r.Action = ActionBlock },
		"not a set of manifest":      func(r *Rule) { r.Set = "nothing" },
		"want block, node, relay or": func(r *Rule) { r.Action = "relays" },
	} {
		x := good
		edit(&x)
		if _, err := m.AddRule(ctx, x, 0, false); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%+v: %v, want %q", x, err, want)
		}
	}
	fallback := good
	fallback.Action, fallback.Relay, fallback.Fallback = ActionNode, "", FallbackNode
	if _, err := m.AddRule(ctx, fallback, 0, false); err == nil {
		t.Error("a fallback of a node rule")
	}
	adaptive := good
	adaptive.Action, adaptive.Relay, adaptive.Adaptive = ActionBlock, "", true
	if _, err := m.AddRule(ctx, adaptive, 0, false); err == nil {
		t.Error("an adaptive block rule")
	}
	// Adaptive (§6.2): published as it is, and the node then carries the
	// set's app (app-attest-v1 §7.1, item 4), as it does not without.
	for _, on := range []bool{true, false} {
		x, want := good, `[{"set":"zz-inside-only","action":"relay","relay":"r1"}]`
		if x.Adaptive = on; on {
			want = `[{"set":"zz-inside-only","action":"relay","relay":"r1","adaptive":true}]`
		}
		if _, err := m.AddRule(ctx, x, 0, false); err != nil {
			t.Fatal(err)
		}
		if b, _ := json.Marshal(m.Field(ctx).Enforce); string(b) != want {
			t.Errorf("adaptive %v: published %s", on, b)
		}
		if _, _, blocked := m.AttestSets(ctx); slices.Contains(blocked, x.Set) == on {
			t.Errorf("adaptive %v: the node keeps off %v", on, blocked)
		}
		if _, err := RemoveRule(ctx, st, 1); err != nil {
			t.Fatal(err)
		}
	}
	for fallback, want := range map[string]string{
		"":     `[{"set":"zz-inside-only","action":"relay","relay":"r1"}]`,
		"none": `[{"set":"zz-inside-only","action":"relay","relay":"r1"}]`,
		"node": `[{"set":"zz-inside-only","action":"relay","relay":"r1","fallback":"node"}]`,
	} {
		x := good
		x.Fallback = fallback
		if _, err := m.AddRule(ctx, x, 0, false); err != nil {
			t.Fatal(err)
		}
		if b, _ := json.Marshal(m.Field(ctx).Enforce); string(b) != want {
			t.Errorf("fallback %q: published %s", fallback, b)
		}
		if _, err := RemoveRule(ctx, st, 1); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := m.AddRule(ctx, good, 0, false); err != nil {
		t.Fatal(err)
	}
	// Published with its set's country, which a relay moved elsewhere fails.
	if pub := m.Field(ctx).Enforce; RelayElsewhere(pub, "r1", "zz") != "" || RelayElsewhere(pub, "r1", "yy") != "zz-inside-only" || RelayElsewhere(pub, "r2", "yy") != "" {
		t.Fatalf("elsewhere: %+v", pub)
	}
	if _, err := m.AddRule(ctx, Rule{Set: "ads", Action: ActionDirect}, 0, true); err != nil {
		t.Fatal(err)
	}
	f4 := r.files(4, func(man map[string]any) {
		for _, x := range man["files"].([]any) {
			if f := x.(map[string]any); strings.HasPrefix(f["name"].(string), "zz-inside-only.") {
				f["kind"] = KindBlocked
			}
		}
	})
	r.release(4, f4)
	r.timestamp(4, f4[ManifestName])
	syncOK(t, m)
	if m.Current().Version != 4 {
		t.Fatal("version 4 not taken")
	}
	if got := ruleSets(m.Field(ctx).Enforce); len(got) != 0 {
		t.Fatalf("published %v", got)
	}
	if w := strings.Join(m.RuleWarnings(ctx), "\n"); !strings.Contains(w, "rules: enforce relay on zz-inside-only is not published: relay rules go on an inside-only set only, and this one is blocked") {
		t.Fatalf("warnings %s", w)
	}
}

// An adaptive rule on one app's set alone: a device does not know the other
// inside-only names, and rayctl status says so until a rule names the
// country's whole set (§6.2). Below that one the adaptive rule does nothing.
func TestAdaptiveWarnings(t *testing.T) {
	ctx := context.Background()
	r := newTestRepo(t, 1)
	// zz-blocked stands for one app's set here.
	f3 := r.files(3, func(man map[string]any) {
		for _, x := range man["files"].([]any) {
			if f := x.(map[string]any); strings.HasPrefix(f["name"].(string), "zz-blocked.") {
				f["kind"] = KindInsideOnly
			}
		}
	})
	r.release(3, f3)
	r.timestamp(3, f3[ManifestName])
	m, st := testMirror(t, r, "ads", "zz-blocked", "zz-inside-only")
	syncOK(t, m)
	const want = "rules: adaptive for zz-blocked, and no rule on zz-inside-only: "
	check := func(what string, warned bool) {
		t.Helper()
		if w := strings.Join(m.RuleWarnings(ctx), "\n"); strings.Contains(w, want) != warned || !warned && strings.Contains(w, "adaptive") {
			t.Errorf("%s: warnings %q", what, w)
		}
	}
	add := func(x Rule) {
		t.Helper()
		if _, err := m.AddRule(ctx, x, 0, false); err != nil {
			t.Fatal(err)
		}
	}
	one := Rule{Set: "zz-blocked", Action: ActionRelay, Relay: "r1", Country: "zz"}
	add(one)
	check("not adaptive", false)
	if _, err := RemoveRule(ctx, st, 1); err != nil {
		t.Fatal(err)
	}
	one.Adaptive = true
	add(one)
	add(Rule{Set: "ads", Action: ActionBlock})
	check("alone", true)
	whole := Rule{Set: "zz-inside-only", Action: ActionRelay, Relay: "r1", Country: "zz"}
	add(whole)
	check("with the whole set", false)
	if _, err := RemoveRule(ctx, st, 1); err != nil {
		t.Fatal(err)
	}
	if _, err := RemoveRule(ctx, st, 2); err != nil {
		t.Fatal(err)
	}
	whole.Adaptive = true
	add(whole)
	check("the whole set adaptive itself", false)

	// The order, and a manifest without such a set.
	whole.Adaptive = false
	man := m.Current()
	if w := adaptiveWarnings(man, []Rule{whole, one}); len(w) != 1 || !strings.HasPrefix(w[0], "rules: adaptive for zz-blocked does nothing: the rule on zz-inside-only stands above") {
		t.Errorf("below the whole set's: %q", w)
	}
	both := whole
	both.Adaptive = true
	if w := adaptiveWarnings(man, []Rule{both, one}); len(w) != 0 {
		t.Errorf("below an adaptive one: %q", w)
	}
	for name, edit := range map[string]func(*File){"no whole set": func(f *File) { f.Name = "zz.other.srs" }, "of another kind": func(f *File) { f.Kind = KindBlocked }} {
		other := *man
		other.Files = slices.Clone(man.Files)
		i := slices.IndexFunc(other.Files, func(f File) bool { return f.Name == "zz-inside-only.srs" })
		edit(&other.Files[i])
		if w := adaptiveWarnings(&other, []Rule{one}); len(w) != 0 {
			t.Errorf("%s: %q", name, w)
		}
	}
}

// The largest field a node can build stays within the client's bounds
// (§5, 2026-12-05): 256 KiB, 512 elements of sets[] and of enforce[],
// paths of at most 256 bytes of [A-Za-z0-9._/-].
func TestFieldBound(t *testing.T) {
	longTag := func(i int) string {
		s := fmt.Sprintf("%03d-", i) + strings.Repeat("a", MaxTag)
		return s[:MaxTag]
	}
	hash := strings.Repeat("f", 64)
	big := uint64(1) << 53
	f := Field{V: 1, Preset: "ru",
		Timestamp: &FieldTimestamp{Signed: int64(big), Path: Path + "t/9007199254740992.json", Sig: Path + "t/9007199254740992.json.minisig"},
		Manifest: &FieldManifest{Version: big, SHA256: hash, Path: Path + "m/9007199254740992.json",
			Sig: Path + "m/9007199254740992.json.FFFFFFFFFFFFFFFF.minisig"}}
	for i := range MaxSets {
		if !ValidTag(longTag(i)) {
			t.Fatalf("%q", longTag(i))
		}
		f.Sets = append(f.Sets, FieldSet{Tag: longTag(i), SHA256: hash, Size: MaxFile, Path: Path + hash + ".srs"})
	}
	for i := range MaxOwnSets {
		f.Sets = append(f.Sets, FieldSet{Tag: OwnPrefix + fmt.Sprintf("%02d", i) + strings.Repeat("o", 30), Own: true,
			SHA256: hash, Size: MaxOwnSize, Path: Path + hash + ".txt"})
	}
	for i := range MaxRules {
		f.Enforce = append(f.Enforce, Rule{Set: longTag(i), Action: ActionRelay, Relay: strings.Repeat("r", 64), Fallback: FallbackNode, Adaptive: true})
	}
	b, err := json.Marshal(f)
	if err != nil {
		t.Fatal(err)
	}
	if len(b) > MaxFieldSize || len(f.Sets) > 512 || len(f.Enforce) > 512 {
		t.Fatalf("%d bytes, %d sets, %d rules", len(b), len(f.Sets), len(f.Enforce))
	}
	t.Logf("the largest field: %d bytes", len(b))
	rePath := regexp.MustCompile(`^[A-Za-z0-9._/-]{1,256}$`)
	for _, p := range []string{f.Timestamp.Path, f.Timestamp.Sig, f.Manifest.Path, f.Manifest.Sig, f.Sets[0].Path, f.Sets[MaxSets].Path} {
		if !rePath.MatchString(p) {
			t.Errorf("path %q", p)
		}
	}
}

// A direct rule is held only by a block, node or relay rule above it that
// is not published; a direct rule above, published or not, holds nothing
// (§6.1, the client's golden direct-after-direct, arngory/niko 452dfe6c).
func TestHeldDirect(t *testing.T) {
	r := newTestRepo(t, 1)
	man, err := ParseManifest(r.files(3, nil)[ManifestName])
	if err != nil {
		t.Fatal(err)
	}
	tags := []string{"ads", "zz-blocked", "zz-inside-only"}
	for _, c := range []struct {
		name string
		rs   []Rule
		want []string // "" published, "held", "out" left out for its own reason
	}{
		{"a direct not published above a direct",
			[]Rule{{Set: "gone", Action: ActionDirect}, {Set: "ads", Action: ActionDirect}}, []string{"out", ""}},
		{"a held direct above a direct: the block holds both",
			[]Rule{{Set: "gone", Action: ActionBlock}, {Set: "ads", Action: ActionDirect}, {Set: "zz-blocked", Action: ActionDirect}}, []string{"out", "held", "held"}},
		{"a published direct above a direct",
			[]Rule{{Set: "ads", Action: ActionDirect}, {Set: "zz-blocked", Action: ActionDirect}}, []string{"", ""}},
		{"published block and node rules around a direct",
			[]Rule{{Set: "zz-blocked", Action: ActionNode}, {Set: "ads", Action: ActionDirect}, {Set: "zz-inside-only", Action: ActionBlock}}, []string{"", "", ""}},
		{"a relay rule above a direct",
			[]Rule{{Set: "zz-inside-only", Action: ActionRelay}, {Set: "ads", Action: ActionDirect}}, []string{"", ""}},
		{"a relay rule on a set that is not inside-only, above a direct",
			[]Rule{{Set: "zz-blocked", Action: ActionRelay}, {Set: "ads", Action: ActionDirect}}, []string{"out", "held"}},
	} {
		got := NotPublished(man, tags, nil, c.rs)
		for i, w := range c.want {
			ok := (w == "" && got[i] == "") || (w == "held" && got[i] == HeldDirect) || (w == "out" && got[i] != "" && got[i] != HeldDirect)
			if !ok {
				t.Errorf("%s: rule %d: %q, want %s", c.name, i+1, got[i], w)
			}
		}
	}
}
