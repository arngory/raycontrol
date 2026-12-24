package api

import (
	"context"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"connectrpc.com/connect"

	nodev1 "github.com/arngory/raycontrol/internal/gen/raycontrol/node/v1"
	"github.com/arngory/raycontrol/internal/rules"
	"github.com/arngory/raycontrol/internal/store"
)

// rayctl rules (spec/rules-v1.md §8): off by default, every change
// audited, a direct rule only with yes_direct, a relay rule only with its
// relay, no rule on a set without an accepted manifest.
func TestRulesAPI(t *testing.T) {
	srv, sock, _ := startServer(t)
	ctx := context.Background()
	c := NewUnixClient(sock)
	r, err := c.GetRules(ctx, connect.NewRequest(&nodev1.GetRulesRequest{}))
	if err != nil || r.Msg.Enabled || r.Msg.Version != 0 || r.Msg.Preset != "" || len(r.Msg.Enforce) != 0 {
		t.Fatalf("by default: %+v %v", r.Msg, err)
	}
	if _, err := c.SetRulesPreset(ctx, connect.NewRequest(&nodev1.SetRulesPresetRequest{Preset: "xx"})); connect.CodeOf(err) != connect.CodeInvalidArgument {
		t.Fatalf("preset xx: %v", err)
	}
	if _, err := c.SetRulesPreset(ctx, connect.NewRequest(&nodev1.SetRulesPresetRequest{Preset: "ru"})); err != nil {
		t.Fatal(err)
	}
	s, err := c.SetRuleSets(ctx, connect.NewRequest(&nodev1.SetRuleSetsRequest{Enable: []string{"ru-blocked", "ads"}}))
	if err != nil || !slices.Equal(s.Msg.Enabled, []string{"ads", "ru-blocked"}) {
		t.Fatalf("sets %v %v", s, err)
	}
	if _, err := c.SetRuleSets(ctx, connect.NewRequest(&nodev1.SetRuleSetsRequest{Enable: []string{"Bad/Tag"}})); connect.CodeOf(err) != connect.CodeInvalidArgument {
		t.Fatalf("a bad tag: %v", err)
	}
	add := func(set, action string, yes bool) error {
		_, err := c.SetEnforce(ctx, connect.NewRequest(&nodev1.SetEnforceRequest{Op: &nodev1.SetEnforceRequest_Add{
			Add: &nodev1.EnforceAdd{Set: set, Action: action, YesDirect: yes}}}))
		return err
	}
	if err := add("ads", "direct", false); connect.CodeOf(err) != connect.CodeFailedPrecondition || !strings.Contains(err.Error(), "outside the tunnel") {
		t.Fatalf("direct without yes_direct: %v", err)
	}
	if err := add("ads", "relay", false); connect.CodeOf(err) != connect.CodeInvalidArgument || !strings.Contains(err.Error(), "names its relay") {
		t.Fatalf("relay: %v", err)
	}
	if err := add("ads", "block", false); connect.CodeOf(err) != connect.CodeInvalidArgument || !strings.Contains(err.Error(), "no manifest") {
		t.Fatalf("no manifest: %v", err)
	}
	if err := add("own:office", "block", false); connect.CodeOf(err) != connect.CodeInvalidArgument || !strings.Contains(err.Error(), "no such own set") {
		t.Fatalf("own: %v", err)
	}
	if _, err := c.SetEnforce(ctx, connect.NewRequest(&nodev1.SetEnforceRequest{Op: &nodev1.SetEnforceRequest_Remove{Remove: 1}})); connect.CodeOf(err) != connect.CodeInvalidArgument {
		t.Fatalf("remove 1 of none: %v", err)
	}
	r, err = c.GetRules(ctx, connect.NewRequest(&nodev1.GetRulesRequest{}))
	if err != nil || r.Msg.Preset != "ru" || len(r.Msg.Sets) != 2 || r.Msg.Sets[0].State != "waiting for a manifest" {
		t.Fatalf("after: %+v %v", r.Msg, err)
	}
	entries, err := srv.Store.ListAudit(ctx, 20)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"rules.preset ru", "rules.sets enable ru-blocked,ads disable -", "rules.enforce add block ads"} {
		if !slices.ContainsFunc(entries, func(e store.AuditEntry) bool { return e.Action+" "+e.Target == want }) {
			t.Errorf("no audit line %q", want)
		}
	}
	_, err = c.SetRulesMirror(ctx, connect.NewRequest(&nodev1.SetRulesMirrorRequest{Enabled: true}))
	if err != nil {
		if connect.CodeOf(err) != connect.CodeInvalidArgument || !strings.Contains(err.Error(), "free") {
			t.Fatal(err)
		}
		t.Skip("less than 256 MiB free here:", err)
	}
	if r, _ := c.GetRules(ctx, connect.NewRequest(&nodev1.GetRulesRequest{})); !r.Msg.Enabled {
		t.Fatal("not on")
	}
	// Off with a rule asks first: it stops sending the rule (§8).
	if err := srv.Store.SetSetting(ctx, "rules_enforce", []byte(`[{"set":"ads","action":"block"}]`)); err != nil {
		t.Fatal(err)
	}
	_, err = c.SetRulesMirror(ctx, connect.NewRequest(&nodev1.SetRulesMirrorRequest{}))
	if connect.CodeOf(err) != connect.CodeFailedPrecondition || !strings.Contains(err.Error(), "1 block ads") {
		t.Fatalf("off with a rule: %v", err)
	}
	if r, _ := c.GetRules(ctx, connect.NewRequest(&nodev1.GetRulesRequest{})); !r.Msg.Enabled {
		t.Fatal("turned off unconfirmed")
	}
	if _, err := c.SetRulesMirror(ctx, connect.NewRequest(&nodev1.SetRulesMirrorRequest{YesRules: true})); err != nil {
		t.Fatal(err)
	}
	entries, _ = srv.Store.ListAudit(ctx, 20)
	if !slices.ContainsFunc(entries, func(e store.AuditEntry) bool {
		return e.Action == "rules.mirror" && e.Target == "off, 1 rules no longer sent"
	}) {
		t.Error("no audit line for off")
	}
}

// rayctl rules own (spec/rules-v1.md §5, §8): the text is checked as the
// lists' is, every change is audited by tag and never by text, a rule keeps
// the set in place.
func TestOwnRuleSetAPI(t *testing.T) {
	srv, sock, _ := startServer(t)
	ctx := context.Background()
	c := NewUnixClient(sock)
	add := func(tag, text string) (*nodev1.SetOwnRuleSetResponse, error) {
		r, err := c.SetOwnRuleSet(ctx, connect.NewRequest(&nodev1.SetOwnRuleSetRequest{Op: &nodev1.SetOwnRuleSetRequest_Add{
			Add: &nodev1.OwnAdd{Tag: tag, Text: []byte(text)}}}))
		if err != nil {
			return nil, err
		}
		return r.Msg, nil
	}
	const text = "cidr:10.7.0.0/16\nsuffix:secret-office.example\n"
	r, err := add("own:office", text)
	if err != nil || len(r.Own) != 1 || r.Own[0].Tag != "own:office" || r.Own[0].Size != int64(len(text)) || r.Own[0].Lines != 2 ||
		!strings.Contains(r.Own[0].NotPublished, "mirror is off") {
		t.Fatalf("add: %+v %v", r, err)
	}
	for name, c2 := range map[string][2]string{
		"unsorted":  {"own:x", "suffix:b.example\nsuffix:a.example\n"},
		"a bad tag": {"office", text},
		"too large": {"own:y", strings.Repeat("suffix:a.example\n", 20000)},
	} {
		if _, err := add(c2[0], c2[1]); connect.CodeOf(err) != connect.CodeInvalidArgument {
			t.Errorf("%s: %v", name, err)
		}
	}
	g, err := c.GetRules(ctx, connect.NewRequest(&nodev1.GetRulesRequest{}))
	if err != nil || len(g.Msg.Own) != 1 || g.Msg.Own[0].Sha256 == "" {
		t.Fatalf("GetRules: %+v %v", g, err)
	}
	// A rule goes on an own set only under an accepted manifest (§5): not
	// here, and the refusal says why.
	_, err = c.SetEnforce(ctx, connect.NewRequest(&nodev1.SetEnforceRequest{Op: &nodev1.SetEnforceRequest_Add{
		Add: &nodev1.EnforceAdd{Set: "own:office", Action: "block"}}}))
	if connect.CodeOf(err) != connect.CodeInvalidArgument || !strings.Contains(err.Error(), "no manifest") {
		t.Fatalf("rule on an own set: %v", err)
	}
	if _, err := c.SetOwnRuleSet(ctx, connect.NewRequest(&nodev1.SetOwnRuleSetRequest{Op: &nodev1.SetOwnRuleSetRequest_Remove{Remove: "own:none"}})); connect.CodeOf(err) != connect.CodeNotFound {
		t.Fatalf("remove what is not there: %v", err)
	}
	if err := srv.Store.SetSetting(ctx, "rules_enforce", []byte(`[{"set":"own:office","action":"block"}]`)); err != nil {
		t.Fatal(err)
	}
	if _, err := c.SetOwnRuleSet(ctx, connect.NewRequest(&nodev1.SetOwnRuleSetRequest{Op: &nodev1.SetOwnRuleSetRequest_Remove{Remove: "own:office"}})); connect.CodeOf(err) != connect.CodeInvalidArgument ||
		!strings.Contains(err.Error(), "enforce remove 1 first") {
		t.Fatalf("remove under a rule: %v", err)
	}
	if err := srv.Store.SetSetting(ctx, "rules_enforce", []byte(`[]`)); err != nil {
		t.Fatal(err)
	}
	if r, err := c.SetOwnRuleSet(ctx, connect.NewRequest(&nodev1.SetOwnRuleSetRequest{Op: &nodev1.SetOwnRuleSetRequest_Remove{Remove: "own:office"}})); err != nil || len(r.Msg.Own) != 0 {
		t.Fatalf("remove: %+v %v", r, err)
	}
	entries, err := srv.Store.ListAudit(ctx, 30)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"rules.own add own:office", "rules.own remove own:office"} {
		if !slices.ContainsFunc(entries, func(e store.AuditEntry) bool { return e.Action+" "+e.Target == want }) {
			t.Errorf("no audit line %q", want)
		}
	}
	for _, e := range entries {
		if e.Action == "rules.own" && (strings.Contains(e.Result, "secret-office") || strings.Contains(e.Target, "secret-office")) {
			t.Errorf("the audit keeps the text: %+v", e)
		}
	}
}

// What a caller sends does not fill the audit: a tag of 900 KiB gives a row
// of a few hundred bytes (the audit keeps the error text).
func TestOwnRuleSetAuditBounded(t *testing.T) {
	srv, sock, _ := startServer(t)
	ctx := context.Background()
	c := NewUnixClient(sock)
	huge := "own:" + strings.Repeat("a", 900<<10)
	if _, err := c.SetOwnRuleSet(ctx, connect.NewRequest(&nodev1.SetOwnRuleSetRequest{Op: &nodev1.SetOwnRuleSetRequest_Add{
		Add: &nodev1.OwnAdd{Tag: huge}}})); connect.CodeOf(err) != connect.CodeInvalidArgument {
		t.Fatalf("add: %v", err)
	}
	if _, err := c.SetOwnRuleSet(ctx, connect.NewRequest(&nodev1.SetOwnRuleSetRequest{Op: &nodev1.SetOwnRuleSetRequest_Remove{Remove: huge}})); connect.CodeOf(err) != connect.CodeInvalidArgument {
		t.Fatalf("remove: %v", err)
	}
	if _, err := c.SetEnforce(ctx, connect.NewRequest(&nodev1.SetEnforceRequest{Op: &nodev1.SetEnforceRequest_Add{
		Add: &nodev1.EnforceAdd{Set: huge[:400<<10], Action: strings.Repeat("b", 400<<10)}}})); connect.CodeOf(err) != connect.CodeInvalidArgument {
		t.Fatalf("enforce: %v", err)
	}
	if _, err := c.SetEnforce(ctx, connect.NewRequest(&nodev1.SetEnforceRequest{Op: &nodev1.SetEnforceRequest_Add{
		Add: &nodev1.EnforceAdd{Set: huge, Action: "block"}}})); connect.CodeOf(err) != connect.CodeInvalidArgument {
		t.Fatalf("enforce, a long set: %v", err)
	}
	if _, err := c.SetRuleSets(ctx, connect.NewRequest(&nodev1.SetRuleSetsRequest{Enable: []string{huge[:900<<10]}})); connect.CodeOf(err) != connect.CodeInvalidArgument {
		t.Fatalf("sets: %v", err)
	}
	entries, err := srv.Store.ListAudit(ctx, 20)
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, e := range entries {
		if e.Action == "rules.own" || e.Action == "rules.enforce" || e.Action == "rules.sets" {
			n++
			if len(e.Result)+len(e.Target) > 1024 {
				t.Errorf("%s: an audit row of %d bytes", e.Action, len(e.Result)+len(e.Target))
			}
		}
	}
	if n != 5 {
		t.Fatalf("%d audit rows", n)
	}
}

// A setting that cannot be read does not fail what shows the rest: GetRules
// still answers, with one entry that says what to do.
func TestGetRulesBrokenOwnSetting(t *testing.T) {
	srv, sock, _ := startServer(t)
	ctx := context.Background()
	c := NewUnixClient(sock)
	if err := srv.Store.SetSetting(ctx, "rules_own", []byte(`[1]`)); err != nil {
		t.Fatal(err)
	}
	if _, err := c.SetRulesPreset(ctx, connect.NewRequest(&nodev1.SetRulesPresetRequest{Preset: "ru"})); err != nil {
		t.Fatal(err)
	}
	r, err := c.GetRules(ctx, connect.NewRequest(&nodev1.GetRulesRequest{}))
	if err != nil || r.Msg.Preset != "ru" || len(r.Msg.Own) != 1 || r.Msg.Own[0].Tag != "(setting)" ||
		!strings.Contains(r.Msg.Own[0].NotPublished, "rayctl rules own remove") {
		t.Fatalf("GetRules: %+v %v", r, err)
	}
	if _, err := c.SetOwnRuleSet(ctx, connect.NewRequest(&nodev1.SetOwnRuleSetRequest{Op: &nodev1.SetOwnRuleSetRequest_Remove{Remove: "own:any"}})); err != nil {
		t.Fatalf("clearing it: %v", err)
	}
	if r, err := c.GetRules(ctx, connect.NewRequest(&nodev1.GetRulesRequest{})); err != nil || len(r.Msg.Own) != 0 {
		t.Fatalf("after: %+v %v", r, err)
	}
}

// rules.sets names at most 8 tags of 64 bytes and counts the rest.
func TestJoinTagsBounded(t *testing.T) {
	if got := joinTags(nil); got != "-" {
		t.Fatal(got)
	}
	if got := joinTags([]string{"a", "b"}); got != "a,b" {
		t.Fatal(got)
	}
	many := make([]string, 1000)
	for i := range many {
		many[i] = strings.Repeat("x", 5000)
	}
	got := joinTags(many)
	if len(got) > 8*(64+3+1)+len(" +992 more") || !strings.HasSuffix(got, " +992 more") {
		t.Fatalf("%d bytes: %.80s", len(got), got)
	}
}

// A relay rule's relay (rules-v1 §6.2): its country is what its entry
// reported, else what the administrator expects; and why its entry takes
// nothing now is said beside a rule that stays published.
func TestRelayRule(t *testing.T) {
	srv, sock, _ := startServer(t)
	ctx := context.Background()
	c := NewUnixClient(sock)
	add := func(relay string) error {
		_, err := c.SetEnforce(ctx, connect.NewRequest(&nodev1.SetEnforceRequest{Op: &nodev1.SetEnforceRequest_Add{
			Add: &nodev1.EnforceAdd{Set: "zz-inside-only", Action: "relay", Relay: relay, Fallback: "node", Adaptive: true}}}))
		return err
	}
	if err := add("r1"); connect.CodeOf(err) != connect.CodeNotFound {
		t.Fatalf("no such relay: %v", err)
	}
	if w := srv.relayWaits(ctx, "r1", nil); w != "there is no relay r1" {
		t.Fatalf("no such relay: %q", w)
	}
	if _, err := srv.Store.CreateRelay(ctx, "r1", netip.MustParseAddr("198.51.100.20")); err != nil {
		t.Fatal(err)
	}
	if err := add("r1"); connect.CodeOf(err) != connect.CodeInvalidArgument || !strings.Contains(err.Error(), "country of relay r1 is not known") {
		t.Fatalf("no country: %v", err)
	}
	if _, err := srv.Store.SetRelayEntryCountry(ctx, "r1", "zz"); err != nil {
		t.Fatal(err)
	}
	if cc, err := srv.relayCountry(ctx, "r1"); err != nil || cc != "zz" {
		t.Fatalf("the expected country: %q %v", cc, err)
	}
	// Past the relay: what is missing now is the manifest.
	if err := add("r1"); connect.CodeOf(err) != connect.CodeInvalidArgument || !strings.Contains(err.Error(), "no manifest") {
		t.Fatalf("with a country: %v", err)
	}

	published := []rules.Rule{{Set: "zz-inside-only", Action: "relay", Relay: "r1", Country: "zz"}}
	waits := func(want string) {
		t.Helper()
		if w := srv.relayWaits(ctx, "r1", published); want == "" && w != "" || !strings.Contains(w, want) {
			t.Errorf("waits %q, want %q", w, want)
		}
	}
	waits("no bundle yet")
	if err := srv.Store.SetRelayCertPin(ctx, "r1", "pin"); err != nil {
		t.Fatal(err)
	}
	waits("not let run")
	if _, err := srv.Store.SetRelayEntry(ctx, "r1", true); err != nil {
		t.Fatal(err)
	}
	waits("reported nothing")
	rec := relayEntryRecord{State: "waiting", Reason: "no lists accepted yet", Country: "yy", ReceivedAt: srv.NodeUpdate.now().Unix()}
	if err := srv.Store.PutRelayEntryReport(ctx, "r1", rec); err != nil {
		t.Fatal(err)
	}
	waits("waiting (no lists accepted yet)")
	if cc, err := srv.relayCountry(ctx, "r1"); err != nil || cc != "yy" {
		t.Fatalf("the reported country: %q %v", cc, err)
	}
	// A name past the store's bound does not fill the audit.
	if err := add(strings.Repeat("r", 200<<10)); connect.CodeOf(err) != connect.CodeInvalidArgument {
		t.Fatalf("a long name: %v", err)
	}

	entries, err := srv.Store.ListAudit(ctx, 20)
	if err != nil || !slices.ContainsFunc(entries, func(e store.AuditEntry) bool {
		return e.Action+" "+e.Target == "rules.enforce add relay zz-inside-only via r1, else node, adaptive"
	}) {
		t.Errorf("no audit line: %+v %v", entries, err)
	}
	for _, e := range entries {
		if len(e.Result)+len(e.Target) > 1024 {
			t.Errorf("%s: an audit row of %d bytes", e.Action, len(e.Result)+len(e.Target))
		}
	}
}
