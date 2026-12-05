package api

import (
	"context"
	"slices"
	"strings"
	"testing"

	"connectrpc.com/connect"

	nodev1 "github.com/arngory/raycontrol/internal/gen/raycontrol/node/v1"
	"github.com/arngory/raycontrol/internal/store"
)

// rayctl rules (spec/rules-v1.md §8): off by default, every change
// audited, a direct rule only with yes_direct, relay refused until
// relay-entry-v1, no rule on a set without an accepted manifest.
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
	if err := add("ads", "relay", false); connect.CodeOf(err) != connect.CodeInvalidArgument || !strings.Contains(err.Error(), "relay-entry-v1") {
		t.Fatalf("relay: %v", err)
	}
	if err := add("ads", "block", false); connect.CodeOf(err) != connect.CodeInvalidArgument || !strings.Contains(err.Error(), "no manifest") {
		t.Fatalf("no manifest: %v", err)
	}
	if err := add("own:office", "block", false); connect.CodeOf(err) != connect.CodeInvalidArgument {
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
