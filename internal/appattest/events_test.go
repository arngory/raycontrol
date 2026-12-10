package appattest

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/arngory/raycontrol/internal/attest"
	"github.com/arngory/raycontrol/internal/store"
)

// With the mode off the node says nothing and counts nothing, whatever
// was recorded.
func TestOffIsQuiet(t *testing.T) {
	e := newEnv(t)
	e.svc.Refused(1, attest.ReasonPatch)
	e.svc.count("ok")
	if w := e.svc.Warnings(ctx); len(w) != 0 {
		t.Errorf("warnings: %v", w)
	}
	if c := e.svc.RegistrationCounts(); len(c) != 0 {
		t.Errorf("counters: %v", c)
	}
	if c := e.svc.DeviceCounts(); len(c) != 0 {
		t.Errorf("devices: %v", c)
	}
	var nilSvc *Service
	if w := nilSvc.Warnings(ctx); len(w) != 0 {
		t.Errorf("a nil service: %v", w)
	}
	e.svc.logWarnings(ctx)
	if strings.Contains(e.log.String(), "WARN") {
		t.Errorf("the journal: %q", e.log.String())
	}
}

// The four lines of spec §12.
func TestWarnings(t *testing.T) {
	e := newEnv(t)
	e.mode(ModeConsider)
	if w := e.svc.Warnings(ctx); len(w) != 1 || w[0] != "attest: no revocation list yet: registrations are refused" {
		t.Fatalf("no list: %v", w)
	}
	e.svc.rev.cur.Store(&revState{list: mustList(t), fetched: e.clk.now()})
	if w := e.svc.Warnings(ctx); len(w) != 0 {
		t.Fatalf("a fresh list: %v", w)
	}
	e.clk.add(7 * 24 * time.Hour)
	if w := e.svc.Warnings(ctx); len(w) != 0 {
		t.Fatalf("a list of exactly 7 days: %v", w)
	}
	e.clk.add(24*time.Hour + time.Second)
	w := e.svc.Warnings(ctx)
	if len(w) != 1 || w[0] != "attest: Google's revocation list is 8 days old (last fetched 2026-12-10)" {
		t.Fatalf("an old list: %v", w)
	}
	// strict with no tags: only a restored database gets there.
	if err := e.st.SetSetting(ctx, settingKey, []byte(`{"mode":"strict"}`)); err != nil {
		t.Fatal(err)
	}
	if err := e.svc.Load(ctx); err != nil {
		t.Fatal(err)
	}
	if w := e.svc.Warnings(ctx); len(w) != 2 || w[1] != "attest: strict with no allowed tags" {
		t.Fatalf("strict: %v", w)
	}
	// Refusals of the last 24 hours, by reason, most first.
	e.svc.Refused(7, attest.ReasonPatch)
	e.svc.Refused(8, attest.ReasonPatch)
	e.svc.Refused(7, attest.ReasonBoot)
	w = e.svc.Warnings(ctx)
	if got := w[len(w)-1]; got != "attest: 3 registrations refused in 24 h (patch: 2, boot: 1)" {
		t.Fatalf("refusals: %q", got)
	}
	for _, l := range w {
		if strings.Contains(l, "phone") || strings.Contains(l, "user") {
			t.Errorf("a line names a device or a user: %q", l)
		}
	}
	e.clk.add(24 * time.Hour)
	for _, l := range e.svc.Warnings(ctx) {
		if strings.Contains(l, "refused") {
			t.Errorf("refusals past 24 h: %q", l)
		}
	}
}

func TestWarnKey(t *testing.T) {
	for _, l := range []string{"attest: no revocation list yet: registrations are refused", "attest: Google's revocation list is 8 days old (last fetched 2026-12-10)",
		"attest: strict with no allowed tags", "attest: 3 registrations refused in 24 h (patch: 3)"} {
		if k := warnKey(l); k == "" {
			t.Errorf("%q", l)
		}
	}
	if warnKey("attest: Google's revocation list is 8 days old (last fetched 2026-12-10)") != warnKey("attest: Google's revocation list is 9 days old (last fetched 2026-12-10)") {
		t.Error("a day count makes a new kind")
	}
	if warnKey("attest: 3 registrations refused in 24 h (patch: 3)") == warnKey("attest: strict with no allowed tags") {
		t.Error("kinds merge")
	}
}

// A line is in the journal at most once an hour per kind.
func TestLogWarningsOncePerHour(t *testing.T) {
	e := newEnv(t)
	e.mode(ModeConsider)
	for range 3 {
		e.svc.logWarnings(ctx)
	}
	if n := strings.Count(e.log.String(), "no revocation list yet"); n != 1 {
		t.Fatalf("%d lines", n)
	}
	e.clk.add(time.Hour)
	e.svc.logWarnings(ctx)
	if n := strings.Count(e.log.String(), "no revocation list yet"); n != 2 {
		t.Fatalf("%d lines after an hour", n)
	}
}

// A refusal is in the journal with its reason and the user's number, and
// nothing that names a device, a key or a chain.
func TestRefusedLog(t *testing.T) {
	e := newEnv(t)
	e.mode(ModeConsider)
	e.log.Reset()
	e.svc.Refused(42, attest.ReasonRevoked)
	l := e.log.String()
	if !strings.Contains(l, "reason=revoked") || !strings.Contains(l, "user=42") {
		t.Fatalf("%q", l)
	}
	if strings.Contains(l, "device") || strings.Contains(l, "key") || strings.Contains(l, "chain") {
		t.Fatalf("%q", l)
	}
}

// The counters: registrations by result, devices by level and RKP; only
// with the mode on.
func TestCounters(t *testing.T) {
	e := newEnv(t)
	e.mode(ModeConsider)
	_, d1 := e.device("alice")
	_, d2 := e.device("bob")
	_, d3 := e.device("carol")
	for dev, v := range map[string]*attest.Verdict{d1: verdict(t, attest.LevelTEE, true), d2: verdict(t, attest.LevelTEE, true), d3: verdict(t, attest.LevelStrongBox, false)} {
		if _, err := e.svc.Register(ctx, dev, v); err != nil {
			t.Fatal(err)
		}
	}
	// A second key of a device is not a second device.
	if _, err := e.svc.Register(ctx, d1, verdict(t, attest.LevelTEE, true)); err != nil {
		t.Fatal(err)
	}
	e.svc.Refused(1, attest.ReasonChain)
	e.svc.Refused(1, attest.ReasonChain)
	e.svc.Refused(1, attest.ReasonLost)
	got := map[string]uint64{}
	for _, c := range e.svc.RegistrationCounts() {
		got[c.Result] = c.N
	}
	if len(got) != 3 || got["ok"] != 4 || got["chain"] != 2 || got["lost"] != 1 {
		t.Fatalf("results %v", got)
	}
	dc := e.svc.DeviceCounts()
	if len(dc) != 2 || dc[0] != (DeviceCount{attest.LevelStrongBox, false, 1}) || dc[1] != (DeviceCount{attest.LevelTEE, true, 3 - 1}) {
		t.Fatalf("devices %+v", dc)
	}
	// A device revoked is not counted.
	if _, err := e.st.RevokeDevice(ctx, d2); err != nil {
		t.Fatal(err)
	}
	dc = e.svc.DeviceCounts()
	if len(dc) != 2 || dc[1].N != 1 {
		t.Fatalf("after a revocation %+v", dc)
	}
	e.mode(ModeOff)
	if len(e.svc.RegistrationCounts()) != 0 || len(e.svc.DeviceCounts()) != 0 {
		t.Fatal("counters with the mode off")
	}
}

func TestStatus(t *testing.T) {
	e := newEnv(t)
	st := e.svc.Status()
	if st.Config.Mode != ModeOff || st.HaveList || st.Stale || len(st.Devices) != 0 {
		t.Fatalf("%+v", st)
	}
	e.mode(ModeConsider)
	e.svc.rev.cur.Store(&revState{list: mustList(t), fetched: e.clk.now().Add(-8 * 24 * time.Hour)})
	if st = e.svc.Status(); !st.HaveList || !st.Stale {
		t.Fatalf("%+v", st)
	}
}

// Exempt users: a set in the snapshot, by user, deleted with the user; it
// means nothing with the mode off.
func TestExempt(t *testing.T) {
	e := newEnv(t)
	alice, _ := e.device("alice")
	bob, _ := e.device("bob")
	c, err := e.svc.Exempt(ctx, []string{"alice"}, true)
	if err != nil || len(c.Exempt) != 1 || c.Exempt[0].Name != "alice" || c.Exempt[0].ID != alice {
		t.Fatalf("%+v %v", c, err)
	}
	// Set in any mode, but nothing while the mode is off.
	if e.svc.Config().Exempts(alice) {
		t.Fatal("exempt with the mode off")
	}
	for _, m := range []Mode{ModeConsider, ModeStrict} {
		e.mode(m)
		if !e.svc.Config().Exempts(alice) || e.svc.Config().Exempts(bob) {
			t.Fatalf("%s: alice %v bob %v", m, e.svc.Config().Exempts(alice), e.svc.Config().Exempts(bob))
		}
	}
	// A setting after the exemption keeps it; the status has no line of it.
	if _, err := e.svc.SetRKPOnly(ctx, true); err != nil || !e.svc.Config().Exempts(alice) {
		t.Fatal("lost by another setting")
	}
	e.svc.rev.cur.Store(&revState{list: mustList(t), fetched: e.clk.now()})
	if w := e.svc.Warnings(ctx); len(w) != 0 {
		t.Fatalf("a line for an exemption: %v", w)
	}
	// It is stored: another service finds it.
	again := &Service{Store: e.st}
	if err := again.Load(ctx); err != nil || !again.Config().Exempts(alice) {
		t.Fatalf("not stored: %v", err)
	}
	// An unknown user changes nothing, none of the batch.
	if _, err := e.svc.Exempt(ctx, []string{"bob", "nobody"}, true); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("an unknown user: %v", err)
	}
	if e.svc.Config().Exempts(bob) {
		t.Fatal("bob is exempt by a refused batch")
	}
	if _, err := e.svc.Exempt(ctx, []string{"alice"}, true); err != nil {
		t.Fatal("exempting twice:", err)
	}
	// The user deleted: the exemption goes with it, and the ID, which the
	// next user takes, is not exempt.
	if err := e.svc.Load(ctx); err != nil { // the store's one hook is this service's again
		t.Fatal(err)
	}
	held := e.svc.Config()
	if err := e.st.DeleteUser(ctx, "alice"); err != nil {
		t.Fatal(err)
	}
	if e.svc.Config().Exempts(alice) || len(e.svc.Config().Exempt) != 0 || !held.Exempts(alice) {
		t.Fatal("the exemption stayed with the deleted user (or the old snapshot changed)")
	}
	next, err := e.st.CreateUser(ctx, store.User{Name: "dave", Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	if next.ID != alice {
		t.Log("the ID was not reused here")
	}
	if e.svc.Config().Exempts(next.ID) {
		t.Fatal("the new user is exempt")
	}
	again2 := &Service{Store: e.st}
	if err := again2.Load(ctx); err != nil || len(again2.Config().Exempt) != 0 {
		t.Fatalf("after a restart: %v %v", again2.Config().Exempt, err)
	}
	// Removing.
	if _, err := e.svc.Exempt(ctx, []string{"bob"}, true); err != nil {
		t.Fatal(err)
	}
	if c, err = e.svc.Exempt(ctx, []string{"bob"}, false); err != nil || len(c.Exempt) != 0 || c.Exempts(bob) {
		t.Fatalf("remove: %+v %v", c, err)
	}
	// Turning exemption off for a user who is not exempt is no error.
	if _, err := e.svc.Exempt(ctx, []string{"bob"}, false); err != nil {
		t.Fatal(err)
	}
}

func mustList(t *testing.T) *attest.RevocationList {
	t.Helper()
	l, err := attest.ParseRevocationList(strings.NewReader(goodList))
	if err != nil {
		t.Fatal(err)
	}
	return l
}
