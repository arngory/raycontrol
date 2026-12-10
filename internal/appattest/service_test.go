package appattest

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/arngory/raycontrol/internal/attest"
	"github.com/arngory/raycontrol/internal/store"
)

var ctx = context.Background()

// Off by default with the spec's defaults, and a service that never
// loaded says the same.
func TestDefaults(t *testing.T) {
	for _, c := range []*Config{(&Service{}).Config(), newEnv(t).svc.Config()} {
		if c.Mode != ModeOff || c.UnattestedDeny || c.RKPOnly || c.PatchAge != 12 || len(c.Allow) != 0 || len(c.BootKeys) != 0 || len(c.Exempt) != 0 || c.Enabled() {
			t.Errorf("defaults: %+v", c)
		}
	}
}

// Every setting is stored: a service made again over the same store reads
// what was set.
func TestSettingsPersist(t *testing.T) {
	e := newEnv(t)
	var key [32]byte
	key[0], key[31] = 0xab, 0xcd
	e.mode(ModeStrict)
	for _, f := range []func() error{
		func() error { _, err := e.svc.Allow(ctx, "bank", "own:office"); return err },
		func() error { _, err := e.svc.SetUnattestedDeny(ctx, true, nil); return err },
		func() error { _, err := e.svc.SetRKPOnly(ctx, true); return err },
		func() error { _, err := e.svc.SetPatchAge(ctx, 6); return err },
		func() error { _, err := e.svc.AddBootKey(ctx, key, "GrapheneOS Pixel"); return err },
	} {
		if err := f(); err != nil {
			t.Fatal(err)
		}
	}
	again := &Service{Store: e.st, Now: e.clk.now}
	if err := again.Load(ctx); err != nil {
		t.Fatal(err)
	}
	c := again.Config()
	if c.Mode != ModeStrict || !c.UnattestedDeny || !c.RKPOnly || c.PatchAge != 6 ||
		strings.Join(c.Allow, ",") != "bank,inside-only,own:office" || len(c.BootKeys) != 1 || c.BootKeys[0].SHA256 != key || c.BootKeys[0].Name != "GrapheneOS Pixel" {
		t.Fatalf("read back: %+v", c)
	}
	for tag, want := range map[string]bool{"bank": true, "inside-only": true, "niko": true, "ads": false, "": false} {
		if c.Allows(tag) != want {
			t.Errorf("Allows(%q) = %v", tag, !want)
		}
	}
}

// strict with no allowed tags is refused with a hint; so is taking the
// last tag from strict; the mode stays.
func TestStrictNeedsTags(t *testing.T) {
	e := newEnv(t)
	_, _, err := e.svc.SetMode(ctx, ModeStrict, nil)
	if !errors.Is(err, store.ErrInvalid) || !strings.Contains(err.Error(), "rayctl attest allow") {
		t.Fatalf("strict with no tags: %v", err)
	}
	if e.svc.Config().Mode != ModeOff {
		t.Fatal("the mode changed")
	}
	e.mode(ModeStrict)
	if _, err := e.svc.Disallow(ctx, "inside-only"); !errors.Is(err, store.ErrInvalid) {
		t.Fatalf("the last tag taken from strict: %v", err)
	}
	if !e.svc.Config().Allows("inside-only") {
		t.Fatal("the tag went")
	}
	e.mode(ModeConsider)
	c, err := e.svc.Disallow(ctx, "inside-only", "never-there")
	if err != nil || len(c.Allow) != 0 {
		t.Fatalf("disallow under consider: %+v %v", c, err)
	}
}

func TestBadSettings(t *testing.T) {
	e := newEnv(t)
	if _, _, err := e.svc.SetMode(ctx, "loud", nil); !errors.Is(err, store.ErrInvalid) {
		t.Errorf("mode loud: %v", err)
	}
	for _, tag := range []string{"Bad/Tag", "", "own:", strings.Repeat("a", 200)} {
		if _, err := e.svc.Allow(ctx, tag); !errors.Is(err, store.ErrInvalid) {
			t.Errorf("tag %.10q: %v", tag, err)
		}
	}
	for _, n := range []int{0, 37, -1} {
		if _, err := e.svc.SetPatchAge(ctx, n); !errors.Is(err, store.ErrInvalid) {
			t.Errorf("patch age %d: %v", n, err)
		}
	}
	for _, n := range []int{1, 36} {
		if _, err := e.svc.SetPatchAge(ctx, n); err != nil {
			t.Errorf("patch age %d: %v", n, err)
		}
	}
	if _, err := e.svc.AddBootKey(ctx, [32]byte{1}, "bad\nname"); !errors.Is(err, store.ErrInvalid) {
		t.Errorf("a name with a newline: %v", err)
	}
	if _, err := e.svc.RemoveBootKey(ctx, [32]byte{9}); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("a key that is not there: %v", err)
	}
	if _, err := ParseBootKey("zz"); !errors.Is(err, store.ErrInvalid) {
		t.Errorf("a short key: %v", err)
	}
	if k, err := ParseBootKey(strings.Repeat("AB", 32)); err != nil || k[0] != 0xab {
		t.Errorf("upper case: %v %v", k, err)
	}
}

func TestBootKeys(t *testing.T) {
	e := newEnv(t)
	a, b := [32]byte{1}, [32]byte{2}
	if _, err := e.svc.AddBootKey(ctx, b, "b"); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.AddBootKey(ctx, a, ""); err != nil {
		t.Fatal(err)
	}
	c, err := e.svc.AddBootKey(ctx, a, "renamed")
	if err != nil || len(c.BootKeys) != 2 || c.BootKeys[0].SHA256 != a || c.BootKeys[0].Name != "renamed" {
		t.Fatalf("add again renames: %+v %v", c, err)
	}
	if c, err = e.svc.RemoveBootKey(ctx, a); err != nil || len(c.BootKeys) != 1 || c.BootKeys[0].SHA256 != b {
		t.Fatalf("remove: %+v %v", c, err)
	}
}

// A Config taken before a change is the same after it: the hot path holds
// one without a lock.
func TestConfigIsImmutable(t *testing.T) {
	e := newEnv(t)
	before := e.svc.Config()
	e.mode(ModeStrict)
	if _, err := e.svc.SetRKPOnly(ctx, true); err != nil {
		t.Fatal(err)
	}
	if before.Mode != ModeOff || before.RKPOnly || len(before.Allow) != 0 || before.Allows("inside-only") {
		t.Fatalf("the old snapshot changed: %+v", before)
	}
	if e.svc.Config() == before {
		t.Fatal("no new snapshot")
	}
}

// The hot path reads no database: with the store closed, Config, Lookup and
// the verdict check still answer.
func TestHotPathReadsNoStore(t *testing.T) {
	e := newEnv(t)
	e.mode(ModeConsider)
	uid, dev := e.device("alice")
	v := verdict(t, attest.LevelTEE, true)
	if _, err := e.svc.Register(ctx, dev, v); err != nil {
		t.Fatal(err)
	}
	if err := e.st.Close(); err != nil {
		t.Fatal(err)
	}
	k, ok := e.svc.Lookup(uid, v.KeyID)
	if !ok || !e.svc.VerdictOK(k) || !e.svc.Config().Enabled() || e.svc.Config().Exempts(uid) {
		t.Fatal("no answer without the store")
	}
	if n := testing.AllocsPerRun(100, func() { e.svc.Lookup(uid, v.KeyID); e.svc.Config().Allows("x") }); n != 0 {
		t.Errorf("the hot path allocates %v", n)
	}
}

func TestParams(t *testing.T) {
	e := newEnv(t)
	e.mode(ModeConsider)
	if _, err := e.svc.SetRKPOnly(ctx, true); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.SetPatchAge(ctx, 3); err != nil {
		t.Fatal(err)
	}
	p := e.svc.Params(attest.Params{Package: "io.niko"})
	if !p.RKPOnly || p.PatchAgeMonths != 3 || p.Roots == nil || !p.Now.Equal(e.clk.now()) || p.Revocations != nil || p.Package != "io.niko" {
		t.Fatalf("%+v", p)
	}
}

// A mode change is in the journal, with no more than the two modes.
func TestModeChangeLogged(t *testing.T) {
	e := newEnv(t)
	e.mode(ModeConsider)
	if l := e.log.String(); !strings.Contains(l, "the mode changed") || !strings.Contains(l, "from=off") || !strings.Contains(l, "to=consider") {
		t.Fatalf("log: %q", l)
	}
	e.log.Reset()
	e.mode(ModeConsider)
	if e.log.Len() != 0 {
		t.Fatalf("a line for no change: %q", e.log.String())
	}
}

func TestClosedProfiles(t *testing.T) {
	users := []store.User{{ID: 1, Name: "a", Enabled: true, Services: []int64{1, 2, 3}}, {ID: 2, Name: "b", Enabled: false, Services: []int64{2}},
		{ID: 3, Name: "c", Enabled: true, Services: []int64{2, 4}}}
	svcs := []store.Service{{ID: 1, Name: "nv", Kind: "naive", Enabled: true}, {ID: 2, Name: "rl", Kind: "reality", Enabled: true},
		{ID: 3, Name: "h2", Kind: "hy2-masq", Enabled: false}, {ID: 4, Name: "dt", Kind: "dnstt", Enabled: true}}
	cfg := newConfig(stored{Mode: ModeStrict, PatchAge: 12}, []store.AttestExemptUser{{ID: 3, Name: "c"}})
	got := ClosedProfiles(users, svcs, cfg)
	if len(got) != 1 || got[0] != (Profile{"a", "rl", "reality"}) {
		t.Fatalf("with c exempt: %v", got)
	}
	// Off: the exemption means nothing, so c's profiles are listed.
	off := newConfig(stored{Mode: ModeOff, PatchAge: 12}, []store.AttestExemptUser{{ID: 3, Name: "c"}})
	if got := ClosedProfiles(users, svcs, off); len(got) != 3 || got[1] != (Profile{"c", "dt", "dnstt"}) {
		t.Fatalf("mode off: %v", got)
	}
	if got := ClosedProfiles(users, svcs, nil); len(got) != 3 {
		t.Fatalf("no config: %v", got)
	}
	for _, c := range []struct {
		mode Mode
		deny bool
		want bool
	}{{ModeOff, true, false}, {ModeConsider, false, false}, {ModeConsider, true, true}, {ModeStrict, false, true}} {
		if got := (&Config{Mode: c.mode, UnattestedDeny: c.deny}).Closes(); got != c.want {
			t.Errorf("Closes(%v, %v) = %v", c.mode, c.deny, got)
		}
	}
}

func TestVerdictOK(t *testing.T) {
	e := newEnv(t)
	e.mode(ModeConsider)
	_, dev := e.device("alice")
	plain := verdict(t, attest.LevelTEE, false)
	if _, err := e.svc.Register(ctx, dev, plain); err != nil {
		t.Fatal(err)
	}
	k := e.svc.index().byDevice[dev][0]
	if !e.svc.VerdictOK(k) {
		t.Fatal("not ok by default")
	}
	// rkp-only turned on after a factory chain: 0x03.
	if _, err := e.svc.SetRKPOnly(ctx, true); err != nil {
		t.Fatal(err)
	}
	if e.svc.VerdictOK(k) {
		t.Fatal("a factory chain under rkp-only")
	}
	if _, err := e.svc.SetRKPOnly(ctx, false); err != nil {
		t.Fatal(err)
	}
	// The patch age lowered below the key's levels (202612 is 0 months
	// from the clock's December 2026; a year on, it is 12).
	e.clk.add(400 * 24 * time.Hour) // January 2028
	if _, err := e.svc.Register(ctx, dev, verdict(t, attest.LevelTEE, false)); err != nil {
		t.Fatal(err)
	}
	if e.svc.VerdictOK(k) {
		t.Fatal("a 13 months old patch under 12")
	}
	if _, err := e.svc.SetPatchAge(ctx, 24); err != nil {
		t.Fatal(err)
	}
	if !e.svc.VerdictOK(k) {
		t.Fatal("under 24")
	}
	// A key of the administrator's that is gone.
	boot := [32]byte{7}
	v := verdict(t, attest.LevelStrongBox, true)
	v.Boot, v.BootKey, v.OSPatchLevel, v.VendorPatchLevel = "GrapheneOS", boot, 202801, 20280105
	if _, err := e.svc.AddBootKey(ctx, boot, "GrapheneOS"); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.Register(ctx, dev, v); err != nil {
		t.Fatal(err)
	}
	k2, ok := e.svc.Lookup(k.UserID, v.KeyID)
	if !ok || !e.svc.VerdictOK(k2) {
		t.Fatal("a self-signed boot with the key there")
	}
	if _, err := e.svc.RemoveBootKey(ctx, boot); err != nil {
		t.Fatal(err)
	}
	if e.svc.VerdictOK(k2) {
		t.Fatal("a self-signed boot with the key gone")
	}
}
