package appattest

import (
	"context"
	"sync"
	"testing"
)

// When the settings cannot be read as a user goes, the exempt list changes
// and the settings in force stay, the administrator's boot keys with them.
func TestExemptReloadKeepsTheSettings(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	alice, _ := e.device("alice")
	bob, _ := e.device("bob")
	e.mode(ModeConsider)
	if _, err := e.svc.Allow(ctx, "inside-only"); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.AddBootKey(ctx, [32]byte{7}, "GrapheneOS"); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.Exempt(ctx, []string{"alice", "bob"}, true); err != nil {
		t.Fatal(err)
	}
	if err := e.st.SetSetting(ctx, settingKey, []byte("{")); err != nil {
		t.Fatal(err)
	}
	if err := e.st.DeleteUser(ctx, "bob"); err != nil {
		t.Fatal(err)
	}
	c := e.svc.Config()
	if c.Mode != ModeConsider || len(c.BootKeys) != 1 || !c.Allows("inside-only") {
		t.Fatalf("settings after a failed read: mode %s, %d boot keys, allows inside-only %v", c.Mode, len(c.BootKeys), c.Allows("inside-only"))
	}
	if !c.Exempts(alice) || c.Exempts(bob) || len(c.Exempt) != 1 {
		t.Fatalf("exempt after bob went: alice %v, bob %v, %d listed", c.Exempts(alice), c.Exempts(bob), len(c.Exempt))
	}
}

// Load beside a change (rayd starts it beside the API) leaves in memory
// what the database holds.
func TestLoadBesideAChange(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	for i := range 200 {
		e.mode(ModeOff)
		var wg sync.WaitGroup
		wg.Add(2)
		go func() { defer wg.Done(); _ = e.svc.Load(ctx) }()
		go func() {
			defer wg.Done()
			if _, _, err := e.svc.SetMode(ctx, ModeConsider, nil); err != nil {
				t.Error(err)
			}
		}()
		wg.Wait()
		st, err := readStored(ctx, e.st)
		if err != nil {
			t.Fatal(err)
		}
		if got := e.svc.Config().Mode; got != st.Mode {
			t.Fatalf("round %d: %s in memory, %s in the database", i, got, st.Mode)
		}
	}
}
