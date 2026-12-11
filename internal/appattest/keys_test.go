package appattest

import (
	"errors"
	"net/netip"
	"testing"
	"time"

	"github.com/arngory/raycontrol/internal/attest"
	"github.com/arngory/raycontrol/internal/store"
)

func TestRegisterAndLookup(t *testing.T) {
	e := newEnv(t)
	e.mode(ModeConsider)
	alice, dev := e.device("alice")
	bob, _ := e.device("bob")
	v := verdict(t, attest.LevelStrongBox, true)
	v.OSPatchLevel, v.VendorPatchLevel = 202611, 20261001
	k, err := e.svc.Register(ctx, dev, v)
	if err != nil {
		t.Fatal(err)
	}
	if k.Until.Sub(k.Registered) != 7*24*time.Hour || !k.Registered.Equal(e.clk.now()) {
		t.Fatalf("until %v registered %v", k.Until, k.Registered)
	}
	got, ok := e.svc.Lookup(alice, v.KeyID)
	if !ok || got.Verdict.Level != attest.LevelStrongBox || !got.Verdict.RKP || got.Verdict.OSPatchLevel != 202611 ||
		got.Verdict.VendorPatchLevel != 20261001 || got.Verdict.Boot != "verified" || got.Proof.ID() != v.KeyID || !got.Until.Equal(k.Until) {
		t.Fatalf("lookup: %+v", got)
	}
	// Another user's key is not found (status 0x01); nor an unknown id.
	if _, ok := e.svc.Lookup(bob, v.KeyID); ok {
		t.Fatal("alice's key found for bob")
	}
	if _, ok := e.svc.Lookup(alice, [32]byte{1}); ok {
		t.Fatal("an unknown key found")
	}
	// It is in the store, and a service made again finds it.
	again := &Service{Store: e.st, Now: e.clk.now}
	if err := again.Load(ctx); err != nil {
		t.Fatal(err)
	}
	if _, ok := again.Lookup(alice, v.KeyID); !ok {
		t.Fatal("not kept")
	}
	// Past its end it is not found, though the row is there.
	e.clk.add(7*24*time.Hour - time.Second)
	if _, ok := e.svc.Lookup(alice, v.KeyID); !ok {
		t.Fatal("gone before its end")
	}
	e.clk.add(time.Second)
	if _, ok := e.svc.Lookup(alice, v.KeyID); ok {
		t.Fatal("found at its end")
	}
}

// A new registration replaces the device's key, but the one before it
// stays until its own end; the one before that goes (§3.7).
func TestNewKeyKeepsThePreviousOne(t *testing.T) {
	e := newEnv(t)
	e.mode(ModeConsider)
	uid, dev := e.device("alice")
	var vs []*attest.Verdict
	for range 3 {
		v := verdict(t, attest.LevelTEE, false)
		vs = append(vs, v)
		if _, err := e.svc.Register(ctx, dev, v); err != nil {
			t.Fatal(err)
		}
		e.clk.add(24 * time.Hour)
	}
	for i, want := range []bool{false, true, true} {
		if _, ok := e.svc.Lookup(uid, vs[i].KeyID); ok != want {
			t.Errorf("key %d found: %v", i, ok)
		}
	}
	// The same key again (a call retried) is one row and keeps the previous.
	if _, err := e.svc.Register(ctx, dev, vs[2]); err != nil {
		t.Fatal(err)
	}
	if _, ok := e.svc.Lookup(uid, vs[1].KeyID); !ok {
		t.Error("the previous key went with a retry")
	}
	// Devices shows the newest.
	ds, err := e.svc.Devices(ctx, "")
	if err != nil || len(ds) != 1 || ds[0].Registered.Before(e.clk.now().Add(-48*time.Hour)) {
		t.Fatalf("devices: %+v %v", ds, err)
	}
}

// A key that is expired is not the "previous" one: it goes at the next
// registration.
func TestExpiredKeysGo(t *testing.T) {
	e := newEnv(t)
	e.mode(ModeConsider)
	_, dev := e.device("alice")
	old := verdict(t, attest.LevelTEE, false)
	if _, err := e.svc.Register(ctx, dev, old); err != nil {
		t.Fatal(err)
	}
	e.clk.add(8 * 24 * time.Hour)
	if _, err := e.svc.Register(ctx, dev, verdict(t, attest.LevelTEE, false)); err != nil {
		t.Fatal(err)
	}
	keys, err := e.st.AttestKeys(ctx, e.clk.now().Add(-30*24*time.Hour))
	if err != nil || len(keys) != 1 {
		t.Fatalf("rows: %d %v", len(keys), err)
	}
}

func TestRegisterRefused(t *testing.T) {
	e := newEnv(t)
	e.mode(ModeConsider)
	_, dev := e.device("alice")
	if _, err := e.svc.Register(ctx, "no-such-device", verdict(t, attest.LevelTEE, false)); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("unknown device: %v", err)
	}
	// The same key under another device is refused: a key is one device's.
	_, dev2 := e.device("bob")
	v := verdict(t, attest.LevelTEE, false)
	if _, err := e.svc.Register(ctx, dev, v); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.Register(ctx, dev2, v); !errors.Is(err, store.ErrInvalid) {
		t.Errorf("another device's key: %v", err)
	}
	if _, err := e.st.PutAttestKey(ctx, store.AttestKey{KeyID: v.KeyID, Device: dev, SPKI: v.SPKI, Level: "tee", Boot: "verified",
		Registered: e.clk.now(), Until: e.clk.now().Add(8 * 24 * time.Hour)}); !errors.Is(err, store.ErrInvalid) {
		t.Errorf("a key that outlives 7 days: %v", err)
	}
	if _, err := e.st.PutAttestKey(ctx, store.AttestKey{KeyID: v.KeyID, Device: dev, SPKI: v.SPKI, Level: "software", Boot: "verified",
		Registered: e.clk.now(), Until: e.clk.now().Add(time.Hour)}); !errors.Is(err, store.ErrInvalid) {
		t.Errorf("software: %v", err)
	}
}

// Revoking a device removes its keys at once, and the open connection's
// next Lookup fails: the index is rebuilt by the store's call.
func TestRevokeDeviceRemovesKeys(t *testing.T) {
	e := newEnv(t)
	e.mode(ModeConsider)
	uid, dev := e.device("alice")
	_, other := e.device("alice")
	v1, v2 := verdict(t, attest.LevelTEE, false), verdict(t, attest.LevelTEE, true)
	if _, err := e.svc.Register(ctx, dev, v1); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.Register(ctx, other, v2); err != nil {
		t.Fatal(err)
	}
	// Two keys of the device, the second the newest.
	v3 := verdict(t, attest.LevelTEE, false)
	if _, err := e.svc.Register(ctx, dev, v3); err != nil {
		t.Fatal(err)
	}
	if _, err := e.st.RevokeDevice(ctx, dev); err != nil {
		t.Fatal(err)
	}
	for _, v := range []*attest.Verdict{v1, v3} {
		if _, ok := e.svc.Lookup(uid, v.KeyID); ok {
			t.Error("a key of the revoked device is found")
		}
	}
	if _, ok := e.svc.Lookup(uid, v2.KeyID); !ok {
		t.Error("the other device lost its key")
	}
	if keys, _ := e.st.AttestKeys(ctx, e.clk.now()); len(keys) != 1 {
		t.Errorf("rows left: %d", len(keys))
	}
	if _, err := e.svc.Register(ctx, dev, verdict(t, attest.LevelTEE, false)); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("a revoked device registers: %v", err)
	}
	// Revoked again, nothing to remove, nothing breaks.
	if _, err := e.st.RevokeDevice(ctx, dev); err != nil {
		t.Fatal(err)
	}
}

func TestDisableUserRemovesKeys(t *testing.T) {
	e := newEnv(t)
	e.mode(ModeConsider)
	uid, dev := e.device("alice")
	bob, bdev := e.device("bob")
	va, vb := verdict(t, attest.LevelTEE, false), verdict(t, attest.LevelTEE, false)
	for dev, v := range map[string]*attest.Verdict{dev: va, bdev: vb} {
		if _, err := e.svc.Register(ctx, dev, v); err != nil {
			t.Fatal(err)
		}
	}
	if err := e.st.SetUserEnabled(ctx, "alice", false); err != nil {
		t.Fatal(err)
	}
	if _, ok := e.svc.Lookup(uid, va.KeyID); ok {
		t.Fatal("a disabled user's key is found")
	}
	if _, ok := e.svc.Lookup(bob, vb.KeyID); !ok {
		t.Fatal("bob lost his key")
	}
	// Enabled again, it has none and registers anew; a disabled user's
	// device cannot register.
	if err := e.st.SetUserEnabled(ctx, "alice", true); err != nil {
		t.Fatal(err)
	}
	if _, ok := e.svc.Lookup(uid, va.KeyID); ok {
		t.Fatal("the key came back")
	}
	if err := e.st.SetUserEnabled(ctx, "alice", false); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.Register(ctx, dev, verdict(t, attest.LevelTEE, false)); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("a disabled user's device registers: %v", err)
	}
	// Enabling does not remove: only disabling does.
	if err := e.st.SetUserEnabled(ctx, "bob", true); err != nil {
		t.Fatal(err)
	}
	if _, ok := e.svc.Lookup(bob, vb.KeyID); !ok {
		t.Fatal("enabling an enabled user removed his key")
	}
}

func TestDeleteUserRemovesKeys(t *testing.T) {
	e := newEnv(t)
	e.mode(ModeConsider)
	uid, dev := e.device("alice")
	v := verdict(t, attest.LevelTEE, false)
	if _, err := e.svc.Register(ctx, dev, v); err != nil {
		t.Fatal(err)
	}
	if err := e.st.DeleteUser(ctx, "alice"); err != nil {
		t.Fatal(err)
	}
	if _, ok := e.svc.Lookup(uid, v.KeyID); ok {
		t.Fatal("a deleted user's key is found")
	}
	if keys, _ := e.st.AttestKeys(ctx, e.clk.now()); len(keys) != 0 {
		t.Fatalf("rows left: %d", len(keys))
	}
}

func TestDevicesList(t *testing.T) {
	e := newEnv(t)
	e.mode(ModeConsider)
	_, d1 := e.device("alice")
	_, d2 := e.device("bob")
	e.device("carol") // none registered
	for dev, v := range map[string]*attest.Verdict{d1: verdict(t, attest.LevelTEE, true), d2: verdict(t, attest.LevelStrongBox, false)} {
		if _, err := e.svc.Register(ctx, dev, v); err != nil {
			t.Fatal(err)
		}
	}
	ds, err := e.svc.Devices(ctx, "")
	if err != nil || len(ds) != 2 || ds[0].User != "alice" || ds[0].Level != attest.LevelTEE || !ds[0].RKP || ds[1].User != "bob" || ds[1].Level != attest.LevelStrongBox {
		t.Fatalf("%+v %v", ds, err)
	}
	if ds, _ = e.svc.Devices(ctx, "bob"); len(ds) != 1 || ds[0].User != "bob" {
		t.Fatalf("bob: %+v", ds)
	}
	// Past their end they are not listed.
	e.clk.add(8 * 24 * time.Hour)
	if ds, _ = e.svc.Devices(ctx, ""); len(ds) != 0 {
		t.Fatalf("expired: %+v", ds)
	}
}

// RegisterChain keeps the chain and its context only with the mode on and
// a relay's entry on (spec §3.7); a chain over the store's bound, or a
// context of another size, registers the key without them, not a failed
// registration.
func TestRegisterChainKept(t *testing.T) {
	e := newEnv(t)
	_, dev := e.device("alice")
	cx := make([]byte, store.ContextSize)
	chain := [][]byte{[]byte("leaf"), []byte("intermediate")}
	has := func(name string, v *attest.Verdict, chain [][]byte, cx []byte, want bool) {
		t.Helper()
		if _, err := e.svc.RegisterChain(ctx, dev, v, chain, cx); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		keys, err := e.st.AttestKeys(ctx, e.clk.now())
		if err != nil {
			t.Fatal(err)
		}
		for _, k := range keys {
			if k.KeyID == v.KeyID {
				if k.HasChain() != want {
					t.Fatalf("%s: kept %v", name, k.HasChain())
				}
				return
			}
		}
		t.Fatalf("%s: the key is not registered", name)
	}
	e.mode(ModeOff)
	if _, err := e.st.CreateRelay(ctx, "r1", netip.MustParseAddr("203.0.113.7")); err != nil {
		t.Fatal(err)
	}
	if _, err := e.st.SetRelayEntry(ctx, "r1", true); err != nil {
		t.Fatal(err)
	}
	has("mode off", verdict(t, attest.LevelTEE, true), chain, cx, false)
	e.mode(ModeConsider)
	has("mode on, entry on", verdict(t, attest.LevelTEE, true), chain, cx, true)
	has("a chain over the bound", verdict(t, attest.LevelTEE, true), [][]byte{make([]byte, store.MaxChain+1)}, cx, false)
	has("a short context", verdict(t, attest.LevelTEE, true), chain, cx[1:], false)
	has("no chain", verdict(t, attest.LevelTEE, true), nil, nil, false)
}
