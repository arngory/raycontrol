package appattest

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/arngory/raycontrol/internal/attest"
	"github.com/arngory/raycontrol/internal/attest/attesttest"
	"github.com/arngory/raycontrol/internal/naive"
)

type lists struct {
	version        uint64
	known, blocked []string
}

func (l lists) AttestSets(context.Context) (uint64, []string, []string) {
	return l.version, l.known, l.blocked
}

// The naive processes' state: off is the mode alone; on, the settings, the
// node's sets with their blocks, the exempt users and every live key with
// whether its verdict suits the switches now; a key revoked, of a device or
// a user gone, is not in the next one.
func TestNaiveSnapshot(t *testing.T) {
	e := newEnv(t)
	alice, dev := e.device("alice")
	bob, bobDev := e.device("bob")
	v := verdict(t, attest.LevelTEE, false)
	node := [16]byte{0xa0, 1}
	l := lists{version: 42, known: []string{"ru-banks", "ads", "own:mine"}, blocked: []string{"ads", "not-a-set"}}

	snap, err := e.svc.NaiveSnapshot(ctx, node, l)
	if err != nil {
		t.Fatal(err)
	}
	if snap.V != 1 || snap.Mode != "off" || snap.NodeID != "" || snap.Keys != nil || snap.Sets != nil {
		t.Fatalf("off: %+v", snap)
	}

	e.mode(ModeStrict)
	if _, err := e.svc.Register(ctx, dev, v); err != nil {
		t.Fatal(err)
	}
	vb := verdict(t, attest.LevelTEE, true)
	if _, err := e.svc.Register(ctx, bobDev, vb); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.Exempt(ctx, []string{"bob"}, true); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.SetRKPOnly(ctx, true); err != nil {
		t.Fatal(err)
	}
	snap, err = e.svc.NaiveSnapshot(ctx, node, l)
	if err != nil {
		t.Fatal(err)
	}
	if snap.Mode != "strict" || snap.NodeID != hex.EncodeToString(node[:]) || snap.ListsVersion != 42 ||
		!slices.Equal(snap.Allow, []string{"inside-only"}) || !slices.Equal(snap.Exempt, []int64{bob}) {
		t.Fatalf("strict: %+v", snap)
	}
	if len(snap.Sets) != 3 || snap.Sets["ads"] != naive.SetBlock || snap.Sets["ru-banks"] != 0 || snap.Sets["own:mine"] != 0 {
		t.Fatalf("sets %v", snap.Sets)
	}
	if len(snap.Keys) != 2 {
		t.Fatalf("keys %+v", snap.Keys)
	}
	for _, k := range snap.Keys {
		switch k.User {
		case alice:
			// A factory chain, and rkp-only on since: 0x03.
			if k.OK || !slices.Equal(k.SPKI, v.SPKI) || k.Until != e.clk.now().Add(Life).Unix() {
				t.Fatalf("alice's key %+v", k)
			}
		case bob:
			if !k.OK {
				t.Fatalf("bob's key %+v", k)
			}
		default:
			t.Fatalf("a key of user %d", k.User)
		}
	}

	// The device revoked: its key is not in the next state.
	if _, err := e.st.RevokeDevice(ctx, dev); err != nil {
		t.Fatal(err)
	}
	snap, err = e.svc.NaiveSnapshot(ctx, node, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(snap.Keys) != 1 || snap.Keys[0].User != bob || snap.Sets != nil {
		t.Fatalf("after the revocation: %+v", snap)
	}
	// The user deleted: neither the key nor the exemption.
	if err := e.st.DeleteUser(ctx, "bob"); err != nil {
		t.Fatal(err)
	}
	snap, err = e.svc.NaiveSnapshot(ctx, node, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(snap.Keys) != 0 || len(snap.Exempt) != 0 {
		t.Fatalf("after the user's deletion: %+v", snap)
	}
}

// The subscription's field (§3.1): none while off; the mode, unattested by
// the user (deny in strict, allow for an exempt user) and the device's
// registration, none for a verdict the switches no longer take.
func TestHint(t *testing.T) {
	e := newEnv(t)
	alice, dev := e.device("alice")
	bob, _ := e.device("bob")
	if h := e.svc.Hint(alice, dev); h != nil {
		t.Fatalf("off: %+v", h)
	}
	e.mode(ModeConsider)
	h := e.svc.Hint(alice, dev)
	if h == nil || h.Mode != "consider" || h.Unattested != "allow" || h.Until != 0 || h.Level != "" || h.RKP != nil {
		t.Fatalf("consider, no registration: %+v", h)
	}
	v := verdict(t, attest.LevelStrongBox, false)
	k, err := e.svc.Register(ctx, dev, v)
	if err != nil {
		t.Fatal(err)
	}
	h = e.svc.Hint(alice, dev)
	if h.Until != k.Until.Unix() || h.Level != "strongbox" || h.RKP == nil || *h.RKP {
		t.Fatalf("registered: %+v", h)
	}
	if h := e.svc.Hint(bob, dev); h.Until != 0 {
		t.Fatalf("another user's device: %+v", h)
	}
	if _, err := e.svc.SetUnattestedDeny(ctx, true, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.Exempt(ctx, []string{"bob"}, true); err != nil {
		t.Fatal(err)
	}
	if h := e.svc.Hint(alice, dev); h.Unattested != "deny" {
		t.Fatalf("unattested deny: %+v", h)
	}
	if h := e.svc.Hint(bob, ""); h.Unattested != "allow" {
		t.Fatalf("an exempt user: %+v", h)
	}
	if _, err := e.svc.SetRKPOnly(ctx, true); err != nil {
		t.Fatal(err)
	}
	if h := e.svc.Hint(alice, dev); h.Until != 0 || !h.RKPOnly {
		t.Fatalf("a factory chain under rkp-only: %+v", h)
	}
}

// Challenges (§3.2, §3.4): a new one replaces the one before, serves once,
// lives ten minutes; 24 of each a day per device, then a wait to when the
// oldest leaves the day.
func TestChallenges(t *testing.T) {
	e := newEnv(t)
	first, exp, retry := e.svc.Challenge("d1")
	if retry != 0 || !exp.Equal(e.clk.now().Add(ChallengeLife)) {
		t.Fatalf("expires %v retry %v", exp, retry)
	}
	second, _, _ := e.svc.Challenge("d1")
	if first == second {
		t.Fatal("the same challenge twice")
	}
	if _, ok, _ := e.svc.TakeChallenge("d2"); ok {
		t.Fatal("another device's challenge taken")
	}
	got, ok, _ := e.svc.TakeChallenge("d1")
	if !ok || got != second {
		t.Fatal("the last challenge is not the one taken")
	}
	if _, ok, _ := e.svc.TakeChallenge("d1"); ok {
		t.Fatal("a challenge served twice")
	}
	e.svc.Challenge("d1")
	e.clk.add(ChallengeLife)
	if _, ok, _ := e.svc.TakeChallenge("d1"); ok {
		t.Fatal("an expired challenge taken")
	}
	// d1 has had 3 challenges and 3 registrations.
	for range MaxChallenges - 3 {
		if _, _, retry := e.svc.Challenge("d1"); retry != 0 {
			t.Fatal("refused under the limit")
		}
	}
	e.clk.add(time.Minute)
	if _, _, retry := e.svc.Challenge("d1"); retry != 24*time.Hour-ChallengeLife-time.Minute {
		t.Fatalf("the 25th challenge: retry %v", retry)
	}
	for range MaxRegistrations - 3 {
		if _, _, retry := e.svc.TakeChallenge("d1"); retry != 0 {
			t.Fatal("refused under the limit")
		}
	}
	if _, _, retry := e.svc.TakeChallenge("d1"); retry <= 0 {
		t.Fatal("the 25th registration")
	}
	e.clk.add(24 * time.Hour)
	if _, _, retry := e.svc.Challenge("d1"); retry != 0 {
		t.Fatal("still refused a day later")
	}
}

// The app the node takes is Niko's (spec §3.5 item 8).
func TestNikoSigningCert(t *testing.T) {
	if len(NikoSigningCerts) != 1 || hex.EncodeToString(NikoSigningCerts[0][:]) != "f4ac83655f2e6be36235706303bc4e4a1dd7bb36fcc2285dc526f9df5636c13f" {
		t.Fatalf("%x", NikoSigningCerts)
	}
}

// A state over the naive file's bound is not written (nil: the processes
// keep theirs), and rayctl is told its size; the next that fits is
// written and the warning goes.
func TestNaiveSnapshotTooLarge(t *testing.T) {
	e := newEnv(t)
	e.mode(ModeConsider)
	_, dev := e.device("alice")
	if _, err := e.svc.Register(ctx, dev, verdict(t, attest.LevelTEE, true)); err != nil {
		t.Fatal(err)
	}
	snap, err := e.svc.NaiveSnapshot(ctx, [16]byte{1}, nil)
	if err != nil || snap == nil || e.svc.SnapshotTooLarge() != 0 {
		t.Fatalf("%v %v %d", snap, err, e.svc.SnapshotTooLarge())
	}
	b, _ := json.Marshal(snap)
	e.svc.maxSnapshot = len(b) - 1
	snap, err = e.svc.NaiveSnapshot(ctx, [16]byte{1}, nil)
	if err != nil || snap != nil || e.svc.SnapshotTooLarge() != int64(len(b)) {
		t.Fatalf("over the bound: %v %v %d", snap, err, e.svc.SnapshotTooLarge())
	}
	if !strings.Contains(e.log.String(), "not written") {
		t.Fatal("not logged")
	}
	e.svc.maxSnapshot = len(b)
	if snap, err = e.svc.NaiveSnapshot(ctx, [16]byte{1}, nil); err != nil || snap == nil || e.svc.SnapshotTooLarge() != 0 {
		t.Fatalf("within it again: %v %v %d", snap, err, e.svc.SnapshotTooLarge())
	}
}

// The registration takes Niko from 1.71.0 on (versionCode 3550, the first
// with app-attest), bound to this node and the subscription port's pin.
func TestVerifyMinVersion(t *testing.T) {
	e := newEnv(t)
	e.svc.rev.cur.Store(&revState{list: mustList(t), fetched: e.clk.now()})
	ca := attesttest.NewCA()
	node, pin := [16]byte{0xa0}, [32]byte{0x33}
	b, err := attest.Binding(attest.BindingRegister, [][32]byte{pin})
	if err != nil {
		t.Fatal(err)
	}
	var challenge [32]byte
	challenge[0] = 9
	c := attest.RegisterChallenge(challenge, node, b)
	for version, want := range map[int64]attest.Reason{3550: "", 3549: attest.ReasonApp} {
		d := attesttest.NewDevice()
		v, err := e.svc.Verify(ca.Chain(d, c[:], version, e.clk.now()), challenge, node, pin, ca.Roots())
		if r, _ := attest.ReasonOf(err); r != want || (want == "" && (v == nil || v.KeyID != d.ID)) {
			t.Errorf("versionCode %d: %v %v, want %q", version, v, err, want)
		}
	}
	// Another node's challenge, or another port's pin: not this c.
	d := attesttest.NewDevice()
	chain := ca.Chain(d, c[:], NikoMinVersion, e.clk.now())
	if _, err := e.svc.Verify(chain, challenge, [16]byte{0xa1}, pin, ca.Roots()); func() attest.Reason { r, _ := attest.ReasonOf(err); return r }() != attest.ReasonChallenge {
		t.Errorf("another node: %v", err)
	}
	if _, err := e.svc.Verify(chain, challenge, node, [32]byte{0x34}, ca.Roots()); func() attest.Reason { r, _ := attest.ReasonOf(err); return r }() != attest.ReasonChallenge {
		t.Errorf("another pin: %v", err)
	}
}
