package entryattest

import (
	"bytes"
	"crypto/sha256"
	"strings"
	"testing"
	"time"

	"github.com/arngory/raycontrol/internal/appattest"
	"github.com/arngory/raycontrol/internal/attest"
	"github.com/arngory/raycontrol/internal/attest/attesttest"
)

type clock struct{ t time.Time }

func (c *clock) now() time.Time { return c.t }

func list(t *testing.T, serials ...string) *attest.RevocationList {
	t.Helper()
	var b strings.Builder
	b.WriteString(`{"entries":{`)
	for i, s := range serials {
		if i > 0 {
			b.WriteString(",")
		}
		b.WriteString(`"` + s + `":{"status":"REVOKED"}`)
	}
	b.WriteString(`}}`)
	l, err := attest.ParseRevocationList(strings.NewReader(b.String()))
	if err != nil {
		t.Fatal(err)
	}
	return l
}

// reg is a registration as the exit keeps it: a key, its chain for the
// context, and the feed's key naming it.
type reg struct {
	dev   *attesttest.Device
	chain Chain
	key   Key
}

func register(t *testing.T, ca *attesttest.CA, user int64, now time.Time) reg {
	t.Helper()
	d := attesttest.NewDevice()
	var ctx [ContextSize]byte
	for i := range ctx {
		ctx[i] = byte(i + int(user))
	}
	b, err := attest.Binding(attest.BindingRegister, [][32]byte{[32]byte(ctx[48:80])})
	if err != nil {
		t.Fatal(err)
	}
	c := attest.RegisterChallenge([32]byte(ctx[:32]), [16]byte(ctx[32:48]), b)
	der := bytes.Join(ca.Chain(d, c[:], appattest.NikoMinVersion, now), nil)
	h := sha256.New()
	h.Write(ctx[:])
	h.Write(der)
	digest := [32]byte(h.Sum(nil))
	return reg{dev: d, chain: Chain{Digest: digest, Chain: der, Context: ctx[:]},
		key: Key{ID: d.ID, User: user, Registered: now, Until: now.Add(30 * 24 * time.Hour), Digest: digest}}
}

func newVerifier(ca *attesttest.CA, clk *clock) *Verifier {
	return &Verifier{Roots: ca.Roots(), Now: clk.now}
}

// A chain the relay verified itself puts its key in the index, for its
// user only; the exit asks for nothing it has.
func TestVerifyAndIndex(t *testing.T) {
	clk := &clock{time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)}
	ca := attesttest.NewCA()
	v := newVerifier(ca, clk)
	r := register(t, ca, 5, clk.t)
	keys := []Key{r.key}
	if m := v.Missing(keys, 64); len(m) != 1 || m[0] != r.key.Digest {
		t.Fatalf("missing %v", m)
	}
	revs := list(t)
	v.Check([]Chain{r.chain}, revs)
	if m := v.Missing(keys, 64); len(m) != 0 {
		t.Fatalf("missing after the check %v", m)
	}
	if gone := v.Update(keys, revs, Narrow{}); len(gone) != 0 {
		t.Fatalf("gone %v", gone)
	}
	if v.Lookup(5, r.dev.ID) == nil {
		t.Fatal("a verified key not in the index")
	}
	if v.Lookup(6, r.dev.ID) != nil {
		t.Fatal("the key of user 5 found for user 6")
	}
	if live, refused := v.Counts(); live != 1 || refused != 0 {
		t.Fatalf("counts %d %d", live, refused)
	}
	// The exit names it no more: it goes, and so does its verdict.
	if gone := v.Update(nil, revs, Narrow{}); len(gone) != 1 || v.Lookup(5, r.dev.ID) != nil {
		t.Fatalf("still live after the exit dropped it: %v", gone)
	}
	if m := v.Missing(keys, 64); len(m) != 1 {
		t.Fatal("the verdict of a key no one names was kept")
	}
}

// What a compromised exit can send is never indexed: a key with no chain
// (a software key), a chain under a CA not in the relay's roots, a chain
// for another context, a chain whose bytes are not its digest's, a key
// named with another key's chain.
func TestNeverIndexed(t *testing.T) {
	clk := &clock{time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)}
	ca := attesttest.NewCA()
	v := newVerifier(ca, clk)
	revs := list(t)

	soft := attesttest.NewDevice()
	noChain := Key{ID: soft.ID, User: 1, Registered: clk.t, Until: clk.t.Add(time.Hour), Digest: sha256.Sum256([]byte("none"))}

	other := register(t, attesttest.NewCA(), 2, clk.t) // another CA

	wrongCtx := register(t, ca, 3, clk.t)
	wrongCtx.chain.Context = bytes.Clone(wrongCtx.chain.Context)
	wrongCtx.chain.Context[0] ^= 1
	h := sha256.New()
	h.Write(wrongCtx.chain.Context)
	h.Write(wrongCtx.chain.Chain)
	wrongCtx.chain.Digest = [32]byte(h.Sum(nil))
	wrongCtx.key.Digest = wrongCtx.chain.Digest

	badDigest := register(t, ca, 4, clk.t)
	badDigest.chain.Chain = append(bytes.Clone(badDigest.chain.Chain), 0x30, 0x00)

	good := register(t, ca, 7, clk.t)
	swapped := Key{ID: attesttest.NewDevice().ID, User: 7, Registered: clk.t, Until: clk.t.Add(time.Hour), Digest: good.key.Digest}

	v.Check([]Chain{other.chain, wrongCtx.chain, badDigest.chain, good.chain}, revs)
	v.Update([]Key{noChain, other.key, wrongCtx.key, badDigest.key, swapped}, revs, Narrow{})
	for name, k := range map[string]Key{"no chain": noChain, "other CA": other.key, "other context": wrongCtx.key,
		"bytes not the digest's": badDigest.key, "another key's chain": swapped} {
		if v.Lookup(k.User, k.ID) != nil {
			t.Errorf("%s: indexed", name)
		}
	}
	if live, refused := v.Counts(); live != 0 || refused != 2 {
		t.Fatalf("counts %d %d (other CA and other context refused)", live, refused)
	}
	if m := v.Missing([]Key{badDigest.key}, 64); len(m) != 1 {
		t.Fatal("a chain not its digest's was kept")
	}
}

// No revocation list: no verdict and no key; a list that revokes a
// certificate of the chain drops the key at the next update.
func TestRevocation(t *testing.T) {
	clk := &clock{time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)}
	ca := attesttest.NewCA()
	v := newVerifier(ca, clk)
	r := register(t, ca, 5, clk.t)
	keys := []Key{r.key}
	v.Check([]Chain{r.chain}, nil)
	if len(v.Missing(keys, 64)) != 1 {
		t.Fatal("a verdict without a list")
	}
	v.Check([]Chain{r.chain}, list(t))
	v.Update(keys, list(t), Narrow{})
	if v.Lookup(5, r.dev.ID) == nil {
		t.Fatal("not live")
	}
	if gone := v.Update(keys, nil, Narrow{}); len(gone) != 1 {
		t.Fatal("live with no list")
	}
	v.Update(keys, list(t), Narrow{})
	if gone := v.Update(keys, list(t, "7003"), Narrow{}); len(gone) != 1 || v.Lookup(5, r.dev.ID) != nil {
		t.Fatalf("a revoked intermediate kept the key: %v", gone)
	}
}

// The relay's own caps by its own clock: a week from its first sight
// whatever the exit's until; the exit's until when sooner; a registration
// ahead of the clock; patches grown old; an RKP chain past its dates.
func TestCaps(t *testing.T) {
	start := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	ca := attesttest.NewCA()
	revs := list(t)

	t.Run("week", func(t *testing.T) {
		clk := &clock{start}
		v := newVerifier(ca, clk)
		r := register(t, ca, 5, start)
		r.key.Until = start.Add(365 * 24 * time.Hour)
		v.Check([]Chain{r.chain}, revs)
		v.Update([]Key{r.key}, revs, Narrow{})
		if l := v.Lookup(5, r.dev.ID); l == nil || !l.Until.Equal(start.Add(MaxLife)) {
			t.Fatalf("until %v", l)
		}
		clk.t = start.Add(MaxLife)
		if v.Lookup(5, r.dev.ID) != nil {
			t.Fatal("live past a week from first sight")
		}
		// First sight stays first: an update a day later does not move it.
		clk.t = start.Add(24 * time.Hour)
		v.Update([]Key{r.key}, revs, Narrow{})
		if l := v.Lookup(5, r.dev.ID); l == nil || !l.Until.Equal(start.Add(MaxLife)) {
			t.Fatalf("until after a later update %v", l)
		}
	})
	t.Run("exit's until", func(t *testing.T) {
		clk := &clock{start}
		v := newVerifier(ca, clk)
		r := register(t, ca, 5, start)
		r.key.Until = start.Add(time.Hour)
		v.Check([]Chain{r.chain}, revs)
		v.Update([]Key{r.key}, revs, Narrow{})
		if l := v.Lookup(5, r.dev.ID); l == nil || !l.Until.Equal(start.Add(time.Hour)) {
			t.Fatalf("until %v", l)
		}
	})
	t.Run("ahead", func(t *testing.T) {
		clk := &clock{start}
		v := newVerifier(ca, clk)
		r := register(t, ca, 5, start)
		r.key.Registered = start.Add(MaxAhead + time.Second)
		v.Check([]Chain{r.chain}, revs)
		v.Update([]Key{r.key}, revs, Narrow{})
		if v.Lookup(5, r.dev.ID) != nil {
			t.Fatal("a registration ahead of the clock")
		}
	})
	t.Run("patches", func(t *testing.T) {
		clk := &clock{start}
		v := newVerifier(ca, clk)
		v.Settings.PatchAgeMonths = 2
		r := register(t, ca, 5, start)
		v.Check([]Chain{r.chain}, revs)
		v.Update([]Key{r.key}, revs, Narrow{})
		if v.Lookup(5, r.dev.ID) == nil {
			t.Fatal("fresh patches refused")
		}
		// A factory chain (no RKP dates; the test CA makes RKP ones, whose
		// intermediates end before the patches age): three months on, the
		// week counted from a later sight (the cap apart), the patches
		// alone are old.
		v.mu.Lock()
		f := *v.checked[r.key.Digest]
		fv := *f.v
		fv.RKP = false
		f.v, f.rkpEnd = &fv, time.Time{}
		v.checked[r.key.Digest] = &f
		v.mu.Unlock()
		clk.t = start.AddDate(0, 3, 0)
		r.key.Until = clk.t.Add(time.Hour)
		v.mu.Lock()
		v.seen[r.dev.ID] = clk.t
		v.mu.Unlock()
		if gone := v.Update([]Key{r.key}, revs, Narrow{}); len(gone) != 1 {
			t.Fatal("patches three months old kept under a cap of two")
		}
	})
	t.Run("rkp dates", func(t *testing.T) {
		clk := &clock{start}
		v := newVerifier(ca, clk)
		r := register(t, ca, 5, start)
		r.key.Until = start.Add(60 * 24 * time.Hour)
		v.Check([]Chain{r.chain}, revs)
		v.Update([]Key{r.key}, revs, Narrow{})
		if v.Lookup(5, r.dev.ID) == nil {
			t.Fatal("not live")
		}
		// The test CA's intermediates end 29 days on. Past that, with the
		// week counted from a later sight (set here, the cap apart), the
		// key goes: the RKP dates are the relay's to check.
		clk.t = start.Add(30 * 24 * time.Hour)
		v.mu.Lock()
		v.seen[r.dev.ID] = clk.t
		v.mu.Unlock()
		if gone := v.Update([]Key{r.key}, revs, Narrow{}); len(gone) != 1 {
			t.Fatal("an RKP chain past its intermediates' dates kept")
		}
	})
}

// The relay's cap on patch age widens nothing the exit could send: its
// default is 12 months, and Settings come from the relay alone.
func TestDefaults(t *testing.T) {
	v := &Verifier{}
	p := v.params(time.Now(), list(t), [32]byte{})
	if p.PatchAgeMonths != DefaultPatchAge || len(p.BootKeys) != 0 || p.RKPOnly || p.Package != appattest.NikoPackage ||
		p.MinVersion != appattest.NikoMinVersion || p.Roots == nil {
		t.Fatalf("params %+v", p)
	}
}

func FuzzSplitDER(f *testing.F) {
	ca := attesttest.NewCA()
	f.Add(bytes.Join(ca.Chain(attesttest.NewDevice(), make([]byte, 32), 1, time.Now()), nil))
	f.Add([]byte{0x30, 0x80})
	f.Fuzz(func(t *testing.T, b []byte) {
		certs, err := splitDER(b)
		if err == nil && !bytes.Equal(bytes.Join(certs, nil), b) {
			t.Fatal("the parts are not the whole")
		}
	})
}

// The exit's settings only narrow: its rkp_only drops a factory chain's
// key, its patch age counts when lower than the relay's, never when
// higher.
func TestNarrow(t *testing.T) {
	start := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	ca := attesttest.NewCA()
	revs := list(t)
	clk := &clock{start}
	v := newVerifier(ca, clk)
	r := register(t, ca, 5, start)
	v.Check([]Chain{r.chain}, revs)
	// A factory verdict, patches from two months back.
	v.mu.Lock()
	f := *v.checked[r.key.Digest]
	fv := *f.v
	fv.RKP, fv.OSPatchLevel, fv.VendorPatchLevel = false, 202610, 20261001
	f.v, f.rkpEnd = &fv, time.Time{}
	v.checked[r.key.Digest] = &f
	v.mu.Unlock()
	keys := []Key{r.key}
	for _, c := range []struct {
		n    Narrow
		live bool
	}{
		{Narrow{}, true},
		{Narrow{RKPOnly: true}, false},
		{Narrow{PatchAgeMonths: 1}, false},
		{Narrow{PatchAgeMonths: 36}, true}, // the relay's 12 stays
	} {
		v.Update(keys, revs, c.n)
		if got := v.Lookup(5, r.dev.ID) != nil; got != c.live {
			t.Errorf("%+v: live %v", c.n, got)
		}
	}
	v.Settings.PatchAgeMonths = 1
	v.Update(keys, revs, Narrow{PatchAgeMonths: 36})
	if v.Lookup(5, r.dev.ID) != nil {
		t.Fatal("the exit's age widened the relay's")
	}
}

// An exit that drops a key and names it again does not start its week
// anew; nor does a restart that keeps Seen. A key never verified leaves
// no sight behind.
func TestSeenKept(t *testing.T) {
	start := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	ca := attesttest.NewCA()
	revs := list(t)
	clk := &clock{start}
	v := newVerifier(ca, clk)
	r := register(t, ca, 5, start)
	r.key.Until = start.Add(365 * 24 * time.Hour)
	v.Check([]Chain{r.chain}, revs)
	v.Update([]Key{r.key}, revs, Narrow{})
	clk.t = start.Add(3 * 24 * time.Hour)
	v.Update(nil, revs, Narrow{})
	v.Check([]Chain{r.chain}, revs)
	v.Update([]Key{r.key}, revs, Narrow{})
	if l := v.Lookup(5, r.dev.ID); l == nil || !l.Until.Equal(start.Add(MaxLife)) {
		t.Fatalf("named again: until %v", l)
	}
	again := newVerifier(ca, clk)
	again.LoadSeen(v.Seen())
	again.Check([]Chain{r.chain}, revs)
	again.Update([]Key{r.key}, revs, Narrow{})
	if l := again.Lookup(5, r.dev.ID); l == nil || !l.Until.Equal(start.Add(MaxLife)) {
		t.Fatalf("after a restart: until %v", l)
	}
	soft := attesttest.NewDevice()
	v.Update([]Key{{ID: soft.ID, User: 1, Registered: clk.t, Until: clk.t.Add(time.Hour), Digest: [32]byte{1}}}, revs, Narrow{})
	if _, ok := v.Seen()[soft.ID]; ok {
		t.Fatal("a key with no chain left a sight")
	}
	// A sight ahead of the clock is taken as now.
	ahead := newVerifier(ca, clk)
	ahead.LoadSeen(map[[32]byte]time.Time{r.dev.ID: clk.t.Add(time.Hour)})
	if got := ahead.Seen()[r.dev.ID]; !got.Equal(clk.t) {
		t.Fatalf("a sight ahead: %v", got)
	}
}

// Sights past maxSeen: the oldest goes, a new key is never refused.
func TestSeenFull(t *testing.T) {
	start := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	ca := attesttest.NewCA()
	revs := list(t)
	clk := &clock{start}
	v := newVerifier(ca, clk)
	v.seen = make(map[[32]byte]time.Time, maxSeen)
	for i := range maxSeen {
		var id [32]byte
		id[0], id[1], id[2] = byte(i), byte(i>>8), byte(i>>16)
		v.seen[id] = start.Add(-time.Duration(i) * time.Second)
	}
	last := maxSeen - 1
	oldest := [32]byte{byte(last), byte(last >> 8), byte(last >> 16)}
	r := register(t, ca, 5, start)
	v.Check([]Chain{r.chain}, revs)
	v.Update([]Key{r.key}, revs, Narrow{})
	if v.Lookup(5, r.dev.ID) == nil {
		t.Fatal("a new key refused with the sights full")
	}
	if len(v.seen) != maxSeen {
		t.Fatalf("%d sights", len(v.seen))
	}
	if _, ok := v.seen[oldest]; ok {
		t.Fatal("the oldest sight stayed")
	}
	// Many new keys at once with the sights full: room made in one go,
	// every one indexed, the bound held.
	var keys []Key
	var chains []Chain
	for i := range 64 {
		r := register(t, ca, int64(10+i), start)
		keys, chains = append(keys, r.key), append(chains, r.chain)
	}
	v.Check(chains, revs)
	v.Update(keys, revs, Narrow{})
	for _, k := range keys {
		if v.Lookup(k.User, k.ID) == nil {
			t.Fatalf("user %d's key refused", k.User)
		}
	}
	if len(v.seen) != maxSeen {
		t.Fatalf("%d sights after 64 new", len(v.seen))
	}
}
