// Package entryattest is the relay's own check of the phones' keys
// (relay-entry-v1 §7.2, app-attest-v1 §3.7): the exit names the keys of
// the users the relay is for and gives their registrations' chains; the
// relay verifies every chain itself, under Google's roots, its own list of
// revocations and its own clock, and only a key whose chain it verified is
// in its index. A compromised exit can name keys; it cannot make the relay
// take a key no Google-rooted chain attests, nor keep one longer than a
// week from the relay's first sight of it.
//
// What the relay cannot check offline: that the registration's challenge
// was fresh, or that the context's node_id and pin are its exit's. The
// chain proves "a hardware key made for some registration context" (plan
// §2.2, G8): the key's private half is in the phone all the same.
package entryattest

import (
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"math/big"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/cryptobyte"
	cbasn1 "golang.org/x/crypto/cryptobyte/asn1"

	"github.com/arngory/raycontrol/internal/appattest"
	"github.com/arngory/raycontrol/internal/attest"
)

const (
	// MaxLife bounds a key at the relay: a week from the relay's first
	// sight of it, whatever the exit's until says.
	MaxLife = 7 * 24 * time.Hour
	// MaxAhead is how far ahead of the relay's clock a registration may be.
	MaxAhead = 5 * time.Minute
	// DefaultPatchAge is the relay's cap on the patch levels' age, months.
	DefaultPatchAge = 12
	// ContextSize is a registration's context: the challenge (32), the
	// exit's node_id (16), the subscription port's pin (32).
	ContextSize = 32 + 16 + 32
	// MaxChain bounds a chain's bytes, as the exit's store does.
	MaxChain = 16384
	// MaxKeys bounds the keys the relay keeps: of every user it is for.
	MaxKeys = 1 << 16
	// KeepSeen is how long the relay remembers when it first saw a key
	// whose chain passed, named or not: an exit that drops a key and names
	// it again within two weeks does not start its week anew; after two
	// weeks away it may, once more. A phone makes a new key every day
	// (app-attest-v1 §3.3), so two weeks of sights is ~14 a device:
	// maxSeen holds ~18,000 devices, and past it the oldest sight goes,
	// never a new key refused.
	KeepSeen = 14 * 24 * time.Hour
	maxSeen  = 4 * MaxKeys
)

// Key is a key the exit names (perimeter RelayEntryKey).
type Key struct {
	ID         [32]byte // SHA-256 of the SPKI: the proof frame's key_id
	User       int64
	Registered time.Time
	Until      time.Time
	Digest     [32]byte // SHA-256 over the context and the chain
}

// Chain is a registration's chain the exit gives (perimeter EntryChain).
type Chain struct {
	Digest  [32]byte
	Chain   []byte // the certificates' DER one after the other, leaf first
	Context []byte // ContextSize bytes
}

// Settings are the relay's own: root on the relay sets them, never the
// exit (plan §2.2, Q3/Q4: what widens what passes stays the relay's).
type Settings struct {
	RKPOnly        bool
	PatchAgeMonths int              // 1-36; DefaultPatchAge when 0
	BootKeys       []attest.BootKey // SelfSigned boots allowed; none by default
}

// Narrow are the exit's settings that only narrow what passes (app-attest-v1
// §7.2): its rkp_only, and its patch age (0: none; the relay takes the
// lower of it and its own).
type Narrow struct {
	RKPOnly        bool
	PatchAgeMonths int
}

// Verifier keeps the verdicts on chains by digest and the index of live
// keys. Its zero value with Settings set is usable; one per relay.
type Verifier struct {
	Settings Settings
	// Roots is a test seam: Google's when nil; rayd never sets it.
	Roots *attest.Roots
	Now   func() time.Time // time.Now when nil

	mu      sync.Mutex
	checked map[[32]byte]*verdict // by chain digest
	seen    map[[32]byte]time.Time
	idx     atomic.Pointer[index]
}

// verdict is what the relay keeps of a chain it checked.
type verdict struct {
	v   *attest.Verdict // nil: refused
	why string
	// serials of the chain's certificates, for a new revocation list;
	// rkpEnd the earliest NotAfter of an RKP chain's intermediates (zero
	// for a factory chain), as attest.Verify reads them.
	serials []*big.Int
	rkpEnd  time.Time
}

// Live is a key in the index.
type Live struct {
	Key   *attest.ProofKey
	User  int64
	Until time.Time // the earlier of the exit's until and first sight + MaxLife
}

type lookup struct {
	user int64
	id   [32]byte
}

type index struct{ keys map[lookup]*Live }

func (v *Verifier) now() time.Time {
	if v.Now != nil {
		return v.Now()
	}
	return time.Now()
}

func (v *Verifier) params(now time.Time, revs *attest.RevocationList, c [32]byte) attest.Params {
	roots := v.Roots
	if roots == nil {
		roots = attest.GoogleRoots()
	}
	age := v.Settings.PatchAgeMonths
	if age == 0 {
		age = DefaultPatchAge
	}
	return attest.Params{Now: now, Roots: roots, Revocations: revs, Challenges: [][]byte{c[:]},
		RKPOnly: v.Settings.RKPOnly, PatchAgeMonths: age, BootKeys: slices.Clone(v.Settings.BootKeys),
		Package: appattest.NikoPackage, MinVersion: appattest.NikoMinVersion, SigningCerts: slices.Clone(appattest.NikoSigningCerts)}
}

// Missing are the digests of keys whose chain the relay has no verdict on
// yet: those to fetch (FetchEntryChains), at most max.
func (v *Verifier) Missing(keys []Key, max int) [][32]byte {
	v.mu.Lock()
	defer v.mu.Unlock()
	var out [][32]byte
	taken := map[[32]byte]bool{}
	for _, k := range keys {
		if _, ok := v.checked[k.Digest]; !ok && !taken[k.Digest] {
			if len(out) == max {
				break
			}
			taken[k.Digest] = true
			out = append(out, k.Digest)
		}
	}
	return out
}

// Check verifies chains the exit gave and keeps the verdicts. A chain
// whose bytes are not its digest's, or out of bounds, is not kept: the
// exit is asked again.
func (v *Verifier) Check(chains []Chain, revs *attest.RevocationList) {
	now := v.now()
	for _, c := range chains {
		h := sha256.New()
		h.Write(c.Context)
		h.Write(c.Chain)
		if [32]byte(h.Sum(nil)) != c.Digest || len(c.Context) != ContextSize || len(c.Chain) == 0 || len(c.Chain) > MaxChain {
			continue
		}
		vd := v.verify(c, revs, now)
		if vd == nil {
			continue // no list yet: no verdict, the chain is checked again
		}
		v.mu.Lock()
		if v.checked == nil {
			v.checked = map[[32]byte]*verdict{}
		}
		v.checked[c.Digest] = vd
		v.mu.Unlock()
	}
}

func (v *Verifier) verify(c Chain, revs *attest.RevocationList, now time.Time) *verdict {
	if revs == nil {
		return nil
	}
	certs, err := splitDER(c.Chain)
	if err != nil {
		return &verdict{why: err.Error()}
	}
	b, err := attest.Binding(attest.BindingRegister, [][32]byte{[32]byte(c.Context[48:80])})
	if err != nil {
		return &verdict{why: err.Error()}
	}
	ch := attest.RegisterChallenge([32]byte(c.Context[:32]), [16]byte(c.Context[32:48]), b)
	p := v.params(now, revs, ch)
	got, err := attest.Verify(certs, &p)
	if err != nil {
		return &verdict{why: err.Error()}
	}
	vd := &verdict{v: got}
	for i, der := range certs {
		x, err := x509.ParseCertificate(der)
		if err != nil {
			return &verdict{why: err.Error()}
		}
		vd.serials = append(vd.serials, x.SerialNumber)
		// As attest.Verify: an RKP chain's intermediates' dates, not the
		// leaf's nor the root's.
		if got.RKP && i > 0 && i < len(certs)-1 && (vd.rkpEnd.IsZero() || x.NotAfter.Before(vd.rkpEnd)) {
			vd.rkpEnd = x.NotAfter
		}
	}
	return vd
}

// splitDER cuts the certificates' DER one after the other.
func splitDER(b []byte) ([][]byte, error) {
	s := cryptobyte.String(b)
	var out [][]byte
	for !s.Empty() {
		var c cryptobyte.String
		if !s.ReadASN1Element(&c, cbasn1.SEQUENCE) {
			return nil, errors.New("the chain is not certificates one after the other")
		}
		out = append(out, c)
	}
	return out, nil
}

// Update makes the index of the keys the exit names now: a key is in it
// only while the relay holds a verdict that passed on its chain, for that
// key, with no certificate on revs, patches fresh (the lower of the
// relay's age and the exit's) and an RKP chain valid by the relay's clock
// (and RKP at all under the exit's rkp_only), registered not ahead of it, and not past its end.
// The verdicts of chains no key names any more are dropped. It returns
// the keys that left the index: their sessions close.
func (v *Verifier) Update(keys []Key, revs *attest.RevocationList, exit Narrow) (gone []Live) {
	now := v.now()
	age := v.Settings.PatchAgeMonths
	if age == 0 {
		age = DefaultPatchAge
	}
	if exit.PatchAgeMonths > 0 && exit.PatchAgeMonths < age {
		age = exit.PatchAgeMonths
	}
	if len(keys) > MaxKeys {
		keys = keys[:MaxKeys]
	}
	next := &index{keys: map[lookup]*Live{}}
	v.mu.Lock()
	named := map[[32]byte]bool{}
	if v.seen == nil {
		v.seen = map[[32]byte]time.Time{}
	}
	for id, first := range v.seen {
		if now.Sub(first) > KeepSeen {
			delete(v.seen, id)
		}
	}
	v.makeRoomLocked(keys)
	for _, k := range keys {
		named[k.Digest] = true
		vd := v.checked[k.Digest]
		if vd == nil || vd.v == nil || vd.v.KeyID != k.ID {
			continue
		}
		// First sight of a key whose chain passed, before any check of
		// time: a key that lapses for a while keeps its first sight.
		first, ok := v.seen[k.ID]
		if !ok {
			first = now
			v.seen[k.ID] = first
		}
		if revs == nil {
			continue
		}
		if exit.RKPOnly && !vd.v.RKP || k.Registered.After(now.Add(MaxAhead)) || slices.ContainsFunc(vd.serials, revs.Revoked) ||
			!attest.PatchesFresh(vd.v.OSPatchLevel, vd.v.VendorPatchLevel, now, age) ||
			(vd.v.RKP && now.After(vd.rkpEnd)) {
			continue
		}
		until := k.Until
		if cap := first.Add(MaxLife); cap.Before(until) {
			until = cap
		}
		if !now.Before(until) {
			continue
		}
		pk, err := attest.ParseProofKey(vd.v.SPKI)
		if err != nil {
			continue
		}
		next.keys[lookup{k.User, k.ID}] = &Live{Key: pk, User: k.User, Until: until}
	}
	for d := range v.checked {
		if !named[d] {
			delete(v.checked, d)
		}
	}
	old := v.idx.Swap(next)
	v.mu.Unlock()
	if old != nil {
		for l, k := range old.keys {
			if _, ok := next.keys[l]; !ok {
				gone = append(gone, *k)
			}
		}
	}
	return gone
}

// Lookup is a live key of a user by its key_id, nil when the relay has
// none (unknown, refused, revoked, past its end).
func (v *Verifier) Lookup(user int64, id [32]byte) *Live {
	idx := v.idx.Load()
	if idx == nil {
		return nil
	}
	k := idx.keys[lookup{user, id}]
	if k == nil || !v.now().Before(k.Until) {
		return nil
	}
	return k
}

// Counts are how many keys are live and how many the exit named whose
// chains the relay refused: rayctl relay entry shows them.
func (v *Verifier) Counts() (live, refused int) {
	if idx := v.idx.Load(); idx != nil {
		live = len(idx.keys)
	}
	v.mu.Lock()
	for _, vd := range v.checked {
		if vd.v == nil {
			refused++
		}
	}
	v.mu.Unlock()
	return live, refused
}

// makeRoomLocked forgets the oldest sights, at once, so that every key
// of keys new to v.seen fits within maxSeen: one sort, not a scan a key
// (keys are at most MaxKeys, well below maxSeen). v.mu held.
func (v *Verifier) makeRoomLocked(keys []Key) {
	fresh := map[[32]byte]bool{}
	for _, k := range keys {
		if vd := v.checked[k.Digest]; vd != nil && vd.v != nil && vd.v.KeyID == k.ID {
			if _, ok := v.seen[k.ID]; !ok {
				fresh[k.ID] = true
			}
		}
	}
	over := len(v.seen) + len(fresh) - maxSeen
	if over <= 0 {
		return
	}
	type sight struct {
		id [32]byte
		at time.Time
	}
	all := make([]sight, 0, len(v.seen))
	for id, at := range v.seen {
		all = append(all, sight{id, at})
	}
	slices.SortFunc(all, func(a, b sight) int { return a.at.Compare(b.at) })
	for _, s := range all[:over] {
		delete(v.seen, s.id)
	}
}

// Seen is when the relay first saw each key whose chain passed: the
// process that holds the Verifier (the entry's helper) keeps it on the
// disk, so that a restart does not start the keys' weeks anew.
func (v *Verifier) Seen() map[[32]byte]time.Time {
	v.mu.Lock()
	defer v.mu.Unlock()
	out := make(map[[32]byte]time.Time, len(v.seen))
	for id, t := range v.seen {
		out[id] = t
	}
	return out
}

// LoadSeen takes what Seen gave before a restart; a time ahead of the
// relay's clock is taken as now, and the earlier of two sights stays.
func (v *Verifier) LoadSeen(seen map[[32]byte]time.Time) {
	now := v.now()
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.seen == nil {
		v.seen = map[[32]byte]time.Time{}
	}
	for id, t := range seen {
		if len(v.seen) >= maxSeen {
			return
		}
		if t.After(now) {
			t = now
		}
		if old, ok := v.seen[id]; !ok || t.Before(old) {
			v.seen[id] = t
		}
	}
}
