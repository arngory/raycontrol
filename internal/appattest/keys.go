package appattest

import (
	"bytes"
	"context"
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/arngory/raycontrol/internal/attest"
	"github.com/arngory/raycontrol/internal/store"
)

// Key is a registered key as the hot path reads it: parsed once, with its
// verdict and its end.
type Key struct {
	Proof   *attest.ProofKey
	Verdict attest.Verdict
	UserID  int64
	// Device is the device's ID, for the status and the logs of the node,
	// never for a client.
	Device     string
	Registered time.Time
	// Until is the end of the registration; Lookup gives no key past it.
	Until time.Time
}

type lookup struct {
	user int64
	id   [32]byte
}

// keyIndex is every live key at the time it was made, never changed after:
// a change makes another and swaps it in.
type keyIndex struct {
	byKey    map[lookup]*Key
	byDevice map[string][]*Key // oldest registration first
}

var emptyIndex = &keyIndex{}

func (s *Service) index() *keyIndex {
	if x := s.idx.Load(); x != nil {
		return x
	}
	return emptyIndex
}

// Lookup is the key of a proof frame: among the keys of the connection's
// user, whose password the connection came with, by the frame's key_id. A
// key of another user, or past its end, is not found (status 0x01, spec
// §4.2). It reads an atomic pointer and a map, no lock and no store.
func (s *Service) Lookup(userID int64, keyID [32]byte) (*Key, bool) {
	k, ok := s.index().byKey[lookup{userID, keyID}]
	if !ok || !s.now().Before(k.Until) {
		return nil, false
	}
	return k, true
}

// VerdictOK says whether a key's verdict still suits the current switches:
// false is status 0x03, and the client registers again.
func (s *Service) VerdictOK(k *Key) bool { return s.Config().VerdictOK(&k.Verdict, s.now()) }

// reloadKeys makes the index from the store and swaps it in. A read that
// fails leaves the index as it was: a key revoked a moment ago is gone from
// the store, and the next change or the loop's next round makes the index
// again; the call that revoked it has the error of the store, not this.
func (s *Service) reloadKeys(ctx context.Context) {
	s.build.Lock()
	defer s.build.Unlock()
	rows, err := s.Store.AttestKeys(ctx, s.now())
	if err != nil {
		s.log().Error("attest: the registered keys could not be read", "err", err)
		return
	}
	x := &keyIndex{byKey: make(map[lookup]*Key, len(rows)), byDevice: map[string][]*Key{}}
	for _, r := range rows {
		pk, err := attest.ParseProofKey(r.SPKI)
		if err != nil || pk.ID() != r.KeyID {
			continue
		}
		k := &Key{Proof: pk, UserID: r.UserID, Device: r.Device, Registered: r.Registered, Until: r.Until}
		k.Verdict = attest.Verdict{Level: attest.Level(r.Level), RKP: r.RKP, OSPatchLevel: r.OSPatch, VendorPatchLevel: r.VendorPatch,
			Boot: r.Boot, SPKI: r.SPKI, KeyID: r.KeyID}
		copy(k.Verdict.BootKey[:], r.BootKey)
		x.byKey[lookup{r.UserID, r.KeyID}] = k
		x.byDevice[r.Device] = append(x.byDevice[r.Device], k)
	}
	s.idx.Store(x)
}

// Register stores the registration of a device whose chain passed
// attest.Verify: the device's new key, valid for Life. The key before it
// stays until its own end (§3.7); the ones before that go. A device that
// is revoked or unknown, or whose user is disabled, is store.ErrNotFound.
// The index has the key when Register returns.
func (s *Service) Register(ctx context.Context, device string, v *attest.Verdict) (*Key, error) {
	return s.RegisterChain(ctx, device, v, nil, nil)
}

// RegisterChain is Register with the chain the verdict is of and its
// context (store.ContextSize bytes: the challenge, the node's node_id, the
// subscription port's pin). The store keeps them for the relays' entries
// while one is on and the mode is not off (spec §3.7): a change to off
// forgets the kept chains after it is made (SetMode), and a registration
// that finds the mode off after it kept its chain forgets them too.
func (s *Service) RegisterChain(ctx context.Context, device string, v *attest.Verdict, chain [][]byte, regContext []byte) (*Key, error) {
	now := s.now()
	put := store.AttestKey{KeyID: v.KeyID, Device: device, SPKI: v.SPKI, Level: string(v.Level), RKP: v.RKP,
		OSPatch: v.OSPatchLevel, VendorPatch: v.VendorPatchLevel, Boot: v.Boot, BootKey: bootBytes(v.BootKey),
		Registered: now, Until: now.Add(Life)}
	joined := bytes.Join(chain, nil)
	// A chain over the store's bound (none the check passes is) registers
	// the key without it: the relay's entry then refuses it, the exit not.
	kept := len(joined) > 0 && len(joined) <= store.MaxChain && len(regContext) == store.ContextSize && s.Config().Mode != ModeOff
	if kept {
		put.Chain, put.Context = joined, regContext
	}
	r, err := s.Store.PutAttestKey(ctx, put)
	if err == nil && kept && r.HasChain() && s.Config().Mode == ModeOff {
		// The mode went off in between, and SetMode may have forgotten the
		// chains before this one came: forget it too. (No lock across the
		// store's call: its hook of deleted keys takes SetMode's.)
		if err := s.Store.ClearAttestChains(ctx); err != nil {
			s.log().Error("attest: the kept chains not forgotten", "err", err)
		}
	}
	if err != nil {
		return nil, err
	}
	s.reloadKeys(ctx)
	k, ok := s.index().byKey[lookup{r.UserID, v.KeyID}]
	if !ok {
		return nil, fmt.Errorf("attest: the key of a registration is not in the index")
	}
	s.count("ok")
	return k, nil
}

func bootBytes(k [32]byte) []byte {
	if k == ([32]byte{}) {
		return nil
	}
	return slices.Clone(k[:])
}

// DeviceKey is a device's registration as rayctl shows it.
type DeviceKey struct {
	Device     string // the device's ID
	DeviceName string
	User       string
	Level      attest.Level
	RKP        bool
	Until      time.Time
	Registered time.Time
	OSPatch    int64
	Vendor     int64
	Boot       string
	// Outdated: the key no longer suits the settings (VerdictOK).
	Outdated bool
}

// Devices are the devices with a live registration, by user and device
// name; their newest key. user "" is all users.
func (s *Service) Devices(ctx context.Context, user string) ([]DeviceKey, error) {
	devs, err := s.Store.ListDevices(ctx, user)
	if err != nil {
		return nil, err
	}
	x, now, cfg := s.index(), s.now(), s.Config()
	var out []DeviceKey
	for _, d := range devs {
		keys := x.byDevice[d.ID]
		i := len(keys) - 1
		for i >= 0 && !now.Before(keys[i].Until) {
			i--
		}
		if d.RevokedAt != nil || i < 0 {
			continue
		}
		k := keys[i]
		out = append(out, DeviceKey{Device: d.ID, DeviceName: d.Name, User: d.UserName, Level: k.Verdict.Level, RKP: k.Verdict.RKP,
			Until: k.Until, Registered: k.Registered, OSPatch: k.Verdict.OSPatchLevel, Vendor: k.Verdict.VendorPatchLevel, Boot: k.Verdict.Boot,
			Outdated: !cfg.VerdictOK(&k.Verdict, now)})
	}
	slices.SortFunc(out, func(a, b DeviceKey) int {
		if c := strings.Compare(a.User, b.User); c != 0 {
			return c
		}
		return strings.Compare(a.DeviceName, b.DeviceName)
	})
	return out, nil
}

// DeviceCount is how many devices hold a live registration of a kind.
type DeviceCount struct {
	Level attest.Level
	RKP   bool
	N     int
	// Outdated: how many of N no longer suit the settings (VerdictOK).
	Outdated int
}

// DeviceCounts are the devices with a live registration, by the level and
// RKP of their newest key (raycontrol_attest_devices); none while the
// mode is off.
func (s *Service) DeviceCounts() []DeviceCount {
	cfg := s.Config()
	if !cfg.Enabled() {
		return nil
	}
	x, now := s.index(), s.now()
	type kind struct {
		level attest.Level
		rkp   bool
	}
	counts := map[kind]DeviceCount{}
	for _, keys := range x.byDevice {
		for i := len(keys) - 1; i >= 0; i-- {
			if now.Before(keys[i].Until) {
				v := &keys[i].Verdict
				c := counts[kind{v.Level, v.RKP}]
				c.Level, c.RKP, c.N = v.Level, v.RKP, c.N+1
				if !cfg.VerdictOK(v, now) {
					c.Outdated++
				}
				counts[kind{v.Level, v.RKP}] = c
				break
			}
		}
	}
	out := make([]DeviceCount, 0, len(counts))
	for _, c := range counts {
		out = append(out, c)
	}
	slices.SortFunc(out, func(a, b DeviceCount) int {
		if c := strings.Compare(string(a.Level), string(b.Level)); c != 0 {
			return c
		}
		switch {
		case a.RKP == b.RKP:
			return 0
		case !a.RKP:
			return -1
		}
		return 1
	})
	return out
}

// Count is a counter's value.
type Count struct {
	Result string
	N      uint64
}

// count adds one registration to a result: ok or a reason.
func (s *Service) count(result string) {
	s.mu.Lock()
	if s.results == nil {
		s.results = map[string]uint64{}
	}
	s.results[result]++
	s.mu.Unlock()
}

// RegistrationCounts are the registrations since rayd started by result,
// ok and each reason of §3.4 that happened (raycontrol_attest_registrations_total);
// none while the mode is off.
func (s *Service) RegistrationCounts() []Count {
	if !s.Config().Enabled() {
		return nil
	}
	s.mu.Lock()
	out := make([]Count, 0, len(s.results))
	for r, n := range s.results {
		out = append(out, Count{r, n})
	}
	s.mu.Unlock()
	sort.Slice(out, func(i, j int) bool { return out[i].Result < out[j].Result })
	return out
}

// refusal is a registration refused, kept 24 hours for the status line.
type refusal struct {
	at     time.Time
	reason attest.Reason
}

// maxRefused bounds what is kept of a flood of refusals: the status line
// says "at least" past it.
const maxRefused = 4096

// Refused records a registration refused by attest.Verify: the counter,
// the status line and the journal, with the reason and the user's number,
// never the chain, the device or the key (spec §8).
func (s *Service) Refused(userID int64, reason attest.Reason) {
	now := s.now()
	s.count(string(reason))
	s.mu.Lock()
	s.refused = append(pruneRefused(s.refused, now), refusal{now, reason})
	if n := len(s.refused); n > maxRefused {
		s.refused = slices.Delete(s.refused, 0, n-maxRefused)
	}
	s.mu.Unlock()
	s.log().Info("attest: a registration was refused", "reason", string(reason), "user", userID)
}

func pruneRefused(r []refusal, now time.Time) []refusal {
	i := 0
	for i < len(r) && now.Sub(r[i].at) >= 24*time.Hour {
		i++
	}
	return r[i:]
}
