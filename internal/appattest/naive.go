package appattest

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"slices"

	"github.com/arngory/raycontrol/internal/attest"
	"github.com/arngory/raycontrol/internal/naive"
)

// Lists are the node's sets as naive weighs a tag (rules.Mirror.AttestSets):
// the accepted manifest's version, the tags of the node's sets, and those
// an enforce rule blocks.
type Lists interface {
	AttestSets(ctx context.Context) (version uint64, known, blocked []string)
}

// NaiveSnapshot is the state the naive processes enforce (spec §7.1), as
// rayd's apply writes it for each (render.NaiveAttest): the settings, the
// node's sets and the public keys of the users' devices, read from the
// store at the call, so that a key revoked or a user removed is not in it.
// Nothing but the mode while the mode is off. The bindings are each
// service's own, render's to add.
func (s *Service) NaiveSnapshot(ctx context.Context, nodeID [16]byte, lists Lists) (*naive.AttestSnapshot, error) {
	cfg := s.Config()
	snap := &naive.AttestSnapshot{V: naive.AttestSnapshotVersion, Mode: string(cfg.Mode)}
	if !cfg.Enabled() {
		return snap, nil
	}
	snap.UnattestedDeny = cfg.UnattestedDeny
	snap.NodeID = hex.EncodeToString(nodeID[:])
	snap.Allow = slices.Clone(cfg.Allow)
	for _, u := range cfg.Exempt {
		snap.Exempt = append(snap.Exempt, u.ID)
	}
	if lists != nil {
		version, known, blocked := lists.AttestSets(ctx)
		snap.ListsVersion = version
		if len(known) > 0 {
			snap.Sets = make(map[string]naive.SetRule, len(known))
		}
		for _, t := range known {
			snap.Sets[t] = 0
		}
		for _, t := range blocked {
			if _, ok := snap.Sets[t]; ok {
				snap.Sets[t] |= naive.SetBlock
			}
		}
	}
	now := s.now()
	rows, err := s.Store.AttestKeys(ctx, now)
	if err != nil {
		return nil, err
	}
	for _, r := range rows {
		v := attest.Verdict{Level: attest.Level(r.Level), RKP: r.RKP, OSPatchLevel: r.OSPatch, VendorPatchLevel: r.VendorPatch}
		copy(v.BootKey[:], r.BootKey)
		snap.Keys = append(snap.Keys, naive.AttestSnapshotKey{User: r.UserID, SPKI: r.SPKI, Until: r.Until.Unix(), OK: cfg.VerdictOK(&v, now)})
	}
	// Sized before anything is written: over the bound naive reads, none is
	// (nil), and each process keeps the state it read before, which
	// rayctl attest and status say (SnapshotTooLarge).
	b, err := json.Marshal(snap)
	if err != nil {
		return nil, err
	}
	limit := s.maxSnapshot
	if limit <= 0 {
		limit = naive.MaxAttestFile - bindingsRoom
	}
	if len(b) > limit {
		if s.tooLarge.Swap(int64(len(b))) == 0 {
			s.log().Error("attest: the naive processes' state is over its bound and is not written", "bytes", len(b), "keys", len(snap.Keys))
		}
		return nil, nil
	}
	s.tooLarge.Store(0)
	return snap, nil
}

// bindingsRoom is what render adds to a snapshot for a service: its
// bindings (at most 8 of 64 hex digits) and the file's newline.
const bindingsRoom = 4 << 10

// SnapshotTooLarge is the size of the last state for the naive processes
// that was not written for being over their bound, 0 when the last was
// written.
func (s *Service) SnapshotTooLarge() int64 { return s.tooLarge.Load() }

// Hint is the subscription's field attest (spec §3.1): only while the mode
// is on.
type Hint struct {
	V       int    `json:"v"`
	Mode    string `json:"mode"`
	RKPOnly bool   `json:"rkp_only"`
	// Unattested: allow or deny, whether naive lets this user's untagged
	// stream through in a connection with no proof (§2, §2.1).
	Unattested string `json:"unattested"`
	// Until is the end of this device's registration, 0 for none; Level
	// and RKP its verdict, only with one.
	Until int64  `json:"until"`
	Level string `json:"level,omitempty"`
	RKP   *bool  `json:"rkp,omitempty"`
}

// Hint is the field for a device of a user; nil while the mode is off. A
// registration whose verdict the settings no longer take (rkp-only turned
// on since) is none: the client registers again.
func (s *Service) Hint(userID int64, device string) *Hint {
	cfg := s.Config()
	if !cfg.Enabled() {
		return nil
	}
	h := &Hint{V: 1, Mode: string(cfg.Mode), RKPOnly: cfg.RKPOnly, Unattested: "allow"}
	if cfg.RefusesUnattested() && !cfg.Exempts(userID) {
		h.Unattested = "deny"
	}
	if k := s.deviceKey(device); k != nil && k.UserID == userID && cfg.VerdictOK(&k.Verdict, s.now()) {
		rkp := k.Verdict.RKP
		h.Until, h.Level, h.RKP = k.Until.Unix(), string(k.Verdict.Level), &rkp
	}
	return h
}

// deviceKey is a device's newest key that has not ended, nil for none.
func (s *Service) deviceKey(device string) *Key {
	if device == "" {
		return nil
	}
	keys, now := s.index().byDevice[device], s.now()
	for i := len(keys) - 1; i >= 0; i-- {
		if now.Before(keys[i].Until) {
			return keys[i]
		}
	}
	return nil
}
