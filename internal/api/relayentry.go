package api

import (
	"context"
	"encoding/hex"
	"errors"
	"slices"
	"strings"
	"time"

	"connectrpc.com/connect"

	"github.com/arngory/raycontrol/internal/appattest"
	perimeterv1 "github.com/arngory/raycontrol/internal/gen/raycontrol/perimeter/v1"
	"github.com/arngory/raycontrol/internal/naive"
	"github.com/arngory/raycontrol/internal/provision"
	"github.com/arngory/raycontrol/internal/relayentry"
	"github.com/arngory/raycontrol/internal/store"
)

// entryResend is how often a feed sends the entry's part with nothing
// changed (relay-entry-v1 §6): the relay counts its 24 hours from the last.
const entryResend = 30 * time.Minute

// maxEntryChainsAnswer bounds an answer of FetchEntryChains (relay-entry-v1
// §11.3): 64 chains of up to 16 KiB each fit.
const maxEntryChainsAnswer = 1 << 20

// relayEntryUsers are the users whose devices may use the relay's entry
// (relay-entry-v1 §5): those it is for, active now.
func relayEntryUsers(users []store.User, relay store.Relay, now time.Time) []store.User {
	var out []store.User
	for _, u := range users {
		if relay.For(u.ID) && u.Active(now) {
			out = append(out, u)
		}
	}
	return out
}

// relayEntryPart is the entry's part of a relay's feed (relay-entry-v1
// §11.3): nil while the exit does not let the entry run. sent_at is left
// for the feed to set as it sends.
func (r *Remote) relayEntryPart(ctx context.Context, relay store.Relay, now time.Time) (*perimeterv1.RelayEntry, error) {
	if !relay.Entry {
		return nil, nil
	}
	st := r.Perimeter.Store
	params, err := provision.RelayParams(ctx, st, relay.Name)
	if err != nil {
		return nil, err
	}
	all, err := st.ListUsers(ctx)
	if err != nil {
		return nil, err
	}
	users := relayEntryUsers(all, relay, now)
	ids := make([]int64, 0, len(users))
	for _, u := range users {
		ids = append(ids, u.ID)
	}
	creds, err := st.EntryCredentials(ctx, ids, store.NewUUID)
	if err != nil {
		return nil, err
	}
	part := &perimeterv1.RelayEntry{Country: relay.EntryCountry, AttestedFiltered: relay.EntryAttestedFiltered, Names: relay.EntryNames}
	for _, id := range ids {
		for _, secret := range creds[id].Accepted(now) {
			pw := relayentry.Password(secret, params.NodeID, relay.Name)
			h, err := hex.DecodeString(naive.HashPassword(pw))
			if err != nil {
				return nil, err
			}
			part.Users = append(part.Users, &perimeterv1.RelayEntryUser{Hash: h, Name: store.CredentialName(id, pw)})
		}
	}
	slices.SortFunc(part.Users, func(a, b *perimeterv1.RelayEntryUser) int { return strings.Compare(a.Name, b.Name) })
	// The certificate sets taken from the relay's reports, those still
	// holding (relay-entry-v1 §4.2): what the helper takes proofs over.
	rec, _, err := readEntryReport(ctx, st, relay.Name)
	if err != nil {
		return nil, err
	}
	for _, c := range rec.Sets {
		if c.Until == 0 || c.Until > now.Unix() {
			part.CertSets = append(part.CertSets, &perimeterv1.RelayEntryCertSet{Certs: c.Certs, Since: c.Since, Until: c.Until})
		}
	}
	if r.Server == nil || r.Server.Attest == nil {
		return part, nil
	}
	cfg := r.Server.Attest.Config()
	if cfg.Mode == appattest.ModeOff {
		return part, nil
	}
	a := &perimeterv1.RelayEntryAttest{Mode: string(cfg.Mode), UnattestedDeny: cfg.UnattestedDeny, Allow: slices.Clone(cfg.Allow),
		RkpOnly: cfg.RKPOnly, PatchAgeMonths: int32(cfg.PatchAge)} //nolint:gosec // G115: 1-36
	keys, err := st.AttestKeys(ctx, now)
	if err != nil {
		return nil, err
	}
	for _, k := range keys {
		if !k.HasChain() || !slices.Contains(ids, k.UserID) {
			continue
		}
		a.Keys = append(a.Keys, &perimeterv1.RelayEntryKey{KeyId: k.KeyID[:], User: k.UserID, Registered: k.Registered.Unix(),
			Until: k.Until.Unix(), ChainDigest: k.ChainDigest[:]})
	}
	part.Attest = a
	return part, nil
}

// FetchEntryChains gives a relay the chains its feed names (relay-entry-v1
// §11.3): of keys of its active users only, while the exit lets its entry
// run and the mode is on; a digest of anything else is NotFound, the whole
// call. An answer stops short of 1 MiB: the relay asks again for the rest.
func (f *relayFeed) FetchEntryChains(ctx context.Context, req *connect.Request[perimeterv1.FetchEntryChainsRequest]) (*connect.Response[perimeterv1.FetchEntryChainsResponse], error) {
	relay, err := f.relayFrom(ctx, req.Peer().Addr)
	if err != nil {
		return nil, err
	}
	if len(req.Msg.Digests) > store.MaxEntryChains {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("up to 64 digests a call"))
	}
	notFound := connect.NewError(connect.CodeNotFound, errors.New("no such chain"))
	if !relay.Entry || f.r.Server == nil || f.r.Server.Attest == nil || f.r.Server.Attest.Config().Mode == appattest.ModeOff {
		return nil, notFound
	}
	digests := make([][32]byte, 0, len(req.Msg.Digests))
	for _, d := range req.Msg.Digests {
		if len(d) != 32 {
			return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("a digest of 32 bytes"))
		}
		digests = append(digests, [32]byte(d))
	}
	st := f.r.Perimeter.Store
	now := f.r.clock()
	chains, err := st.EntryChains(ctx, digests, now)
	if err != nil {
		return nil, toConnect(err)
	}
	all, err := st.ListUsers(ctx)
	if err != nil {
		return nil, toConnect(err)
	}
	mine := map[int64]bool{}
	for _, u := range relayEntryUsers(all, relay, now) {
		mine[u.ID] = true
	}
	if len(chains) != len(digests) {
		return nil, notFound
	}
	resp := &perimeterv1.FetchEntryChainsResponse{}
	size := 0
	for _, c := range chains {
		if !mine[c.UserID] {
			return nil, notFound
		}
		if size += len(c.Chain) + len(c.Context) + 64; size > maxEntryChainsAnswer {
			break
		}
		resp.Chains = append(resp.Chains, &perimeterv1.EntryChain{Digest: c.Digest[:], Chain: c.Chain, Context: c.Context})
	}
	return connect.NewResponse(resp), nil
}
