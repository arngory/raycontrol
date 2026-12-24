package relayprobe

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"log/slog"
	"net/netip"
	"slices"
	"sync"
	"time"

	"connectrpc.com/connect"

	"github.com/arngory/raycontrol/internal/entryattest"
	perimeterv1 "github.com/arngory/raycontrol/internal/gen/raycontrol/perimeter/v1"
	"github.com/arngory/raycontrol/internal/gen/raycontrol/perimeter/v1/perimeterv1connect"
	"github.com/arngory/raycontrol/internal/relaydest"
	"github.com/arngory/raycontrol/internal/relayentry"
	"github.com/arngory/raycontrol/internal/rules"
	"github.com/arngory/raycontrol/internal/statuslist"
)

// maxChainsAsked is FetchEntryChains' bound on digests per call.
const maxChainsAsked = 64

// EntryAttest brings the entry's helper what it checks the phones' keys by
// (relay-entry-v1 §9.3): the exit's attest part of the feed, the chains
// it names, fetched by digest, and Google's revocation list, fetched by
// the relay itself, never from the exit. It checks nothing itself: the
// helper does.
type EntryAttest struct {
	// Path is the helper's input file (entryattest.Input).
	Path string
	// List is the relay's own revocation list; the helper reads its file
	// (rayd relay sets its modes so that the helper's group can).
	List statuslist.Fetcher
	Exit perimeterv1connect.RelayServiceClient
	Log  *slog.Logger
	Now  func() time.Time // time.Now when nil
	// Policy is the entry's policy file (relayentry.Policy), "" none: the
	// exit's settings and the inside-only tags of the relay's country,
	// which Lists gives (rules.RelayLists.InsideOnly; nil: none). The
	// entry reads it; nothing of keys or chains goes in it.
	Policy string
	Lists  func() (version uint64, cc string, tags []string)
	// Dest is the unattested class's destinations file
	// (relaydest.File), "" none, and Destinations what goes in it
	// (rules.RelayLists.Destinations): by the relay's own lists, with
	// nothing of the exit's but the country it expects, which only closes.
	Dest         string
	Destinations func() (*rules.RelayDest, error)
	// Records are the records of the country's inside-only sets
	// (rules.RelayLists.Records), in the file while the exit's switch
	// "listed names at any address" is on (relay-entry-v1 §9.2).
	Records func(*rules.RelayDest) ([]relaydest.Record, map[string][]netip.Prefix, error)
	// Revoked are the entry's certificates root took back (rotate-key
	// -now, relay-entry-v1 §4.2): a proof bound to a set with one of them
	// does not pass, whatever sets the exit still sends.
	Revoked []relayentry.Digest

	mu       sync.Mutex
	part     *perimeterv1.RelayEntryAttest    // the feed's last; nil: none
	sets     []*perimeterv1.RelayEntryCertSet // the entry's certificate sets the exit took
	nodeID   []byte                           // the relay's node_id, its snapshot's
	expect   string                           // the country the exit expects of the entry; "" none
	filtered bool                             // a confirmed app is filtered too (RelayEntry.attested_filtered)
	have     bool                             // a part came since the start
	chains   map[[32]byte]entryattest.InputChain
	kick     chan struct{}
	last     []byte // the last input written, Written aside
	policy   []byte // the last policy written, Written aside
	dest     destKey
	destAt   bool   // dest was written since the start
	destOpen bool   // under mu: the file as written lets class 2 out (open)
	badDst   string // why the destinations did not read, said once
	names    bool   // the exit's switch of §9.2
	badRec   string // why the records did not read, said once
}

func (a *EntryAttest) now() time.Time {
	if a.Now != nil {
		return a.Now()
	}
	return time.Now()
}

func (a *EntryAttest) log() *slog.Logger {
	if a.Log != nil {
		return a.Log
	}
	return slog.New(slog.DiscardHandler)
}

// take is a part of the feed: the entry's (nil when the exit lets no
// entry run) and its attest part in it (nil while the mode is off).
func (a *EntryAttest) take(e *perimeterv1.RelayEntry, nodeID []byte) {
	a.mu.Lock()
	a.part, a.have = e.GetAttest(), true
	a.sets = e.GetCertSets()
	a.expect, a.filtered, a.names = e.GetCountry(), e.GetAttestedFiltered(), e.GetNames()
	a.nodeID = slices.Clone(nodeID)
	if a.kick == nil {
		a.kick = make(chan struct{}, 1)
	}
	kick := a.kick
	a.mu.Unlock()
	select {
	case kick <- struct{}{}:
	default:
	}
}

// Run keeps the helper's input until ctx ends: at each part of the feed,
// and every minute for the revocation list's schedule and the chains not
// fetched yet.
func (a *EntryAttest) Run(ctx context.Context) {
	a.List.Load()
	a.mu.Lock()
	if a.kick == nil {
		a.kick = make(chan struct{}, 1)
	}
	kick := a.kick
	a.mu.Unlock()
	for {
		a.look(ctx)
		select {
		case <-ctx.Done():
			return
		case <-kick:
		case <-time.After(time.Minute):
		}
	}
}

// look is one round: the list when due (only while the exit's mode is
// on: no request to Google for a relay whose exit uses no attest), the
// missing chains, then the input written when it changed.
func (a *EntryAttest) look(ctx context.Context) {
	a.mu.Lock()
	part, have := a.part, a.have
	a.mu.Unlock()
	if !have {
		return // the feed has said nothing yet: the input stays as it was
	}
	if part != nil {
		if now := a.now(); !now.Before(a.List.DueAt(now)) {
			if err := a.List.Fetch(ctx); err != nil && ctx.Err() == nil {
				a.log().Warn("relay entry: Google's revocation list was not fetched", "err", err)
			}
		}
		a.fetchChains(ctx, part)
	} else {
		// The mode off at the exit, or no entry: the chains go.
		a.mu.Lock()
		a.chains = nil
		a.mu.Unlock()
	}
	if err := a.write(part); err != nil {
		a.log().Warn("relay entry: the helper's input was not written", "err", err)
	}
	if err := a.writePolicy(part); err != nil {
		a.log().Warn("relay entry: the entry's policy was not written", "err", err)
	}
	a.writeDest(part)
}

// open reports whether the entry carries class 2 now: its destinations are
// in their file, and not none.
func (a *EntryAttest) open() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.destOpen
}

func (a *EntryAttest) setOpen(open bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.destOpen = open
}

// destKey is what the destinations file was written for: a version's files
// do not change, so the same key is the same file.
type destKey struct {
	version uint64
	country string
	names   bool // with the records
}

// writeDest puts the unattested class's destinations in their file when
// they changed: with the lists' version, the country, or the exit's word
// for the country. The mode is not asked for: the class needs no proof,
// and what strict and unattested deny refuse is the gate's; but a mode
// this relay does not know (an exit newer than it) may mean less than all
// of it, and closes it, as another country expected does. Lists that do not read
// close the class too: a version it cannot check opens nothing.
func (a *EntryAttest) writeDest(part *perimeterv1.RelayEntryAttest) {
	if a.Dest == "" {
		return
	}
	a.mu.Lock()
	expect, names := a.expect, a.names && a.Records != nil
	a.mu.Unlock()
	f := &relaydest.File{}
	why, noRec := "", ""
	if a.Lists != nil && a.Destinations != nil && (part == nil || slices.Contains(relayentry.Modes, part.GetMode())) {
		// The version asked first: the texts are read only for a new one.
		version, cc, _ := a.Lists()
		if a.destAt && a.badDst == "" && cc != "" && a.dest == (destKey{version, cc, names}) && (expect == "" || expect == cc) {
			return
		}
		d, err := a.Destinations()
		switch {
		case err != nil:
			why = err.Error()
		case d != nil && (expect == "" || expect == d.Country):
			f = &relaydest.File{Version: d.Version, Country: d.Country, Suffixes: d.Suffixes, Inside: d.Inside, Nation: d.Nation}
			if names {
				// Without them the class goes on as with the switch off, and
				// the next look asks again: a new version's providers come
				// to the disk after its records.
				// So it does when they are more than the file's readers take.
				if f.Records, f.CDN, err = a.Records(d); err == nil {
					err = f.Fits()
				}
				if err != nil {
					f.Records, f.CDN, noRec = nil, nil, err.Error()
				}
			}
		}
	}
	if noRec != a.badRec {
		if a.badRec = noRec; noRec != "" {
			a.log().Info("relay entry: listed names stay in the country for now: no records of theirs", "problem", noRec)
		}
	}
	if why != a.badDst {
		if a.badDst = why; why != "" {
			a.log().Warn("relay entry: the lists' destinations do not read; the unattested class is closed", "err", why)
		}
	}
	key := destKey{f.Version, f.Country, names && noRec == "" && f.Country != ""}
	if a.destAt && a.dest == key {
		return
	}
	if err := relaydest.Write(a.Dest, f); err != nil {
		a.log().Warn("relay entry: the destinations were not written", "err", err)
		a.destAt = false // written again at the next look, whatever it is then
		a.setOpen(false) // what the entry has is not what it should have
		return
	}
	a.dest, a.destAt = key, true
	a.setOpen(f.Country != "")
}

// writePolicy puts the entry's policy in its file when it changed: the
// lists' tags are looked at every round, so a new version of the lists
// reaches the entry within a minute. With the mode off at the exit the
// policy is off whatever the lists say. A mode this relay does not know
// (an exit newer than it) is strict with nothing allowed: off would open
// class 2.
func (a *EntryAttest) writePolicy(part *perimeterv1.RelayEntryAttest) error {
	if a.Policy == "" {
		return nil
	}
	p := &relayentry.Policy{V: relayentry.PolicyVersion}
	if part != nil {
		a.mu.Lock()
		filtered := a.filtered
		a.mu.Unlock()
		p.Mode, p.UnattestedDeny, p.Allow, p.AttestedFiltered = part.GetMode(), part.GetUnattestedDeny(), part.GetAllow(), filtered
		if !slices.Contains(relayentry.Modes, p.Mode) {
			*p = relayentry.Policy{V: relayentry.PolicyVersion, Mode: "strict", UnattestedDeny: true}
		} else if a.Lists != nil {
			p.ListsVersion, p.Country, p.InsideOnly = a.Lists()
			a.mu.Lock()
			expect := a.expect
			a.mu.Unlock()
			if expect != "" && p.Country != expect {
				// Another country than the exit expects (§7.3): the entry
				// lets nothing out, whatever the relay found.
				p.Country, p.InsideOnly = "", nil
			}
		}
	}
	if p.ListsVersion == 0 && a.Lists != nil {
		// The entry names it with a refusal, whatever the mode (§4.3).
		p.ListsVersion, _, _ = a.Lists()
	}
	same, err := json.Marshal(p)
	if err != nil {
		return err
	}
	if bytes.Equal(same, a.policy) {
		return nil
	}
	p.Written = a.now().Unix()
	if err := relayentry.WritePolicy(a.Policy, p); err != nil {
		return err
	}
	a.policy = same
	return nil
}

// fetchChains asks the exit for the chains of the keys it names that the
// relay has not, 64 at a time, and forgets those no key names. A chain
// whose bytes are not its digest's is not kept.
func (a *EntryAttest) fetchChains(ctx context.Context, part *perimeterv1.RelayEntryAttest) {
	named := map[[32]byte]bool{}
	var missing [][]byte
	a.mu.Lock()
	if a.chains == nil {
		a.chains = map[[32]byte]entryattest.InputChain{}
	}
	for _, k := range part.GetKeys() {
		if len(k.GetChainDigest()) != 32 {
			continue
		}
		d := [32]byte(k.GetChainDigest())
		if named[d] {
			continue
		}
		named[d] = true
		if _, ok := a.chains[d]; !ok && len(missing) < entryattest.MaxKeys {
			missing = append(missing, d[:])
		}
	}
	for d := range a.chains {
		if !named[d] {
			delete(a.chains, d)
		}
	}
	a.mu.Unlock()
	for len(missing) > 0 && ctx.Err() == nil {
		ask := missing[:min(len(missing), maxChainsAsked)]
		missing = missing[len(ask):]
		resp, err := a.Exit.FetchEntryChains(ctx, connect.NewRequest(&perimeterv1.FetchEntryChainsRequest{Digests: ask}))
		if err != nil {
			// NotFound: a key the exit dropped since; the next part says.
			a.log().Warn("relay entry: chains not fetched from the exit", "err", err)
			return
		}
		a.mu.Lock()
		for _, c := range resp.Msg.GetChains() {
			d := c.GetDigest()
			if len(d) != 32 || !slices.ContainsFunc(ask, func(x []byte) bool { return bytes.Equal(x, d) }) ||
				len(c.GetContext()) != entryattest.ContextSize || len(c.GetChain()) == 0 || len(c.GetChain()) > entryattest.MaxChain ||
				sha256.Sum256(slices.Concat(c.GetContext(), c.GetChain())) != [32]byte(d) {
				continue
			}
			a.chains[[32]byte(d)] = entryattest.InputChain{Digest: d, Chain: c.GetChain(), Context: c.GetContext()}
		}
		a.mu.Unlock()
	}
}

// write puts the input in the helper's file when it changed.
func (a *EntryAttest) write(part *perimeterv1.RelayEntryAttest) error {
	if a.Path == "" {
		return nil
	}
	in := &entryattest.Input{}
	if part != nil {
		in.Mode, in.UnattestedDeny, in.Allow = part.GetMode(), part.GetUnattestedDeny(), part.GetAllow()
		in.RKPOnly, in.PatchAge = part.GetRkpOnly(), int(part.GetPatchAgeMonths())
		a.mu.Lock()
		in.NodeID = a.nodeID
		in.CertSets = certSets(a.sets, a.Revoked, a.now())
		for _, k := range part.GetKeys() {
			// The exit's word, checked for shape before any use: a digest
			// or key ID not 32 bytes is no key (and no panic).
			if len(k.GetChainDigest()) != 32 || len(k.GetKeyId()) != 32 || k.GetUser() <= 0 {
				continue
			}
			in.Keys = append(in.Keys, entryattest.InputKey{ID: k.GetKeyId(), User: k.GetUser(), Registered: k.GetRegistered(),
				Until: k.GetUntil(), Digest: k.GetChainDigest()})
			if c, ok := a.chains[[32]byte(k.GetChainDigest())]; ok &&
				!slices.ContainsFunc(in.Chains, func(x entryattest.InputChain) bool { return bytes.Equal(x.Digest, c.Digest) }) {
				in.Chains = append(in.Chains, c)
			}
		}
		a.mu.Unlock()
	}
	same, err := jsonOf(in)
	if err != nil {
		return err
	}
	if bytes.Equal(same, a.last) {
		return nil
	}
	in.Written = a.now().Unix()
	if err := entryattest.WriteInput(a.Path, in); err != nil {
		return err
	}
	a.last = same
	return nil
}

func jsonOf(in *entryattest.Input) ([]byte, error) { return json.Marshal(in) }

// certSets are the exit's certificate sets as the helper takes them
// (entryattest.Input.CertSets): the current first, then those still
// holding at now, at most entryattest.MaxCertSets; a set out of shape (no
// certificate, more than 3, one over 4 KiB) is left out, never cut; so is
// one with a certificate of revoked.
func certSets(sets []*perimeterv1.RelayEntryCertSet, revoked []relayentry.Digest, now time.Time) [][][]byte {
	var out [][][]byte
	for _, c := range sets {
		if len(out) == entryattest.MaxCertSets {
			break
		}
		if u := c.GetUntil(); u != 0 && u <= now.Unix() {
			continue // replaced, and past its hold
		}
		certs := c.GetCerts()
		if len(certs) == 0 || len(certs) > maxEntryCerts || slices.ContainsFunc(certs, func(d []byte) bool { return len(d) == 0 || len(d) > maxEntryCertDER }) {
			continue
		}
		if slices.ContainsFunc(certs, func(d []byte) bool { return slices.Contains(revoked, relayentry.CertDigest(d)) }) {
			continue
		}
		out = append(out, certs)
	}
	return out
}
