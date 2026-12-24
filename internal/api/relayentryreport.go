package api

import (
	"bytes"
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"slices"
	"sync"
	"time"
	"unicode"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/proto"

	"github.com/arngory/raycontrol/internal/entryattest"
	nodev1 "github.com/arngory/raycontrol/internal/gen/raycontrol/node/v1"
	perimeterv1 "github.com/arngory/raycontrol/internal/gen/raycontrol/perimeter/v1"
	"github.com/arngory/raycontrol/internal/provision"
	"github.com/arngory/raycontrol/internal/relayentry"
	"github.com/arngory/raycontrol/internal/store"
)

const (
	maxEntryReport     = 16 << 10 // bytes, the whole request
	maxEntryReports    = 12       // a minute
	maxEntryReason     = 200      // bytes
	maxEntryCerts      = 3
	maxEntryCert       = 4 << 10 // bytes, DER
	maxEntryRevoked    = relayentry.MaxRevokedReport
	entrySilentAfter   = 10 * time.Minute
	entryStateOff      = "off"
	entryStateWaiting  = "waiting"
	entryStateOn       = "on"
	entryCountryLength = 2
	// entryCertSetHold is how long a replaced certificate set of the
	// entry still holds (relay-entry-v1 §4.2): a subscription lives 72
	// hours, and a client with it binds its proofs to that set.
	entryCertSetHold = 72 * time.Hour
	// maxEntryCertSets: the current and the one it replaced, what the
	// helper takes (entryattest.MaxCertSets, app-attest-v1 §4.2).
	maxEntryCertSets = entryattest.MaxCertSets
)

// relayEntryRecord and entryCertSet are the store's: the report kept,
// its certificate sets.
type (
	relayEntryRecord = store.RelayEntryReport
	entryCertSet     = store.RelayEntryCertSet
)

// nextCertSets are the certificate sets after a report with certs at now:
// those replaced past entryCertSetHold go, and those with a certificate of
// revoked at once (its key leaked, relay-entry-v1 §4.2); certs not the current set
// become it, the one before held until entryCertSetHold from now; no
// certs (an entry off) change nothing. At most maxEntryCertSets, the
// oldest going first. changed: the sets are not what they were.
func nextCertSets(prev []entryCertSet, certs, revoked [][]byte, now time.Time) (sets []entryCertSet, changed bool) {
	for _, c := range prev {
		if c.Until != 0 && c.Until <= now.Unix() || slices.ContainsFunc(c.Certs, func(der []byte) bool { return isRevoked(der, revoked) }) {
			changed = true
			continue
		}
		sets = append(sets, c)
	}
	if len(certs) > 0 && (len(sets) == 0 || sets[0].Until != 0 || !sameCertSet(sets[0].Certs, certs)) {
		if len(sets) > 0 && sets[0].Until == 0 {
			sets[0].Until = now.Add(entryCertSetHold).Unix()
		}
		sets = slices.DeleteFunc(sets, func(c entryCertSet) bool { return sameCertSet(c.Certs, certs) })
		sets = append([]entryCertSet{{Certs: certs, Since: now.Unix()}}, sets...)
		changed = true
	}
	// Two at most: a set the relay goes back to (the one before) is
	// current again, not twice, the third going here.
	if len(sets) > maxEntryCertSets {
		sets = sets[:maxEntryCertSets]
	}
	return sets, changed
}

// isRevoked reports whether der is one of the certificates taken back,
// given as their SHA-256.
func isRevoked(der []byte, revoked [][]byte) bool {
	d := relayentry.CertDigest(der)
	return slices.ContainsFunc(revoked, func(x []byte) bool { return bytes.Equal(x, d[:]) })
}

// sameCertSet: the same certificates, whatever their order (a binding is
// over the set, app-attest-v1 §4.2). Neither has one twice.
func sameCertSet(a, b [][]byte) bool {
	if len(a) != len(b) {
		return false
	}
	for _, x := range a {
		if !slices.ContainsFunc(b, func(y []byte) bool { return string(x) == string(y) }) {
			return false
		}
	}
	return true
}

// relayEntryReports lets one ReportEntry of a relay run at a time, and
// maxEntryReports a minute.
type relayEntryReports struct {
	mu     sync.Mutex
	relays map[string]*entryLive
	// lookedAt is when a relay's need last made the lists' mirror look
	// (relayListsLook).
	lookedAt time.Time
}

type entryLive struct {
	calls     []time.Time
	reporting bool
	state     string // the state last taken since rayd started, for the log
	fetching  int    // FetchRules calls under way
	// missed is when the relay last asked for a file of the lists the
	// exit did not have (RelayNeed).
	missed time.Time
}

// of is relay name's entry, made when there is none; er.mu is held.
func (er *relayEntryReports) of(name string) *entryLive {
	if er.relays == nil {
		er.relays = map[string]*entryLive{}
	}
	l := er.relays[name]
	if l == nil {
		l = &entryLive{}
		er.relays[name] = l
	}
	return l
}

func (er *relayEntryReports) admit(name string, now time.Time) (done func(), err error) {
	er.mu.Lock()
	defer er.mu.Unlock()
	l := er.of(name)
	if l.reporting {
		return nil, connect.NewError(connect.CodeResourceExhausted, errors.New("one report at a time"))
	}
	l.calls = slices.DeleteFunc(l.calls, func(t time.Time) bool { return now.Sub(t) >= time.Minute })
	if len(l.calls) >= maxEntryReports {
		return nil, connect.NewError(connect.CodeResourceExhausted, fmt.Errorf("at most %d reports a minute", maxEntryReports))
	}
	l.calls, l.reporting = append(l.calls, now), true
	return func() {
		er.mu.Lock()
		l.reporting = false
		er.mu.Unlock()
	}, nil
}

// moved notes the state relay name reported and reports whether it is
// another than the one before since rayd started.
func (er *relayEntryReports) moved(name, state string) bool {
	er.mu.Lock()
	defer er.mu.Unlock()
	l := er.relays[name]
	if l == nil || l.state == state {
		return false
	}
	l.state = state
	return true
}

func (er *relayEntryReports) forget(name string) {
	er.mu.Lock()
	delete(er.relays, name)
	er.mu.Unlock()
}

// checkEntryReport is a relay's report of its entry within its bounds, as
// a record; an error says which bound it broke. The certificates go to
// clients as the entry's (§13): each must read as an ECDSA P-256
// certificate; neither its signature nor its dates are looked at, as the
// client looks at neither (§4.2).
func checkEntryReport(m *perimeterv1.ReportEntryRequest) (relayEntryRecord, error) {
	e := m.GetEntry()
	if proto.Size(m) > maxEntryReport {
		return relayEntryRecord{}, fmt.Errorf("a report is at most %d bytes", maxEntryReport)
	}
	if e == nil {
		return relayEntryRecord{}, errors.New("no entry in the report")
	}
	r := relayEntryRecord{State: e.GetState(), Reason: e.GetReason(), Port: e.GetPort(), Country: e.GetCountry(),
		ListsVersion: e.GetListsVersion(), TimestampSigned: e.GetTimestampSigned(), TimestampExpires: e.GetTimestampExpires(),
		ListsFetched: e.GetListsFetched(), VerifiesChains: e.GetVerifiesChains(),
		RevocationFetched: e.GetRevocationFetched(), Unattested: e.GetUnattested(), At: e.GetAt()}
	switch r.State {
	case entryStateOff:
		if r.Reason != "" || r.Port != 0 {
			return r, errors.New("an entry off has no reason and no port")
		}
	case entryStateWaiting:
		if r.Reason == "" {
			return r, errors.New("waiting without a reason")
		}
	case entryStateOn:
		if r.Reason != "" {
			return r, errors.New("an entry on has no reason")
		}
	default:
		return r, fmt.Errorf("state %q: not off, waiting or on", r.State)
	}
	if len(r.Reason) > maxEntryReason || !printableText(r.Reason) {
		return r, fmt.Errorf("a reason is printable text of at most %d bytes", maxEntryReason)
	}
	if r.Port > 65535 || r.State != entryStateOff && r.Port == 0 {
		return r, errors.New("a port is 1-65535, 0 only with off")
	}
	if r.Port <= 65535 && provision.RelayEntryPortTaken(uint16(r.Port)) {
		// The relay forwards these to the exit by its kernel (§4.1).
		return r, errors.New("the entry cannot be on 443 or 80")
	}
	if r.Country != "" && !lowerLetters(r.Country, entryCountryLength) {
		return r, errors.New("a country is two lower-case letters")
	}
	for _, t := range []int64{r.TimestampSigned, r.TimestampExpires, r.ListsFetched, r.RevocationFetched, r.At} {
		if t < 0 {
			return r, errors.New("a time is unix seconds")
		}
	}
	if len(e.GetRevoked()) > maxEntryRevoked || slices.ContainsFunc(e.GetRevoked(), func(d []byte) bool { return len(d) != len(relayentry.Digest{}) }) {
		return r, fmt.Errorf("at most %d revoked certificates, each a SHA-256", maxEntryRevoked)
	}
	certs := e.GetCerts()
	if len(certs) > maxEntryCerts || r.State == entryStateOn && len(certs) == 0 {
		return r, fmt.Errorf("1-%d certificates with on, at most %d otherwise", maxEntryCerts, maxEntryCerts)
	}
	for _, der := range certs {
		if len(der) == 0 || len(der) > maxEntryCert {
			return r, fmt.Errorf("a certificate is at most %d bytes", maxEntryCert)
		}
		c, err := x509.ParseCertificate(der)
		if err != nil {
			return r, errors.New("a certificate does not read")
		}
		if err := relayentry.CheckCertificate(c); err != nil {
			return r, fmt.Errorf("a certificate: %w", err)
		}
		if slices.ContainsFunc(r.Certs, func(x []byte) bool { return string(x) == string(der) }) {
			return r, errors.New("a certificate twice")
		}
		if isRevoked(der, e.GetRevoked()) {
			return r, errors.New("a certificate it took back")
		}
		r.Certs = append(r.Certs, slices.Clone(der))
	}
	return r, nil
}

func printableText(s string) bool {
	for _, c := range s {
		if c > unicode.MaxASCII || !unicode.IsPrint(c) {
			return false
		}
	}
	return true
}

func lowerLetters(s string, n int) bool {
	if len(s) != n {
		return false
	}
	for _, c := range s {
		if c < 'a' || c > 'z' {
			return false
		}
	}
	return true
}

// ReportEntry takes the relay's report of its entry (relay-entry-v1
// §11.3): the caller is the relay whose certificate this is, from its
// address. The report replaces the one before; a state other than the
// last goes to the log.
func (f *relayFeed) ReportEntry(ctx context.Context, req *connect.Request[perimeterv1.ReportEntryRequest]) (*connect.Response[perimeterv1.ReportEntryResponse], error) {
	relay, err := f.relayFrom(ctx, req.Peer().Addr)
	if err != nil {
		return nil, err
	}
	s := f.r.Server
	now := s.NodeUpdate.now()
	done, err := s.relayEntry.admit(relay.Name, now)
	if err != nil {
		return nil, err
	}
	defer done()
	rec, err := checkEntryReport(req.Msg)
	if err != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, err)
	}
	rec.Reason = s.cleanRelayError(ctx, rec.Reason)
	rec.ReceivedAt = now.Unix()
	news, err := s.keepEntryReport(ctx, relay.Name, rec, req.Msg.GetEntry().GetRevoked(), now)
	if err != nil {
		return nil, relayLookup(err)
	}
	if news {
		// The feed carries the sets, the relay's perimeter the entry's
		// port: they go out again now.
		s.notify()
	}
	if s.relayEntry.moved(relay.Name, rec.State) {
		f.r.Log.Info("relay entry: "+entryText(rec), "relay", relay.Name)
	}
	s.relayListsLook(ctx, now)
	return connect.NewResponse(&perimeterv1.ReportEntryResponse{}), nil
}

// keepEntryReport writes relay name's report with its certificate sets
// carried on, as one against its removal (saveMu, as the update records):
// a report taken after the removal finds no relay. news: the sets or the
// entry's port in the perimeter changed.
func (s *Server) keepEntryReport(ctx context.Context, name string, rec relayEntryRecord, revoked [][]byte, now time.Time) (news bool, err error) {
	ru := &s.relayUpd
	ru.saveMu.Lock()
	defer ru.saveMu.Unlock()
	if _, err := s.Store.RelayByName(ctx, name); err != nil {
		return false, err
	}
	// The port first: the perimeter and the forwarded ports go by it.
	newPort, err := s.Store.SetRelayEntryPort(ctx, name, uint16(rec.Port)) //nolint:gosec // G115: checkEntryReport, 0-65535
	if err != nil {
		return false, err
	}
	prev, _, err := readEntryReport(ctx, s.Store, name)
	if err != nil {
		return false, err
	}
	var newSets bool
	rec.Sets, newSets = nextCertSets(prev.Sets, rec.Certs, revoked, now)
	return newSets || newPort, s.Store.PutRelayEntryReport(ctx, name, rec)
}

// readEntryReport is relay name's last report of its entry; ok false:
// none, or one that does not read.
func readEntryReport(ctx context.Context, st *store.Store, name string) (rec relayEntryRecord, ok bool, err error) {
	return st.RelayEntryReport(ctx, name)
}

// entryStatusPB is the report as ListRelays gives it, silent when it is
// older than entrySilentAfter at now.
func entryStatusPB(rec relayEntryRecord, now time.Time) *nodev1.RelayEntryStatus {
	return &nodev1.RelayEntryStatus{State: rec.State, Reason: rec.Reason, Port: rec.Port, Country: rec.Country,
		ListsVersion: rec.ListsVersion, VerifiesChains: rec.VerifiesChains, RevocationFetched: rec.RevocationFetched, Unattested: rec.Unattested,
		Certs: uint32(len(rec.Certs)), ReportedAt: rec.ReceivedAt, //nolint:gosec // G115: at most maxEntryCerts
		Silent: now.Sub(time.Unix(rec.ReceivedAt, 0)) > entrySilentAfter}
}

// entryText is a report in a line: the state, and what goes with it.
func entryText(rec relayEntryRecord) string {
	switch rec.State {
	case entryStateWaiting:
		return "waiting (" + rec.Reason + ")"
	case entryStateOn:
		return fmt.Sprintf("on, port %d, country %q, lists %d", rec.Port, rec.Country, rec.ListsVersion)
	}
	return rec.State
}
