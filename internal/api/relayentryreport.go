package api

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sync"
	"time"
	"unicode"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/proto"

	nodev1 "github.com/arngory/raycontrol/internal/gen/raycontrol/node/v1"
	perimeterv1 "github.com/arngory/raycontrol/internal/gen/raycontrol/perimeter/v1"
	"github.com/arngory/raycontrol/internal/store"
)

// relayEntryKey prefixes a relay's name in the settings table: the last
// report of its entry (relay-entry-v1 §11.3), JSON (relayEntryRecord).
const relayEntryKey = "relay-entry/"

const (
	maxEntryReport     = 16 << 10 // bytes, the whole request
	maxEntryReports    = 12       // a minute
	maxEntryReason     = 200      // bytes
	maxEntryCerts      = 3
	maxEntryCert       = 4 << 10 // bytes, DER
	entrySilentAfter   = 10 * time.Minute
	entryStateOff      = "off"
	entryStateWaiting  = "waiting"
	entryStateOn       = "on"
	entryCountryLength = 2
)

// relayEntryRecord is a relay's last report of its entry, as the exit
// keeps it: the relay's word within its bounds, and when it came.
type relayEntryRecord struct {
	State             string   `json:"state"`
	Reason            string   `json:"reason,omitempty"`
	Port              uint32   `json:"port,omitempty"`
	Certs             [][]byte `json:"certs,omitempty"`
	Country           string   `json:"country,omitempty"`
	ListsVersion      uint64   `json:"lists_version,omitempty"`
	TimestampSigned   int64    `json:"timestamp_signed,omitempty"`
	TimestampExpires  int64    `json:"timestamp_expires,omitempty"`
	ListsFetched      int64    `json:"lists_fetched,omitempty"`
	VerifiesChains    bool     `json:"verifies_chains,omitempty"`
	RevocationFetched int64    `json:"revocation_fetched,omitempty"`
	At                int64    `json:"at,omitempty"`          // the relay's clock
	ReceivedAt        int64    `json:"received_at,omitempty"` // the exit's
}

// relayEntryReports lets one ReportEntry of a relay run at a time, and
// maxEntryReports a minute.
type relayEntryReports struct {
	mu     sync.Mutex
	relays map[string]*entryLive
}

type entryLive struct {
	calls     []time.Time
	reporting bool
	state     string // the state last taken since rayd started, for the log
}

func (er *relayEntryReports) admit(name string, now time.Time) (done func(), err error) {
	er.mu.Lock()
	defer er.mu.Unlock()
	if er.relays == nil {
		er.relays = map[string]*entryLive{}
	}
	l := er.relays[name]
	if l == nil {
		l = &entryLive{}
		er.relays[name] = l
	}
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
		RevocationFetched: e.GetRevocationFetched(), At: e.GetAt()}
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
	if r.Country != "" && !lowerLetters(r.Country, entryCountryLength) {
		return r, errors.New("a country is two lower-case letters")
	}
	for _, t := range []int64{r.TimestampSigned, r.TimestampExpires, r.ListsFetched, r.RevocationFetched, r.At} {
		if t < 0 {
			return r, errors.New("a time is unix seconds")
		}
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
		if k, ok := c.PublicKey.(*ecdsa.PublicKey); !ok || k.Curve != elliptic.P256() {
			return r, errors.New("a certificate's key is not ECDSA P-256")
		}
		if slices.ContainsFunc(r.Certs, func(x []byte) bool { return string(x) == string(der) }) {
			return r, errors.New("a certificate twice")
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
	if err := s.keepEntryReport(ctx, relay.Name, rec); err != nil {
		return nil, relayLookup(err)
	}
	if s.relayEntry.moved(relay.Name, rec.State) {
		f.r.Log.Info("relay entry: "+entryText(rec), "relay", relay.Name)
	}
	return connect.NewResponse(&perimeterv1.ReportEntryResponse{}), nil
}

// keepEntryReport writes relay name's report, as one against its removal
// (saveMu, as the update records): a report taken after the removal finds
// no relay.
func (s *Server) keepEntryReport(ctx context.Context, name string, rec relayEntryRecord) error {
	ru := &s.relayUpd
	ru.saveMu.Lock()
	defer ru.saveMu.Unlock()
	if _, err := s.Store.RelayByName(ctx, name); err != nil {
		return err
	}
	b, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	return s.Store.SetSetting(ctx, relayEntryKey+name, b)
}

// readEntryReport is relay name's last report of its entry; ok false:
// none, or one that does not read.
func readEntryReport(ctx context.Context, st *store.Store, name string) (rec relayEntryRecord, ok bool, err error) {
	b, err := st.GetSetting(ctx, relayEntryKey+name)
	if errors.Is(err, store.ErrNotFound) {
		return rec, false, nil
	}
	if err != nil {
		return rec, false, err
	}
	if json.Unmarshal(b, &rec) != nil {
		return relayEntryRecord{}, false, nil
	}
	return rec, true, nil
}

// entryStatusPB is the report as ListRelays gives it, silent when it is
// older than entrySilentAfter at now.
func entryStatusPB(rec relayEntryRecord, now time.Time) *nodev1.RelayEntryStatus {
	return &nodev1.RelayEntryStatus{State: rec.State, Reason: rec.Reason, Port: rec.Port, Country: rec.Country,
		ListsVersion: rec.ListsVersion, VerifiesChains: rec.VerifiesChains, RevocationFetched: rec.RevocationFetched,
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
