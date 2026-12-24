package relayprobe

import (
	"context"
	"encoding/pem"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"time"

	"connectrpc.com/connect"

	attestpkg "github.com/arngory/raycontrol/internal/attest"
	perimeterv1 "github.com/arngory/raycontrol/internal/gen/raycontrol/perimeter/v1"
	"github.com/arngory/raycontrol/internal/gen/raycontrol/perimeter/v1/perimeterv1connect"
	"github.com/arngory/raycontrol/internal/relayentry"
	"github.com/arngory/raycontrol/internal/statuslist"
)

// reportExit takes ReportEntry calls; code, when set, is its answer.
type reportExit struct {
	perimeterv1connect.RelayServiceClient
	mu      sync.Mutex
	reports []*perimeterv1.RelayEntryReport
	code    connect.Code
}

func (e *reportExit) ReportEntry(_ context.Context, req *connect.Request[perimeterv1.ReportEntryRequest]) (*connect.Response[perimeterv1.ReportEntryResponse], error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.reports = append(e.reports, req.Msg.GetEntry())
	if e.code != 0 {
		return nil, connect.NewError(e.code, nil)
	}
	return connect.NewResponse(&perimeterv1.ReportEntryResponse{}), nil
}

func (e *reportExit) taken() []*perimeterv1.RelayEntryReport {
	e.mu.Lock()
	defer e.mu.Unlock()
	return append([]*perimeterv1.RelayEntryReport(nil), e.reports...)
}

// ecCert is a self-signed certificate, DER.
func ecCert(t *testing.T) []byte {
	t.Helper()
	chain, _, err := relayentry.NewCertificate(netip.MustParseAddr("198.51.100.20"), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	b, _ := pem.Decode(chain)
	return b.Bytes
}

// rayd relay reports its entry (relay-entry-v1 §11.3): nothing before the
// exit's feed said anything; off without a port; waiting with the first
// reason that holds; on with everything; the certificates as published,
// the spare after the current one; the same state again only after 5
// minutes; an exit that does not know the call left alone for an hour.
func TestEntryReport(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	exit := &reportExit{}
	cur, spare := ecCert(t), ecCert(t)
	published := [][]byte{cur, spare}
	revoked := relayentry.CertDigest(ecCert(t))
	lists := EntryLists{}
	dir := t.TempDir()
	statePath := filepath.Join(dir, "state.json")
	attest := &EntryAttest{List: statuslist.Fetcher{State: new(statuslist.State), Dir: dir}, Policy: filepath.Join(dir, "policy.json")}
	r := &EntryReport{Exit: exit, Now: func() time.Time { return now }, Port: 20443, Certs: func(time.Time) [][]byte { return published },
		Revoked: []relayentry.Digest{revoked}, State: statePath,
		Lists: func(context.Context) EntryLists { return lists }, Attest: attest}
	ctx := t.Context()
	last := func() *perimeterv1.RelayEntryReport {
		t.Helper()
		got := exit.taken()
		if len(got) == 0 {
			t.Fatal("no report")
		}
		return got[len(got)-1]
	}
	look := func(want int) *perimeterv1.RelayEntryReport {
		t.Helper()
		r.look(ctx)
		if n := len(exit.taken()); n != want {
			t.Fatalf("%d reports, want %d", n, want)
		}
		if want == 0 {
			return nil
		}
		return last()
	}

	look(0) // the feed has said nothing
	r.take(nil)
	if e := look(1); e.State != "waiting" || e.Reason != "the exit does not let the entry run (rayctl relay set -entry on, on the exit)" ||
		e.Port != 20443 || len(e.Certs) != 2 || string(e.Certs[0]) != string(cur) || string(e.Certs[1]) != string(spare) ||
		!e.VerifiesChains || e.At != now.Unix() || len(e.Revoked) != 1 || string(e.Revoked[0]) != string(revoked[:]) {
		t.Fatalf("the exit off: %v", e)
	}
	look(1) // the same, too soon
	r.take(&perimeterv1.RelayEntry{})
	if e := look(2); e.Reason != "no lists accepted yet" {
		t.Fatalf("no lists: %v", e)
	}
	lists = EntryLists{Version: 1042, TimestampSigned: 5, TimestampExpires: 6, Fetched: 7}
	if e := look(3); e.Reason != "the relay's country is not in the lists" || e.ListsVersion != 1042 || e.TimestampSigned != 5 ||
		e.TimestampExpires != 6 || e.ListsFetched != 7 {
		t.Fatalf("no country: %v", e)
	}
	lists.Country = "yy"
	// The attest mode off at the exit: without destinations for class 2
	// the entry lets nobody out; with them it is on, and waits for nothing
	// a proof needs.
	if e := look(4); e.State != "waiting" || e.Unattested || e.Country != "yy" || e.RevocationFetched != 0 ||
		e.Reason != "app attestation is off at the exit, and no destinations for unattested clients yet (rayd relay -entry-destinations)" {
		t.Fatalf("the mode off: %v", e)
	}
	func() {
		x := &EntryAttest{List: attest.List, Policy: attest.Policy, Dest: filepath.Join(dir, "destinations")}
		y := &EntryReport{Exit: &reportExit{}, Now: r.Now, Port: r.Port, Certs: r.Certs, Lists: r.Lists, Attest: x}
		if e := y.state(ctx, true, false, nil, ""); e.State != "waiting" || e.Unattested {
			t.Fatalf("no destinations written yet: %v", e)
		}
		x.setOpen(true)
		if e := y.state(ctx, true, false, nil, ""); e.State != "on" || !e.Unattested {
			t.Fatalf("the mode off, class 2: %v", e)
		}
		if e := y.state(ctx, true, true, nil, ""); e.State != "waiting" || e.Reason != "no revocation list of Google's yet" {
			t.Fatalf("the mode on, class 2: %v", e)
		}
	}()
	// The attest mode on at the exit: Google's list first.
	r.take(&perimeterv1.RelayEntry{Attest: &perimeterv1.RelayEntryAttest{Mode: "consider"}})
	if e := look(5); e.Reason != "no revocation list of Google's yet" {
		t.Fatalf("no revocation list: %v", e)
	}
	fetched := now.Add(-time.Hour)
	attest.List.Set(nil, fetched) // a time and no list: none
	if e := look(5); e.State != "waiting" {
		t.Fatalf("no list, a time: %v", e)
	}
	attest.List.Set(&attestpkg.RevocationList{}, fetched)
	// The exit has not taken the certificate the entry serves: no proof
	// would pass at the helper. A set without it, or one replaced, is not
	// it; the current one with it is.
	if e := look(6); e.Reason != "the exit has not taken the entry's certificate yet" || e.RevocationFetched != fetched.Unix() {
		t.Fatalf("not taken: %v", e)
	}
	mode := &perimeterv1.RelayEntryAttest{Mode: "consider"}
	r.take(&perimeterv1.RelayEntry{Attest: mode, CertSets: []*perimeterv1.RelayEntryCertSet{{Certs: [][]byte{spare}}}})
	look(6)
	r.take(&perimeterv1.RelayEntry{Attest: mode, CertSets: []*perimeterv1.RelayEntryCertSet{{Certs: [][]byte{cur, spare}, Until: now.Unix() + 60}}})
	look(6)
	r.take(&perimeterv1.RelayEntry{Attest: mode, CertSets: []*perimeterv1.RelayEntryCertSet{{Certs: [][]byte{spare, cur}}}})
	if e := look(7); e.State != "on" {
		t.Fatalf("on: %v", e)
	}
	// The exit expects another country (§7.3): shut, the relay's own
	// finding said; the same country, on again.
	sets := []*perimeterv1.RelayEntryCertSet{{Certs: [][]byte{spare, cur}}}
	r.take(&perimeterv1.RelayEntry{Attest: mode, CertSets: sets, Country: "xx"})
	if e := look(8); e.State != "waiting" || e.Reason != "the exit says xx, the relay's address is in yy" || e.Country != "yy" {
		t.Fatalf("another country expected: %v", e)
	}
	r.take(&perimeterv1.RelayEntry{Attest: mode, CertSets: sets, Country: "yy"})
	if e := look(9); e.State != "on" {
		t.Fatalf("its country expected: %v", e)
	}
	// The same state again after 5 minutes, not before.
	now = now.Add(4 * time.Minute)
	look(9)
	now = now.Add(time.Minute)
	if e := look(10); e.State != "on" || e.At != now.Unix() {
		t.Fatalf("again after 5 minutes: %v", e)
	}
	// rayctl's state file on this host: what was reported, the exit's word,
	// and the certificates it has taken.
	state := func() *relayentry.State {
		t.Helper()
		b, err := os.ReadFile(statePath)
		if err != nil {
			t.Fatal(err)
		}
		st, err := relayentry.ParseState(b)
		if err != nil {
			t.Fatal(err)
		}
		return st
	}
	if st := state(); st.State != "on" || st.Country != "yy" || st.ListsVersion != 1042 || st.At != now.Unix() || st.ReportedAt != now.Unix() ||
		st.ExitOld || !slices.Equal(st.Taken, []relayentry.Digest{relayentry.CertDigest(spare), relayentry.CertDigest(cur)}) {
		t.Fatalf("the state file: %+v", st)
	}
	// The spare off the settings: one certificate; none at all: waiting.
	published = [][]byte{cur}
	if e := look(11); e.State != "on" || len(e.Certs) != 1 {
		t.Fatalf("no spare: %v", e)
	}
	published = nil
	if e := look(12); e.State != "waiting" || e.Reason != "the entry has no certificate" || len(e.Certs) != 0 {
		t.Fatalf("no certificate: %v", e)
	}
	// The helper without the entry's policy, then no helper: the entry
	// carries nothing through it.
	published = [][]byte{cur}
	attest.Policy = ""
	if e := look(13); e.Reason != "no policy for the entry (rayd relay -entry-policy)" || e.VerifiesChains || e.RevocationFetched != 0 {
		t.Fatalf("no policy: %v", e)
	}
	r.Attest = nil
	look(13) // the same state
	// No port: off, and nothing else.
	r.Port = 0
	if e := look(14); e.State != "off" || e.Port != 0 || len(e.Certs) != 0 || e.Reason != "" {
		t.Fatalf("off: %v", e)
	}
	// An exit before v0.37.6: tried again only after an hour.
	exit.code = connect.CodeUnimplemented
	r.Port = 20443
	look(15)
	if st := state(); !st.ExitOld || st.State != "waiting" {
		t.Fatalf("an old exit: %+v", st)
	}
	now = now.Add(59 * time.Minute)
	look(15)
	now = now.Add(time.Minute)
	look(16)
	// Another failure: tried at the next look.
	exit.code = connect.CodeUnavailable
	now = now.Add(time.Hour)
	look(17)
	look(18)
	exit.code = 0
	look(19)
	look(19)
}
