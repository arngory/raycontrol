package api

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"math/big"
	"slices"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/proto"

	nodev1 "github.com/arngory/raycontrol/internal/gen/raycontrol/node/v1"
	perimeterv1 "github.com/arngory/raycontrol/internal/gen/raycontrol/perimeter/v1"
	"github.com/arngory/raycontrol/internal/gen/raycontrol/perimeter/v1/perimeterv1connect"
	"github.com/arngory/raycontrol/internal/node"
	"github.com/arngory/raycontrol/internal/store"
)

// testCertDER is a certificate of pub's signed by key: a self-signed leaf
// when key is pub's own, with shape changing the template first.
func testCertDER(t *testing.T, key any, pub any, shape ...func(*x509.Certificate)) []byte {
	t.Helper()
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour), BasicConstraintsValid: true}
	for _, f := range shape {
		f(tmpl)
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, key)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func entryCertDER(t *testing.T) []byte {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return testCertDER(t, k, &k.PublicKey)
}

// A relay reports its entry (relay-entry-v1 §11.3): taken from the relay
// alone, from its address, within its bounds; the last report is kept,
// ListRelays gives it, and rayctl relay list's ENTRY says it. A relay
// removed takes its report along; one more than 12 a minute is refused.
func TestReportEntry(t *testing.T) {
	srv, sock, _ := startServer(t)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	c := NewUnixClient(sock)
	if _, err := c.CreateService(ctx, connect.NewRequest(&nodev1.CreateServiceRequest{Kind: "api", Name: "api"})); err != nil {
		t.Fatal(err)
	}
	if _, err := c.AddRelay(ctx, connect.NewRequest(&nodev1.AddRelayRequest{Name: "r1", Address: "198.51.100.20"})); err != nil {
		t.Fatal(err)
	}
	r, err := srv.issueRelayBundle(ctx, &nodev1.IssueRelayBundleRequest{Name: "r1", ExitAddress: "203.0.113.7", Admin: []string{"192.0.2.7"}})
	if err != nil {
		t.Fatal(err)
	}
	b, err := node.DecodeRelayBundle(r.Bundle)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := DecodeClientCertificate([]byte(b.Cert))
	if err != nil {
		t.Fatal(err)
	}
	addr, _ := serveRemoteFrom(t, srv, "198.51.100.20:40000")
	feed := perimeterv1connect.NewRelayServiceClient(remoteHTTP(b.API.Pin, cert), "https://"+addr)
	cur, spare := entryCertDER(t), entryCertDER(t)
	on := &perimeterv1.RelayEntryReport{State: "on", Port: 20443, Certs: [][]byte{cur, spare}, Country: "yy", ListsVersion: 1042,
		TimestampSigned: 1, TimestampExpires: 2, ListsFetched: 3, VerifiesChains: true, RevocationFetched: 4, At: time.Now().Unix()}
	report := func(f perimeterv1connect.RelayServiceClient, e *perimeterv1.RelayEntryReport) error {
		_, err := f.ReportEntry(ctx, connect.NewRequest(&perimeterv1.ReportEntryRequest{Entry: e}))
		return err
	}
	list := func() *nodev1.Relay {
		t.Helper()
		l, err := c.ListRelays(ctx, connect.NewRequest(&nodev1.ListRelaysRequest{}))
		if err != nil || len(l.Msg.Relays) != 1 {
			t.Fatalf("ListRelays: %v", err)
		}
		return l.Msg.Relays[0]
	}
	if list().EntryStatus != nil {
		t.Fatal("an entry status before any report")
	}

	// Anyone else, from elsewhere: as a wrong path.
	other, _ := serveRemoteFrom(t, srv, "198.51.100.99:40000")
	if err := report(perimeterv1connect.NewRelayServiceClient(remoteHTTP(b.API.Pin, cert), "https://"+other), on); connect.CodeOf(err) != connect.CodeNotFound {
		t.Fatalf("from another address: %v", err)
	}

	// Out of bounds.
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	ec, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ca := testCertDER(t, ec, &ec.PublicKey, func(c *x509.Certificate) { c.IsCA = true })
	noConstraints := testCertDER(t, ec, &ec.PublicKey, func(c *x509.Certificate) { c.BasicConstraintsValid = false })
	notSelf := testCertDER(t, signer, &ec.PublicKey)
	bad := map[string]func(e *perimeterv1.RelayEntryReport){
		"an unknown state":       func(e *perimeterv1.RelayEntryReport) { e.State = "maybe" },
		"waiting with no reason": func(e *perimeterv1.RelayEntryReport) { e.State = "waiting" },
		"on with a reason":       func(e *perimeterv1.RelayEntryReport) { e.Reason = "why" },
		"off with a port":        func(e *perimeterv1.RelayEntryReport) { e.State = "off"; e.Certs = nil },
		"on with no port":        func(e *perimeterv1.RelayEntryReport) { e.Port = 0 },
		"a port past 65535":      func(e *perimeterv1.RelayEntryReport) { e.Port = 65536 },
		"443":                    func(e *perimeterv1.RelayEntryReport) { e.Port = 443 },
		"80":                     func(e *perimeterv1.RelayEntryReport) { e.Port = 80 },
		"on with no certificate": func(e *perimeterv1.RelayEntryReport) { e.Certs = nil },
		"four certificates":      func(e *perimeterv1.RelayEntryReport) { e.Certs = append(e.Certs, entryCertDER(t), entryCertDER(t)) },
		"a certificate twice":    func(e *perimeterv1.RelayEntryReport) { e.Certs = [][]byte{cur, cur} },
		"not a certificate":      func(e *perimeterv1.RelayEntryReport) { e.Certs = [][]byte{{0x30, 0x03, 0x02, 0x01, 0x01}} },
		"an RSA certificate":     func(e *perimeterv1.RelayEntryReport) { e.Certs = [][]byte{testCertDER(t, rsaKey, &rsaKey.PublicKey)} },
		"a CA's certificate":     func(e *perimeterv1.RelayEntryReport) { e.Certs = [][]byte{ca} },
		"no basic constraints":   func(e *perimeterv1.RelayEntryReport) { e.Certs = [][]byte{cur, noConstraints} },
		"not self-signed":        func(e *perimeterv1.RelayEntryReport) { e.Certs = [][]byte{notSelf} },
		"an upper-case country":  func(e *perimeterv1.RelayEntryReport) { e.Country = "YY" },
		"a digest of 31 bytes":   func(e *perimeterv1.RelayEntryReport) { e.Revoked = [][]byte{make([]byte, 31)} },
		"nine taken back":        func(e *perimeterv1.RelayEntryReport) { e.Revoked = slices.Repeat([][]byte{make([]byte, 32)}, 9) },
		"one served taken back":  func(e *perimeterv1.RelayEntryReport) { d := sha256.Sum256(spare); e.Revoked = [][]byte{d[:]} },
		"a long country":         func(e *perimeterv1.RelayEntryReport) { e.Country = "yyy" },
		"a negative time":        func(e *perimeterv1.RelayEntryReport) { e.ListsFetched = -1 },
		"a reason not printable": func(e *perimeterv1.RelayEntryReport) { e.State, e.Reason = "waiting", "a\nb" },
		"a long reason":          func(e *perimeterv1.RelayEntryReport) { e.State, e.Reason = "waiting", strings.Repeat("x", 201) },
		"a reason of 17 KiB":     func(e *perimeterv1.RelayEntryReport) { e.State, e.Reason = "waiting", strings.Repeat("x", 17<<10) },
	}
	for name, mut := range bad {
		e := proto.Clone(on).(*perimeterv1.RelayEntryReport) //nolint:forcetypeassert // Clone keeps the type
		mut(e)
		if _, err := checkEntryReport(&perimeterv1.ReportEntryRequest{Entry: e}); err == nil {
			t.Fatalf("%s: taken", name)
		}
	}
	if _, err := checkEntryReport(&perimeterv1.ReportEntryRequest{Entry: on}); err != nil {
		t.Fatalf("a report within its bounds: %v", err)
	}
	// Through the call: InvalidArgument (each call counts in the limit).
	if err := report(feed, nil); connect.CodeOf(err) != connect.CodeInvalidArgument {
		t.Fatalf("no entry: %v", err)
	}
	if list().EntryStatus != nil {
		t.Fatal("a report out of bounds kept")
	}

	if err := report(feed, on); err != nil {
		t.Fatal(err)
	}
	rel := list()
	if s := rel.EntryStatus; s == nil || s.State != "on" || s.Port != 20443 || s.Country != "yy" || s.ListsVersion != 1042 ||
		!s.VerifiesChains || s.RevocationFetched != 4 || s.Certs != 2 || s.Silent || time.Since(time.Unix(s.ReportedAt, 0)) > time.Minute {
		t.Fatalf("the entry's status: %v", s)
	}
	rec, ok, err := readEntryReport(ctx, srv.Store, "r1")
	if err != nil || !ok || len(rec.Certs) != 2 || string(rec.Certs[0]) != string(cur) || string(rec.Certs[1]) != string(spare) {
		t.Fatalf("the certificates kept: %v %v", ok, err)
	}
	waiting := &perimeterv1.RelayEntryReport{State: "waiting", Reason: "no lists accepted yet", Port: 20443}
	if err := report(feed, waiting); err != nil {
		t.Fatal(err)
	}
	if s := list().EntryStatus; s.State != "waiting" || s.Reason != "no lists accepted yet" || s.Certs != 0 {
		t.Fatalf("the report after: %v", s)
	}

	// The sets taken go to the relay in its feed (relay-entry-v1 §4.2):
	// a report with no certificates keeps them; a new set is current at
	// once, the feed sent again, the one before held 72 hours.
	if _, err := srv.Store.SetRelayEntry(ctx, "r1", true); err != nil {
		t.Fatal(err)
	}
	watch, err := feed.WatchRelay(ctx, connect.NewRequest(&perimeterv1.WatchRelayRequest{Probe: true}))
	if err != nil {
		t.Fatal(err)
	}
	defer watch.Close()
	if !watch.Receive() {
		t.Fatalf("no feed: %v", watch.Err())
	}
	if sets := watch.Msg().GetEntry().GetCertSets(); len(sets) != 1 || len(sets[0].Certs) != 2 || string(sets[0].Certs[0]) != string(cur) ||
		string(sets[0].Certs[1]) != string(spare) || sets[0].Until != 0 || time.Since(time.Unix(sets[0].Since, 0)) > time.Minute {
		t.Fatalf("the sets in the feed: %v", sets)
	}
	next := entryCertDER(t)
	rotated := proto.Clone(on).(*perimeterv1.RelayEntryReport) //nolint:forcetypeassert // Clone keeps the type
	rotated.Certs = [][]byte{spare, cur, next}
	if err := report(feed, rotated); err != nil {
		t.Fatal(err)
	}
	if !watch.Receive() {
		t.Fatalf("the feed not sent again: %v", watch.Err())
	}
	sets := watch.Msg().GetEntry().GetCertSets()
	if len(sets) != 2 || len(sets[0].Certs) != 3 || sets[0].Until != 0 || len(sets[1].Certs) != 2 ||
		time.Until(time.Unix(sets[1].Until, 0)) < 71*time.Hour || time.Until(time.Unix(sets[1].Until, 0)) > 73*time.Hour {
		t.Fatalf("the sets after a new one: %v", sets)
	}
	// The current key leaked (rotate-key -now): its sets leave the feed
	// with the next report, not in 72 hours.
	leaked := sha256.Sum256(cur)
	now := proto.Clone(on).(*perimeterv1.RelayEntryReport) //nolint:forcetypeassert // Clone keeps the type
	now.Certs, now.Revoked = [][]byte{spare, next}, [][]byte{leaked[:]}
	if err := report(feed, now); err != nil {
		t.Fatal(err)
	}
	if !watch.Receive() {
		t.Fatalf("the feed not sent again: %v", watch.Err())
	}
	if sets := watch.Msg().GetEntry().GetCertSets(); len(sets) != 1 || len(sets[0].Certs) != 2 || string(sets[0].Certs[0]) != string(spare) {
		t.Fatalf("the sets after a leak: %v", sets)
	}
	now.Certs = [][]byte{spare, entryCertDER(t)}
	if err := report(feed, now); err != nil {
		t.Fatal(err)
	}
	if !watch.Receive() {
		t.Fatalf("the feed not sent again: %v", watch.Err())
	}
	// A set past its hold leaves the feed at once, before the next
	// report drops it.
	rec, _, err = readEntryReport(ctx, srv.Store, "r1")
	if err != nil || len(rec.Sets) != 2 {
		t.Fatalf("the sets kept: %v %v", rec.Sets, err)
	}
	rec.Sets[1].Until = time.Now().Unix() - 1
	b2, err := json.Marshal(rec)
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.Store.SetSetting(ctx, store.RelayEntryReportKey+"r1", b2); err != nil {
		t.Fatal(err)
	}
	srv.notify()
	if !watch.Receive() {
		t.Fatalf("the feed not sent again: %v", watch.Err())
	}
	if sets := watch.Msg().GetEntry().GetCertSets(); len(sets) != 1 || sets[0].Until != 0 {
		t.Fatalf("a set past its hold in the feed: %v", sets)
	}

	// The relay removed: its report goes; a new relay of the name has none.
	if _, err := c.RemoveRelay(ctx, connect.NewRequest(&nodev1.RemoveRelayRequest{Name: "r1"})); err != nil {
		t.Fatal(err)
	}
	if _, ok, _ := readEntryReport(ctx, srv.Store, "r1"); ok {
		t.Fatal("a removed relay's report kept")
	}
}

// More than 12 reports a minute, or two at once, are refused.
func TestReportEntryLimit(t *testing.T) {
	var er relayEntryReports
	now := time.Now()
	done, err := er.admit("r1", now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := er.admit("r1", now); connect.CodeOf(err) != connect.CodeResourceExhausted {
		t.Fatalf("two at once: %v", err)
	}
	done()
	for range maxEntryReports - 1 {
		d, err := er.admit("r1", now)
		if err != nil {
			t.Fatal(err)
		}
		d()
	}
	if _, err := er.admit("r1", now); connect.CodeOf(err) != connect.CodeResourceExhausted {
		t.Fatalf("the 13th in a minute: %v", err)
	}
	if d, err := er.admit("r2", now); err != nil {
		t.Fatalf("another relay: %v", err)
	} else {
		d()
	}
	if d, err := er.admit("r1", now.Add(time.Minute)); err != nil {
		t.Fatalf("a minute later: %v", err)
	} else {
		d()
	}
}

// A report older than 10 minutes is silent.
func TestEntryStatusSilent(t *testing.T) {
	at := time.Unix(1_800_000_000, 0)
	rec := relayEntryRecord{State: "on", ReceivedAt: at.Unix()}
	if entryStatusPB(rec, at.Add(10*time.Minute)).Silent {
		t.Fatal("silent at 10 minutes")
	}
	if !entryStatusPB(rec, at.Add(10*time.Minute+time.Second)).Silent {
		t.Fatal("not silent past 10 minutes")
	}
}

// The sets taken (relay-entry-v1 §4.2): a set is the same whatever its
// order; a new one is current, the one before held entryCertSetHold, then
// gone; a set gone back to is current, not twice; two at most.
func TestNextCertSets(t *testing.T) {
	a, b, c := []byte("a"), []byte("b"), []byte("c")
	t0 := time.Unix(1_800_000_000, 0)
	sets, changed := nextCertSets(nil, nil, nil, t0)
	if changed || len(sets) != 0 {
		t.Fatalf("no certificates: %v", sets)
	}
	sets, changed = nextCertSets(nil, [][]byte{a, b}, nil, t0)
	if !changed || len(sets) != 1 || sets[0].Since != t0.Unix() || sets[0].Until != 0 {
		t.Fatalf("the first: %v", sets)
	}
	if again, changed := nextCertSets(sets, [][]byte{b, a}, nil, t0.Add(time.Hour)); changed || again[0].Since != t0.Unix() {
		t.Fatalf("the same set in another order: %v", again)
	}
	if again, changed := nextCertSets(sets, nil, nil, t0.Add(time.Hour)); changed || len(again) != 1 {
		t.Fatalf("an entry off: %v", again)
	}
	t1 := t0.Add(time.Hour)
	sets, changed = nextCertSets(sets, [][]byte{b, c}, nil, t1)
	if !changed || len(sets) != 2 || !sameCertSet(sets[0].Certs, [][]byte{b, c}) || sets[0].Since != t1.Unix() || sets[0].Until != 0 ||
		sets[1].Until != t1.Add(entryCertSetHold).Unix() {
		t.Fatalf("a new set: %v", sets)
	}
	// Back to the one before: current, held no more, once.
	back, _ := nextCertSets(sets, [][]byte{a, b}, nil, t1.Add(time.Minute))
	if len(back) != 2 || !sameCertSet(back[0].Certs, [][]byte{a, b}) || back[0].Until != 0 || !sameCertSet(back[1].Certs, [][]byte{b, c}) {
		t.Fatalf("back to the one before: %v", back)
	}
	// A third: two at most, the oldest goes.
	third, _ := nextCertSets(sets, [][]byte{c}, nil, t1.Add(time.Minute))
	if len(third) != 2 || !sameCertSet(third[0].Certs, [][]byte{c}) || !sameCertSet(third[1].Certs, [][]byte{b, c}) {
		t.Fatalf("a third: %v", third)
	}
	// The hold over: the one before goes at the next report.
	if late, changed := nextCertSets(sets, [][]byte{b, c}, nil, t1.Add(entryCertSetHold-time.Second)); changed || len(late) != 2 {
		t.Fatalf("within the hold: %v", late)
	}
	if late, changed := nextCertSets(sets, [][]byte{b, c}, nil, t1.Add(entryCertSetHold)); !changed || len(late) != 1 {
		t.Fatalf("past the hold: %v", late)
	}
	// A leaked certificate (rotate-key -now): every set with it goes at
	// once, the current and the one held; the new one is current.
	leaked := sha256.Sum256(b)
	now3 := t1.Add(time.Minute)
	if got, changed := nextCertSets(sets, [][]byte{c}, [][]byte{leaked[:]}, now3); !changed || len(got) != 1 || !sameCertSet(got[0].Certs, [][]byte{c}) || got[0].Until != 0 {
		t.Fatalf("a leaked certificate: %v", got)
	}
	// An entry that serves nothing yet: the leaked one's sets go all the same.
	if got, changed := nextCertSets(sets, nil, [][]byte{leaked[:]}, now3); !changed || len(got) != 0 {
		t.Fatalf("a leaked certificate, none served: %v", got)
	}
}
