package api

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"math/big"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/proto"

	nodev1 "github.com/arngory/raycontrol/internal/gen/raycontrol/node/v1"
	perimeterv1 "github.com/arngory/raycontrol/internal/gen/raycontrol/perimeter/v1"
	"github.com/arngory/raycontrol/internal/gen/raycontrol/perimeter/v1/perimeterv1connect"
	"github.com/arngory/raycontrol/internal/node"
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
		"on with no certificate": func(e *perimeterv1.RelayEntryReport) { e.Certs = nil },
		"four certificates":      func(e *perimeterv1.RelayEntryReport) { e.Certs = append(e.Certs, entryCertDER(t), entryCertDER(t)) },
		"a certificate twice":    func(e *perimeterv1.RelayEntryReport) { e.Certs = [][]byte{cur, cur} },
		"not a certificate":      func(e *perimeterv1.RelayEntryReport) { e.Certs = [][]byte{{0x30, 0x03, 0x02, 0x01, 0x01}} },
		"an RSA certificate":     func(e *perimeterv1.RelayEntryReport) { e.Certs = [][]byte{testCertDER(t, rsaKey, &rsaKey.PublicKey)} },
		"a CA's certificate":     func(e *perimeterv1.RelayEntryReport) { e.Certs = [][]byte{ca} },
		"no basic constraints":   func(e *perimeterv1.RelayEntryReport) { e.Certs = [][]byte{cur, noConstraints} },
		"not self-signed":        func(e *perimeterv1.RelayEntryReport) { e.Certs = [][]byte{notSelf} },
		"an upper-case country":  func(e *perimeterv1.RelayEntryReport) { e.Country = "YY" },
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
