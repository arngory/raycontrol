package api

import (
	"context"
	"crypto/sha256"
	"sync"
	"testing"
	"time"

	"connectrpc.com/connect"

	"github.com/arngory/raycontrol/internal/appattest"
	nodev1 "github.com/arngory/raycontrol/internal/gen/raycontrol/node/v1"
	perimeterv1 "github.com/arngory/raycontrol/internal/gen/raycontrol/perimeter/v1"
	"github.com/arngory/raycontrol/internal/gen/raycontrol/perimeter/v1/perimeterv1connect"
	"github.com/arngory/raycontrol/internal/node"
	"github.com/arngory/raycontrol/internal/provision"
	"github.com/arngory/raycontrol/internal/relayentry"
	"github.com/arngory/raycontrol/internal/store"
)

// The entry's part of a relay's feed (relay-entry-v1 §5, §11.3): only in
// rayd relay's feed, only while the exit lets the entry run; the passwords
// of the active users the relay is for as their SHA-256 and names, never
// the passwords; with the attest mode on, the keys of those users that
// have a chain kept, by digest. FetchEntryChains gives those chains and no
// others: another relay's user's, an inactive user's, or past 64 digests
// are refused.
func TestRelayFeedEntry(t *testing.T) {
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
	st := srv.Store
	alice, err := st.CreateUser(ctx, store.User{Name: "alice", Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	bob, err := st.CreateUser(ctx, store.User{Name: "bob", Enabled: false}) // not active
	if err != nil {
		t.Fatal(err)
	}
	srv.Attest = &appattest.Service{Store: st, Dir: t.TempDir()}
	if err := srv.Attest.Load(ctx); err != nil {
		t.Fatal(err)
	}
	addr, _ := serveRemoteFrom(t, srv, "198.51.100.20:40000")
	cert, err := DecodeClientCertificate([]byte(b.Cert))
	if err != nil {
		t.Fatal(err)
	}
	feed := perimeterv1connect.NewRelayServiceClient(remoteHTTP(b.API.Pin, cert), "https://"+addr)
	first := func(probe bool) *perimeterv1.WatchRelayResponse {
		t.Helper()
		s, err := feed.WatchRelay(ctx, connect.NewRequest(&perimeterv1.WatchRelayRequest{Probe: probe}))
		if err != nil {
			t.Fatal(err)
		}
		defer s.Close()
		if !s.Receive() {
			t.Fatalf("no answer: %v", s.Err())
		}
		return s.Msg()
	}
	if m := first(true); m.Entry != nil {
		t.Fatal("an entry part before the exit lets the entry run")
	}
	if _, err := st.SetRelayEntry(ctx, "r1", true); err != nil {
		t.Fatal(err)
	}
	if m := first(false); m.Entry != nil {
		t.Fatal("rayspa's feed has the entry's part")
	}
	m := first(true)
	if m.Entry == nil || m.Entry.SentAt == 0 || m.Entry.Attest != nil {
		t.Fatalf("the entry's part with the mode off: %v", m.Entry)
	}
	params, _ := provision.RelayParams(ctx, st, "r1")
	creds, err := st.EntryCredentials(ctx, []int64{alice.ID, bob.ID}, store.NewUUID)
	if err != nil || creds[alice.ID].Current == "" {
		t.Fatalf("entry credentials %v %v", creds, err)
	}
	pw := relayentry.Password(creds[alice.ID].Current, params.NodeID, "r1")
	sum := sha256.Sum256([]byte(pw))
	if len(m.Entry.Users) != 1 || string(m.Entry.Users[0].Hash) != string(sum[:]) || m.Entry.Users[0].Name != store.CredentialName(alice.ID, pw) {
		t.Fatalf("the entry's users %v", m.Entry.Users)
	}
	if m.Entry.Country != "" {
		t.Fatalf("a country expected before any was set: %q", m.Entry.Country)
	}

	// The country the exit expects (relay-entry-v1 §7.3): sent to a feed
	// already open, listed, cleared with ""; a malformed one changes
	// nothing; without the field it stays.
	open, err := feed.WatchRelay(ctx, connect.NewRequest(&perimeterv1.WatchRelayRequest{Probe: true}))
	if err != nil || !open.Receive() {
		t.Fatalf("the feed: %v", err)
	}
	setCountry := func(cc *string) error {
		_, err := c.SetRelayAccess(ctx, connect.NewRequest(&nodev1.SetRelayAccessRequest{Name: "r1", EntryCountry: cc}))
		return err
	}
	listed := func() string {
		t.Helper()
		l, err := c.ListRelays(ctx, connect.NewRequest(&nodev1.ListRelaysRequest{}))
		if err != nil || len(l.Msg.Relays) != 1 {
			t.Fatalf("relays: %v", err)
		}
		return l.Msg.Relays[0].EntryCountry
	}
	yy, none := "yy", ""
	if err := setCountry(&yy); err != nil {
		t.Fatal(err)
	}
	if !open.Receive() || open.Msg().GetEntry().GetCountry() != "yy" {
		t.Fatalf("the open feed after -country yy: %v %v", open.Msg().GetEntry(), open.Err())
	}
	open.Close()
	if got := listed(); got != "yy" {
		t.Fatalf("listed %q", got)
	}
	for _, bad := range []string{"YY", "y", "yyy", "1y"} {
		if err := setCountry(&bad); connect.CodeOf(err) != connect.CodeInvalidArgument {
			t.Fatalf("country %q: %v", bad, err)
		}
	}
	if _, err := c.SetRelayAccess(ctx, connect.NewRequest(&nodev1.SetRelayAccessRequest{Name: "r1", Entry: "on"})); err != nil {
		t.Fatal(err)
	}
	if got := listed(); got != "yy" || first(true).Entry.Country != "yy" {
		t.Fatalf("after a request without the field: %q", got)
	}
	// Whether a confirmed app is filtered (§7.1): kept, listed and sent;
	// another word changes nothing.
	for _, x := range []struct {
		word     string
		filtered bool
		code     connect.Code
	}{{"filtered", true, 0}, {"some", true, connect.CodeInvalidArgument}, {"whole", false, 0}} {
		_, err := c.SetRelayAccess(ctx, connect.NewRequest(&nodev1.SetRelayAccessRequest{Name: "r1", EntryAttested: x.word}))
		if (err == nil) != (x.code == 0) || err != nil && connect.CodeOf(err) != x.code {
			t.Fatalf("entry-attested %q: %v", x.word, err)
		}
		l, err := c.ListRelays(ctx, connect.NewRequest(&nodev1.ListRelaysRequest{}))
		if err != nil || l.Msg.Relays[0].EntryAttestedFiltered != x.filtered || first(true).Entry.AttestedFiltered != x.filtered {
			t.Fatalf("entry-attested %q: listed %v, %v", x.word, l.Msg.Relays, err)
		}
	}
	// Listed names outside the country (§9.2): the same.
	for _, x := range []struct {
		word string
		on   bool
		code connect.Code
	}{{"on", true, 0}, {"yes", true, connect.CodeInvalidArgument}, {"off", false, 0}} {
		_, err := c.SetRelayAccess(ctx, connect.NewRequest(&nodev1.SetRelayAccessRequest{Name: "r1", EntryNames: x.word}))
		if (err == nil) != (x.code == 0) || err != nil && connect.CodeOf(err) != x.code {
			t.Fatalf("entry-names %q: %v", x.word, err)
		}
		l, err := c.ListRelays(ctx, connect.NewRequest(&nodev1.ListRelaysRequest{}))
		if err != nil || l.Msg.Relays[0].EntryNames != x.on || first(true).Entry.Names != x.on {
			t.Fatalf("entry-names %q: listed %v, %v", x.word, l.Msg.Relays, err)
		}
	}
	if err := setCountry(&none); err != nil {
		t.Fatal(err)
	}
	if got := listed(); got != "" || first(true).Entry.Country != "" {
		t.Fatalf("cleared: %q", got)
	}

	// The mode on: the keys with a chain kept, of active users of r1.
	if _, _, err := srv.Attest.SetMode(ctx, appattest.ModeConsider, nil); err != nil {
		t.Fatal(err)
	}
	now := time.Now().Truncate(time.Second)
	key := func(user string, n byte) store.AttestKey {
		t.Helper()
		d, _, err := st.CreateDevice(ctx, user, "phone"+string('0'+n), "user")
		if err != nil {
			t.Fatal(err)
		}
		k := store.AttestKey{Device: d.ID, SPKI: []byte{n}, Level: "tee", Boot: "verified", Registered: now, Until: now.Add(time.Hour),
			Chain: []byte{n, n, n}, Context: make([]byte, store.ContextSize)}
		k.KeyID = sha256.Sum256(k.SPKI)
		if k, err = st.PutAttestKey(ctx, k); err != nil || !k.HasChain() {
			t.Fatalf("%s's key: %v", user, err)
		}
		return k
	}
	ka := key("alice", 1)
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(st.SetUserEnabled(ctx, "bob", true))
	kb := key("bob", 2)
	must(st.SetUserEnabled(ctx, "bob", false)) // and his keys go with it
	m = first(true)
	if a := m.Entry.Attest; a == nil || a.RkpOnly || a.PatchAgeMonths != appattest.DefaultPatchAge {
		t.Fatalf("the exit's narrowing settings by default: %v", a)
	}
	if _, err := srv.Attest.SetRKPOnly(ctx, true); err != nil {
		t.Fatal(err)
	}
	if _, err := srv.Attest.SetPatchAge(ctx, 3); err != nil {
		t.Fatal(err)
	}
	m = first(true)
	if a := m.Entry.Attest; a == nil || !a.RkpOnly || a.PatchAgeMonths != 3 {
		t.Fatalf("the exit's narrowing settings: %v", a)
	}
	if a := m.Entry.Attest; a.Mode != "consider" || len(a.Keys) != 1 || a.Keys[0].User != alice.ID ||
		string(a.Keys[0].ChainDigest) != string(ka.ChainDigest[:]) || string(a.Keys[0].KeyId) != string(ka.KeyID[:]) {
		t.Fatalf("the entry's attest part %v", m.Entry.Attest)
	}
	got, err := feed.FetchEntryChains(ctx, connect.NewRequest(&perimeterv1.FetchEntryChainsRequest{Digests: [][]byte{ka.ChainDigest[:]}}))
	if err != nil || len(got.Msg.Chains) != 1 || string(got.Msg.Chains[0].Chain) != "\x01\x01\x01" {
		t.Fatalf("alice's chain: %v %v", got, err)
	}
	for name, digests := range map[string][][]byte{
		"bob's, not active": {kb.ChainDigest[:]},
		"none":              {make([]byte, 32)},
	} {
		if _, err := feed.FetchEntryChains(ctx, connect.NewRequest(&perimeterv1.FetchEntryChainsRequest{Digests: digests})); connect.CodeOf(err) != connect.CodeNotFound {
			t.Fatalf("%s: %v", name, err)
		}
	}
	if _, err := feed.FetchEntryChains(ctx, connect.NewRequest(&perimeterv1.FetchEntryChainsRequest{Digests: make([][]byte, 65)})); connect.CodeOf(err) != connect.CodeInvalidArgument {
		t.Fatalf("65 digests: %v", err)
	}
	// r1 for bob only: alice's chain is no longer r1's to have.
	must(st.SetRelayUsers(ctx, "r1", []int64{bob.ID}))
	if _, err := feed.FetchEntryChains(ctx, connect.NewRequest(&perimeterv1.FetchEntryChainsRequest{Digests: [][]byte{ka.ChainDigest[:]}})); connect.CodeOf(err) != connect.CodeNotFound {
		t.Fatalf("another relay's user's chain: %v", err)
	}
	if m := first(true); len(m.Entry.Users) != 0 || len(m.Entry.Attest.Keys) != 0 {
		t.Fatalf("r1 for bob, who is not active: %v", m.Entry)
	}
	// Another address with r1's certificate: nothing.
	other, _ := serveRemoteFrom(t, srv, "198.51.100.99:40000")
	of := perimeterv1connect.NewRelayServiceClient(remoteHTTP(b.API.Pin, cert), "https://"+other)
	if _, err := of.FetchEntryChains(ctx, connect.NewRequest(&perimeterv1.FetchEntryChainsRequest{})); connect.CodeOf(err) != connect.CodeNotFound {
		t.Fatalf("from another address: %v", err)
	}
}

// With nothing changed, the feed sends the entry's part again every 30
// minutes, sent_at new (relay-entry-v1 §6); without the entry, nothing.
func TestRelayFeedEntryResend(t *testing.T) {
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
	if _, err := srv.Store.SetRelayEntry(ctx, "r1", true); err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	now := time.Now()
	clock := func() time.Time { mu.Lock(); defer mu.Unlock(); return now }
	addr, _ := serveRemoteFrom(t, srv, "198.51.100.20:40000", func(r *Remote) {
		r.now = clock
		r.Perimeter.Refresh = 10 * time.Millisecond
	})
	cert, err := DecodeClientCertificate([]byte(b.Cert))
	if err != nil {
		t.Fatal(err)
	}
	feed := perimeterv1connect.NewRelayServiceClient(remoteHTTP(b.API.Pin, cert), "https://"+addr)
	s, err := feed.WatchRelay(ctx, connect.NewRequest(&perimeterv1.WatchRelayRequest{Probe: true}))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if !s.Receive() || s.Msg().Entry == nil {
		t.Fatalf("no entry part: %v", s.Err())
	}
	sent := s.Msg().Entry.SentAt
	mu.Lock()
	now = now.Add(entryResend + time.Second)
	mu.Unlock()
	if !s.Receive() || s.Msg().Entry == nil || s.Msg().Entry.SentAt <= sent {
		t.Fatalf("no part again after %v: %v", entryResend, s.Err())
	}
}
