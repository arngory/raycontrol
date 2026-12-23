package api

import (
	"context"
	"slices"
	"testing"
	"time"

	"connectrpc.com/connect"

	nodev1 "github.com/arngory/raycontrol/internal/gen/raycontrol/node/v1"
	perimeterv1 "github.com/arngory/raycontrol/internal/gen/raycontrol/perimeter/v1"
	"github.com/arngory/raycontrol/internal/gen/raycontrol/perimeter/v1/perimeterv1connect"
	"github.com/arngory/raycontrol/internal/node"
	"github.com/arngory/raycontrol/internal/rules"
	"github.com/arngory/raycontrol/internal/store"
)

// What the exit keeps of the lists for its relays (relay-entry-v1 §8):
// nothing without an entry it lets run; everything until the relay says
// its country and for a day after a file it asked for in vain; then the
// countries said.
func TestRelayNeed(t *testing.T) {
	srv, sock, _ := startServer(t)
	ctx := t.Context()
	c := NewUnixClient(sock)
	for name, addr := range map[string]string{"r1": "198.51.100.20", "r2": "198.51.100.21"} {
		if _, err := c.AddRelay(ctx, connect.NewRequest(&nodev1.AddRelayRequest{Name: name, Address: addr})); err != nil {
			t.Fatal(err)
		}
	}
	now := time.Now()
	srv.NodeUpdate = &NodeUpdate{Now: func() time.Time { return now }}
	st := srv.Store
	want := func(what string, all bool, ccs ...string) {
		t.Helper()
		n, err := srv.RelayNeed(ctx)
		if err != nil || n.All != all || !slices.Equal(n.Countries, ccs) {
			t.Fatalf("%s: %+v %v", what, n, err)
		}
	}
	entry := func(name string, on bool) {
		t.Helper()
		if _, err := st.SetRelayEntry(ctx, name, on); err != nil {
			t.Fatal(err)
		}
	}
	says := func(name, cc string) {
		t.Helper()
		if err := st.PutRelayEntryReport(ctx, name, store.RelayEntryReport{State: "waiting", Reason: "x", Country: cc}); err != nil {
			t.Fatal(err)
		}
	}
	says("r1", "zz")
	want("no entry", false)
	entry("r1", true)
	want("r1 in zz", false, "zz")
	entry("r2", true)
	want("r2 has said nothing", true)
	says("r2", "yy")
	want("both", false, "zz", "yy")
	says("r2", "zz")
	want("one country", false, "zz")
	srv.relayEntry.miss("r1", now)
	want("a file r1 missed", true)
	now = now.Add(relayMissedFor)
	want("a day after", false, "zz")
	entry("r1", false)
	entry("r2", false)
	want("the entries off", false)
}

// FetchRules is for a relay whose entry the exit lets run, from its
// address, and at most maxRelayFetches at once; with the mirror off it
// finds nothing.
func TestFetchRulesRefusals(t *testing.T) {
	srv, sock, _ := startServer(t)
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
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
	srv.Rules = &rules.Mirror{Store: srv.Store, Dir: t.TempDir(), Relays: srv.RelayNeed}
	code := func(from string) connect.Code {
		t.Helper()
		addr, _ := serveRemoteFrom(t, srv, from)
		st, err := perimeterv1connect.NewRelayServiceClient(remoteHTTP(b.API.Pin, cert), "https://"+addr).
			FetchRules(ctx, connect.NewRequest(&perimeterv1.FetchRulesRequest{Name: rules.ManifestName}))
		if err != nil {
			t.Fatal(err)
		}
		defer st.Close()
		if st.Receive() {
			t.Fatal("an answer")
		}
		return connect.CodeOf(st.Err())
	}
	const at = "198.51.100.20:40000"
	if got := code(at); got != connect.CodeNotFound {
		t.Fatalf("with the entry off: %v", got)
	}
	if _, err := srv.Store.SetRelayEntry(ctx, "r1", true); err != nil {
		t.Fatal(err)
	}
	if got := code(at); got != connect.CodeNotFound {
		t.Fatalf("with the mirror off: %v", got)
	}
	var done []func()
	for range maxRelayFetches {
		d, err := srv.relayEntry.admitFetch("r1")
		if err != nil {
			t.Fatal(err)
		}
		done = append(done, d)
	}
	if got := code(at); got != connect.CodeResourceExhausted {
		t.Fatalf("one too many: %v", got)
	}
	if got := code("198.51.100.99:40000"); got != connect.CodeNotFound {
		t.Fatalf("from another address: %v", got)
	}
	done[0]()
	if got := code(at); got != connect.CodeNotFound {
		t.Fatalf("after one ended: %v", got)
	}
}
