//go:build rulesvector

package api_test

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"connectrpc.com/connect"

	"github.com/arngory/raycontrol/internal/api"
	nodev1 "github.com/arngory/raycontrol/internal/gen/raycontrol/node/v1"
	perimeterv1 "github.com/arngory/raycontrol/internal/gen/raycontrol/perimeter/v1"
	"github.com/arngory/raycontrol/internal/gen/raycontrol/perimeter/v1/perimeterv1connect"
	"github.com/arngory/raycontrol/internal/node"
	"github.com/arngory/raycontrol/internal/relayprobe"
	"github.com/arngory/raycontrol/internal/rules"
)

const vectorDir = "../rules/testdata/vectors/basic/expected"

// vectorHub serves niko-routes' vector as GitHub does the lists; looks
// counts a mirror's looks (timestamp.json asked for).
func vectorHub(t *testing.T, looks *atomic.Int64) rules.Source {
	t.Helper()
	const commit = "c4feec2b80b2fc597bf36f904f1f6fabf47ec1d6"
	pkt := func(s string) string { return fmt.Sprintf("%04x%s", len(s)+4, s) }
	refs := pkt("# service=git-upload-pack\n") + "0000" + pkt(commit+" HEAD\x00side-band-64k\n") + pkt(commit+" refs/tags/m0.1\n") + "0000"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		dir, name, _ := strings.Cut(strings.TrimPrefix(r.URL.Path, "/"), "/")
		if name == rules.TimestampName {
			looks.Add(1)
		}
		if dir == "info" && name == "refs" {
			_, _ = io.WriteString(w, refs)
			return
		}
		if (dir == commit || dir == rules.TimestampBranch(0)) && name == filepath.Base(name) {
			if b, err := os.ReadFile(filepath.Join(vectorDir, name)); err == nil {
				_, _ = w.Write(b)
				return
			}
		}
		http.NotFound(w, r)
	}))
	t.Cleanup(srv.Close)
	return rules.Source{Raw: srv.URL, Git: srv.URL, AllowHTTP: true}
}

// The lists' whole way through the exit (relay-entry-v1 §8, §11.3): a
// relay that GitHub does not answer takes them by FetchRules, over the
// remote API with its bundle's certificate, checks them itself and finds
// its country; the exit fetches for relays only once an entry may run, and
// only the reported country's after the report. A file gone from the
// exit's disk is NotFound, and the exit then keeps everything again.
func TestFetchRulesE2E(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	api.SetRulesPartForTest(t, 100) // the files take several parts
	srv, sock := api.StartServerForTest(t)
	st := srv.Store
	c := api.NewUnixClient(sock)
	_, err := c.CreateService(ctx, connect.NewRequest(&nodev1.CreateServiceRequest{Kind: "api", Name: "api"}))
	must(err)
	_, err = c.AddRelay(ctx, connect.NewRequest(&nodev1.AddRelayRequest{Name: "r1", Address: "198.51.100.20"}))
	must(err)
	br, err := srv.IssueRelayBundleForTest(ctx, &nodev1.IssueRelayBundleRequest{Name: "r1", ExitAddress: "203.0.113.7", Admin: []string{"192.0.2.7"}})
	must(err)
	b, err := node.DecodeRelayBundle(br.Bundle)
	must(err)
	cert, err := api.DecodeClientCertificate([]byte(b.Cert))
	must(err)
	srv.Rules = &rules.Mirror{Store: st, Dir: filepath.Join(t.TempDir(), "rules"), Source: vectorHub(t, new(atomic.Int64)), Relays: srv.RelayNeed}
	must(srv.Rules.SetEnabled(ctx, true))
	must(srv.Rules.Sync(ctx))
	files := func() []string {
		t.Helper()
		e, err := os.ReadDir(filepath.Join(srv.Rules.Dir, "f"))
		if err != nil && !os.IsNotExist(err) {
			t.Fatal(err)
		}
		var out []string
		for _, x := range e {
			for _, f := range srv.Rules.Current().Files {
				if f.SHA256 == x.Name() {
					out = append(out, f.Name)
				}
			}
		}
		slices.Sort(out)
		return out
	}
	if got := files(); len(got) != 0 {
		t.Fatalf("with no entry the exit keeps %v", got)
	}

	addr := api.ServeRemoteForTest(t, srv, "198.51.100.20:40000")
	exit := perimeterv1connect.NewRelayServiceClient(api.RemoteHTTPClient(b.API.Pin, cert), "https://"+addr)
	rs := &relayprobe.Server{Name: "r1", Log: slog.New(slog.DiscardHandler), Exit: exit, Rules: exit}
	gone := httptest.NewServer(http.NotFoundHandler())
	gone.Close()
	l := rules.NewRelayLists(t.TempDir(), netip.MustParseAddr("192.0.2.9"), slog.New(slog.DiscardHandler))
	l.Mirror.Source = rules.Source{Raw: gone.URL, Git: gone.URL, AllowHTTP: true}
	l.Mirror.Exit = rs.FetchRules
	must(l.Prepare(ctx))
	// The exit has the manifest: only its consent to the entry is missing.
	if err := rs.FetchRules(ctx, rules.ManifestName, 0, io.Discard); err != rules.ErrNoFile { //nolint:errorlint // the very error
		t.Fatalf("the manifest with the entry off: %v", err)
	}
	if err := l.Mirror.Sync(ctx); err == nil {
		t.Fatal("lists with the entry off")
	}

	_, err = st.SetRelayEntry(ctx, "r1", true)
	must(err)
	if err := l.Mirror.Sync(ctx); err == nil || !strings.Contains(err.Error(), "does not have it") {
		t.Fatalf("before the exit has the files: %v", err)
	}
	if !srv.Rules.Lacks(ctx) {
		t.Fatal("the exit lacks nothing")
	}
	must(srv.Rules.Sync(ctx))
	must(l.Mirror.Sync(ctx))
	cc, why := l.Country()
	if cc != "zz" {
		t.Fatalf("country %q (%s)", cc, why)
	}
	for _, f := range l.Mirror.Current().Files {
		got, err := os.ReadFile(filepath.Join(l.Mirror.Dir, "f", f.SHA256))
		if err != nil {
			continue
		}
		if want, err := os.ReadFile(filepath.Join(vectorDir, f.Name)); err != nil || string(got) != string(want) {
			t.Fatalf("%s is not the vector's: %v", f.Name, err)
		}
	}

	// The report of its country: from the miss a day ago on, that one's.
	_, err = rs.Exit.ReportEntry(ctx, connect.NewRequest(&perimeterv1.ReportEntryRequest{Entry: &perimeterv1.RelayEntryReport{
		State: "waiting", Reason: "the test", Port: 20443, Country: cc, At: time.Now().Unix()}}))
	must(err)
	if need, err := srv.RelayNeed(ctx); err != nil || !need.All {
		t.Fatalf("within a day of a miss: %+v %v", need, err)
	}
	srv.NodeUpdate = &api.NodeUpdate{Now: func() time.Time { return time.Now().Add(25 * time.Hour) }}
	if need, err := srv.RelayNeed(ctx); err != nil || need.All || !slices.Equal(need.Countries, []string{"zz"}) {
		t.Fatalf("after the report: %+v %v", need, err)
	}
	must(srv.Rules.Sync(ctx))
	want := []string{"cdn-testcdn.txt", "country-zz.txt"}
	if got := files(); len(got) == 0 || !slices.Contains(got, want[0]) || !slices.Contains(got, want[1]) {
		t.Fatalf("after the report the exit keeps %v", got)
	}

	f, ok := srv.Rules.Current().Set("country-zz", rules.FormText)
	if !ok {
		t.Fatal("no country-zz.txt in the vector")
	}
	must(os.Remove(filepath.Join(srv.Rules.Dir, "f", f.SHA256)))
	if err := rs.FetchRules(ctx, f.Name, 0, io.Discard); err != rules.ErrNoFile { //nolint:errorlint // the very error
		t.Fatalf("a file gone: %v", err)
	}
	if need, err := srv.RelayNeed(ctx); err != nil || !need.All {
		t.Fatalf("after a file gone: %+v %v", need, err)
	}
}

// A file a relay misses makes the exit's mirror look at GitHub at once,
// and no more than once an hour.
func TestFetchRulesLooks(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	srv, sock := api.StartServerForTest(t)
	c := api.NewUnixClient(sock)
	_, err := c.CreateService(ctx, connect.NewRequest(&nodev1.CreateServiceRequest{Kind: "api", Name: "api"}))
	must(err)
	_, err = c.AddRelay(ctx, connect.NewRequest(&nodev1.AddRelayRequest{Name: "r1", Address: "198.51.100.20"}))
	must(err)
	br, err := srv.IssueRelayBundleForTest(ctx, &nodev1.IssueRelayBundleRequest{Name: "r1", ExitAddress: "203.0.113.7", Admin: []string{"192.0.2.7"}})
	must(err)
	b, err := node.DecodeRelayBundle(br.Bundle)
	must(err)
	cert, err := api.DecodeClientCertificate([]byte(b.Cert))
	must(err)
	var ahead, looks atomic.Int64
	srv.NodeUpdate = &api.NodeUpdate{Now: func() time.Time { return time.Now().Add(time.Duration(ahead.Load())) }}
	srv.Rules = &rules.Mirror{Store: srv.Store, Dir: filepath.Join(t.TempDir(), "rules"), Source: vectorHub(t, &looks), Relays: srv.RelayNeed}
	must(srv.Rules.SetEnabled(ctx, true))
	run, stop := context.WithCancel(ctx)
	ended := make(chan struct{})
	go func() { srv.Rules.Run(run, nil); close(ended) }()
	defer func() { stop(); <-ended }()
	until := func(what string, ok func() bool) {
		t.Helper()
		for deadline := time.Now().Add(10 * time.Second); !ok(); time.Sleep(5 * time.Millisecond) {
			if time.Now().After(deadline) {
				t.Fatal(what)
			}
		}
	}
	until("no first look", func() bool { return !srv.Rules.Status(ctx).Checked.IsZero() })
	_, err = srv.Store.SetRelayEntry(ctx, "r1", true)
	must(err)
	exit := perimeterv1connect.NewRelayServiceClient(api.RemoteHTTPClient(b.API.Pin, cert), "https://"+api.ServeRemoteForTest(t, srv, "198.51.100.20:40000"))
	rs := &relayprobe.Server{Exit: exit, Rules: exit}
	const name = "country-zz.txt"
	fetch := func() error { return rs.FetchRules(ctx, name, 0, io.Discard) }
	if fetch() == nil {
		t.Fatal("a file before any look for it")
	}
	until("the miss made no look", func() bool { return fetch() == nil })
	f, _ := srv.Rules.Current().Set("country-zz", rules.FormText)
	must(os.Remove(filepath.Join(srv.Rules.Dir, "f", f.SHA256)))
	before := looks.Load()
	for range 20 {
		if fetch() == nil {
			t.Fatal("a file that is gone")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if n := looks.Load(); n != before {
		t.Fatalf("%d looks within the hour", n-before)
	}
	ahead.Store(int64(time.Hour))
	until("no look an hour later", func() bool { return fetch() == nil })
}
