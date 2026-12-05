package asn

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/maxmind/mmdbwriter"
	"github.com/maxmind/mmdbwriter/mmdbtype"

	"github.com/arngory/raycontrol/internal/roots"
	"github.com/arngory/raycontrol/internal/roots/rootstest"
)

// writeMMDB writes a database with one network and its record.
func writeMMDB(t *testing.T, path, kind, cidr string, rec mmdbtype.Map) {
	t.Helper()
	tree, err := mmdbwriter.New(mmdbwriter.Options{DatabaseType: kind, RecordSize: 24, IncludeReservedNetworks: true})
	if err != nil {
		t.Fatal(err)
	}
	_, network, _ := net.ParseCIDR(cidr)
	if err := tree.Insert(network, rec); err != nil {
		t.Fatal(err)
	}
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, err := tree.WriteTo(f); err != nil {
		t.Fatal(err)
	}
}

func ipinfoRecord(asn, name, cc string) mmdbtype.Map {
	return mmdbtype.Map{"asn": mmdbtype.String(asn), "as_name": mmdbtype.String(name), "country_code": mmdbtype.String(cc),
		"country": mmdbtype.String("Somewhere"), "network": mmdbtype.String("x")}
}

func TestDB(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "lite.mmdb")
	db := &DB{Path: path}
	if _, ok := db.Lookup(context.Background(), netip.MustParseAddr("203.0.113.9")); ok {
		t.Fatal("found in a missing file")
	}
	writeMMDB(t, path, "ipinfo_lite.mmdb", "203.0.113.0/24", ipinfoRecord("AS64500", "Example Net", "KZ"))
	info, ok := db.Lookup(context.Background(), netip.MustParseAddr("::ffff:203.0.113.9"))
	if !ok || info != (Info{ASN: 64500, Name: "Example Net", Country: "KZ"}) {
		t.Fatalf("lookup %+v %v", info, ok)
	}
	if _, ok := db.Lookup(context.Background(), netip.MustParseAddr("198.51.100.1")); ok {
		t.Fatal("found outside the networks")
	}
	if _, kind, ok := db.Built(); !ok || kind != "ipinfo_lite.mmdb" {
		t.Fatalf("built %q %v", kind, ok)
	}

	// Replaced by a GeoLite2 ASN layout: opened again at the next lookup.
	writeMMDB(t, path+".new", "GeoLite2-ASN", "203.0.113.0/24", mmdbtype.Map{
		"autonomous_system_number": mmdbtype.Uint32(64501), "autonomous_system_organization": mmdbtype.String("Geo Net")})
	os.Rename(path+".new", path)
	if info, ok := db.Lookup(context.Background(), netip.MustParseAddr("203.0.113.9")); !ok || info.ASN != 64501 || info.Name != "Geo Net" {
		t.Fatalf("after replacing: %+v %v", info, ok)
	}
	if _, _, err := Check(path); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(dir, "junk"), []byte("not a database"), 0o600)
	if _, _, err := Check(filepath.Join(dir, "junk")); err == nil {
		t.Fatal("junk passed the check")
	}
}

type fixed map[string]Info

func (f fixed) Lookup(_ context.Context, a netip.Addr) (Info, bool) {
	i, ok := f[a.String()]
	return i, ok
}

func TestChain(t *testing.T) {
	c := Chain{nil, fixed{"203.0.113.1": {ASN: 1}}, fixed{"203.0.113.1": {ASN: 2}, "203.0.113.2": {ASN: 3}}}
	if i, _ := c.Lookup(context.Background(), netip.MustParseAddr("203.0.113.1")); i.ASN != 1 {
		t.Fatal("first source does not win")
	}
	if i, _ := c.Lookup(context.Background(), netip.MustParseAddr("203.0.113.2")); i.ASN != 3 {
		t.Fatal("no fallback")
	}
	if _, ok := c.Lookup(context.Background(), netip.MustParseAddr("203.0.113.3")); ok {
		t.Fatal("found nowhere")
	}
	for in, want := range map[string]uint32{"AS13335": 13335, "13335": 13335, "AS0": 0, "": 0, "ASx": 0} {
		if n, _ := ParseASN(in); n != want {
			t.Errorf("ParseASN(%q) = %d", in, n)
		}
	}
	if Network(netip.MustParseAddr("203.0.113.77")).String() != "203.0.113.0/24" ||
		Network(netip.MustParseAddr("2001:db8:1:2::7")).String() != "2001:db8:1::/48" {
		t.Fatal("networks")
	}
}

// The API is asked about the network, never the address; with the token
// in a header; once per network.
func TestIPinfoAPI(t *testing.T) {
	var asked []string
	var calls atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		asked = append(asked, r.URL.Path)
		if r.Header.Get("Authorization") != "Bearer tok" || strings.Contains(r.URL.RawQuery, "tok") {
			http.Error(w, "token", http.StatusUnauthorized)
			return
		}
		if r.URL.Path == "/lite/198.51.100.0" {
			http.Error(w, "nothing", http.StatusNotFound)
			return
		}
		w.Write([]byte(`{"ip":"203.0.113.0","asn":"AS64502","as_name":"Api Net","country_code":"UZ","country":"Uzbekistan"}`))
	}))
	defer srv.Close()
	ctx := context.Background()
	// The node's roots decide: the test server's root is in none of them,
	// the system store does not count; root's extra file does.
	tr := rootstest.Use(t, roots.Settings{}, srv.Certificate())
	if _, err := (&IPinfo{Token: "tok", BaseURL: srv.URL}).Lookup(ctx, netip.MustParseAddr("203.0.113.0")); !roots.Verification(err) || tr.Status().Refused != 1 {
		t.Fatalf("a root not in the list: %v", err)
	}
	calls.Store(0)
	asked = nil
	rootstest.Use(t, roots.Settings{File: rootstest.File(t, srv.Certificate())})
	api := &API{Provider: &IPinfo{Token: "tok", BaseURL: srv.URL}}
	for range 3 {
		info, ok := api.Lookup(ctx, netip.MustParseAddr("203.0.113.200"))
		if !ok || info != (Info{ASN: 64502, Name: "Api Net", Country: "UZ"}) {
			t.Fatalf("lookup %+v %v", info, ok)
		}
	}
	if _, ok := api.Lookup(ctx, netip.MustParseAddr("198.51.100.9")); ok {
		t.Fatal("a failed lookup found something")
	}
	api.Lookup(ctx, netip.MustParseAddr("198.51.100.10")) // the failure is cached too
	for _, private := range []string{"10.1.2.3", "127.0.0.1", "192.168.0.1", "fe80::1"} {
		if _, ok := api.Lookup(ctx, netip.MustParseAddr(private)); ok {
			t.Fatalf("%s looked up", private)
		}
	}
	if calls.Load() != 2 || asked[0] != "/lite/203.0.113.0" || asked[1] != "/lite/198.51.100.0" {
		t.Fatalf("asked %v (%d calls)", asked, calls.Load())
	}
	if p := Providers["ipinfo"]("x", nil); p.Name() != "ipinfo" {
		t.Fatal("provider registry")
	}
}

// gate is a provider that counts its questions and holds each until
// released.
type gate struct {
	calls   atomic.Int32
	release chan struct{}
}

func (g *gate) Name() string { return "gate" }

func (g *gate) Lookup(ctx context.Context, network netip.Addr) (Info, error) {
	g.calls.Add(1)
	if g.release != nil {
		select {
		case <-g.release:
		case <-ctx.Done():
			return Info{}, ctx.Err()
		}
	}
	return Info{ASN: 64500}, nil
}

// Requests for one network while its question is out wait for that answer
// rather than ask again; one requester leaving does not fail the others,
// nor puts a failure in the cache.
func TestAPIOneQuestionPerNetwork(t *testing.T) {
	g := &gate{release: make(chan struct{})}
	api := &API{Provider: g}
	addr := netip.MustParseAddr("203.0.113.7")
	gone, cancel := context.WithCancel(context.Background())
	first := make(chan bool)
	go func() {
		_, ok := api.Lookup(gone, addr)
		first <- ok
	}()
	for g.calls.Load() == 0 {
		runtime.Gosched()
	}
	results := make(chan bool, 10)
	for range 10 {
		go func() {
			_, ok := api.Lookup(context.Background(), addr)
			results <- ok
		}()
	}
	cancel()
	<-first
	time.Sleep(50 * time.Millisecond) // the ten wait on the question
	close(g.release)
	for range 10 {
		if !<-results {
			t.Fatal("a waiting lookup failed")
		}
	}
	if n := g.calls.Load(); n != 1 {
		t.Fatalf("%d questions for one network", n)
	}
	if info, ok := api.Lookup(context.Background(), addr); !ok || info.ASN != 64500 || g.calls.Load() != 1 {
		t.Fatalf("cached %+v %v, %d questions", info, ok, g.calls.Load())
	}
}

// A full cache drops what has expired, then one network, rather than all.
func TestAPICacheBound(t *testing.T) {
	g := &gate{}
	now := time.Date(2026, 12, 5, 0, 0, 0, 0, time.UTC)
	api := &API{Provider: g, now: func() time.Time { return now }}
	ctx := context.Background()
	for i := range MaxCached + 1 {
		api.Lookup(ctx, netip.AddrFrom4([4]byte{11, byte(i >> 8), byte(i), 1}))
	}
	if n := len(api.cache); n != MaxCached {
		t.Fatalf("%d networks cached after %d", n, MaxCached+1)
	}
	now = now.Add(25 * time.Hour)
	api.Lookup(ctx, netip.MustParseAddr("203.0.113.7"))
	if n := len(api.cache); n != 1 {
		t.Fatalf("%d networks cached after all expired", n)
	}
}
