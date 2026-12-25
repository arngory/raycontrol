package rules

import (
	"net/netip"
	"os"
	"slices"
	"strings"
	"testing"
)

func TestRelayDestinations(t *testing.T) {
	r := relayRepo(t, 3, "cidr:198.51.100.0/24\ncidr:2001:db8::/32\n", "cidr:203.0.113.0/24\n")
	l := relayLists(t, r, "198.51.100.20")
	if d, err := l.Destinations(); d != nil || err != nil {
		t.Fatalf("before any lists: %+v %v", d, err)
	}
	if err := l.Mirror.Sync(t.Context()); err != nil {
		t.Fatal(err)
	}
	d, err := l.Destinations()
	if err != nil || d == nil {
		t.Fatalf("%+v %v", d, err)
	}
	want := []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24"), netip.MustParsePrefix("2001:db8::/32")}
	if d.Version != 3 || d.Country != "zz" || !slices.Equal(d.Nation, want) {
		t.Fatalf("%+v", d)
	}
	if !slices.Equal(d.Suffixes, []string{"v3.zz-inside-only.example"}) || len(d.Inside) != 0 {
		t.Fatalf("names %v, subnets %v", d.Suffixes, d.Inside)
	}
	// The providers' subnets stay out: they open no address by themselves.
	l.Mirror.mu.Lock()
	man := l.Mirror.cur().manifest
	l.Mirror.mu.Unlock()
	cdn, ok := man.Set("cdn-testcdn", FormText)
	if !ok {
		t.Fatal("no cdn text in the test's lists")
	}
	_, nets, err := l.text(cdn)
	if err != nil || len(nets) == 0 {
		t.Fatalf("the cdn text: %v %v", nets, err)
	}
	for _, p := range nets {
		if slices.Contains(d.Inside, p) || slices.Contains(d.Nation, p) {
			t.Errorf("%s of the provider is a destination", p)
		}
	}
	// The records, for the switch of §9.2: the bank's own, with its
	// provider's subnets beside it.
	recs, providers, err := l.Records(d)
	if err != nil || len(recs) != 1 || !slices.Equal(recs[0].Suffixes, []string{"bank.example"}) || !slices.Equal(recs[0].CDN, []string{"testcdn"}) ||
		!slices.Equal(recs[0].CIDR, []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}) || len(providers) != 1 || !slices.Equal(providers["testcdn"], nets) {
		t.Fatalf("records %+v, providers %v, %v", recs, providers, err)
	}
	if _, _, err := l.Records(&RelayDest{Version: 2, Country: "zz"}); err == nil {
		t.Fatal("the records of another version")
	}
	// A provider's text not there, or changed: no record at all.
	cdnPath := l.Mirror.filePath(cdn.SHA256)
	kept, err := os.ReadFile(cdnPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cdnPath, []byte("cidr:0.0.0.0/1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if recs, _, err := l.Records(d); err == nil || recs != nil {
		t.Fatalf("a changed provider's text: %+v", recs)
	}
	if err := os.WriteFile(cdnPath, kept, 0o600); err != nil {
		t.Fatal(err)
	}
	// A text that is not the manifest's, or gone: none of the version.
	in, _ := man.Set("zz-inside-only", FormText)
	path := l.Mirror.filePath(in.SHA256)
	if err := os.WriteFile(path, []byte("suffix:evil.example\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if d, err := l.Destinations(); d != nil || err == nil || !strings.Contains(err.Error(), "not the file") {
		t.Fatalf("a changed text: %+v %v", d, err)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if d, err := l.Destinations(); d != nil || err == nil {
		t.Fatalf("a missing text: %+v %v", d, err)
	}
	// An address in no country's set: nothing, and no error.
	l2 := relayLists(t, r, "192.0.2.1")
	if err := l2.Mirror.Sync(t.Context()); err != nil {
		t.Fatal(err)
	}
	if d, err := l2.Destinations(); d != nil || err != nil {
		t.Fatalf("no country: %+v %v", d, err)
	}
}
