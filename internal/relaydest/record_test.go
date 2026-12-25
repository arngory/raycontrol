package relaydest

import (
	"net/netip"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func recordFile() *File {
	p := netip.MustParsePrefix
	return &File{Version: 7, Country: "zz", Suffixes: []string{"bank.example", "gov.example"}, Inside: []netip.Prefix{p("192.0.2.0/25")},
		Nation: []netip.Prefix{p("198.51.100.0/24")},
		Records: []Record{
			{Suffixes: []string{"bank.example"}, CNAMEs: []string{"bank.edge.example"}, CIDR: []netip.Prefix{p("192.0.2.0/25")}, CDN: []string{"one"}},
			{Suffixes: []string{"gov.example"}, CDN: []string{"one", "two"}},
		},
		CDN: map[string][]netip.Prefix{"one": {p("203.0.113.0/25"), p("2001:db8:1::/48")}, "two": {p("203.0.113.128/25")}}}
}

// The records come back from the file as they went in, and without them
// no name is listed.
func TestRecordFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "dest")
	want := recordFile()
	if err := Write(path, want); err != nil {
		t.Fatal(err)
	}
	got, err := Read(path)
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("%+v %v", got, err)
	}
	if r := got.Reach(); len(r) != 5 { // the bank's subnet, the country's, one's two and two's
		t.Fatalf("reach %v", r)
	}
	got.Records, got.CDN = nil, nil
	if d := got.Destinations(); d.Listed("bank.example") != nil || len(got.Reach()) != 2 {
		t.Fatal("listed with the switch off")
	}
	for _, bad := range []string{"name:a.example", "cname:a.example", "cidr:192.0.2.0/24", "via:one", "net:192.0.2.0/24", "cdn:",
		"cdn:one\ncdn:one", "record:\nvia:one", "record:", "record:\nrecord:\nname:a.example",
		strings.Repeat("record:\nname:a.example\n", maxRecords) + "record:\nname:a.example", "record:\nname:A.example"} {
		if _, err := parseDest(destHead + "7 zz\n" + bad + "\nend\n"); err == nil {
			t.Errorf("%q read", bad)
		}
	}
}

// A name goes by its own record alone (§9.2): the chain of its CNAMEs and
// the addresses are that record's, never another's.
func TestListed(t *testing.T) {
	d := recordFile().Destinations()
	bank, gov := d.Listed("Online.Bank.example."), d.Listed("gov.example")
	if bank == nil || gov == nil || bank == gov || d.Listed("evilbank.example") != nil || d.Listed("example") != nil || d.Listed("") != nil {
		t.Fatal("the records of names")
	}
	for _, c := range []struct {
		l       *Listed
		targets []string
		want    bool
	}{
		{bank, nil, true},
		{bank, []string{"www.bank.example.", "Bank.edge.example."}, true},
		{bank, []string{"a.bank.edge.example"}, false}, // exact
		{bank, []string{"other.edge.example"}, false},
		{bank, []string{"other.edge.example", "bank.edge.example"}, false},
		{bank, []string{"gov.example"}, false},
		{gov, []string{"bank.edge.example"}, false},
		{gov, []string{""}, false},
	} {
		if got := c.l.Follows(c.targets); got != c.want {
			t.Errorf("%v: %v", c.targets, got)
		}
	}
	for a, want := range map[string][2]bool{"192.0.2.1": {true, false}, "203.0.113.1": {true, true}, "203.0.113.200": {false, true},
		"2001:db8:1::1": {true, true}, "::ffff:203.0.113.1": {true, true}, "198.51.100.1": {false, false}, "192.0.2.200": {false, false}} {
		if x := netip.MustParseAddr(a); bank.Addr(x) != want[0] || gov.Addr(x) != want[1] {
			t.Errorf("%s: %v %v", a, bank.Addr(x), gov.Addr(x))
		}
	}
	// The switch opens names, not addresses.
	if d.Addr(netip.MustParseAddr("203.0.113.1")) {
		t.Fatal("a provider's address among the class's own")
	}
}
