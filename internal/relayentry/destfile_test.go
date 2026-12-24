package relayentry

import (
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestDestFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "dest")
	f := &DestFile{Version: 7, Country: "zz", Suffixes: []string{"bank.example"},
		Inside: []netip.Prefix{netip.MustParsePrefix("198.51.100.0/25")},
		Nation: []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24"), netip.MustParsePrefix("2001:db8::/32")}}
	for _, f := range []*DestFile{f, {Version: 7, Country: "zz"}, {}} {
		if err := WriteDest(path, f); err != nil {
			t.Fatal(err)
		}
		if got, err := ReadDest(path); err != nil || !reflect.DeepEqual(got, f) {
			t.Fatalf("read back %+v %v, wrote %+v", got, err, f)
		}
	}
	if st, err := os.Stat(path); err != nil || st.Mode().Perm() != 0o640 {
		t.Fatalf("mode %v %v", st.Mode(), err)
	}
	d := f.Destinations()
	if !d.Name("a.bank.example") || !d.Addr(netip.MustParseAddr("198.51.100.1")) || !d.Country(netip.MustParseAddr("192.0.2.1")) ||
		d.Country(netip.MustParseAddr("198.51.100.1")) {
		t.Fatal("the file's destinations are not its lines'")
	}
	whole := destHead + "7 zz\nsuffix:bank.example\ninside:198.51.100.0/25\ncountry:192.0.2.0/24\nend\n"
	if _, err := parseDest(whole); err != nil {
		t.Fatal(err)
	}
	// Cut anywhere, it is not read: half a list is not a list.
	for n := range len(whole) {
		if _, err := parseDest(whole[:n]); err == nil {
			t.Fatalf("read when cut at %d", n)
		}
	}
	for _, bad := range []string{
		strings.Replace(whole, " 1 ", " 2 ", 1), strings.Replace(whole, "zz", "ZZ", 1), strings.Replace(whole, "zz", "-", 1),
		strings.Replace(whole, "bank.", "Bank.", 1), strings.Replace(whole, ".0/25", ".1/25", 1), strings.Replace(whole, "inside:", "cdn:", 1),
		strings.Replace(whole, "192.0.2.0/24", "::ffff:192.0.2.0/120", 1), strings.Replace(whole, "country:", "\ncountry:", 1),
	} {
		if _, err := parseDest(bad); err == nil {
			t.Errorf("read %q", bad)
		}
	}
}
