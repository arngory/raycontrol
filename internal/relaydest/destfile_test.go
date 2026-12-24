package relaydest

import (
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"syscall"
	"testing"
)

func TestFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "dest")
	f := &File{Version: 7, Country: "zz", Suffixes: []string{"bank.example"},
		Inside: []netip.Prefix{netip.MustParsePrefix("198.51.100.0/25")},
		Nation: []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24"), netip.MustParsePrefix("2001:db8::/32")}}
	for _, f := range []*File{f, {Version: 7, Country: "zz"}, {}} {
		if err := Write(path, f); err != nil {
			t.Fatal(err)
		}
		if got, err := Read(path); err != nil || !reflect.DeepEqual(got, f) {
			t.Fatalf("read back %+v %v, wrote %+v", got, err, f)
		}
	}
	if st, err := os.Stat(path); err != nil || st.Mode().Perm() != 0o644 {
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

// What is not a regular file is refused at once, and one that did not
// change is not read again.
func TestReadChanged(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "dest")
	if err := Write(path, &File{Version: 7, Country: "zz"}); err != nil {
		t.Fatal(err)
	}
	f, seen, err := ReadChanged(path, nil)
	if err != nil || f == nil || f.Version != 7 {
		t.Fatalf("%+v %v", f, err)
	}
	if f, again, err := ReadChanged(path, seen); f != nil || again == nil || err != nil {
		t.Fatalf("unchanged: %+v %v", f, err)
	}
	if err := Write(path, &File{Version: 8, Country: "zz"}); err != nil {
		t.Fatal(err)
	}
	if f, _, err := ReadChanged(path, seen); err != nil || f == nil || f.Version != 8 {
		t.Fatalf("a new file: %+v %v", f, err)
	}
	link, pipe, large := filepath.Join(dir, "link"), filepath.Join(dir, "pipe"), filepath.Join(dir, "large")
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(pipe, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(large, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Truncate(large, maxDest+1); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{link, pipe, dir, large} {
		if f, err := Read(p); f != nil || err == nil {
			t.Errorf("%s read: %+v", filepath.Base(p), f)
		}
	}
}

// More than the readers take is not written: the file before stays.
func TestFileBound(t *testing.T) {
	path := filepath.Join(t.TempDir(), "dest")
	if err := Write(path, &File{Version: 7, Country: "zz"}); err != nil {
		t.Fatal(err)
	}
	large := &File{Version: 8, Country: "zz", Suffixes: slices.Repeat([]string{strings.Repeat("a", 60) + ".example"}, maxDest/70)}
	if err := Write(path, large); err == nil {
		t.Fatal("written")
	}
	if f, err := Read(path); err != nil || f.Version != 7 {
		t.Fatalf("%+v %v", f, err)
	}
}
