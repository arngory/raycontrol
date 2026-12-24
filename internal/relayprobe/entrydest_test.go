package relayprobe

import (
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"testing"

	perimeterv1 "github.com/arngory/raycontrol/internal/gen/raycontrol/perimeter/v1"
	"github.com/arngory/raycontrol/internal/relaydest"
	"github.com/arngory/raycontrol/internal/rules"
	"github.com/arngory/raycontrol/internal/statuslist"
)

// rayd relay writes the unattested class's destinations by its own lists:
// once a version, whatever the exit's mode; none for another country than
// the exit expects, for a mode the relay does not know, and for lists that
// do not read.
func TestEntryDestinations(t *testing.T) {
	dir := t.TempDir()
	version, reads := uint64(7), 0
	var bad error
	a := &EntryAttest{Path: filepath.Join(dir, "in.json"), Dest: filepath.Join(dir, "dest"), Exit: &chainExit{},
		List:  statuslist.Fetcher{State: &statuslist.State{}, Dir: dir, URL: "http://127.0.0.1:1/", AllowHTTP: true},
		Lists: func() (uint64, string, []string) { return version, "zz", nil },
		Destinations: func() (*rules.RelayDest, error) {
			reads++
			if bad != nil {
				return nil, bad
			}
			return &rules.RelayDest{Version: version, Country: "zz", Suffixes: []string{"bank.example"},
				Nation: []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}}, nil
		}}
	look := func(e *perimeterv1.RelayEntry) *relaydest.File {
		t.Helper()
		a.take(e, make([]byte, 16))
		a.look(t.Context())
		f, err := relaydest.Read(a.Dest)
		if err != nil {
			t.Fatal(err)
		}
		return f
	}
	open := func(f *relaydest.File) bool { return f.Country == "zz" && len(f.Nation) == 1 && len(f.Suffixes) == 1 }
	mode := func(m string) *perimeterv1.RelayEntryAttest { return &perimeterv1.RelayEntryAttest{Mode: m} }
	if f := look(&perimeterv1.RelayEntry{}); !open(f) || f.Version != 7 {
		t.Fatalf("the mode off: %+v", f)
	}
	st, _ := os.Stat(a.Dest)
	if look(&perimeterv1.RelayEntry{Attest: mode("strict")}); reads != 1 {
		t.Fatalf("the texts read %d times for one version", reads)
	}
	if st2, _ := os.Stat(a.Dest); !os.SameFile(st, st2) {
		t.Fatal("rewritten with nothing new")
	}
	version = 8
	if f := look(&perimeterv1.RelayEntry{Country: "zz"}); !open(f) || f.Version != 8 {
		t.Fatalf("a new version: %+v", f)
	}
	for what, e := range map[string]*perimeterv1.RelayEntry{"another country": {Country: "xx"}, "an unknown mode": {Attest: mode("later")}} {
		if f := look(e); f.Country != "" || len(f.Nation) != 0 || a.open() {
			t.Fatalf("%s: %+v", what, f)
		}
		if f := look(&perimeterv1.RelayEntry{}); !open(f) || !a.open() {
			t.Fatalf("after %s: %+v", what, f)
		}
	}
	version, bad = 9, errors.New("not the file of the manifest")
	if f := look(&perimeterv1.RelayEntry{}); f.Country != "" || len(f.Nation) != 0 {
		t.Fatalf("lists that do not read: %+v", f)
	}
	bad = nil
	if f := look(&perimeterv1.RelayEntry{}); !open(f) || f.Version != 9 {
		t.Fatalf("lists that read again: %+v", f)
	}
	// The exit's switch of §9.2: the records go with the rest while it is
	// on, and records that do not read leave the rest alone.
	noRec, nets := errors.New("not on the disk yet"), []netip.Prefix{netip.MustParsePrefix("203.0.113.0/24")}
	a.Records = func(d *rules.RelayDest) ([]relaydest.Record, map[string][]netip.Prefix, error) {
		if d.Version != 9 {
			t.Errorf("records of version %d", d.Version)
		}
		return []relaydest.Record{{Suffixes: []string{"bank.example"}, CDN: []string{"one"}}},
			map[string][]netip.Prefix{"one": nets}, noRec
	}
	if f := look(&perimeterv1.RelayEntry{Names: true}); !open(f) || len(f.Records) != 0 || len(f.CDN) != 0 {
		t.Fatalf("records that do not read: %+v", f)
	}
	noRec = nil
	// More than the kernel is given: as with the switch off.
	small := nets
	for i := range relaydest.MaxRanges {
		nets = append(nets, netip.PrefixFrom(netip.AddrFrom4([4]byte{100, byte(i >> 14), byte(i >> 6), byte(i << 2)}), 31))
	}
	if f := look(&perimeterv1.RelayEntry{Names: true}); !open(f) || len(f.Records) != 0 || !a.open() {
		t.Fatalf("too many subnets: %d records, open %v", len(f.Records), a.open())
	}
	nets = small
	if f := look(&perimeterv1.RelayEntry{Names: true}); !open(f) || len(f.Records) != 1 || len(f.CDN["one"]) != 1 {
		t.Fatalf("the switch on: %+v", f)
	}
	was := reads
	if look(&perimeterv1.RelayEntry{Names: true}); reads != was {
		t.Fatal("the texts read again with nothing new")
	}
	if f := look(&perimeterv1.RelayEntry{}); !open(f) || len(f.Records) != 0 || len(f.CDN) != 0 {
		t.Fatalf("the switch off: %+v", f)
	}
	// A write that failed closes the class until one that does not, though
	// what is wanted then is what was there before.
	path := a.Dest
	a.Dest = filepath.Join(dir, "none", "dest")
	a.take(&perimeterv1.RelayEntry{Names: true}, make([]byte, 16))
	if a.look(t.Context()); a.open() {
		t.Fatal("not written, and open")
	}
	a.Dest = path
	if f := look(&perimeterv1.RelayEntry{}); !open(f) || !a.open() {
		t.Fatalf("written again: %+v, open %v", f, a.open())
	}
}
