package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"

	"github.com/arngory/raycontrol/internal/deploy"
	perimeterv1 "github.com/arngory/raycontrol/internal/gen/raycontrol/perimeter/v1"
	"github.com/arngory/raycontrol/internal/node"
	"github.com/arngory/raycontrol/internal/provision"
	"github.com/arngory/raycontrol/internal/relayentry"
	"github.com/arngory/raycontrol/internal/statuslist"
)

// fakeEntry is a relay host for rayctl relay entry: root's directory and
// rayd relay's are the test's, the units' runs are written down, and the
// exit takes whatever rayd relay would publish.
type fakeEntry struct {
	entryHost
	t       *testing.T
	out     bytes.Buffer
	at      time.Time
	ran     []string // what was done to the host, in order
	served  []relayentry.Digest
	exit    error               // the exit's answer to off
	told    []relayentry.Digest // what off told the exit to drop
	refuses bool                // the exit takes no new certificate
	broken  error               // what settle says
	units   bool                // the entry's units are on the host
}

func newFakeEntry(t *testing.T) *fakeEntry {
	t.Helper()
	dir := t.TempDir()
	f := &fakeEntry{t: t, at: time.Unix(1_800_000_000, 0)}
	attestDir := filepath.Join(dir, "attest")
	if err := os.Mkdir(attestDir, 0o750); err != nil {
		t.Fatal(err)
	}
	relay := entryRelay{
		bundle: node.RelayBundle{Name: "r1", Probe: &node.RelayProbe{Port: 30001}},
		snap: &perimeterv1.Snapshot{Spa: &perimeterv1.SPAParams{PortBase: 20000, PortRange: 1000}, Services: []*perimeterv1.Service{
			{Id: 1, Ports: []*perimeterv1.Port{{Proto: "tcp", Port: 25000}}},
			{Id: 65535, Local: true, Ports: []*perimeterv1.Port{{Proto: "tcp", Port: 2200}}},
			{Id: uint32(provision.RelayEntrySvc), Local: true, Ports: []*perimeterv1.Port{{Proto: "tcp", Port: 20443 + 20000}}},
		}},
	}
	f.entryHost = entryHost{
		dir: filepath.Join(dir, "etc", "relay-entry"), state: filepath.Join(dir, "state.json"), attest: attestDir,
		now: func() time.Time { return f.at }, out: &f.out, every: time.Millisecond, limit: 50 * time.Millisecond,
		here: func() error { return nil }, there: func() bool { return f.units },
		relay: func() (entryRelay, error) { return relay, nil },
		off: func(_ context.Context, _ node.RelayBundle, revoked []relayentry.Digest) error {
			f.did("tell the exit off")
			f.told = revoked
			return f.exit
		},
		addrs: func() ([]netip.Prefix, error) {
			return []netip.Prefix{netip.MustParsePrefix("198.51.100.20/24")}, nil
		},
		resolvers: func() ([]netip.Addr, error) { return []netip.Addr{netip.MustParseAddr("127.0.0.53")}, nil },
		portFree:  func(p uint16) bool { return p != 31000 },
		check:     func() error { return nil },
		install: func(_ entryRelay, p uint16) error {
			f.did(fmt.Sprintf("install %d", p))
			f.units = true
			f.start()
			return nil
		},
		remove: func() error { f.did("remove"); f.units = false; return nil },
		restart: func(units ...string) error {
			f.did("restart " + strings.Join(units, " "))
			f.start()
			return nil
		},
		settle: func(context.Context) error { return f.broken },
		drift:  func() bool { return false },
	}
	return f
}

func (f *fakeEntry) did(s string) { f.ran = append(f.ran, s) }

// start is a start of the units: the entry serves current.pem, rayd relay
// publishes what the settings say and the exit takes it.
func (f *fakeEntry) start() {
	_, der, err := readPair(f.file(entryCurrent))
	if err != nil {
		f.t.Fatalf("the entry started without its key: %v", err)
	}
	f.served = append(f.served, relayentry.CertDigest(der))
	c := f.read()
	if relayentry.CertDigest(c.Certs[0].DER) != relayentry.CertDigest(der) {
		f.t.Fatal("the entry serves another certificate than its settings say")
	}
	st := &relayentry.State{State: "on", Port: uint32(c.Port), Country: "yy", ListsVersion: 7, At: f.at.Unix(), ReportedAt: f.at.Unix()}
	if !f.refuses {
		for _, d := range c.Published(f.at) {
			st.Taken = append(st.Taken, relayentry.CertDigest(d))
		}
	}
	if err := relayentry.WriteState(f.state, st); err != nil {
		f.t.Fatal(err)
	}
}

func (f *fakeEntry) read() *relayentry.Conf {
	f.t.Helper()
	c, err := relayentry.ReadConf(f.file(entryConfFile))
	if err != nil {
		f.t.Fatal(err)
	}
	return c
}

func (f *fakeEntry) digests() (all []relayentry.Digest) {
	for _, x := range f.read().Certs {
		all = append(all, relayentry.CertDigest(x.DER))
	}
	return all
}

// keys are the certificates of the key files: current, spare, next.
func (f *fakeEntry) keys() (out []relayentry.Digest) {
	for _, n := range []string{entryCurrent, entrySpare, entryNext} {
		if fi, err := os.Stat(f.file(n)); err == nil {
			if fi.Mode().Perm() != 0o600 {
				f.t.Errorf("%s is %v", n, fi.Mode())
			}
			_, der, err := readPair(f.file(n))
			if err != nil {
				f.t.Fatal(err)
			}
			out = append(out, relayentry.CertDigest(der))
		}
	}
	return out
}

func (f *fakeEntry) do(args ...string) error {
	f.ran = nil
	f.out.Reset()
	return f.run(context.Background(), args)
}

func (f *fakeEntry) must(args ...string) {
	f.t.Helper()
	if err := f.do(args...); err != nil {
		f.t.Fatalf("relay entry %v: %v", args, err)
	}
}

// Every reason not to turn the entry on is found before anything changes
// on the relay, and none of the exit's either.
func TestRelayEntryOnRefuses(t *testing.T) {
	for name, c := range map[string]struct {
		edit func(*fakeEntry)
		args []string
		want string
	}{
		"443":             {nil, []string{"-port", "443"}, "443 and 80"},
		"forwarded":       {nil, []string{"-port", "25000"}, "forwards it"},
		"the SSH port":    {nil, []string{"-port", "2200"}, "SSH or its probe"},
		"the probe's":     {nil, []string{"-port", "30001"}, "probe endpoint"},
		"SPA's first":     {nil, []string{"-port", "20000"}, "SPA range"},
		"SPA's last":      {nil, []string{"-port", "20999"}, "SPA range"},
		"taken here":      {nil, []string{"-port", "31000"}, "taken on this host"},
		"65536":           {nil, []string{"-port", "65536"}, "1-65535"},
		"no such spare":   {nil, []string{"-spare", "/nonexistent"}, "no such file"},
		"private address": {nil, []string{"-public-addr", "10.0.0.1"}, "not a public IPv4"},
		"behind a NAT": {func(f *fakeEntry) {
			f.addrs = func() ([]netip.Prefix, error) { return []netip.Prefix{netip.MustParsePrefix("10.0.0.5/24")}, nil }
		}, nil, "-public-addr"},
		"its own resolver": {func(f *fakeEntry) {
			f.resolvers = func() ([]netip.Addr, error) { return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil }
		}, nil, "no nameserver"},
		"no relay": {func(f *fakeEntry) {
			f.relay = func() (entryRelay, error) { return entryRelay{}, errors.New("no relay") }
		}, nil, "no relay"},
		"a UID taken":     {func(f *fakeEntry) { f.check = func() error { return errors.New("UID 9101 is another's") } }, nil, "9101"},
		"an old exit":     {func(f *fakeEntry) { f.exit = connect.NewError(connect.CodeUnimplemented, nil) }, nil, "v0.37.6"},
		"an exit silent":  {func(f *fakeEntry) { f.exit = errors.New("timeout") }, nil, "does not answer"},
		"no port is free": {func(f *fakeEntry) { f.portFree = func(uint16) bool { return false } }, nil, "no free port"},
	} {
		f := newFakeEntry(t)
		if c.edit != nil {
			c.edit(f)
		}
		err := f.do(append([]string{"on"}, c.args...)...)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want %q", name, err, c.want)
		}
		if _, err := os.Stat(f.dir); !errors.Is(err, os.ErrNotExist) || slices.ContainsFunc(f.ran, func(s string) bool { return s != "tell the exit off" }) {
			t.Errorf("%s: changed the host: %v", name, f.ran)
		}
	}
}

// The entry turned on: two keys made here, root's alone, the port drawn
// clear of the relay's; again, it keeps both; off, nothing stays.
func TestRelayEntryOnOff(t *testing.T) {
	f := newFakeEntry(t)
	f.must("on")
	c := f.read()
	if !c.On || c.Port < entryPortFrom || c.Port > entryPortTo || len(c.Certs) != 2 || entryPortTaken(c.Port, entryRelay{snap: &perimeterv1.Snapshot{}}) != "" {
		t.Fatalf("the settings: %+v", c)
	}
	if !slices.Equal(f.keys(), f.digests()) {
		t.Fatal("the key files are not the settings'")
	}
	if fi, err := os.Stat(f.dir); err != nil || fi.Mode().Perm() != 0o700 {
		t.Fatalf("root's directory: %v %v", fi, err)
	}
	if want := []string{"tell the exit off", fmt.Sprintf("install %d", c.Port)}; !slices.Equal(f.ran, want) {
		t.Fatalf("did %v, want %v", f.ran, want)
	}
	if !strings.Contains(f.out.String(), fmt.Sprintf("entry on: port %d (TCP and UDP)", c.Port)) || !strings.Contains(f.out.String(), "relay set -entry on r1") {
		t.Fatalf("said: %s", f.out.String())
	}
	before := f.keys()
	// Again: the exit is not told off (its clients would lose the entry),
	// the port and the keys stay; the port it has is no obstacle.
	f.portFree = func(uint16) bool { return false }
	f.must("on")
	if !slices.Equal(f.ran, []string{fmt.Sprintf("install %d", c.Port)}) || !slices.Equal(f.keys(), before) || f.read().Port != c.Port {
		t.Fatalf("again: did %v, port %d", f.ran, f.read().Port)
	}
	if err := f.do("on", "-spare", f.file(entrySpare)); err == nil || !slices.Equal(f.keys(), before) {
		t.Fatalf("a spare for an entry that is on: %v", err)
	}
	f.portFree = func(uint16) bool { return true }
	f.must("on", "-port", "21000") // just past the SPA range
	f.must("on", "-port", "22222", "-public-addr", "198.51.100.77")
	if c := f.read(); c.Port != 22222 || c.PublicAddr != "198.51.100.77" || !slices.Equal(f.keys(), before) {
		t.Fatalf("another port: %+v", c)
	}

	f.must("off")
	if !slices.Equal(f.told, before) {
		t.Fatalf("the exit told to drop %v, not the keys gone %v", f.told, before)
	}
	if _, err := os.Stat(f.dir); !errors.Is(err, os.ErrNotExist) || !slices.Equal(f.ran, []string{"remove", "tell the exit off"}) {
		t.Fatalf("off: did %v, the directory: %v", f.ran, err)
	}
	// Off again, the exit away: still off, with a word on it, and rayd
	// relay left alone.
	f.exit = errors.New("timeout")
	f.must("off")
	if !slices.Equal(f.ran, []string{"tell the exit off"}) {
		t.Fatalf("off again: did %v", f.ran)
	}
	if !strings.Contains(f.out.String(), "the exit was not told") {
		t.Fatalf("said: %s", f.out.String())
	}
	for _, args := range [][]string{{"rotate-key"}, {"rotate-key", "-now"}, {"patch-age", "6"}, {"spare", "export", "-o", filepath.Join(t.TempDir(), "s")},
		{"boot-key", "add", strings.Repeat("ab", 32)}, {"status-list", "import", "f"}} {
		if err := f.do(args...); err == nil || !strings.Contains(err.Error(), "the entry is off") || len(f.ran) != 0 {
			t.Errorf("%v while off: %v, did %v", args, err, f.ran)
		}
	}
}

// An entry that does not come up the first time leaves the relay as it
// was; one that was on stays, with its keys.
func TestRelayEntryOnFails(t *testing.T) {
	f := newFakeEntry(t)
	f.broken = errors.New("rayd-relay-entry is failed")
	if err := f.do("on"); err == nil || !strings.Contains(err.Error(), "is off again") {
		t.Fatal(err)
	}
	if _, err := os.Stat(f.dir); !errors.Is(err, os.ErrNotExist) || !slices.Contains(f.ran, "remove") {
		t.Fatalf("left: %v, did %v", err, f.ran)
	}
	// The exit may have its port and certificates by now: told off again,
	// with both certificates to drop.
	if f.ran[len(f.ran)-1] != "tell the exit off" || len(f.told) != 2 || f.told[0] != f.served[0] {
		t.Fatalf("did %v, the exit told to drop %v", f.ran, f.told)
	}
	f.broken = nil
	f.must("on")
	keys := f.keys()
	f.broken = errors.New("rayd-relay-entry is failed")
	if err := f.do("on"); err == nil || slices.Contains(f.ran, "remove") || !slices.Equal(f.keys(), keys) {
		t.Fatalf("one that was on: %v, did %v", err, f.ran)
	}
}

// A host that is no relay (a node) is left alone by off too: it would
// get a relay's units.
func TestRelayEntryOffElsewhere(t *testing.T) {
	f := newFakeEntry(t)
	f.here = func() error { return errors.New("no relay") }
	if err := f.do("off"); err == nil || len(f.ran) != 0 {
		t.Fatalf("%v, did %v", err, f.ran)
	}
}

// Settings that do not read: off takes everything, and says that the
// leaked keys are forgotten.
func TestRelayEntryOffUnreadable(t *testing.T) {
	f := newFakeEntry(t)
	f.must("on")
	if err := os.WriteFile(f.file(entryConfFile), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	f.must("off")
	if _, err := os.Stat(f.dir); !errors.Is(err, os.ErrNotExist) || !slices.Contains(f.ran, "remove") || !strings.Contains(f.out.String(), "are forgotten") {
		t.Fatalf("%v, did %v: %s", err, f.ran, f.out.String())
	}
}

// A planned rotation: the new spare published and taken by the exit
// before the entry goes over to the old one; until then the entry serves
// the key it has. The old certificate stays 72 hours; no other rotation
// meanwhile.
func TestRelayEntryRotate(t *testing.T) {
	f := newFakeEntry(t)
	f.must("on")
	was := f.digests()
	f.served = nil

	// The exit does not take it: nothing is switched.
	f.refuses = true
	if err := f.do("rotate-key"); err == nil || !strings.Contains(err.Error(), "has not taken") {
		t.Fatal(err)
	}
	mid := f.digests()
	if len(mid) != 3 || !slices.Equal(mid[:2], was) || !slices.Equal(f.served, []relayentry.Digest{was[0]}) || !slices.Equal(f.keys(), mid) {
		t.Fatalf("switched before the exit took it: %v, served %v", mid, f.served)
	}
	// Again: from there on, with the same new spare.
	f.refuses, f.served = false, nil
	f.at = f.at.Add(time.Hour)
	f.must("rotate-key")
	now := f.digests()
	if want := []relayentry.Digest{was[1], mid[2], was[0]}; !slices.Equal(now, want) {
		t.Fatalf("certificates %v, want %v", now, want)
	}
	if c := f.read(); c.Certs[2].Until != f.at.Add(72*time.Hour).Unix() || len(c.Revoked) != 0 {
		t.Fatalf("the one taken off: until %d, revoked %v", c.Certs[2].Until, c.Revoked)
	}
	if !slices.Equal(f.served, []relayentry.Digest{was[0], was[1]}) || !slices.Equal(f.keys(), now[:2]) {
		t.Fatalf("served %v, key files %v", f.served, f.keys())
	}
	if want := []string{"restart " + deploy.RelayProbeUnit, "restart " + deploy.RelayEntryUnit + " " + deploy.RelayProbeUnit}; !slices.Equal(f.ran, want) {
		t.Fatalf("did %v", f.ran)
	}
	if err := f.do("rotate-key"); err == nil || !strings.Contains(err.Error(), "72 hours ago") || len(f.ran) != 0 {
		t.Fatalf("another within 72 hours: %v", err)
	}
	f.at = f.at.Add(72 * time.Hour)
	f.must("rotate-key")
	if got := f.digests(); len(got) != 3 || got[0] != now[1] || got[2] != now[0] {
		t.Fatalf("after 72 hours: %v", got)
	}
}

// rayd relay's word from before the new certificate was published is no
// word on it.
func TestRelayEntryRotateOldWord(t *testing.T) {
	f := newFakeEntry(t)
	f.must("on")
	first := f.digests()
	f.at = f.at.Add(time.Minute)
	f.restart = func(...string) error { return nil } // rayd relay does not come back
	if err := f.do("rotate-key"); err == nil || !strings.Contains(err.Error(), "said nothing") || f.digests()[0] != first[0] {
		t.Fatal(err)
	}
}

// A leaked key: the spare serves at once, whatever the exit says; the
// leaked one is taken back, a new spare made. In the middle of a planned
// rotation too.
func TestRelayEntryRotateNow(t *testing.T) {
	f := newFakeEntry(t)
	f.must("on")
	was := f.digests()
	f.refuses, f.served = true, nil
	f.must("rotate-key", "-now")
	now := f.digests()
	if len(now) != 2 || now[0] != was[1] || slices.Contains(was, now[1]) || !slices.Equal(f.read().Revoked, was[:1]) ||
		!slices.Equal(f.served, was[1:]) || !slices.Equal(f.keys(), now) {
		t.Fatalf("certificates %v of %v, revoked %v, served %v", now, was, f.read().Revoked, f.served)
	}
	// The helper restarts with it: it takes the certificate back by
	// root's file and ends the sessions there were.
	if len(f.ran) != 1 || !strings.Contains(f.ran[0], deploy.RelayEntrySockUnit) || !strings.HasPrefix(f.ran[0], "restart "+deploy.RelayEntryUnit) {
		t.Fatalf("did %v", f.ran)
	}
	// A planned one under way: its new spare becomes the spare.
	if err := f.do("rotate-key"); err == nil {
		t.Fatal("taken by an exit that takes none")
	}
	mid := f.digests()
	f.must("rotate-key", "-now")
	if got := f.digests(); !slices.Equal(got, mid[1:]) || !slices.Equal(f.read().Revoked, []relayentry.Digest{was[0], mid[0]}) {
		t.Fatalf("in a planned rotation: %v of %v", got, mid)
	}
	// One taken off as planned not long ago goes too: which of the two
	// leaked, nobody may know.
	f.refuses = false
	f.must("rotate-key")
	mid = f.digests()
	f.must("rotate-key", "-now")
	if got, revoked := f.digests(), f.read().Revoked; len(got) != 2 || got[0] != mid[1] || !slices.Contains(revoked, mid[0]) || !slices.Contains(revoked, mid[2]) {
		t.Fatalf("after a planned one: %v of %v, revoked %v", got, mid, revoked)
	}
	for range relayentry.MaxRevoked {
		f.must("rotate-key", "-now")
	}
	if n := len(f.read().Revoked); n != relayentry.MaxRevoked {
		t.Fatalf("%d revoked kept", n)
	}
}

// A leaked key stays taken back over off and on: the copy exported when
// it was the spare is refused, and the exit hears of it again.
func TestRelayEntryLeakedStays(t *testing.T) {
	f := newFakeEntry(t)
	f.must("on")
	out := filepath.Join(t.TempDir(), "spare.pem")
	f.must("spare", "export", "-o", out)
	spare := f.digests()[1]
	f.must("rotate-key")
	f.must("rotate-key", "-now")
	leaked := f.read().Revoked
	if !slices.Contains(leaked, spare) {
		t.Fatal("the exported key, current when it leaked, is not taken back")
	}
	f.must("off")
	if c := f.read(); c.On || len(c.Certs) != 0 || !slices.Equal(c.Revoked, leaked) || len(f.keys()) != 0 {
		t.Fatalf("off keeps %+v, keys %v", c, f.keys())
	}
	if f.line() != "" {
		t.Fatalf("off, and says %q", f.line())
	}
	if left, _ := os.ReadDir(f.dir); len(left) != 1 {
		t.Fatalf("off leaves %v", left)
	}
	if err := f.do("on", "-spare", out); err == nil || !strings.Contains(err.Error(), "taken back") || len(f.ran) != 0 {
		t.Fatalf("a leaked key again: %v", err)
	}
	f.must("on")
	if !slices.Equal(f.told, leaked) || !slices.Equal(f.read().Revoked, leaked) {
		t.Fatalf("on again: told %v, revoked %v, want %v", f.told, f.read().Revoked, leaked)
	}
}

// A command cut short between the settings and the key files (a power
// cut) is finished by the next one: the settings are the truth, and no
// key they name is lost at any step.
func TestRelayEntryKeysSettle(t *testing.T) {
	f := newFakeEntry(t)
	f.must("on")
	f.refuses = true
	_ = f.do("rotate-key")
	c := f.read()
	if len(c.Certs) != 3 {
		t.Fatal("no rotation under way")
	}
	files := map[string][]byte{}
	for _, n := range []string{entryCurrent, entrySpare, entryNext} {
		b, err := os.ReadFile(f.file(n))
		if err != nil {
			t.Fatal(err)
		}
		files[n] = b
	}
	leaked := relayentry.CertDigest(c.Certs[0].DER)
	c.Certs, c.Revoked = c.Certs[1:], []relayentry.Digest{leaked}
	want := []relayentry.Digest{relayentry.CertDigest(c.Certs[0].DER), relayentry.CertDigest(c.Certs[1].DER)}
	// What is on the disk after each write of settleKeys.
	for name, state := range map[string][3]string{
		"the settings alone":  {entryCurrent, entrySpare, entryNext},
		"the current written": {entrySpare, entrySpare, entryNext},
		"the spare too":       {entrySpare, entryNext, entryNext},
		"all of it":           {entrySpare, entryNext, ""},
	} {
		if err := relayentry.WriteConf(f.file(entryConfFile), c); err != nil {
			t.Fatal(err)
		}
		for i, n := range []string{entryCurrent, entrySpare, entryNext} {
			_ = os.Remove(f.file(n))
			if state[i] != "" {
				if err := os.WriteFile(f.file(n), files[state[i]], 0o600); err != nil {
					t.Fatal(err)
				}
			}
		}
		f.must("patch-age", "6")
		if got := f.keys(); !slices.Equal(got, want) {
			t.Errorf("%s: key files %v, want %v", name, got, want)
		}
	}
	// rotate-key -now cut short before the key files: done again, it is
	// finished, and the spare the clients have is not taken back too.
	for n, b := range files {
		if err := os.WriteFile(f.file(n), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	f.served = nil
	f.must("rotate-key", "-now")
	if got := f.digests(); !slices.Equal(got, want) || !slices.Equal(f.keys(), want) || !slices.Equal(f.read().Revoked, []relayentry.Digest{leaked}) ||
		!slices.Equal(f.served, want[:1]) {
		t.Fatalf("-now again after a cut: %v, revoked %v, served %v; want %v", got, f.read().Revoked, f.served, want)
	}
	// A key gone: said, nothing restarted.
	if err := os.Remove(f.file(entryCurrent)); err != nil {
		t.Fatal(err)
	}
	if err := f.do("patch-age", "7"); err == nil || !strings.Contains(err.Error(), "off, then on") || len(f.ran) != 0 {
		t.Fatalf("a key gone: %v, did %v", err, f.ran)
	}
}

// The spare leaves the host as a new file for root alone, and is the
// first certificate of the entry on a host installed anew.
func TestRelayEntrySpare(t *testing.T) {
	f := newFakeEntry(t)
	f.must("on")
	out := filepath.Join(t.TempDir(), "spare.pem")
	f.must("spare", "export", "-o", out)
	if fi, err := os.Stat(out); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("%v %v", fi, err)
	}
	if strings.Contains(f.out.String(), "PRIVATE") {
		t.Fatal("the key printed")
	}
	if err := f.do("spare", "export", "-o", out); err == nil {
		t.Fatal("over a file that is there")
	}
	spare := f.digests()[1]
	g := newFakeEntry(t)
	g.must("on", "-spare", out)
	if got := g.digests(); got[0] != spare || got[1] == spare || g.keys()[0] != spare {
		t.Fatalf("the entry on a new host: %v, want %v first", got, spare)
	}
}

// Root's own settings of the check of the phones: the helper restarts
// with them.
func TestRelayEntryPhones(t *testing.T) {
	f := newFakeEntry(t)
	f.must("on")
	k1, k2 := strings.Repeat("ab", 32), strings.Repeat("cd", 32)
	f.must("boot-key", "add", k1, "-name", "one")
	if !slices.Equal(f.ran, []string{"restart " + deploy.RelayEntrySockUnit}) {
		t.Fatalf("did %v", f.ran)
	}
	f.must("boot-key", "add", k2)
	f.must("boot-key", "add", k1, "-name", "another name")
	f.must("patch-age", "24")
	if c := f.read(); len(c.BootKeys) != 2 || c.BootKeys[0].Name != "another name" || c.BootKeys[1].SHA256.String() != k2 || c.PatchAge != 24 {
		t.Fatalf("%+v", c)
	}
	f.must("boot-key", "remove", k1)
	if c := f.read(); len(c.BootKeys) != 1 || c.BootKeys[0].SHA256.String() != k2 {
		t.Fatalf("%+v", c)
	}
	for _, args := range [][]string{{"boot-key", "remove", k1}, {"boot-key", "add", "xyz"}, {"boot-key", "add", k1, "-name", "a\nb"}, {"boot-key", "drop", k1},
		{"boot-key", "add"}, {"patch-age", "0"}, {"patch-age", "37"}, {"patch-age"}, {"patch-age", "x"}, {"rotate-key", "x"}, {"spare", "export"}, {"spare"},
		{"status-list"}, {"nonsense"}, {"off", "now"}, {"on", "x"}} {
		if err := f.do(args...); err == nil || len(f.ran) != 0 {
			t.Errorf("%v: %v, did %v", args, err, f.ran)
		}
	}
	if c := f.read(); len(c.BootKeys) != 1 || c.PatchAge != 24 {
		t.Fatalf("changed by a refused command: %+v", c)
	}
}

// Google's list from a file: checked, its time the file's, never over a
// newer one, never through a link rayd put there.
func TestRelayEntryImportList(t *testing.T) {
	f := newFakeEntry(t)
	f.must("on")
	src, dst := filepath.Join(t.TempDir(), "list.json"), filepath.Join(f.attest, statuslist.FileName)
	write := func(p, s string, at time.Time) {
		t.Helper()
		if err := os.WriteFile(p, []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(p, at, at); err != nil {
			t.Fatal(err)
		}
	}
	const list = `{"entries":{"2c8cdddfd5e03bfc":{"status":"REVOKED","reason":"KEY_COMPROMISE"}}}`
	write(src, `{"status":"none"}`, f.at)
	if err := f.do("status-list", "import", src); err == nil || len(f.ran) != 0 {
		t.Fatalf("no list of Google's: %v", err)
	}
	victim := filepath.Join(t.TempDir(), "victim")
	write(victim, "root's", f.at)
	if err := os.Symlink(victim, dst); err != nil {
		t.Fatal(err)
	}
	day := f.at.Add(-24 * time.Hour)
	write(src, list, day)
	f.must("status-list", "import", src)
	if b, _ := os.ReadFile(victim); string(b) != "root's" {
		t.Fatal("written through a link")
	}
	fi, err := os.Lstat(dst)
	if err != nil || fi.Mode() != 0o640 || !fi.ModTime().Equal(day) {
		t.Fatalf("the list: %v %v", fi, err)
	}
	if !slices.Equal(f.ran, []string{"restart " + deploy.RelayProbeUnit}) {
		t.Fatalf("did %v", f.ran)
	}
	if err := f.show(false); err != nil || !strings.Contains(f.out.String(), "revocations  file, 24h0m0s old") {
		t.Fatalf("%v: %s", err, f.out.String())
	}
	write(src, list, day.Add(-time.Hour))
	if err := f.do("status-list", "import", src); err == nil || !strings.Contains(err.Error(), "older than the list in use") {
		t.Fatalf("an older one: %v", err)
	}
	// A time ahead is now's: the list would never grow old.
	write(src, list, f.at.Add(1000*time.Hour))
	f.must("status-list", "import", src)
	if fi, _ := os.Lstat(dst); !fi.ModTime().Equal(f.at) {
		t.Fatalf("its time: %v", fi.ModTime())
	}
	// rayd relay's own fetch after it: Google's again.
	write(dst, `{"entries":{}}`, f.at)
	f.out.Reset()
	if err := f.show(false); err != nil || !strings.Contains(f.out.String(), "revocations  google") {
		t.Fatalf("%v: %s", err, f.out.String())
	}
}

// A file of a service's directory is read up to its bound, never past it.
func TestReadRegularMax(t *testing.T) {
	p := filepath.Join(t.TempDir(), "f")
	if err := os.WriteFile(p, []byte("12345"), 0o600); err != nil {
		t.Fatal(err)
	}
	if b, err := readRegularMax(p, 5); err != nil || string(b) != "12345" {
		t.Fatalf("at the bound: %q %v", b, err)
	}
	if b, err := readRegularMax(p, 4); err == nil {
		t.Fatalf("over it: %q", b)
	}
	if b, err := readRegular(p); err != nil || string(b) != "12345" {
		t.Fatalf("without one: %q %v", b, err)
	}
}

// The state as root sees it: rayd relay's word, its age, and nothing of
// it that a terminal would act on.
func TestRelayEntryShow(t *testing.T) {
	f := newFakeEntry(t)
	show := func(asJSON bool) string {
		t.Helper()
		f.out.Reset()
		if err := f.show(asJSON); err != nil {
			t.Fatal(err)
		}
		return f.out.String()
	}
	if s := show(false); !strings.HasPrefix(s, "entry off") || f.line() != "" {
		t.Fatalf("off: %s, %q", s, f.line())
	}
	f.must("on", "-port", "22222")
	s := show(false)
	for _, want := range []string{"entry        on\n", "port         22222 (TCP and UDP)", "country      yy", "lists        7,", " current\n", " spare\n",
		"patch age    12 months", "boot keys    none", "revocations  no list"} {
		if !strings.Contains(s, want) {
			t.Errorf("no %q:\n%s", want, s)
		}
	}
	if got := f.line(); got != "on, port 22222 (rayctl relay entry)" {
		t.Errorf("the line: %q", got)
	}
	if err := relayentry.WriteState(f.state, &relayentry.State{State: "waiting", Reason: "a\x1b[2Jb", At: f.at.Unix()}); err != nil {
		t.Fatal(err)
	}
	if s := show(false); strings.Contains(s, "\x1b") || !strings.Contains(s, "waiting (a?[2Jb)") {
		t.Errorf("a reason with an escape: %q", s)
	}
	if s := show(true); !strings.Contains(s, `"state": "waiting"`) || strings.Contains(s, "\x1b") {
		t.Errorf("-json: %s", s)
	}
	// encoding/json leaves C1 controls as they are: CSI among them.
	if err := relayentry.WriteState(f.state, &relayentry.State{State: "\u009b2J", Reason: "\u009b", Country: "\u009b", At: f.at.Unix()}); err != nil {
		t.Fatal(err)
	}
	if s := show(true) + show(false); strings.Contains(s, "\u009b") {
		t.Errorf("a C1 control: %q", s)
	}
	// As large as rayd likes: not read into root's memory.
	if err := os.Truncate(f.state, 1<<40); err != nil {
		t.Fatal(err)
	}
	if s := show(false); !strings.Contains(s, "has said nothing yet") {
		t.Errorf("a huge state file: %s", s)
	}
	if err := relayentry.WriteState(f.state, &relayentry.State{State: "waiting", At: f.at.Unix()}); err != nil {
		t.Fatal(err)
	}
	f.at = f.at.Add(3 * time.Minute)
	if s := show(false); !strings.Contains(s, "unknown (rayd relay has said nothing since") {
		t.Errorf("an old word: %s", s)
	}
	f.drift = func() bool { return true }
	if s := show(false); !strings.Contains(s, "rayctl relay entry on again") {
		t.Errorf("another unit needed: %s", s)
	}
}
