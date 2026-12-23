package rules

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"
)

const (
	zzText = "cidr:198.51.100.0/24\n"
	yyText = "cidr:203.0.113.0/24\n"
)

// exitOf is the relay's way to a node's mirror, as FetchRules is.
func exitOf(m *Mirror) ExitFetch {
	return func(ctx context.Context, name string, version uint64, w io.Writer) error {
		f, err := m.OpenRelayFile(ctx, name, version)
		if errors.Is(err, ErrNoFile) {
			return ErrNoFile
		}
		if err != nil {
			return err
		}
		defer f.Close()
		_, err = io.Copy(w, f)
		return err
	}
}

// exitMirror is a node's mirror of r that keeps what need says, looked once.
func exitMirror(t *testing.T, r *testRepo, need *RelayNeed, tags ...string) *Mirror {
	t.Helper()
	m, _ := testMirror(t, r, tags...)
	m.Relays = func(context.Context) (RelayNeed, error) { return *need, nil }
	if err := m.Sync(t.Context()); err != nil {
		t.Fatal(err)
	}
	return m
}

// cutOff is a relay's lists whose GitHub answers 502 to everything.
func cutOff(t *testing.T, r *testRepo, exit ExitFetch) (*RelayLists, *testRepo) {
	t.Helper()
	gone := newTestRepo(t, r.epoch)
	gone.status = http.StatusBadGateway
	l := relayLists(t, gone, "198.51.100.20")
	l.Mirror.Exit = exit
	return l, gone
}

// onDisk are the names of the current version's files m has.
func onDisk(m *Mirror) []string { return kept(&RelayLists{Mirror: m}) }

// A relay GitHub does not answer takes the lists from the exit, whole, and
// finds its country; the exit then keeps that country's files only, and
// serves none of the relays' to its devices (relay-entry-v1 §8).
func TestRelayFromExit(t *testing.T) {
	ctx := t.Context()
	r := relayRepo(t, 3, zzText, yyText)
	need := &RelayNeed{All: true}
	exit := exitMirror(t, r, need, "ads")
	all := []string{"ads.entries.json", "ads.srs", "cdn-testcdn.txt", "country-yy.txt", "country-zz.txt", "yy-inside-only.txt",
		"zz-inside-only.entries.json", "zz-inside-only.txt"}
	if got := onDisk(exit); !slices.Equal(got, all) {
		t.Fatalf("the exit keeps %v", got)
	}
	l, _ := cutOff(t, r, exitOf(exit))
	if err := l.Mirror.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	if cc, why := l.Country(); cc != "zz" {
		t.Fatalf("country %q (%s)", cc, why)
	}
	if got := kept(l); !slices.Equal(got, relayKept) {
		t.Fatalf("the relay keeps %v", got)
	}
	st := l.Mirror.Status(ctx)
	if st.Timestamp == nil || st.ExitFetched.IsZero() || !st.Fetched.IsZero() {
		t.Fatalf("status %+v", st)
	}
	// What came from the exit holds over a restart.
	l.Mirror.load(ctx)
	if cur := l.Mirror.Current(); cur == nil || cur.Version != 3 {
		t.Fatalf("after a restart: %v", cur)
	}

	*need = RelayNeed{Countries: []string{"zz"}}
	if exit.Lacks(ctx) {
		t.Fatal("lacks files of a country it has")
	}
	if err := exit.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	if got, want := onDisk(exit), append([]string{"ads.entries.json", "ads.srs"}, relayKept...); !slices.Equal(got, want) {
		t.Fatalf("the exit keeps %v, want %v", got, want)
	}
	for _, f := range exit.Current().Files {
		for p, e := range exit.index {
			if e.sha == f.SHA256 && f.Tag() != "ads" {
				t.Fatalf("%s served to devices as %s", f.Name, p)
			}
		}
	}
	*need = RelayNeed{Countries: []string{"yy"}}
	if !exit.Lacks(ctx) {
		t.Fatal("does not lack another country's files")
	}
	*need = RelayNeed{}
	if err := exit.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	if got := onDisk(exit); !slices.Equal(got, []string{"ads.entries.json", "ads.srs"}) {
		t.Fatalf("with no relay the exit keeps %v", got)
	}
}

// The exit is trusted with nothing: a file, a manifest or a signature it
// changed, an endless answer and an older version are not taken, and the
// accepted version stays.
func TestRelayExitUntrusted(t *testing.T) {
	ctx := t.Context()
	r := relayRepo(t, 3, zzText, yyText)
	need := &RelayNeed{All: true}
	exit := exitMirror(t, r, need)
	good := exitOf(exit)
	bad := ""
	lie := func(ctx context.Context, name string, version uint64, w io.Writer) error {
		var b bytes.Buffer
		if err := good(ctx, name, version, &b); err != nil {
			return err
		}
		out := b.Bytes()
		if name == bad {
			out[len(out)/2] ^= 1
		}
		if bad == "endless "+name {
			for {
				if _, err := w.Write(make([]byte, 64<<10)); err != nil {
					return err
				}
			}
		}
		_, err := w.Write(out)
		return err
	}
	for _, name := range []string{ManifestName, ManifestKeySig(r.lists.id), "country-zz.txt", "zz-inside-only.txt", "endless " + ManifestName, "endless country-yy.txt"} {
		bad = name
		l, _ := cutOff(t, r, lie)
		if err := l.Mirror.Sync(ctx); err == nil {
			t.Fatalf("%s: taken", name)
		}
		if acc, _ := l.Mirror.accepted(ctx); acc.Version != 0 || l.Mirror.Current() != nil {
			t.Fatalf("%s: accepted %+v", name, acc)
		}
	}
	// A timestamp changed: the lists, signed by the lists key, are taken;
	// the look failed and the timestamp is not kept.
	bad = TimestampSig
	l, _ := cutOff(t, r, lie)
	if err := l.Mirror.Sync(ctx); err == nil {
		t.Fatal("a changed timestamp: no error")
	}
	if st := l.Mirror.Status(ctx); st.Manifest == nil || st.Timestamp != nil || !st.ExitFetched.IsZero() {
		t.Fatalf("a changed timestamp: %+v", st)
	}

	// Older than what the relay accepted.
	bad = ""
	newer := relayRepo(t, 4, zzText, yyText)
	l2 := relayLists(t, newer, "198.51.100.20")
	l2.Mirror.Exit = lie
	if err := l2.Mirror.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	newer.edit(func() { newer.status = http.StatusBadGateway })
	if err := l2.Mirror.Sync(ctx); err == nil || !strings.Contains(err.Error(), "older than 4 here") {
		t.Fatalf("an older version: %v", err)
	}
	if v := l2.Mirror.Current().Version; v != 4 {
		t.Fatalf("current %d after an older version", v)
	}
}

// The exit accepts a newer version while the relay takes one: the relay
// gets the rest of the one it began with.
func TestRelayExitMovesOn(t *testing.T) {
	ctx := t.Context()
	r := relayRepo(t, 3, zzText, yyText)
	exit := exitMirror(t, r, &RelayNeed{All: true})
	good := exitOf(exit)
	moved := false
	l, _ := cutOff(t, r, func(ctx context.Context, name string, version uint64, w io.Writer) error {
		err := good(ctx, name, version, w)
		if name == ManifestName && !moved {
			moved = true
			relayVersion(r, 4, zzText+"suffix:new.example\n", yyText, "")
			if err := exit.Sync(ctx); err != nil {
				t.Error(err)
			}
		}
		return err
	})
	// Version 3 whole; its timestamp is the exit's no more.
	if err := l.Mirror.Sync(ctx); !errors.Is(err, errExitLater) {
		t.Fatalf("the first look: %v", err)
	}
	if v := l.Mirror.Current(); v == nil || v.Version != 3 {
		t.Fatalf("after the first look: %v", v)
	}
	if err := l.Mirror.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	if v := l.Mirror.Current().Version; v != 4 {
		t.Fatalf("after the second look: %d", v)
	}
}

// While the exit has not brought the files yet it is asked every ExitRetry
// and GitHub is left to its own schedule; a file the exit lacks refuses no
// version.
func TestRelayExitSchedule(t *testing.T) {
	ctx := t.Context()
	r := relayRepo(t, 3, zzText, yyText)
	need := &RelayNeed{}
	exit := exitMirror(t, r, need)
	l, github := cutOff(t, r, exitOf(exit))
	m := l.Mirror
	now := time.Now()
	m.Now = func() time.Time { return now }
	look := func() time.Duration { return m.look(ctx, ctx, nil) }
	if w := look(); w != ExitRetry {
		t.Fatalf("the exit without the files: wait %v", w)
	}
	if h := github.hitsOf(); len(h) == 0 {
		t.Fatal("GitHub was not asked first")
	}
	if m.st.Pending == nil || m.st.Pending.Refused != "" {
		t.Fatalf("pending %+v", m.st.Pending)
	}
	now = now.Add(ExitRetry)
	look()
	if h := github.hitsOf(); len(h) != 0 {
		t.Fatalf("GitHub asked before its turn: %v", h)
	}
	*need = RelayNeed{All: true}
	if !exit.Lacks(ctx) {
		t.Fatal("the exit lacks nothing")
	}
	if err := exit.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	now = now.Add(ExitRetry)
	look()
	if cc, why := l.Country(); cc != "zz" {
		t.Fatalf("country %q (%s)", cc, why)
	}
	now = now.Add(HurryInterval)
	look()
	if h := github.hitsOf(); len(h) == 0 {
		t.Fatal("GitHub was not asked at its turn")
	}
}

// A version from the exit names no commit: when GitHub answers again a
// file still missing comes by the commit of its tag.
func TestRelayExitThenGitHub(t *testing.T) {
	ctx := t.Context()
	r := relayRepo(t, 3, zzText, yyText)
	exit := exitMirror(t, r, &RelayNeed{All: true})
	r.edit(func() { r.status = http.StatusBadGateway })
	l := relayLists(t, r, "198.51.100.20")
	l.Mirror.Exit = exitOf(exit)
	if err := l.Mirror.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	l.Mirror.Exit = nil
	r.edit(func() { r.status = 0 })
	// Another address on the same host: every country's text again.
	again := &RelayLists{Addr: netip.MustParseAddr("203.0.113.5"), Mirror: l.Mirror}
	l.Mirror.Want = again.want
	if err := l.Mirror.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	if cc, why := again.Country(); cc != "yy" {
		t.Fatalf("country %q (%s)", cc, why)
	}
}

// OpenRelayFile gives the files relays need by their names and nothing
// else; nothing at all while the mirror is off.
func TestOpenRelayFile(t *testing.T) {
	ctx := t.Context()
	r := relayRepo(t, 3, zzText, yyText)
	need := &RelayNeed{Countries: []string{"zz"}}
	m := exitMirror(t, r, need, "ads")
	open := func(name string, version uint64) error {
		f, err := m.OpenRelayFile(ctx, name, version)
		if err == nil {
			_ = f.Close()
		}
		return err
	}
	for _, name := range append([]string{ManifestName, ManifestKeySig(r.lists.id), TimestampName, TimestampSig}, relayKept...) {
		for _, v := range []uint64{0, 3} {
			if err := open(name, v); err != nil {
				t.Errorf("%s of %d: %v", name, v, err)
			}
		}
	}
	for _, name := range []string{"", ".", "..", "../state.json", "state.json", "ads.srs", "ads.entries.json", "zz-inside-only.srs", "manifest.json.0.minisig"} {
		if err := open(name, 0); !errors.Is(err, ErrNoFile) || errors.Is(err, ErrNotKept) {
			t.Errorf("%q: %v", name, err)
		}
	}
	if err := open("country-yy.txt", 0); !errors.Is(err, ErrNotKept) {
		t.Errorf("a file not kept: %v", err)
	}
	if err := open(ManifestName, 2); !errors.Is(err, ErrNoFile) {
		t.Errorf("a version not here: %v", err)
	}
	if err := m.Store.SetSetting(ctx, settingMirror, []byte("off")); err != nil {
		t.Fatal(err)
	}
	if err := open(ManifestName, 0); !errors.Is(err, ErrNoFile) {
		t.Errorf("with the mirror off: %v", err)
	}
}

// A file only relays need, wrong or not to be had, keeps no version from
// the node's own devices, and the relays' other files come all the same.
func TestRelayFilesHoldNothing(t *testing.T) {
	ctx := t.Context()
	for _, how := range []string{"tampered", "502"} {
		r := relayRepo(t, 3, zzText, yyText)
		m := exitMirror(t, r, &RelayNeed{All: true}, "ads")
		bad := ""
		if how == "tampered" {
			bad = "country-yy.txt"
		}
		relayVersion(r, 4, zzText+"suffix:new.example\n", yyText+"suffix:new.example\n", bad)
		if how == "502" {
			r.edit(func() { r.failSuffix = "/country-yy.txt" })
		}
		if err := m.Sync(ctx); err == nil || !strings.Contains(err.Error(), "for the relays") {
			t.Fatalf("%s: the look says %v", how, err)
		}
		if v := m.Current().Version; v != 4 || m.st.Pending != nil {
			t.Fatalf("%s: current %d, pending %+v", how, v, m.st.Pending)
		}
		if f := m.Field(ctx); len(f.Sets) != 1 || f.Manifest.Version != 4 {
			t.Fatalf("%s: the devices get %+v", how, f)
		}
		got := onDisk(m)
		if slices.Contains(got, "country-yy.txt") || how == "tampered" && !slices.Contains(got, "zz-inside-only.txt") {
			t.Fatalf("%s: kept %v", how, got)
		}
		r.edit(func() { r.failSuffix = "" })
		if how == "502" {
			if err := m.Sync(ctx); err != nil || !slices.Contains(onDisk(m), "country-yy.txt") {
				t.Fatalf("the next look: %v, kept %v", err, onDisk(m))
			}
		}
	}
}
