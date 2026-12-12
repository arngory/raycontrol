package rules

import (
	"context"
	"log/slog"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// relayRepo publishes a version with two countries' texts beside the test
// sets: zz holds 198.51.100.0/24, yy 203.0.113.0/24.
func relayRepo(t *testing.T, version uint64, zz, yy string) *testRepo {
	t.Helper()
	r := newTestRepo(t, 1)
	relayVersion(r, version, zz, yy, "")
	return r
}

// relayVersion releases a version of r with the countries' texts, zz's
// inside-only records naming the test CDN; the file named tamper is
// served with a byte changed.
func relayVersion(r *testRepo, version uint64, zz, yy, tamper string) {
	texts := map[string][]byte{"country-zz.txt": []byte(zz), "country-yy.txt": []byte(yy)}
	// Another country's inside-only set: never the zz relay's.
	yyInside := []byte("suffix:bank.yy\n")
	entries := []byte(`[{"android":[],"cdn":["testcdn"],"cidr":["192.0.2.0/24"],"cname":[],"id":"bank","name":"Bank",` +
		`"suffixes":["bank.example"],"windows":[]}]`)
	f := r.files(version, func(man map[string]any) {
		files := man["files"].([]any)
		for _, x := range files {
			if e := x.(map[string]any); e["name"] == "zz-inside-only.entries.json" {
				e["sha256"], e["size"] = sum(entries), len(entries)
			}
		}
		for name, b := range texts {
			cc := strings.TrimSuffix(strings.TrimPrefix(name, "country-"), ".txt")
			files = append(files, map[string]any{"form": FormText, "kind": KindCountry, "country": cc, "license": "CC-BY-SA-4.0",
				"name": name, "sha256": sum(b), "size": len(b)})
		}
		files = append(files, map[string]any{"form": FormText, "kind": KindInsideOnly, "country": "yy", "license": "CC-BY-SA-4.0",
			"name": "yy-inside-only.txt", "sha256": sum(yyInside), "size": len(yyInside)})
		slices.SortFunc(files, func(a, b any) int {
			return strings.Compare(a.(map[string]any)["name"].(string), b.(map[string]any)["name"].(string))
		})
		man["files"] = files
	})
	for name, b := range texts {
		f[name] = b
	}
	f["zz-inside-only.entries.json"] = entries
	f["yy-inside-only.txt"] = yyInside
	if tamper != "" {
		b := slices.Clone(f[tamper])
		b[0] ^= 1
		f[tamper] = b
	}
	r.release(version, f)
	r.timestamp(version, f[ManifestName])
}

func relayLists(t *testing.T, r *testRepo, addr string) *RelayLists {
	t.Helper()
	srv := httptest.NewServer(r)
	t.Cleanup(srv.Close)
	l := NewRelayLists(filepath.Join(t.TempDir(), "lists"), netip.MustParseAddr(addr), slog.New(slog.DiscardHandler))
	l.Mirror.Keys = r.lists.set(t, r.epoch)
	l.Mirror.Source = Source{Raw: srv.URL, Git: srv.URL, AllowHTTP: true}
	l.Mirror.HTTP = srv.Client()
	if err := l.Prepare(context.Background()); err != nil {
		t.Fatal(err)
	}
	return l
}

// kept are the names of the current version's files on the disk.
func kept(l *RelayLists) []string {
	m := l.Mirror
	m.mu.Lock()
	v := m.cur()
	m.mu.Unlock()
	var out []string
	for _, f := range v.manifest.Files {
		if m.haveFile(f) {
			out = append(out, f.Name)
		}
	}
	return out
}

// A relay takes the lists itself, its state in files (no store): its
// country is the set that holds its address, and it then keeps only that
// country's text, the text and records of its inside-only sets — no client
// form, nothing of another country (relay-entry-v1 §7.3, §8).
func TestRelayLists(t *testing.T) {
	ctx := t.Context()
	r := relayRepo(t, 3, "cidr:198.51.100.0/24\n", "cidr:203.0.113.0/24\nsuffix:example.yy\n")
	l := relayLists(t, r, "198.51.100.20")
	if cc, why := l.Country(); cc != "" || why != "no lists accepted yet" {
		t.Fatalf("before any lists: %q %q", cc, why)
	}
	if v, cc, tags := l.InsideOnly(); v != 0 || cc != "" || tags != nil {
		t.Fatalf("inside-only before any lists: %d %q %v", v, cc, tags)
	}
	if err := l.Mirror.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	if cc, why := l.Country(); cc != "zz" {
		t.Fatalf("country %q (%s)", cc, why)
	}
	if got := kept(l); !slices.Equal(got, []string{"cdn-testcdn.txt", "country-zz.txt", "zz-inside-only.entries.json", "zz-inside-only.txt"}) {
		t.Fatalf("kept %v", got)
	}
	// The entry's attested class: the country's inside-only sets, once
	// each whatever their forms; not another country's (yy's).
	if v, cc, tags := l.InsideOnly(); v != 3 || cc != "zz" || !slices.Equal(tags, []string{"zz-inside-only"}) {
		t.Fatalf("inside-only: %d %q %v", v, cc, tags)
	}
	// Its state is files: the accepted version, beside the mirror, not in
	// it — a mirror dropped whole keeps it.
	dir := filepath.Dir(l.Mirror.Dir)
	if _, err := os.Stat(filepath.Join(dir, "state", settingAccepted)); err != nil {
		t.Fatal(err)
	}
	l.Mirror.clear(ctx)
	if acc, err := l.Mirror.accepted(ctx); err != nil || acc.Version != 3 {
		t.Fatalf("accepted after the mirror's files went: %+v %v", acc, err)
	}

	// An address in no set: no country, with the reason; every country's
	// text stays.
	l2 := relayLists(t, r, "192.0.2.1")
	if err := l2.Mirror.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	if cc, why := l2.Country(); cc != "" || !strings.Contains(why, "in no country's set") {
		t.Fatalf("an address in no set: %q %q", cc, why)
	}
	if got := kept(l2); !slices.Equal(got, []string{"country-yy.txt", "country-zz.txt"}) {
		t.Fatalf("kept %v", got)
	}
	if v, cc, tags := l2.InsideOnly(); v != 0 || cc != "" || tags != nil {
		t.Fatalf("inside-only without a country: %d %q %v", v, cc, tags)
	}
}

// Sets that overlap name no country; a text with a line of neither kind is
// refused, not guessed at.
func TestRelayCountryStrict(t *testing.T) {
	ctx := t.Context()
	r := relayRepo(t, 3, "cidr:198.51.100.0/24\n", "cidr:198.51.100.0/25\n")
	l := relayLists(t, r, "198.51.100.20")
	_ = l.Mirror.Sync(ctx)
	if cc, why := l.Country(); cc != "" || !strings.Contains(why, "at once") {
		t.Fatalf("overlapping sets: %q %q", cc, why)
	}
	addr := netip.MustParseAddr("198.51.100.20")
	for _, text := range []string{"198.51.100.0/24\n", "cidr:198.51.100.0/33\n", "cidr:\n"} {
		if _, err := textHolds([]byte(text), addr); err == nil {
			t.Errorf("%q: no error", text)
		}
	}
	if ok, err := textHolds([]byte("cidr:2001:db8::/32\ncidr:198.51.100.0/24\nsuffix:a.example\n"), addr); !ok || err != nil {
		t.Fatalf("a text that holds it: %v %v", ok, err)
	}
}

var relayKept = []string{"cdn-testcdn.txt", "country-zz.txt", "zz-inside-only.entries.json", "zz-inside-only.txt"}

// A restart keeps the relay's files and its country: the country found is
// kept in the settings, and its text alone is checked again — the other
// countries' texts, gone since, are not needed (§8: "then only its own").
func TestRelayRestart(t *testing.T) {
	ctx := t.Context()
	r := relayRepo(t, 3, "cidr:198.51.100.0/24\n", "cidr:203.0.113.0/24\n")
	l := relayLists(t, r, "198.51.100.20")
	if err := l.Mirror.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	again := NewRelayLists(filepath.Dir(l.Mirror.Dir), l.Addr, slog.New(slog.DiscardHandler))
	again.Mirror.Keys = l.Mirror.Keys
	again.Mirror.load(ctx)
	if got := kept(again); !slices.Equal(got, relayKept) {
		t.Fatalf("kept after a restart %v", got)
	}
	if cc, why := again.Country(); cc != "zz" {
		t.Fatalf("country after a restart %q (%s)", cc, why)
	}
	// Another address: the kept country is not its own.
	other := NewRelayLists(filepath.Dir(l.Mirror.Dir), netip.MustParseAddr("203.0.113.5"), slog.New(slog.DiscardHandler))
	if c := other.lastCountry(); c != "" {
		t.Fatalf("the country of another address: %q", c)
	}

	// A new version where zz no longer holds the address: every country's
	// text again, and the country found anew.
	relayVersion(r, 4, "cidr:198.51.101.0/24\n", "cidr:198.51.100.0/24\n", "")
	if err := l.Mirror.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	if cc, why := l.Country(); cc != "yy" {
		t.Fatalf("country after the move %q (%s)", cc, why)
	}
	// yy's text is kept, zz's is not (a file of the same bytes as the
	// replaced version's stays while that one is kept, §4.3).
	if got := kept(l); !slices.Contains(got, "country-yy.txt") || slices.Contains(got, "country-zz.txt") {
		t.Fatalf("kept after the move %v", got)
	}
}

// A version whose relay files do not verify is refused whole, as a node
// refuses one: the complete version before it stays current and accepted.
func TestRelayRefusesIncomplete(t *testing.T) {
	ctx := t.Context()
	r := relayRepo(t, 3, "cidr:198.51.100.0/24\n", "cidr:203.0.113.0/24\n")
	l := relayLists(t, r, "198.51.100.20")
	if err := l.Mirror.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"zz-inside-only.txt", "cdn-testcdn.txt"} {
		relayVersion(r, 4, "cidr:198.51.100.0/24\n", "cidr:203.0.113.0/24\n", bad)
		if err := l.Mirror.Sync(ctx); err == nil {
			t.Fatalf("%s: no error", bad)
		}
		acc, err := l.Mirror.accepted(ctx)
		if err != nil || acc.Version != 3 || l.Mirror.Current().Version != 3 {
			t.Fatalf("%s: accepted %+v %v, current %d", bad, acc, err, l.Mirror.Current().Version)
		}
		if got := kept(l); !slices.Equal(got, relayKept) {
			t.Fatalf("%s: kept %v", bad, got)
		}
		r.edit(func() { delete(r.tags, TagName(r.epoch, 4)) })
		l.Mirror.mu.Lock()
		l.Mirror.st.Pending = nil
		l.Mirror.mu.Unlock()
	}
}
