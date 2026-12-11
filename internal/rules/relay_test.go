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
	texts := map[string][]byte{"country-zz.txt": []byte(zz), "country-yy.txt": []byte(yy)}
	// zz's inside-only records name the test CDN.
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
		slices.SortFunc(files, func(a, b any) int {
			return strings.Compare(a.(map[string]any)["name"].(string), b.(map[string]any)["name"].(string))
		})
		man["files"] = files
	})
	for name, b := range texts {
		f[name] = b
	}
	f["zz-inside-only.entries.json"] = entries
	r.release(version, f)
	r.timestamp(version, f[ManifestName])
	return r
}

func relayLists(t *testing.T, r *testRepo, addr string) *RelayLists {
	t.Helper()
	srv := httptest.NewServer(r)
	t.Cleanup(srv.Close)
	l := NewRelayLists(filepath.Join(t.TempDir(), "lists"), netip.MustParseAddr(addr), slog.New(slog.DiscardHandler))
	l.Mirror.Keys = r.lists.set(t, r.epoch)
	l.Mirror.Source = Source{Raw: srv.URL, Git: srv.URL, AllowHTTP: true}
	l.Mirror.HTTP = srv.Client()
	if err := l.Mirror.Store.SetSetting(context.Background(), settingMirror, []byte("on")); err != nil {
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
	if err := l.Mirror.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	if cc, why := l.Country(); cc != "zz" {
		t.Fatalf("country %q (%s)", cc, why)
	}
	if got := kept(l); !slices.Equal(got, []string{"cdn-testcdn.txt", "country-zz.txt", "zz-inside-only.entries.json", "zz-inside-only.txt"}) {
		t.Fatalf("kept %v", got)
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
