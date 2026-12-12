package statuslist

import (
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

func TestNextFetch(t *testing.T) {
	for cc, want := range map[string]time.Duration{
		"":                       24 * time.Hour,
		"no-cache":               24 * time.Hour,
		"max-age=3600":           time.Hour,
		"public, max-age=60":     10 * time.Minute,
		"max-age=0":              10 * time.Minute,
		"max-age=999999":         24 * time.Hour,
		"private,MAX-AGE=7200":   2 * time.Hour,
		"s-maxage=10":            24 * time.Hour,
		"max-age=99999999999":    24 * time.Hour,
		"max-age=abc":            24 * time.Hour,
		"max-age=3600, max-age=": time.Hour,
	} {
		h := http.Header{}
		if cc != "" {
			h.Set("Cache-Control", cc)
		}
		if got := NextFetch(h); got != want {
			t.Errorf("%q: %v, want %v", cc, got, want)
		}
	}
}

// A Fetcher of its own, with no store and no service, as on a relay host:
// it fetches, keeps the list on the disk with the fetch's time, and a new
// one over a fresh State reads it back before any fetch; a failure keeps
// the list and sets the retry.
func TestFetcherAlone(t *testing.T) {
	code, body := 200, `{"entries":{"abc123":{"status":"REVOKED"}}}`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(code)
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)
	now := time.Date(2026, 12, 12, 0, 0, 0, 0, time.UTC)
	f := Fetcher{State: new(State), Dir: filepath.Join(t.TempDir(), "relay"), Now: func() time.Time { return now },
		URL: srv.URL, AllowHTTP: true, HTTP: srv.Client()}
	if l, _ := f.List(); l != nil || !f.DueAt(now).Equal(now) {
		t.Fatal("a list from nowhere, or no fetch due")
	}
	if err := f.Fetch(t.Context()); err != nil {
		t.Fatal(err)
	}
	if l, at := f.List(); l == nil || !l.Revoked(big.NewInt(0xabc123)) || !at.Equal(now) {
		t.Fatalf("after the fetch: %v %v", l, at)
	}
	if got := f.DueAt(now); !got.Equal(now.Add(Interval)) {
		t.Fatalf("next due %v", got)
	}
	again := f
	again.State = new(State)
	again.Load()
	if l, at := again.List(); l == nil || !l.Revoked(big.NewInt(0xabc123)) || !at.Equal(now) {
		t.Fatalf("read back: %v %v", l, at)
	}
	code = 500
	if err := f.Fetch(t.Context()); err == nil {
		t.Fatal("a 500 taken")
	}
	if l, _ := f.List(); l == nil || f.Last().Err == "" || !f.DueAt(now).Equal(now.Add(retryWithList)) {
		t.Fatalf("after a failure: %v %+v", l, f.Last())
	}
	// Not Google's host over HTTPS: no request at all.
	strict := Fetcher{State: new(State), URL: srv.URL, HTTP: srv.Client()}
	if err := strict.Fetch(t.Context()); err == nil {
		t.Fatal("plain HTTP fetched without AllowHTTP")
	}
}

// On a relay host the list and its directory are the helper's group's to
// read: the modes given, whatever the umask.
func TestFetcherModes(t *testing.T) {
	old := syscall.Umask(0o077)
	t.Cleanup(func() { syscall.Umask(old) })
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"entries":{}}`))
	}))
	t.Cleanup(srv.Close)
	for _, c := range []struct{ file, dir, wantFile, wantDir os.FileMode }{
		{0, 0, 0o600, 0o700},
		{0o640, 0o750, 0o640, 0o750},
	} {
		dir := filepath.Join(t.TempDir(), "list")
		f := Fetcher{State: new(State), Dir: dir, FileMode: c.file, DirMode: c.dir, URL: srv.URL, AllowHTTP: true, HTTP: srv.Client()}
		if err := f.Fetch(t.Context()); err != nil {
			t.Fatal(err)
		}
		fi, err := os.Stat(f.Path())
		if err != nil || fi.Mode().Perm() != c.wantFile {
			t.Fatalf("file %v %v, want %v", fi.Mode(), err, c.wantFile)
		}
		if di, _ := os.Stat(dir); di.Mode().Perm() != c.wantDir {
			t.Fatalf("directory %v, want %v", di.Mode(), c.wantDir)
		}
	}
}
