package statuslist

import (
	"math/big"
	"net/http"
	"net/http/httptest"
	"path/filepath"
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
