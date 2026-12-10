package appattest

import (
	"bytes"
	"context"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const goodList = `{"entries":{"abc123":{"status":"REVOKED","reason":"KEY_COMPROMISE"},"12345":{"status":"SUSPENDED"}}}`

// listServer serves what body returns, counting requests.
type listServer struct {
	*httptest.Server
	n      atomic.Int32
	body   func() (int, string)
	header http.Header
}

func newListServer(t *testing.T, body func() (int, string)) *listServer {
	ls := &listServer{body: body, header: http.Header{}}
	ls.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ls.n.Add(1)
		for k, v := range ls.header {
			w.Header()[k] = v
		}
		code, b := ls.body()
		w.WriteHeader(code)
		_, _ = w.Write([]byte(b))
	}))
	t.Cleanup(ls.Close)
	return ls
}

func (e *env) pointAt(ls *listServer) {
	e.svc.URL, e.svc.AllowHTTP, e.svc.HTTP = ls.URL, true, ls.Client()
}

// No request leaves while the mode is off: not a fetch by hand, not a round
// of the loop; with the mode on, one.
func TestNoRequestWhileOff(t *testing.T) {
	e := newEnv(t)
	ls := newListServer(t, func() (int, string) { return 200, goodList })
	e.pointAt(ls)
	if err := e.svc.FetchRevocations(ctx); err == nil {
		t.Fatal("a fetch with the mode off")
	}
	e.svc.look(ctx)
	e.svc.Kick()
	if ls.n.Load() != 0 {
		t.Fatalf("%d requests with the mode off", ls.n.Load())
	}
	if l, _ := e.svc.Revocations(); l != nil {
		t.Fatal("a list from nowhere")
	}
	e.mode(ModeConsider)
	e.svc.look(ctx)
	if ls.n.Load() != 1 {
		t.Fatalf("%d requests with the mode on", ls.n.Load())
	}
	l, fetched := e.svc.Revocations()
	if l == nil || !fetched.Equal(e.clk.now()) || !l.Revoked(big.NewInt(0xabc123)) || !l.Revoked(big.NewInt(12345)) || l.Revoked(big.NewInt(1)) {
		t.Fatalf("the list: %v %v", l, fetched)
	}
	// Off again: the loop asks nothing more, even when the list is old.
	e.mode(ModeOff)
	e.clk.add(3 * 24 * time.Hour)
	e.svc.look(ctx)
	if ls.n.Load() != 1 {
		t.Fatalf("%d requests after the mode went off", ls.n.Load())
	}
}

// The list is fetched once a day, not on every round; a Cache-Control
// shorter than a day brings the next sooner, never under ten minutes.
func TestFetchSchedule(t *testing.T) {
	e := newEnv(t)
	ls := newListServer(t, func() (int, string) { return 200, goodList })
	e.pointAt(ls)
	e.mode(ModeConsider)
	e.svc.look(ctx)
	e.clk.add(23 * time.Hour)
	e.svc.look(ctx)
	if ls.n.Load() != 1 {
		t.Fatalf("a request before the day: %d", ls.n.Load())
	}
	e.clk.add(time.Hour)
	e.svc.look(ctx)
	if ls.n.Load() != 2 {
		t.Fatalf("no request after the day: %d", ls.n.Load())
	}
	ls.header.Set("Cache-Control", "public, max-age=3600")
	e.clk.add(24 * time.Hour)
	e.svc.look(ctx) // 3: its answer says an hour
	e.clk.add(59 * time.Minute)
	e.svc.look(ctx)
	if ls.n.Load() != 3 {
		t.Fatalf("a request before max-age: %d", ls.n.Load())
	}
	e.clk.add(time.Minute)
	e.svc.look(ctx)
	if ls.n.Load() != 4 {
		t.Fatalf("no request at max-age: %d", ls.n.Load())
	}
}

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
		if got := nextFetch(h); got != want {
			t.Errorf("%q: %v, want %v", cc, got, want)
		}
	}
}

// A fetch that fails, or a body that is no list, keeps the list the node
// had; so does the disk's.
func TestFailedFetchKeepsTheList(t *testing.T) {
	e := newEnv(t)
	var code = 200
	var body = goodList
	ls := newListServer(t, func() (int, string) { return code, body })
	e.pointAt(ls)
	e.mode(ModeConsider)
	if err := e.svc.FetchRevocations(ctx); err != nil {
		t.Fatal(err)
	}
	first, at := e.svc.Revocations()
	disk, err := os.ReadFile(e.svc.listPath())
	if err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct {
		code int
		body string
	}{
		"500":             {500, "oops"},
		"not json":        {200, "<html>"},
		"no entries":      {200, `{"x":1}`},
		"entry no status": {200, `{"entries":{"ab":{}}}`},
		"not a serial":    {200, `{"entries":{"zz":{"status":"REVOKED"}}}`},
		"too big":         {200, `{"entries":{},"pad":"` + strings.Repeat("a", 16<<20) + `"}`},
	} {
		code, body = c.code, c.body
		e.clk.add(time.Minute)
		if err := e.svc.FetchRevocations(ctx); err == nil {
			t.Errorf("%s: no error", name)
		}
		if l, f := e.svc.Revocations(); l != first || !f.Equal(at) {
			t.Errorf("%s: the list changed", name)
		}
		if b, _ := os.ReadFile(e.svc.listPath()); !bytes.Equal(b, disk) {
			t.Errorf("%s: the file changed", name)
		}
	}
	// A good one after them replaces it.
	code, body = 200, `{"entries":{"ff":{"status":"REVOKED"}}}`
	if err := e.svc.FetchRevocations(ctx); err != nil {
		t.Fatal(err)
	}
	if l, _ := e.svc.Revocations(); l == first || !l.Revoked(big.NewInt(0xff)) || l.Revoked(big.NewInt(0xabc123)) {
		t.Fatal("not replaced")
	}
}

// After a failure the next try comes in five minutes while there is no
// list, in an hour once there is one.
func TestRetryAfterFailure(t *testing.T) {
	e := newEnv(t)
	code := 500
	ls := newListServer(t, func() (int, string) { return code, goodList })
	e.pointAt(ls)
	e.mode(ModeConsider)
	e.svc.look(ctx)
	e.clk.add(4 * time.Minute)
	e.svc.look(ctx)
	if ls.n.Load() != 1 {
		t.Fatalf("a retry before five minutes: %d", ls.n.Load())
	}
	e.clk.add(time.Minute)
	code = 200
	e.svc.look(ctx)
	if ls.n.Load() != 2 {
		t.Fatalf("no retry at five minutes: %d", ls.n.Load())
	}
	if l, _ := e.svc.Revocations(); l == nil {
		t.Fatal("no list")
	}
	e.clk.add(24 * time.Hour)
	code = 503
	e.svc.look(ctx)
	e.clk.add(59 * time.Minute)
	e.svc.look(ctx)
	if ls.n.Load() != 3 {
		t.Fatalf("a retry before an hour with a list: %d", ls.n.Load())
	}
	e.clk.add(time.Minute)
	code = 200
	e.svc.look(ctx)
	if ls.n.Load() != 4 {
		t.Fatalf("no retry at an hour: %d", ls.n.Load())
	}
}

// The last good list is kept on the disk, 0600 in a 0700 directory, with
// the fetch's time; a restart reads it, and one that does not parse is
// not used.
func TestListKeptOnDisk(t *testing.T) {
	e := newEnv(t)
	ls := newListServer(t, func() (int, string) { return 200, goodList })
	e.pointAt(ls)
	e.mode(ModeConsider)
	if err := e.svc.FetchRevocations(ctx); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(e.svc.listPath())
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("file: %v %v", fi, err)
	}
	if di, _ := os.Stat(e.svc.Dir); di.Mode().Perm() != 0o700 {
		t.Fatalf("directory %v", di.Mode())
	}
	if ents, _ := os.ReadDir(e.svc.Dir); len(ents) != 1 {
		t.Fatalf("files: %v", ents)
	}
	// A restart: the list is there before any fetch, and the mode off or
	// on no request is made by Load.
	again := &Service{Store: e.st, Dir: e.svc.Dir, Now: e.clk.now, URL: ls.URL, AllowHTTP: true}
	n := ls.n.Load()
	if err := again.Load(ctx); err != nil {
		t.Fatal(err)
	}
	l, fetched := again.Revocations()
	if l == nil || !l.Revoked(big.NewInt(0xabc123)) || !fetched.Equal(e.clk.now()) || ls.n.Load() != n {
		t.Fatalf("after a restart: %v %v", l, fetched)
	}
	// With it on disk a registration is not refused for want of a list, and
	// a day old it is fetched again by the first round.
	e.clk.add(25 * time.Hour)
	again.look(ctx)
	if ls.n.Load() != n+1 {
		t.Fatalf("an old list from the disk is not fetched again: %d", ls.n.Load())
	}
	// A file that is no list is no list.
	if err := os.WriteFile(e.svc.listPath(), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	bad := &Service{Store: e.st, Dir: e.svc.Dir, Now: e.clk.now}
	if err := bad.Load(ctx); err != nil {
		t.Fatal(err)
	}
	if l, _ := bad.Revocations(); l != nil {
		t.Fatal("a broken file is used")
	}
}

// What is at the path is read only if it is a plain file: not a directory,
// not a link, even to a good list.
func TestListNotReadThroughALinkOrDirectory(t *testing.T) {
	e := newEnv(t)
	good := filepath.Join(t.TempDir(), "good.json")
	if err := os.WriteFile(good, []byte(goodList), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(e.svc.Dir, 0o700); err != nil {
		t.Fatal(err)
	}
	// The same list as a plain file is read: the test's other side.
	if err := os.WriteFile(e.svc.listPath(), []byte(goodList), 0o600); err != nil {
		t.Fatal(err)
	}
	plain := &Service{Store: e.st, Dir: e.svc.Dir, Now: e.clk.now}
	if err := plain.Load(ctx); err != nil {
		t.Fatal(err)
	}
	if l, _ := plain.Revocations(); l == nil {
		t.Fatal("a plain file is not read")
	}
	for name, make := range map[string]func() error{
		"link":      func() error { return os.Symlink(good, e.svc.listPath()) },
		"directory": func() error { return os.Mkdir(e.svc.listPath(), 0o700) },
	} {
		if err := os.RemoveAll(e.svc.listPath()); err != nil {
			t.Fatal(err)
		}
		if err := make(); err != nil {
			t.Fatal(err)
		}
		s := &Service{Store: e.st, Dir: e.svc.Dir, Now: e.clk.now}
		if err := s.Load(ctx); err != nil {
			t.Fatal(err)
		}
		if l, _ := s.Revocations(); l != nil {
			t.Errorf("a %s in the file's place is read", name)
		}
	}
}

// Only Google's hosts over HTTPS, as the default; a redirect elsewhere is
// refused.
func TestURLs(t *testing.T) {
	s := &Service{}
	for u, want := range map[string]bool{
		StatusURL:                                 true,
		"https://android.googleapis.com/x":        true,
		"https://evil.example/attestation/status": false,
		"http://android.googleapis.com/x":         false,
		"https://googleapis.com.evil.example/":    false,
	} {
		r, _ := http.NewRequest("GET", u, nil)
		if got := s.urlOK(r.URL); got != want {
			t.Errorf("%s: %v", u, got)
		}
	}
	if s.listURL() != StatusURL {
		t.Fatal(s.listURL())
	}
	s.URL = "http://x"
	if err := s.FetchRevocations(ctx); err == nil {
		t.Fatal("fetch with the mode off")
	}
}

func TestHTTPNotAllowedByDefault(t *testing.T) {
	e := newEnv(t)
	ls := newListServer(t, func() (int, string) { return 200, goodList })
	e.svc.URL = ls.URL // plain HTTP, AllowHTTP not set
	e.mode(ModeConsider)
	if err := e.svc.FetchRevocations(ctx); err == nil || ls.n.Load() != 0 {
		t.Fatalf("a plain HTTP source: %v, %d requests", err, ls.n.Load())
	}
}

// The loop does nothing while the mode is off, and fetches at once when the
// administrator turns it on (Kick).
func TestRunFollowsTheMode(t *testing.T) {
	e := newEnv(t)
	ls := newListServer(t, func() (int, string) { return 200, goodList })
	e.pointAt(ls)
	rctx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() { e.svc.Run(rctx); close(done) }()
	t.Cleanup(func() { cancel(); <-done })
	time.Sleep(100 * time.Millisecond)
	if ls.n.Load() != 0 {
		t.Fatalf("%d requests with the mode off", ls.n.Load())
	}
	e.mode(ModeConsider) // SetMode kicks the loop
	deadline := time.Now().Add(5 * time.Second)
	for ls.n.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if ls.n.Load() != 1 {
		t.Fatalf("%d requests after the mode went on", ls.n.Load())
	}
}
