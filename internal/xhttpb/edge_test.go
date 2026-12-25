package xhttpb

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// What the CDN's file lets in (docs/spec/xhttp-b-v1.md §14.4, §14.5): no
// one before it is read, no one without the key once it is required, and a
// check's token only while the check runs.
func TestEdge(t *testing.T) {
	path := filepath.Join(t.TempDir(), "edge.json")
	e := &Edge{Path: path, Log: slog.New(slog.DiscardHandler)}
	in, out := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) }), http.NotFoundHandler()
	h := e.Handler(in, out)
	get := func(path string, keys ...string) (int, string) {
		r := httptest.NewRequest(http.MethodGet, path, nil)
		for _, k := range keys {
			r.Header.Add(KeyHeader, k)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w.Code, w.Body.String()
	}
	load := func(c EdgeConfig) {
		t.Helper()
		b, _ := json.Marshal(c)
		if err := os.WriteFile(path, b, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := e.Load(); err != nil {
			t.Fatal(err)
		}
	}
	if err := e.Load(); err == nil {
		t.Fatal("no file, no error")
	}
	if c, _ := get("/tok/s"); c != http.StatusNotFound {
		t.Fatalf("before the file is read: %d", c)
	}
	load(EdgeConfig{})
	if c, _ := get("/tok/s"); c != http.StatusOK {
		t.Fatalf("no key asked: %d", c)
	}
	soon := time.Now().Add(time.Minute).Unix()
	load(EdgeConfig{Keys: []string{HashToken("new"), HashToken("old")}, Check: HashToken("check"), CheckUntil: soon})
	if c, _ := get("/tok/s"); c != http.StatusOK {
		t.Fatalf("a key made and not required: %d", c)
	}
	load(EdgeConfig{Keys: []string{HashToken("new"), HashToken("old")}, Required: true, Check: HashToken("check"), CheckUntil: soon})
	for _, tc := range []struct {
		keys []string
		code int
		says string
	}{{nil, 404, "missing"}, {[]string{"new"}, 200, "ok"}, {[]string{"old"}, 200, "old"}, {[]string{"wrong"}, 404, "wrong"}, {[]string{""}, 404, "wrong"},
		{[]string{HashToken("new")}, 404, "wrong"}, {[]string{"new", "wrong"}, 404, "wrong"}} {
		if c, _ := get("/tok/s", tc.keys...); c != tc.code {
			t.Errorf("%q: %d", tc.keys, c)
		}
		if c, b := get("/check/edge", tc.keys...); c != 200 || !strings.Contains(b, `"key":"`+tc.says+`"`) {
			t.Errorf("%q: the check is told %d %s", tc.keys, c, b)
		}
	}
	if c, _ := get("/check/s"); c != http.StatusOK {
		t.Errorf("a check without the key: %d", c)
	}
	if c, _ := get("/tok/edge", "new"); c != http.StatusOK { // a user's session of that name, as any
		t.Errorf("a user's: %d", c)
	}
	if err := os.WriteFile(path, []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := e.Load(); err == nil {
		t.Error("a broken file, no error")
	}
	if c, _ := get("/tok/s"); c != http.StatusNotFound {
		t.Errorf("a broken file opened it: %d", c)
	}
	load(EdgeConfig{Check: HashToken("check"), CheckUntil: time.Now().Unix() - 1})
	if e.Checks("check") || e.Checks("") {
		t.Error("a check's token past its time")
	}
	load(EdgeConfig{Required: true}) // nothing can satisfy it
	if c, _ := get("/tok/s", "new"); c != http.StatusNotFound {
		t.Errorf("required with no key: %d", c)
	}
}

func TestEdgeWaits(t *testing.T) {
	for _, tc := range []struct {
		timeout    int
		tick, wait time.Duration
	}{{0, 0, 0}, {5, time.Second, 3 * time.Second}, {30, 6 * time.Second, 18 * time.Second}, {150, 30 * time.Second, 90 * time.Second}, {600, 30 * time.Second, 90 * time.Second}} {
		e := &Edge{cfg: &EdgeConfig{Timeout: tc.timeout}}
		if tick, wait := e.Waits(); tick != tc.tick || wait != tc.wait {
			t.Errorf("%d s: %v, %v", tc.timeout, tick, wait)
		}
	}
}

// The CDN's timeout, once known, is what a silent framed download and a
// piece that waits go by, not the limits' own.
func TestWaitsNow(t *testing.T) {
	e := newEnv(t, Limits{Tick: 10 * time.Second, Ahead: 64 << 10})
	e.s.Waits = func() (time.Duration, time.Duration) { return 20 * time.Millisecond, 50 * time.Millisecond }
	r, err := e.Client().Get(e.URL + "/tok/s/f1")
	if err != nil {
		t.Fatal(err)
	}
	defer r.Body.Close()
	e.xray(t)
	start := time.Now()
	if _, err := io.ReadFull(r.Body, make([]byte, 6)); err != nil { // three empty frames
		t.Fatal(err)
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Errorf("three empty frames took %v", d)
	}
	// Piece 0 never comes: the first after it is held, the next has no room.
	start = time.Now()
	if c := post(t, e, "1"); c != http.StatusOK {
		t.Fatalf("a piece held: %d", c)
	}
	if c := post(t, e, "2"); c != http.StatusServiceUnavailable {
		t.Fatalf("a piece with no room: %d", c)
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Errorf("given back after %v", d)
	}
}

func post(t *testing.T, e *env, seq string) int {
	t.Helper()
	r, err := e.Client().Post(e.URL+"/tok/s/"+seq, "", strings.NewReader(strings.Repeat("x", 60<<10)))
	if err != nil {
		t.Fatal(err)
	}
	defer r.Body.Close()
	return r.StatusCode
}

// A check's stream gives back what it is sent, and ends when that ends.
func TestEcho(t *testing.T) {
	e := newEnv(t, Limits{})
	e.s.Dial = func(context.Context, string) (net.Conn, error) { return Echo() }
	go func() {
		for i, s := range []string{"one ", "two"} {
			if r, err := e.Client().Post(e.URL+"/tok/s/"+string(rune('0'+i)), "", strings.NewReader(s)); err == nil {
				r.Body.Close()
			}
		}
	}()
	r, err := e.Client().Get(e.URL + "/tok/s")
	if err != nil {
		t.Fatal(err)
	}
	defer r.Body.Close()
	b := make([]byte, 7)
	if _, err := io.ReadFull(r.Body, b); err != nil || string(b) != "one two" {
		t.Fatalf("%q, %v", b, err)
	}
}
