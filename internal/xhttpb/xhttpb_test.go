package xhttpb

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type env struct {
	*httptest.Server
	s     *Server
	conns chan net.Conn // Xray's ends
}

func newEnv(t *testing.T, l Limits) *env {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	e := &env{conns: make(chan net.Conn, 64)}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			e.conns <- c
		}
	}()
	e.s = &Server{Limits: l, Answer: http.NotFoundHandler(),
		User: func(token string) string { return map[string]string{"tok": "u1", "tok2": "u2"}[token] },
		Dial: func(ctx context.Context, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "tcp", ln.Addr().String())
		}}
	e.Server = httptest.NewUnstartedServer(e.s)
	e.EnableHTTP2, e.Config.HTTP2 = true, HTTP2()
	e.StartTLS()
	t.Cleanup(func() { ln.Close(); e.CloseClientConnections(); e.Close() })
	return e
}

func (e *env) xray(t *testing.T) net.Conn {
	t.Helper()
	select {
	case c := <-e.conns:
		_ = c.SetDeadline(time.Now().Add(20 * time.Second))
		t.Cleanup(func() { c.Close() })
		return c
	case <-time.After(5 * time.Second):
		t.Fatal("Xray was not dialed")
		return nil
	}
}

func (e *env) post(t *testing.T, path string, body []byte) int {
	resp, err := e.Client().Post(e.URL+path, "", bytes.NewReader(body))
	if err != nil {
		t.Error(err)
		return 0
	}
	defer resp.Body.Close()
	return resp.StatusCode
}

func (e *env) get(t *testing.T, path string) *http.Response {
	t.Helper()
	resp, err := e.Client().Get(e.URL + path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { resp.Body.Close() })
	return resp
}

// The upload's pieces reach Xray once each and in order, however they come
// and however often; the download comes back whole, and its end ends it.
func TestStream(t *testing.T) {
	e := newEnv(t, Limits{})
	resp := e.get(t, "/tok/s1")
	if resp.StatusCode != 200 || resp.Header.Get("Content-Type") != "text/event-stream" || len(resp.Header.Get("X-Padding")) < minPadding {
		t.Fatalf("%v %v", resp.Status, resp.Header)
	}
	x := e.xray(t)
	want := make([]byte, 4<<20)
	for i := range want {
		want[i] = byte(rand.Uint32())
	}
	const piece = 60 << 10
	var wg sync.WaitGroup
	n := (len(want) + piece - 1) / piece
	var order []int // shuffled, sixteen at a time: a CDN reorders what is on its way
	for i := 0; i < n; i += 16 {
		for _, k := range rand.Perm(min(16, n-i)) {
			order = append(order, i+k)
		}
	}
	places := make(chan struct{}, 16)
	wg.Go(func() {
		for _, i := range order {
			for range 1 + i%2 { // every other one twice
				places <- struct{}{}
				wg.Go(func() {
					defer func() { <-places }()
					if c := e.post(t, fmt.Sprintf("/tok/s1/%d", i), want[i*piece:min((i+1)*piece, len(want))]); c != 200 {
						t.Errorf("piece %d: %d", i, c)
					}
				})
			}
		}
	})
	got := make([]byte, len(want))
	if _, err := io.ReadFull(x, got); err != nil || sha256.Sum256(got) != sha256.Sum256(want) {
		t.Fatalf("the upload is not as sent: %v", err)
	}
	wg.Wait()
	go func() { _, _ = x.Write(want); x.Close() }()
	if down, err := io.ReadAll(resp.Body); err != nil || !bytes.Equal(down, want) {
		t.Fatalf("the download: %d bytes, %v", len(down), err)
	}
	if c := e.post(t, fmt.Sprintf("/tok/s1/%d", n), []byte("late")); c != http.StatusGone {
		t.Fatalf("a late piece: %d", c)
	}
	e.checkFree(t)
	if len(e.conns) != 0 {
		t.Fatalf("%d more sessions", len(e.conns))
	}
}

// checkFree wants everything taken given back.
func (e *env) checkFree(t *testing.T) {
	t.Helper()
	e.s.mu.Lock()
	defer e.s.mu.Unlock()
	if e.s.free != e.s.lim.Bytes || e.s.posts != 0 {
		t.Fatalf("%d of %d bytes free, %d requests", e.s.free, e.s.lim.Bytes, e.s.posts)
	}
	for n, u := range e.s.users {
		if u.free != e.s.lim.Bytes/4 || u.posts != 0 {
			t.Fatalf("%s: %d of %d bytes free, %d requests", n, u.free, e.s.lim.Bytes/4, u.posts)
		}
	}
}

// What the server says reaches the client before the answer ends.
func TestDownloadAtOnce(t *testing.T) {
	e := newEnv(t, Limits{})
	resp := e.get(t, "/tok/s")
	x := e.xray(t)
	b := make([]byte, 4)
	for range 3 {
		_, _ = x.Write([]byte("ping"))
		if _, err := io.ReadFull(resp.Body, b); err != nil || string(b) != "ping" {
			t.Fatalf("%q %v", b, err)
		}
	}
	// The client gone: Xray's stream ends.
	resp.Body.Close()
	if _, err := x.Read(b); err == nil {
		t.Fatal("Xray's stream outlived the client")
	}
}

func TestRefused(t *testing.T) {
	e := newEnv(t, Limits{Post: 1000})
	for path, want := range map[string]int{"/none/s": 404, "/": 404, "/tok": 400, "/tok/": 400, "/tok/s/1": 400, "/tok/a/b/c": 400,
		"/tok/" + strings.Repeat("a", maxID+1): 400} {
		if c := e.get(t, path).StatusCode; c != want {
			t.Errorf("GET %s: %d, want %d", path, c, want)
		}
	}
	for path, want := range map[string]int{"/none/s/0": 404, "/tok/s": 400, "/tok/s/x": 400, "/tok/s/-1": 400, "/tok/s/5000": 400} {
		if c := e.post(t, path, []byte("x")); c != want {
			t.Errorf("POST %s: %d, want %d", path, c, want)
		}
	}
	if c := e.post(t, "/tok/s/0", make([]byte, 1001)); c != 413 {
		t.Errorf("a large piece: %d", c)
	}
	// Without a length: read to the limit and no further.
	for n, want := range map[int]int{1000: 200, 1001: 413} {
		req, _ := http.NewRequest(http.MethodPost, fmt.Sprintf("%s/tok/n%d/0", e.URL, n), io.MultiReader(bytes.NewReader(make([]byte, n))))
		resp, err := e.Client().Do(req)
		if err != nil || resp.StatusCode != want {
			t.Fatalf("%d bytes of no length: %v %v", n, resp, err)
		}
		resp.Body.Close()
	}
	e.get(t, "/tok/twice")
	if c := e.get(t, "/tok/twice").StatusCode; c != http.StatusConflict {
		t.Errorf("a second GET: %d", c)
	}
}

// A user is held to their sessions and their part of the memory; another
// is served meanwhile.
func TestLimits(t *testing.T) {
	e := newEnv(t, Limits{Sessions: 2, Post: 1000, Ahead: 1000, Bytes: 4000, BodyWait: 300 * time.Millisecond, Wait: time.Second})
	e.get(t, "/tok/a")
	e.get(t, "/tok/b")
	if c := e.get(t, "/tok/c").StatusCode; c != http.StatusTooManyRequests {
		t.Fatalf("a third session: %d", c)
	}
	// The user's quarter held by a body that does not come.
	pr, pw := io.Pipe()
	defer pw.Close()
	req, _ := http.NewRequest(http.MethodPost, e.URL+"/tok/a/0", pr)
	req.ContentLength = 1000
	slow := make(chan int, 1)
	go func() {
		resp, err := e.Client().Do(req)
		if err != nil {
			slow <- 0
			return
		}
		resp.Body.Close()
		slow <- resp.StatusCode
	}()
	_, _ = pw.Write([]byte("x"))
	time.Sleep(50 * time.Millisecond)
	e.get(t, "/tok2/a")
	if c := e.post(t, "/tok2/a/0", make([]byte, 1000)); c != 200 {
		t.Fatalf("another user: %d", c)
	}
	select {
	case c := <-slow:
		if c == 200 {
			t.Fatal("a body that did not come was taken")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("a slow body outlived its time")
	}
	if c := e.post(t, "/tok/b/0", make([]byte, 1000)); c != 200 {
		t.Fatalf("after it: %d", c)
	}
}

// A session with no GET, and one whose next piece never comes, go; one that
// is idle stays.
func TestOrphans(t *testing.T) {
	e := newEnv(t, Limits{Orphan: 200 * time.Millisecond})
	if c := e.post(t, "/tok/noget/0", []byte("x")); c != 200 {
		t.Fatal(c)
	}
	x := e.xray(t)
	if _, err := io.ReadAll(x); err != nil {
		t.Fatalf("a session without a GET: %v", err)
	}
	gap := e.get(t, "/tok/gap")
	e.xray(t)
	if c := e.post(t, "/tok/gap/1", []byte("x")); c != 200 {
		t.Fatal(c)
	}
	if _, err := io.ReadAll(gap.Body); err == nil {
		t.Fatal("a session with a gap ended cleanly")
	}
	idle := e.get(t, "/tok/idle")
	y := e.xray(t)
	time.Sleep(500 * time.Millisecond)
	_, _ = y.Write([]byte("x"))
	if _, err := io.ReadFull(idle.Body, make([]byte, 1)); err != nil {
		t.Fatalf("an idle session: %v", err)
	}
	// All of it is forgotten.
	idle.Body.Close()
	for range 100 {
		e.s.mu.Lock()
		n := 0
		for _, u := range e.s.users {
			n += len(u.sessions) + u.live
		}
		e.s.mu.Unlock()
		if n == 0 {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("sessions left")
}

// Xray that does not read holds the client back, within Ahead.
func TestBackpressure(t *testing.T) {
	e := newEnv(t, Limits{Post: 64 << 10, Ahead: 256 << 10})
	e.get(t, "/tok/s")
	x := e.xray(t)
	var wg sync.WaitGroup
	pieces, taken := make(chan int), atomic.Int32{}
	wg.Go(func() {
		defer close(pieces)
		for i := range 600 {
			pieces <- i
		}
	})
	for range 8 {
		wg.Go(func() {
			for i := range pieces {
				if c := e.post(t, fmt.Sprintf("/tok/s/%d", i), make([]byte, 64<<10)); c != 200 {
					t.Errorf("piece %d: %d", i, c)
				}
				taken.Add(1)
			}
		})
	}
	time.Sleep(time.Second)
	if n := taken.Load(); n == 600 {
		t.Fatal("all of it taken with nobody reading")
	}
	e.get(t, "/tok2/s") // another's stream on the same connection
	if c := e.post(t, "/tok2/s/0", make([]byte, 64<<10)); c != 200 {
		t.Fatalf("another user: %d", c)
	}
	e.s.mu.Lock()
	held := e.s.lim.Bytes - e.s.free
	e.s.mu.Unlock()
	if n, err := io.CopyN(io.Discard, x, 600*64<<10); err != nil {
		t.Fatalf("%d bytes, then %v", n, err)
	}
	wg.Wait()
	if held > 512<<10 {
		t.Fatalf("%d bytes held", held)
	}
}

// Xray gone: the client's stream is cut, not ended; or refused, when the
// session was over before the download came to it.
func TestNoXray(t *testing.T) {
	e := newEnv(t, Limits{})
	e.s.Dial = func(context.Context, string) (net.Conn, error) { return nil, errors.New("no") }
	resp := e.get(t, "/tok/s")
	if _, err := io.ReadAll(resp.Body); err == nil && resp.StatusCode != http.StatusGone {
		t.Fatalf("%s, ended cleanly", resp.Status)
	}
}

// A framed download: the stream comes whole in its frames, a silent one
// gets empty frames, no sooner than two ticks, and it ends as the stream
// does; an unframed one gets nothing of its own.
func TestFrames(t *testing.T) {
	const tick = 40 * time.Millisecond
	e := newEnv(t, Limits{Tick: tick})
	r := e.get(t, "/tok/s/f1")
	defer r.Body.Close()
	if r.StatusCode != http.StatusOK {
		t.Fatal(r.Status)
	}
	x := e.xray(t)
	frame := func() []byte {
		t.Helper()
		var h [2]byte
		if _, err := io.ReadFull(r.Body, h[:]); err != nil {
			t.Fatal(err)
		}
		b := make([]byte, int(h[0])<<8|int(h[1]))
		if _, err := io.ReadFull(r.Body, b); err != nil {
			t.Fatal(err)
		}
		return b
	}
	want := bytes.Repeat([]byte("0123456789abcdef"), 20<<10)
	go func() { _, _ = x.Write(want) }()
	var got []byte
	for len(got) < len(want) {
		got = append(got, frame()...)
	}
	if !bytes.Equal(got, want) {
		t.Fatal("the stream is not what was sent")
	}
	for range 3 {
		begun := time.Now()
		if b := frame(); len(b) != 0 {
			t.Fatalf("%d bytes of nobody's", len(b))
		}
		if d := time.Since(begun); d < tick || d > 20*tick {
			t.Fatalf("an empty frame after %v", d)
		}
	}
	if _, err := x.Write([]byte("more")); err != nil {
		t.Fatal(err)
	}
	b := frame()
	for len(b) == 0 {
		b = frame()
	}
	if string(b) != "more" {
		t.Fatalf("%q", b)
	}
	x.Close()
	rest, err := io.ReadAll(r.Body)
	if end, ok := bytes.CutSuffix(rest, []byte{0xff, 0xff}); err != nil || !ok || len(bytes.Trim(end, "\x00")) != 0 {
		t.Fatalf("the end: %q %v", rest, err)
	}

	plain := e.get(t, "/tok/s2")
	defer plain.Body.Close()
	y := e.xray(t)
	time.Sleep(6 * tick)
	_, _ = y.Write([]byte("only this"))
	y.Close()
	if b, err := io.ReadAll(plain.Body); err != nil || string(b) != "only this" {
		t.Fatalf("unframed: %q %v", b, err)
	}
}
