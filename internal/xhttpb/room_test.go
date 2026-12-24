package xhttpb

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"sync"
	"testing"
	"time"
)

// onUnix has the server dial a unix socket, as it does inner's: a write to
// one that its reader has closed fails at once.
func (e *env) onUnix(t *testing.T) *env {
	t.Helper()
	p := t.TempDir() + "/s"
	ln, err := net.Listen("unix", p)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			e.conns <- c
		}
	}()
	e.s.Dial = func(ctx context.Context, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", p)
	}
	return e
}

// raw is an HTTP/1.1 connection to the server, for requests cut by hand.
func (e *env) raw(t *testing.T) *tls.Conn {
	t.Helper()
	c, err := tls.Dial("tcp", e.Listener.Addr().String(), &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"http/1.1"}}) //nolint:gosec // G402: the test's own server
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	return c
}

// The next piece gets through whatever came before it: with no room for a
// single piece in memory too, and the stream is whole.
func TestNextAlwaysPasses(t *testing.T) {
	for name, l := range map[string]Limits{
		"default":    {},
		"4 MiB":      {Bytes: 4 << 20},
		"no room":    {Bytes: 8, Posts: 128},
		"one ahead":  {Ahead: 64 << 10},
		"none ahead": {Ahead: 1},
	} {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t, l).onUnix(t)
			resp := e.get(t, "/tok/s")
			x := e.xray(t)
			const n, size = 40, 100_000
			want := make([]byte, n*size-7)
			for i := range want {
				want[i] = byte(rand.Uint32()) //nolint:gosec // G115, G404: a test's bytes
			}
			var wg sync.WaitGroup
			for i := n - 1; i >= 0; i-- { // the last first
				wg.Go(func() {
					if c := e.post(t, fmt.Sprintf("/tok/s/%d", i), want[i*size:min((i+1)*size, len(want))]); c != 200 {
						t.Errorf("piece %d: %d", i, c)
					}
				})
				time.Sleep(time.Millisecond)
			}
			got := make([]byte, len(want))
			if _, err := io.ReadFull(x, got); err != nil || !bytes.Equal(got, want) {
				t.Fatalf("the upload: %v", err)
			}
			wg.Wait()
			resp.Body.Close()
			x.Close()
			time.Sleep(50 * time.Millisecond)
			e.checkFree(t)
		})
	}
}

// A piece cut on its way is no piece, by its length or by its chunks, held
// or passed on; sent again, whole, it goes on from where Xray has it.
func TestCutPiece(t *testing.T) {
	for _, bytes := range []int{0, 8} { // the default: held; no room: passed on
		for _, how := range []string{"Content-Length: 10\r\n\r\n", "Transfer-Encoding: chunked\r\n\r\na\r\n"} {
			e := newEnv(t, Limits{Bytes: bytes})
			e.get(t, "/tok/s")
			x := e.xray(t)
			c := e.raw(t)
			fmt.Fprint(c, "POST /tok/s/0 HTTP/1.1\r\nHost: x\r\n"+how+"hello")
			time.Sleep(50 * time.Millisecond)
			_ = c.CloseWrite()
			if r, err := http.ReadResponse(bufio.NewReader(c), nil); err == nil {
				r.Body.Close()
				if r.StatusCode == 200 {
					t.Fatalf("%d %.10s: half a piece taken", bytes, how)
				}
			}
			if c := e.post(t, "/tok/s/0", []byte("helloworld")); c != 200 {
				t.Fatalf("%d %.10s: again: %d", bytes, how, c)
			}
			if c := e.post(t, "/tok/s/1", []byte("!")); c != 200 {
				t.Fatal(c)
			}
			b := make([]byte, 11)
			if _, err := io.ReadFull(x, b); err != nil || string(b) != "helloworld!" {
				t.Fatalf("%d %.10s: Xray has %q %v", bytes, how, b, err)
			}
		}
	}
}

// One user's pieces that Xray does not take stop neither another user on
// the same connection nor that user's other streams, and give all back.
func TestStalled(t *testing.T) {
	for _, l := range []Limits{{Wait: 4 * time.Second}, {Wait: 4 * time.Second, Bytes: 4 << 20}} {
		e := newEnv(t, l).onUnix(t)
		var wg sync.WaitGroup
		for k := range 4 {
			e.get(t, fmt.Sprintf("/tok/s%d", k))
			e.xray(t)
			for i := range 25 {
				wg.Go(func() { e.post(t, fmt.Sprintf("/tok/s%d/%d", k, i), make([]byte, 1000000)) })
			}
		}
		time.Sleep(time.Second)
		for _, u := range []string{"tok", "tok2"} {
			e.get(t, "/"+u+"/other")
			x := e.xray(t)
			go func() { _, _ = io.Copy(io.Discard, x) }()
			begun := time.Now()
			if c := e.post(t, "/"+u+"/other/0", make([]byte, 100000)); c != 200 || time.Since(begun) > time.Second {
				t.Errorf("%s: %d after %v", u, c, time.Since(begun))
			}
		}
		wg.Wait()
		// What Xray does not take of streams whose clients left is held
		// for Wait more, and no longer.
		e.CloseClientConnections()
		for deadline := time.Now().Add(6 * time.Second); time.Now().Before(deadline); time.Sleep(50 * time.Millisecond) {
			e.s.mu.Lock()
			free := e.s.free == e.s.lim.Bytes && e.s.posts == 0
			e.s.mu.Unlock()
			if free {
				break
			}
		}
		e.checkFree(t)
	}
}

// A user's requests with pieces are bounded.
func TestPosts(t *testing.T) {
	e := newEnv(t, Limits{Posts: 4, Ahead: 1, Wait: 2 * time.Second})
	e.get(t, "/tok/s")
	e.xray(t)
	var wg sync.WaitGroup
	for i := range 4 {
		wg.Go(func() { e.post(t, fmt.Sprintf("/tok/s/%d", i+1), []byte("xx")) })
	}
	time.Sleep(300 * time.Millisecond)
	begun := time.Now()
	if c := e.post(t, "/tok/s/9", []byte("xx")); c != http.StatusServiceUnavailable || time.Since(begun) > time.Second {
		t.Fatalf("a fifth: %d after %v", c, time.Since(begun))
	}
	wg.Wait()
}

// A download idle for longer than Stall goes on, and ends as Xray ends it.
func TestIdleDownload(t *testing.T) {
	for _, h2 := range []bool{true, false} {
		e := newEnv(t, Limits{Stall: 300 * time.Millisecond})
		cl := e.Client()
		if !h2 {
			cl = &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}} //nolint:gosec // G402: the test's own server
		}
		resp, err := cl.Get(e.URL + "/tok/s")
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		x := e.xray(t)
		b := make([]byte, 3)
		for _, w := range []string{"one", "two"} {
			fmt.Fprint(x, w)
			if _, err := io.ReadFull(resp.Body, b); err != nil || string(b) != w {
				t.Fatalf("%s: %q %v", resp.Proto, b, err)
			}
			time.Sleep(800 * time.Millisecond)
		}
		x.Close()
		if _, err := io.ReadAll(resp.Body); err != nil {
			t.Fatalf("%s: the end: %v", resp.Proto, err)
		}
	}
}

// What Xray sent before it closed comes down whole, though the client still
// sends.
func TestTail(t *testing.T) {
	for _, bytes := range []int{0, 8} {
		e := newEnv(t, Limits{Bytes: bytes}).onUnix(t)
		for i := range 10 {
			resp := e.get(t, fmt.Sprintf("/tok/s%d", i))
			x := e.xray(t)
			go func() {
				_, _ = x.Write(make([]byte, 150<<10))
				x.Close()
				for k := range 3 {
					if c := e.post(t, fmt.Sprintf("/tok/s%d/%d", i, k), make([]byte, 1000)); c != 200 && c != http.StatusGone {
						t.Errorf("a piece after the end: %d", c)
					}
				}
			}()
			time.Sleep(20 * time.Millisecond)
			if n, err := io.Copy(io.Discard, slowly{resp.Body}); n != 150<<10 || err != nil {
				t.Fatalf("%d bytes, %v", n, err)
			}
		}
	}
}

type slowly struct{ io.Reader }

func (s slowly) Read(b []byte) (int, error) {
	time.Sleep(2 * time.Millisecond)
	return s.Reader.Read(b[:min(len(b), 8<<10)])
}

// A probe is a whole answer of the length it says, another each time, and
// makes no session; a user's are bounded, another's go on.
func TestProbe(t *testing.T) {
	e := newEnv(t, Limits{})
	sizes, codes := map[int]bool{}, map[int]int{}
	for range probeBurst + 10 {
		r := e.get(t, "/tok/probe")
		b, err := io.ReadAll(r.Body)
		r.Body.Close()
		if codes[r.StatusCode]++; r.StatusCode != http.StatusOK {
			continue
		}
		if err != nil || int64(len(b)) != r.ContentLength || len(b) < minProbe || len(b) > maxProbe || r.Header.Get("Cache-Control") != "no-store, no-transform" {
			t.Fatalf("%d of %d bytes, %v, %v", len(b), r.ContentLength, err, r.Header)
		}
		sizes[len(b)] = true
	}
	if n := codes[http.StatusOK]; n < probeBurst || n > probeBurst+8 || codes[http.StatusTooManyRequests] == 0 || len(sizes) < probeBurst/2 {
		t.Fatalf("%v, %d lengths", codes, len(sizes))
	}
	if c := e.get(t, "/tok2/probe").StatusCode; c != http.StatusOK {
		t.Fatalf("another user: %d", c)
	}
	if c := e.get(t, "/none/probe").StatusCode; c != http.StatusNotFound {
		t.Fatalf("without a token: %d", c)
	}
	if len(e.conns) != 0 || len(e.s.users) != 0 {
		t.Fatalf("%d connections, %d users with sessions", len(e.conns), len(e.s.users))
	}
}
