package xhttpb

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// leaving opens a session's GET and gives what cancels it, as a client that
// is done does.
func (e *env) leaving(t *testing.T, path string) (leave func()) {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, e.URL+path, nil)
	resp, err := e.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	return func() { cancel(); resp.Body.Close() }
}

// gone waits until the server knows that the client of a session left.
func (e *env) gone(t *testing.T, id string) {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(5 * time.Millisecond) {
		e.s.mu.Lock()
		x := e.s.users["u1"].sessions[id]
		e.s.mu.Unlock()
		x.mu.Lock()
		left := x.left
		x.mu.Unlock()
		if left {
			return
		}
	}
	t.Fatal("the server does not know that the client left")
}

// quiet waits until no session lives and nothing is held.
func (e *env) quiet(t *testing.T, most time.Duration) {
	t.Helper()
	live := 0
	for deadline := time.Now().Add(most); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
		live = 0
		e.s.mu.Lock()
		for _, u := range e.s.users {
			live += u.live
		}
		e.s.mu.Unlock()
		if live == 0 {
			e.checkFree(t)
			return
		}
	}
	t.Fatalf("%d sessions live after %v", live, most)
}

// What was answered 200 reaches Xray though the client leaves right after,
// and Xray reads slowly: whole, and then the stream's end.
func TestFinish(t *testing.T) {
	for _, path := range []string{"/tok/s", "/tok/s/f1"} {
		e := newEnv(t, Limits{}).onUnix(t)
		leave := e.leaving(t, path)
		x := e.xray(t)
		want := make([]byte, 1900<<10)
		for i := range want {
			want[i] = byte(rand.Uint32())
		}
		const piece = 100 << 10
		for i := range 19 {
			if c := e.post(t, fmt.Sprintf("/tok/s/%d", i), want[i*piece:(i+1)*piece]); c != 200 {
				t.Fatalf("piece %d: %d", i, c)
			}
		}
		leave()
		e.gone(t, "s")
		// One that was on its way when the client left is taken yet.
		want = append(want, "late"...)
		if c := e.post(t, "/tok/s/19", []byte("late")); c != 200 {
			t.Errorf("a piece on its way as the client left: %d", c)
		}
		if got, err := io.ReadAll(slowly{x}); err != nil || !bytes.Equal(got, want) {
			t.Fatalf("%s: %d of %d bytes, %v", path, len(got), len(want), err)
		}
		if c := e.post(t, "/tok/s/20", []byte("later")); c != http.StatusGone {
			t.Errorf("a piece after the end: %d", c)
		}
		x.Close()
		e.quiet(t, time.Second)
	}
}

// A piece that waits for room as the client leaves is taken too.
func TestFinishWaiting(t *testing.T) {
	e := newEnv(t, Limits{Ahead: 300 << 10}).onUnix(t)
	leave := e.leaving(t, "/tok/s")
	x := e.xray(t)
	var wg sync.WaitGroup
	for i := range 12 {
		wg.Go(func() {
			if c := e.post(t, fmt.Sprintf("/tok/s/%d", i), bytes.Repeat([]byte{byte(i)}, 100<<10)); c != 200 {
				t.Errorf("piece %d: %d", i, c)
			}
		})
	}
	time.Sleep(200 * time.Millisecond)
	leave()
	e.gone(t, "s")
	got, err := io.ReadAll(slowly{x})
	if err != nil || len(got) != 1200<<10 {
		t.Fatalf("%d bytes, %v", len(got), err)
	}
	wg.Wait()
	x.Close()
	e.quiet(t, time.Second)
}

// A destination that answers as it is sent to, and stops at a full buffer,
// does not hold the upload's end up.
func TestFinishAnswering(t *testing.T) {
	e := newEnv(t, Limits{}).onUnix(t)
	leave := e.leaving(t, "/tok/s")
	x := e.xray(t)
	const size = 1900 << 10
	for i := range 19 {
		if c := e.post(t, fmt.Sprintf("/tok/s/%d", i), make([]byte, 100<<10)); c != 200 {
			t.Fatal(c)
		}
	}
	leave()
	e.gone(t, "s")
	// An echo: it reads no more until its answer is taken.
	taken := 0
	for b := make([]byte, 32<<10); ; {
		n, err := x.Read(b)
		taken += n
		if err != nil {
			break
		}
		if _, err := x.Write(b[:n]); err != nil {
			t.Fatalf("after %d bytes: %v", taken, err)
		}
	}
	if taken != size {
		t.Fatalf("%d of %d bytes", taken, size)
	}
	x.Close()
	e.quiet(t, time.Second)
}

// A download whose token is let in no more is cut, not ended.
func TestRevokedDownload(t *testing.T) {
	for _, h2 := range []bool{true, false} {
		e := newEnv(t, Limits{}).onUnix(t)
		ctx, revoke := context.WithCancel(t.Context())
		e.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			rctx, cancel := context.WithCancel(r.Context()) // as Users.Handler
			defer cancel()
			defer context.AfterFunc(ctx, cancel)()
			e.s.ServeHTTP(w, r.WithContext(rctx))
		})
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
		_, _ = x.Write([]byte("half of it"))
		if _, err := io.ReadFull(resp.Body, make([]byte, 10)); err != nil {
			t.Fatal(err)
		}
		revoke()
		if _, err := io.ReadAll(resp.Body); err == nil {
			t.Errorf("%s: ended cleanly", resp.Proto)
		}
	}
}

// Xray that takes nothing holds a session whose client left for Wait, and
// one that does not end its own stream for Orphan.
func TestFinishBounds(t *testing.T) {
	e := newEnv(t, Limits{Wait: time.Second, Orphan: 500 * time.Millisecond}).onUnix(t)
	leave := e.leaving(t, "/tok/s")
	e.xray(t)
	for i := range 10 {
		if c := e.post(t, fmt.Sprintf("/tok/s/%d", i), make([]byte, 100<<10)); c != 200 {
			t.Fatal(c)
		}
	}
	leave()
	e.quiet(t, 3*time.Second)
	leave = e.leaving(t, "/tok/idle")
	x := e.xray(t)
	leave()
	if _, err := io.ReadAll(x); err != nil {
		t.Fatal(err)
	}
	e.quiet(t, 2*time.Second)
}

// A download the client leaves is stopped at once, not taken to its end.
func TestFinishStopsDownload(t *testing.T) {
	e := newEnv(t, Limits{}).onUnix(t)
	leave := e.leaving(t, "/tok/s")
	x := e.xray(t)
	var sent atomic.Int64
	done := make(chan error, 1)
	go func() {
		for b := make([]byte, 32<<10); ; {
			n, err := x.Write(b)
			sent.Add(int64(n))
			if err != nil {
				done <- err
				return
			}
			time.Sleep(time.Millisecond)
		}
	}()
	time.Sleep(200 * time.Millisecond)
	leave()
	select {
	case err := <-done:
		if errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatal(err)
		}
	case <-time.After(3 * time.Second):
		t.Fatalf("the download goes on: %d bytes", sent.Load())
	}
	e.quiet(t, time.Second)
}

// A token let in no more takes its streams' ends with it.
func TestFinishRevoked(t *testing.T) {
	var out atomic.Bool
	e := newEnv(t, Limits{}).onUnix(t)
	user := e.s.User
	e.s.User = func(token string) string {
		if out.Load() {
			return ""
		}
		return user(token)
	}
	leave := e.leaving(t, "/tok/s")
	e.xray(t)
	for i := range 10 {
		if c := e.post(t, fmt.Sprintf("/tok/s/%d", i), make([]byte, 100<<10)); c != 200 {
			t.Fatal(c)
		}
	}
	leave()
	time.Sleep(100 * time.Millisecond)
	out.Store(true)
	e.quiet(t, 3*time.Second)
}

// Pieces behind one that never came do not hold a session whose client left.
func TestFinishGap(t *testing.T) {
	e := newEnv(t, Limits{}).onUnix(t)
	leave := e.leaving(t, "/tok/s")
	x := e.xray(t)
	for _, i := range []int{0, 2, 3} {
		if c := e.post(t, fmt.Sprintf("/tok/s/%d", i), []byte("x")); c != 200 {
			t.Fatal(c)
		}
	}
	leave()
	if got, _ := io.ReadAll(x); string(got) != "x" {
		t.Fatalf("%q", got)
	}
	e.quiet(t, time.Second)
}

// The real Xray (XRAY_BIN) passes a finished upload on whole to a slow
// destination, and its end, though the client left at the last 200.
func TestFinishXray(t *testing.T) {
	bin := os.Getenv("XRAY_BIN")
	if bin == "" {
		t.Skip("XRAY_BIN is not set")
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	type result struct {
		b   []byte
		err error
	}
	arrived := make(chan result, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		_ = c.(*net.TCPConn).SetReadBuffer(32 << 10)
		b, err := io.ReadAll(slowly{c})
		arrived <- result{b, err}
	}()
	dir := t.TempDir()
	sock := filepath.Join(dir, "x.sock")
	conf := `{"log":{"loglevel":"warning"},"inbounds":[{"listen":"` + sock + `","protocol":"vless","settings":{"clients":[{"id":"5783a3e7-e373-51cd-8642-c83782b807c5"}],"decryption":"none"}}],
		"outbounds":[{"protocol":"freedom","settings":{"finalRules":[{"action":"allow"}]}}]}`
	if err := os.WriteFile(filepath.Join(dir, "c.json"), []byte(conf), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(bin, "run", "-c", filepath.Join(dir, "c.json")) //nolint:gosec // G204: the test's own binary
	var log bytes.Buffer
	cmd.Stdout, cmd.Stderr = &log, &log
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		if t.Failed() {
			t.Log(log.String())
		}
	}()
	for range 100 {
		if _, err := os.Stat(sock); err == nil {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	e := newEnv(t, Limits{})
	e.s.Dial = func(ctx context.Context, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", sock)
	}
	leave := e.leaving(t, "/tok/s/f1")
	id, _ := hex.DecodeString("5783a3e7e37351cd8642c83782b807c5")
	port := ln.Addr().(*net.TCPAddr).Port
	head := append(append([]byte{0}, id...), 0, 1, byte(port>>8), byte(port), 1, 127, 0, 0, 1)
	want := make([]byte, 12<<20)
	for i := range want {
		want[i] = byte(rand.Uint32())
	}
	up := append(head, want...)
	for i := 0; len(up) > 0; i++ {
		n := min(len(up), 1000000)
		if c := e.post(t, fmt.Sprintf("/tok/s/%d", i), up[:n]); c != 200 {
			t.Fatalf("piece %d: %d", i, c)
		}
		up = up[n:]
	}
	leave()
	left := time.Now()
	select {
	case r := <-arrived:
		if r.err != nil || !bytes.Equal(r.b, want) {
			t.Fatalf("%d of %d bytes, %v", len(r.b), len(want), r.err)
		}
		t.Logf("whole %v after the client left", time.Since(left).Round(time.Millisecond))
	case <-time.After(30 * time.Second):
		t.Fatal("no end of the upload")
	}
	e.quiet(t, 5*time.Second)
}
