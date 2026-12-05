package naive

import (
	"bytes"
	"errors"
	"io"
	"net"
	"syscall"
	"testing"
	"time"
)

// testHalfCloseIdle is halfCloseIdle in the tests of the half-closed
// tunnels: the trickle's 0.8 of it leaves a tenth of a second to spare.
const testHalfCloseIdle = 500 * time.Millisecond

// shortHalfClose is a tunnelServer's setup: halfCloseIdle shortened.
func shortHalfClose(s *Server) { s.halfIdle = testHalfCloseIdle }

// destination accepts one connection and gives it to serve; done is
// closed once serve returned.
func destination(t *testing.T, serve func(c *net.TCPConn)) (addr string, done <-chan struct{}) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	served := make(chan struct{})
	go func() {
		defer close(served)
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		serve(c.(*net.TCPConn))
	}()
	return ln.Addr().String(), served
}

// readAll is io.ReadAll of r in the background.
func readAll(r io.Reader) <-chan readResult {
	ch := make(chan readResult, 1)
	go func() {
		b, err := io.ReadAll(r)
		ch <- readResult{b, err}
	}()
	return ch
}

// endUpload ends the client's upload (END_STREAM; FIN over HTTP/3),
// its download still read.
func endUpload(s *paddedStream) { _ = s.w.(io.Closer).Close() }

type readResult struct {
	b   []byte
	err error
}

// The client ended its upload and the destination says nothing: the
// tunnel is reset halfCloseIdle after the client's end, not before, and
// not ended cleanly (the client tells it from the destination's end); the
// tunnel is gone, and its end is counted as its own.
func TestHalfClosedSilentDestination(t *testing.T) {
	overProtos(t, func(t *testing.T) {
		h, connect := tunnelServer(t, shortHalfClose)
		// What the destination got: the client's bytes and its end; then it
		// is silent, its socket open, until the test is done.
		type saw struct {
			got []byte
			err error
		}
		got, quiet := make(chan saw, 1), make(chan struct{})
		defer close(quiet)
		addr, _ := destination(t, func(c *net.TCPConn) {
			b, err := io.ReadAll(c)
			got <- saw{b, err}
			<-quiet
		})
		_, s, done := connect(addr)
		defer done()
		if _, err := s.Write([]byte("bye")); err != nil {
			t.Fatal(err)
		}
		ended := time.Now()
		endUpload(s) // END_STREAM, FIN over HTTP/3
		select {
		case r := <-readAll(s):
			waited := time.Since(ended)
			switch {
			case r.err == nil:
				t.Fatal("the stream ended cleanly: the client cannot tell it from the destination's end")
			case len(r.b) != 0:
				t.Fatalf("%q from a silent destination", r.b)
			case waited < testHalfCloseIdle*9/10:
				t.Fatalf("reset %v after the client's end, before %v", waited, testHalfCloseIdle)
			}
		case <-time.After(10 * testHalfCloseIdle):
			t.Fatal("a half-closed tunnel whose destination is silent stayed up")
		}
		if d := <-got; d.err != nil || string(d.got) != "bye" {
			t.Fatalf("the destination got %q, %v", d.got, d.err)
		}
		// The tunnel is gone, its socket of the destination closed first.
		for deadline := time.Now().Add(5 * time.Second); h.MemoryStats().Charge != 0; {
			if time.Now().After(deadline) {
				t.Fatal("the tunnel stayed charged after its reset")
			}
			time.Sleep(10 * time.Millisecond)
		}
		if got := h.MemoryStats().HalfClosedIdle; got != 1 {
			t.Fatalf("counted %d half-closed idle ends, not 1", got)
		}
	})
}

// The client ended its upload; the destination sends a byte every 0.8 of
// halfCloseIdle for over three of it, then ends: each byte restarts the
// clock, every byte arrives, and the stream ends cleanly.
func TestHalfClosedTrickle(t *testing.T) {
	overProtos(t, func(t *testing.T) {
		h, connect := tunnelServer(t, shortHalfClose)
		const bytes = 5
		addr, _ := destination(t, func(c *net.TCPConn) {
			if _, err := io.ReadAll(c); err != nil {
				return
			}
			for i := range bytes {
				time.Sleep(testHalfCloseIdle * 8 / 10)
				if _, err := c.Write([]byte{'0' + byte(i)}); err != nil {
					return
				}
			}
		})
		_, s, done := connect(addr)
		defer done()
		endUpload(s)
		select {
		case r := <-readAll(s):
			if r.err != nil || string(r.b) != "01234" {
				t.Fatalf("read %q, %v: the trickle was cut", r.b, r.err)
			}
		case <-time.After(10 * time.Second):
			t.Fatal("the stream stayed open past the destination's end")
		}
		if got := h.MemoryStats().HalfClosedIdle; got != 0 {
			t.Fatalf("counted %d half-closed idle ends", got)
		}
	})
}

// A slow client: it ended its upload and does not read for three times
// halfCloseIdle while the destination has much to send. The node waits
// to write to the client then, not for the destination, and its clock
// does not run: the client reads all of it and the destination's end.
func TestHalfClosedSlowReader(t *testing.T) {
	overProtos(t, func(t *testing.T) {
		h, connect := tunnelServer(t, shortHalfClose, clientOpts{window: 64 << 10})
		want := bytes.Repeat([]byte("0123456789abcdef"), 256<<10) // 4 MiB
		addr, _ := destination(t, func(c *net.TCPConn) {
			_, _ = c.Write(want)
		})
		_, s, done := connect(addr)
		defer done()
		// The download blocks in its write to the client first; the
		// client's end comes while it does.
		time.Sleep(testHalfCloseIdle / 2)
		endUpload(s)
		time.Sleep(3 * testHalfCloseIdle)
		select {
		case r := <-readAll(s):
			if r.err != nil || !bytes.Equal(r.b, want) {
				t.Fatalf("read %d bytes of %d, %v: a slow reader was cut", len(r.b), len(want), r.err)
			}
		case <-time.After(20 * time.Second):
			t.Fatal("the stream stayed open past the destination's end")
		}
		if got := h.MemoryStats().HalfClosedIdle; got != 0 {
			t.Fatalf("counted %d half-closed idle ends", got)
		}
	})
}

// A tunnel open both ways has no idle time: silent three times
// halfCloseIdle, it still carries bytes either way.
func TestOpenTunnelSilentStays(t *testing.T) {
	overProtos(t, func(t *testing.T) {
		h, connect := tunnelServer(t, shortHalfClose)
		addr, _ := destination(t, func(c *net.TCPConn) {
			_, _ = io.Copy(c, c)
		})
		_, s, done := connect(addr)
		defer done()
		echo := func(b string) {
			t.Helper()
			if _, err := s.Write([]byte(b)); err != nil {
				t.Fatal(err)
			}
			got := make([]byte, len(b))
			if _, err := io.ReadFull(s, got); err != nil || string(got) != b {
				t.Fatalf("echo %q: %q %v", b, got, err)
			}
		}
		echo("before")
		time.Sleep(3 * testHalfCloseIdle)
		echo("after")
		if got := h.MemoryStats().HalfClosedIdle; got != 0 {
			t.Fatalf("counted %d half-closed idle ends", got)
		}
	})
}

// The destination's end (FIN, its socket still reading) ends the stream
// at once, the upload with it (spec/naive-uot-v1.md §4, §4.2): the node
// keeps no tunnel half-closed that way, so no clock is needed for it. The
// client reads a clean end, and the destination's socket is closed, long
// before halfCloseIdle.
func TestDestinationHalfCloseEndsTunnel(t *testing.T) {
	overProtos(t, func(t *testing.T) {
		h, connect := tunnelServer(t, shortHalfClose)
		closed := make(chan time.Time, 1)
		addr, _ := destination(t, func(c *net.TCPConn) {
			_, _ = c.Write([]byte("hello"))
			_ = c.CloseWrite()
			_, _ = io.Copy(io.Discard, c)
			closed <- time.Now()
		})
		_, s, done := connect(addr)
		defer done()
		start := time.Now()
		select {
		case r := <-readAll(s):
			if r.err != nil || string(r.b) != "hello" {
				t.Fatalf("read %q, %v after the destination's end", r.b, r.err)
			}
		case <-time.After(10 * time.Second):
			t.Fatal("the stream stayed open past the destination's end")
		}
		select {
		case at := <-closed:
			if waited := at.Sub(start); waited >= testHalfCloseIdle {
				t.Fatalf("the destination's socket was closed %v after its end", waited)
			}
		case <-time.After(10 * time.Second):
			t.Fatal("the node kept the destination's socket after its end")
		}
		if got := h.MemoryStats().HalfClosedIdle; got != 0 {
			t.Fatalf("counted %d half-closed idle ends", got)
		}
	})
}

// A client that breaks its upload off over HTTP/3 (RESET_STREAM of its
// side only: its request body failed) leaves the stream alive, and the
// stream's context with it. That is no half-close: the destination reads
// a reset, not an end that would make what came all of it, the client's
// stream is reset, and the tunnel is gone at once, no clock. Over HTTP/2
// a body that fails resets the whole stream, as ever.
func TestBrokenUploadResets(t *testing.T) {
	t.Run("h3", func(t *testing.T) {
		h, connect := tunnelServer(t, func(*Server) {})
		got := make(chan struct{})
		ended := make(chan error, 1)
		addr, _ := destination(t, func(c *net.TCPConn) {
			b := make([]byte, 4)
			if _, err := io.ReadFull(c, b); err != nil || string(b) != "part" {
				ended <- err
				return
			}
			close(got)
			_, err := io.ReadAll(c)
			ended <- err
		})
		_, s, done := connect(addr)
		defer done()
		if _, err := s.Write([]byte("part")); err != nil {
			t.Fatal(err)
		}
		select {
		case <-got:
		case err := <-ended:
			t.Fatalf("the destination did not get the upload: %v", err)
		}
		_ = s.w.(*io.PipeWriter).CloseWithError(errors.New("the app reset its socket"))
		select {
		case err := <-ended:
			if !errors.Is(err, syscall.ECONNRESET) {
				t.Fatalf("the destination read %v, not a reset", err)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("the destination's socket stayed open after the upload broke off")
		}
		select {
		case r := <-readAll(s):
			if r.err == nil {
				t.Fatal("the stream ended cleanly after the upload broke off")
			}
		case <-time.After(5 * time.Second):
			t.Fatal("the stream stayed open after the upload broke off")
		}
		for deadline := time.Now().Add(5 * time.Second); h.MemoryStats().Charge != 0; {
			if time.Now().After(deadline) {
				t.Fatal("the tunnel stayed charged after the upload broke off")
			}
			time.Sleep(10 * time.Millisecond)
		}
	})
}
