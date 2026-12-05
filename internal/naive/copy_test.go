package naive

import (
	"bytes"
	"errors"
	"io"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// A copy's buffer whose last write failed may still be in use by its
// writer (HTTP/2's ResponseWriter at a stream's reset): it is never
// another copy's. One that ended at its reader's end goes back.
func TestCopyPooledFailedWrite(t *testing.T) {
	kept := &keepWriter{}
	copyPooled(kept, strings.NewReader("secret"))
	if string(kept.p) != "secret" {
		t.Fatalf("wrote %q", kept.p)
	}
	for range 8 {
		var at addrWriter
		copyPooled(&at, strings.NewReader("other"))
		if at.p == &kept.p[0] {
			t.Fatal("a copy's buffer still being written was another's")
		}
	}
	var out bytes.Buffer
	in := bytes.Repeat([]byte("0123456789abcdef"), 10000)
	copyPooled(&out, bytes.NewReader(in))
	if !bytes.Equal(out.Bytes(), in) {
		t.Fatalf("copied %d bytes of %d", out.Len(), len(in))
	}
}

// tcpPair is a TCP connection on loopback: the dialed end and the
// accepted one.
func tcpPair(t *testing.T) (*net.TCPConn, *net.TCPConn) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	c, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	s, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		c.Close()
		s.Close()
	})
	return c.(*net.TCPConn), s.(*net.TCPConn)
}

// The download's copy from a socket, its buffer rented by the burst:
// every byte in order, all of them counted, through pauses longer than a
// read; nil at the destination's end (FIN), its error when it broke off
// (a reset), nil when the client's side failed.
func TestCopyDown(t *testing.T) {
	t.Run("end", func(t *testing.T) {
		c, s := tcpPair(t)
		var want []byte
		var bursts [][]byte
		for i := range 20 {
			bursts = append(bursts, bytes.Repeat([]byte{byte(i)}, 1000*i+1))
			want = append(want, bursts[i]...)
		}
		go func() {
			for _, b := range bursts {
				_, _ = s.Write(b)
				time.Sleep(5 * time.Millisecond)
			}
			s.Close()
		}()
		var out bytes.Buffer
		var n atomic.Int64
		if err := copyDown(&out, c, &n, nil, 0); err != nil {
			t.Fatalf("ended with %v, not at its end", err)
		}
		if !bytes.Equal(out.Bytes(), want) || n.Load() != int64(len(want)) {
			t.Fatalf("copied %d bytes, counted %d, of %d", out.Len(), n.Load(), len(want))
		}
	})
	t.Run("reset", func(t *testing.T) {
		c, s := tcpPair(t)
		_, _ = s.Write([]byte("partial"))
		_ = s.SetLinger(0)
		s.Close()
		var out bytes.Buffer
		if err := copyDown(&out, c, nil, nil, 0); err == nil || errors.Is(err, io.EOF) {
			t.Fatalf("a reset ended with %v", err)
		}
	})
	t.Run("client", func(t *testing.T) {
		c, s := tcpPair(t)
		_, _ = s.Write([]byte("secret"))
		kept := &keepWriter{}
		if err := copyDown(kept, c, nil, nil, 0); err != nil {
			t.Fatalf("the client's failure ended it with %v", err)
		}
		if string(kept.p) != "secret" {
			t.Fatalf("wrote %q", kept.p)
		}
		for range 8 {
			c, s := tcpPair(t)
			_, _ = s.Write([]byte("other"))
			s.Close()
			var at addrWriter
			_ = copyDown(&at, c, nil, nil, 0)
			if at.p == &kept.p[0] {
				t.Fatal("a copy's buffer still being written was another's")
			}
		}
	})
}
