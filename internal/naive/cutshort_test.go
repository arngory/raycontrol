package naive

import (
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/quic-go/quic-go/qlog"
	"github.com/quic-go/quic-go/qlogwriter"
	"golang.org/x/net/http2"
)

// smallBuffers is a dialer's or a listener's Control: a socket buffer of
// 16 KiB for opt (SO_SNDBUF, SO_RCVBUF), which the kernel no longer tunes,
// so that a destination that does not read holds the upload in QUIC's
// buffers, not in the sockets'.
func smallBuffers(opt int) func(_, _ string, c syscall.RawConn) error {
	return func(_, _ string, c syscall.RawConn) error {
		var serr error
		err := c.Control(func(fd uintptr) { serr = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, opt, 16<<10) })
		if err != nil {
			return err
		}
		return serr
	}
}

// Niko up to 1.69.1 ends an upload over HTTP/3 with STOP_SENDING and
// RESET_STREAM at once (cronet's Cancel), whatever is still in flight. A
// plain RESET_STREAM drops what the node received and did not read yet:
// here a destination that does not read while the client sends n bytes
// and ends at once, so the node holds most of them unread. The
// destination then reads what reached it and a reset (RST), never the end
// (FIN) after a part of the upload; had it got all of it, the end.
//
// The destination reads only once the node has taken the reset in (its
// packet acknowledged, resetAcked). Before, it read as soon as the client
// had reset, and a node slow to get the reset (a loaded machine) passed
// on all it had received first: quic-go's Write returns with up to a
// packet of data unsent, the reset drops it, and its final size is what
// was sent (the last padded frame, most runs). The node had then passed
// on all the client sent, and rightly ended with a FIN
// (spec/naive-uot-v1.md §4.2), short of n.
func TestH3ShortUploadIsReset(t *testing.T) {
	t.Run("h3", func(t *testing.T) {
		h := h3Server(t)
		smallSend(h)
		addr, start, ended := slowDestination(t)
		acked := &resetAcked{}
		_, rs := h3Dial(t, h, addr, acked)
		s := ClientStream(rs, rs)
		const n = 384 << 10 // within the stream's first window
		if _, err := s.Write(make([]byte, n)); err != nil {
			t.Fatal(err)
		}
		rs.CancelRead(h3UploadCancelled)
		rs.CancelWrite(h3UploadCancelled)
		eventually(t, "the node did not acknowledge the reset", acked.done)
		close(start)
		cutShort(t, ended, n)
		eventually(t, "the tunnel stayed charged", func() bool { return h.MemoryStats().Charge == 0 })
	})
}

// The client's connection closes (CONNECTION_CLOSE: Niko turned off; the
// idle timeout; a stateless reset) while the node holds the upload
// unread: quic-go drops what was not read, and the final size never
// comes. The node cannot know it passed on all the client sent: the
// destination reads a reset, never the end after a part.
func TestH3ConnectionClosedMidUploadIsReset(t *testing.T) {
	t.Run("h3", func(t *testing.T) {
		h := h3Server(t)
		smallSend(h)
		addr, start, ended := slowDestination(t)
		qc, rs := h3Dial(t, h, addr, nil)
		s := ClientStream(rs, rs)
		const n = 384 << 10
		if _, err := s.Write(make([]byte, n)); err != nil {
			t.Fatal(err)
		}
		eventually(t, "nothing of the upload reached the destination's socket", func() bool { return h.MemoryStats().Charge != 0 })
		time.Sleep(100 * time.Millisecond) // the upload fills the sockets
		_ = qc.CloseWithError(0, "")
		close(start)
		// No final size ever comes: whatever the destination got, even all
		// n bytes (a server slow to see the close may have passed them all
		// on), the node cannot know it was all, so it is a reset.
		select {
		case e := <-ended:
			if !errors.Is(e.err, syscall.ECONNRESET) {
				t.Fatalf("the destination read %d bytes of %d and %v, not a reset", e.n, n, e.err)
			}
		case <-time.After(10 * time.Second):
			t.Fatal("the destination's socket stayed open")
		}
	})
}

// Over HTTP/2 only the body's end (END_STREAM) is the client's end: a
// RST_STREAM without one before it, or the connection gone, cut the
// upload short, whatever reached the destination (Niko 1.69.1's close
// always sends END_STREAM first: TestH2CancelIsClientsEnd). The
// destination reads a reset.
func TestH2CutUploadIsReset(t *testing.T) {
	for name, cut := range map[string]func(p *h2Peer){
		"RST_STREAM": func(p *h2Peer) {
			p.write(t, func(fr *http2.Framer) { _ = fr.WriteRSTStream(1, http2.ErrCodeCancel) })
		},
		"connection gone": func(p *h2Peer) { _ = p.c.Close() },
	} {
		t.Run(name, func(t *testing.T) {
			p, up, ended := h2EndPeer(t)
			if _, err := up.Write(make([]byte, 64<<10)); err != nil {
				t.Fatal(err)
			}
			cut(p)
			select {
			case e := <-ended:
				if !errors.Is(e.err, syscall.ECONNRESET) {
					t.Fatalf("the destination read %d bytes and %v, not a reset", e.n, e.err)
				}
			case <-time.After(10 * time.Second):
				t.Fatal("the destination's socket stayed open")
			}
		})
	}
}

// The client's stream ends (HTTP/2's RST_STREAM, HTTP/3's STOP_SENDING)
// while the destination does not read: what the client sent before goes
// to the destination first, for a second; an upload not drained in it is
// cut, and the destination reads a reset (RST), never the end (FIN) after
// a part of it.
func TestUndrainedUploadIsReset(t *testing.T) {
	overProtos(t, func(t *testing.T) {
		h, connect := tunnelServer(t, smallSend)
		addr, start, ended := slowDestination(t)
		resp, s, done := connect(addr)
		defer done()
		const n = 384 << 10
		go func() { _, _ = s.Write(make([]byte, n)) }()
		eventually(t, "nothing of the upload reached the node", func() bool { return h.MemoryStats().Charge != 0 })
		time.Sleep(100 * time.Millisecond) // the upload fills the sockets
		_ = resp.Body.Close()              // RST_STREAM over HTTP/2, STOP_SENDING over HTTP/3
		time.Sleep(1500 * time.Millisecond)
		close(start)
		cutShort(t, ended, n)
	})
}

// smallSend is a tunnelServer's setup: the destination's sockets have a
// small send buffer (smallBuffers).
func smallSend(h *Server) {
	d := net.Dialer{Control: smallBuffers(syscall.SO_SNDBUF)}
	h.Dial = d.DialContext
}

// slowDestination accepts one connection with a small receive buffer
// (smallBuffers) and reads nothing of it until start is closed: then all
// of it, and how it ended comes on ended.
func slowDestination(t *testing.T) (addr string, start chan struct{}, ended <-chan destEnd) {
	t.Helper()
	lc := net.ListenConfig{Control: smallBuffers(syscall.SO_RCVBUF)}
	ln, err := lc.Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	start = make(chan struct{})
	end := make(chan destEnd, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		<-start
		n, err := io.Copy(io.Discard, c)
		end <- destEnd{n, err}
	}()
	return ln.Addr().String(), start, end
}

// cutShort checks how a destination's read of an upload of n bytes ended:
// a reset when it got fewer, the end when it got all.
func cutShort(t *testing.T, ended <-chan destEnd, n int64) {
	t.Helper()
	select {
	case e := <-ended:
		switch {
		case e.n < n && !errors.Is(e.err, syscall.ECONNRESET):
			t.Fatalf("the destination read %d bytes of %d and %v, not a reset", e.n, n, e.err)
		case e.n == n && e.err != nil:
			t.Fatalf("the destination read all %d bytes and %v, not the client's end", n, e.err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the destination's socket stayed open")
	}
}

// A tunnel evicted under pressure (or its user revoked) while the client
// uploads: the destination reads a reset (RST), never an end (FIN) after
// what came of the upload.
func TestEvictedMidUploadIsReset(t *testing.T) {
	overProtos(t, func(t *testing.T) {
		h, connect := tunnelServer(t, func(*Server) {})
		var got atomic.Int64
		addr, ended := countingDestination(t, &got, "")
		_, s, done := connect(addr)
		defer done()
		if _, err := s.Write([]byte("part")); err != nil {
			t.Fatal(err)
		}
		eventually(t, "the destination did not get the upload", func() bool { return got.Load() == 4 })
		h.mem.mu.Lock()
		var all []*tunnelMem
		for tm := range h.mem.all {
			all = append(all, tm)
		}
		h.mem.mu.Unlock()
		h.mem.evict(all)
		select {
		case e := <-ended:
			if e.n != 4 || !errors.Is(e.err, syscall.ECONNRESET) {
				t.Fatalf("the destination read %d bytes and %v, not a reset", e.n, e.err)
			}
		case <-time.After(10 * time.Second):
			t.Fatal("the evicted tunnel's destination stayed open")
		}
	})
}

// resetAcked is a QUIC client's qlog trace that says whether a packet of
// the client's with a RESET_STREAM was acknowledged: quic-go acknowledges
// a packet once it has handled its frames, so the server has the reset.
// The connection has one request stream: any RESET_STREAM is its.
type resetAcked struct {
	mu    sync.Mutex
	sent  []qlog.PacketNumber // the 1-RTT packets with a RESET_STREAM
	acked bool
}

func (r *resetAcked) AddProducer() qlogwriter.Recorder { return r }
func (r *resetAcked) Close() error                     { return nil }

func (r *resetAcked) RecordEvent(e qlogwriter.Event) {
	r.mu.Lock()
	defer r.mu.Unlock()
	switch e := e.(type) {
	case qlog.PacketSent:
		if e.Header.PacketType != qlog.PacketType1RTT {
			return
		}
		for _, f := range e.Frames {
			if _, ok := f.Frame.(*qlog.ResetStreamFrame); ok {
				r.sent = append(r.sent, e.Header.PacketNumber)
			}
		}
	case qlog.PacketReceived:
		if e.Header.PacketType != qlog.PacketType1RTT {
			return
		}
		for _, f := range e.Frames {
			ack, ok := f.Frame.(*qlog.AckFrame)
			if !ok {
				continue
			}
			for _, rg := range ack.AckRanges {
				for _, pn := range r.sent {
					if pn >= rg.Smallest && pn <= rg.Largest {
						r.acked = true
					}
				}
			}
		}
	}
}

func (r *resetAcked) done() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.acked
}
