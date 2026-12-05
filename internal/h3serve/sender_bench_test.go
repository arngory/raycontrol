//go:build linux

package h3serve

import (
	"context"
	"encoding/binary"
	"fmt"
	"net/http"
	"runtime"
	"sync/atomic"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

// userCount counts what the calling thread runs in user space,
// instructions and cycles (perf_event_open; nothing where the host does
// not let it). The glue's work per datagram is a few hundred
// instructions, which wall time on a busy host does not resolve.
type userCount struct {
	b     *testing.B
	fds   [2]int
	start [2]uint64
}

// startCPU locks the goroutine to its thread, resets b's timer and
// counts the thread until stop.
func startCPU(b *testing.B) *userCount {
	runtime.LockOSThread()
	c := &userCount{b: b, fds: [2]int{-1, -1}}
	for i, cfg := range []uint64{unix.PERF_COUNT_HW_INSTRUCTIONS, unix.PERF_COUNT_HW_CPU_CYCLES} {
		attr := unix.PerfEventAttr{Type: unix.PERF_TYPE_HARDWARE, Config: cfg,
			Size: uint32(unsafe.Sizeof(unix.PerfEventAttr{})), Bits: unix.PerfBitExcludeKernel | unix.PerfBitExcludeHv}
		if fd, err := unix.PerfEventOpen(&attr, 0, -1, -1, unix.PERF_FLAG_FD_CLOEXEC); err == nil {
			c.fds[i] = fd
		}
	}
	b.ResetTimer()
	c.start = c.read()
	return c
}

func (c *userCount) read() (out [2]uint64) {
	for i, fd := range c.fds {
		var v [8]byte
		if fd >= 0 {
			if n, err := unix.Read(fd, v[:]); err == nil && n == 8 {
				out[i] = binary.NativeEndian.Uint64(v[:])
			}
		}
	}
	return out
}

// stop stops b's timer and reports user-instr/op and user-cycles/op.
func (c *userCount) stop() {
	end := c.read()
	c.b.StopTimer()
	for _, fd := range c.fds {
		if fd >= 0 {
			_ = unix.Close(fd)
		}
	}
	runtime.UnlockOSThread()
	if c.fds[0] >= 0 {
		c.b.ReportMetric(float64(end[0]-c.start[0])/float64(c.b.N), "user-instr/op")
		c.b.ReportMetric(float64(end[1]-c.start[1])/float64(c.b.N), "user-cycles/op")
	}
}

// benchStreams are n connect-udp requests' streams on one connection, the
// server's.
func benchStreams(b *testing.B, n int) []*Stream {
	b.Helper()
	streams := make(chan *Stream, n)
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		take, ok := Datagrams(r.Context(), w)
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		streams <- take()
		<-r.Context().Done()
	})
	cc := serveStalling(b, newStalling(b), h)
	out := make([]*Stream, 0, n)
	for range n {
		connectUDP(b, cc)
		select {
		case st := <-streams:
			out = append(out, st)
		case <-time.After(10 * time.Second):
			b.Fatalf("%d of %d requests served", len(out), n)
		}
	}
	return out
}

// benchPayload is a datagram of a full answer that fits the connection's
// QUIC datagrams whatever the request's quarter stream ID (8 bytes at
// most).
func benchPayload(st *Stream) []byte { return make([]byte, st.snd.limit()-8) }

// The sender's turn without QUIC, on one thread: a datagram queued by one
// of n requests (SendDatagram), and the oldest of the turn's taken (next,
// pop), as the connection's sender takes them before quic-go's
// SendDatagram. Each request has one or two waiting, all n in the turn.
func BenchmarkSenderTurn(b *testing.B) {
	for _, n := range []int{1, 16, 256} {
		b.Run(fmt.Sprintf("streams=%d", n), func(b *testing.B) {
			sts := benchStreams(b, n)
			// A sender of the benchmark's, which nothing else runs.
			glue := newSender()
			glue.qc = sts[0].snd.qc
			glue.once.Do(func() {})
			glue.max.Store(int64(sts[0].snd.limit()))
			var heard int
			for _, st := range sts {
				st.snd = glue
				st.OnSent(func(int) { heard++ })
			}
			payload := benchPayload(sts[0])
			for _, st := range sts {
				if tooLarge, err := st.SendDatagram(payload, 0); tooLarge || err != nil {
					b.Fatal(tooLarge, err)
				}
			}
			b.ReportAllocs()
			cpu := startCPU(b)
			for i := range b.N {
				if tooLarge, err := sts[i%n].SendDatagram(payload, i); tooLarge || err != nil {
					b.Fatal(tooLarge, err)
				}
				d := glue.next()
				if d == nil {
					b.Fatal(context.Cause(glue.qc.Context()))
				}
				dg, k, sent := d.pop()
				datagramBufs.Put(dg)
				if sent != nil {
					sent(k)
				}
			}
			cpu.stop()
			var dropped int64
			for _, st := range sts {
				dropped += st.Dropped()
			}
			if heard != b.N || dropped != 0 {
				b.Fatalf("%d of %d heard of, %d dropped", heard, b.N, dropped)
			}
		})
	}
}

// The same through quic-go to a client on loopback: what the glue is of a
// datagram's way out. The client reads none: its QUIC acknowledges them
// and drops them past its queue.
func BenchmarkSenderQUIC(b *testing.B) {
	for _, n := range []int{1, 16, 256} {
		b.Run(fmt.Sprintf("streams=%d", n), func(b *testing.B) {
			sts := benchStreams(b, n)
			var heard atomic.Int64
			for _, st := range sts {
				st.OnSent(func(int) { heard.Add(1) })
			}
			payload := benchPayload(sts[0])
			// Through: handed to quic-go, or dropped (by quic-go, or from
			// a queue).
			done := func() int64 {
				n := heard.Load()
				for _, st := range sts {
					n += st.Dropped()
				}
				return n
			}
			b.ReportAllocs()
			b.ResetTimer()
			for i := range int64(b.N) {
				// At most 16 ahead of quic-go: fewer than a stream's queue.
				pace(b, i-16, done)
				if tooLarge, err := sts[i%int64(n)].SendDatagram(payload, int(i)); tooLarge || err != nil {
					b.Fatal(tooLarge, err)
				}
			}
			pace(b, int64(b.N), done)
		})
	}
}

// pace waits until done reaches want; past 10 s it fails b with the
// count, rather than wait for a datagram that went missing.
func pace(b *testing.B, want int64, done func() int64) {
	for end := time.Now().Add(10 * time.Second); done() < want; {
		if time.Now().After(end) {
			b.Fatalf("%d of %d datagrams through", done(), want)
		}
		runtime.Gosched()
	}
}
