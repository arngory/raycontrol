//go:build linux

package naive

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

// The data path of UDP, UoT's and connect-udp's, one packet an op: what
// the node spends on a packet besides the kernel's. The sockets are
// loopback's; the destinations never read, so the kernel drops what fills
// their buffers, as it would for a destination that is slow.
//
// The sizes of a packet's data: a DNS query or a game's update, a call's
// packet, and QUIC's full packets (a datagram request's fit, 1200, and
// what QUIC over UoT sends, 1400).
var benchSizes = []int{64, 512, 1200, 1400}

// benchPeers is how many destinations the "peers" cases send to in turn:
// within uotPeerBurst, so that each is a pair before the timer starts.
const benchPeers = 128

// userCount counts what a thread runs in user space, instructions and
// cycles (perf_event_open; nothing where the host does not let it): the
// node's own code and the runtime's, which is what changes of the data
// path change. Wall time per op is mostly the kernel's, and as noisy as
// the host.
type userCount struct {
	fds [2]int // instructions, cycles; -1 when not counted
}

// countThread locks the calling goroutine to its thread and counts it.
func countThread() *userCount {
	runtime.LockOSThread()
	c := &userCount{fds: [2]int{-1, -1}}
	for i, cfg := range []uint64{unix.PERF_COUNT_HW_INSTRUCTIONS, unix.PERF_COUNT_HW_CPU_CYCLES} {
		attr := unix.PerfEventAttr{Type: unix.PERF_TYPE_HARDWARE, Config: cfg,
			Size: uint32(unsafe.Sizeof(unix.PerfEventAttr{})), Bits: unix.PerfBitExcludeKernel | unix.PerfBitExcludeHv}
		if fd, err := unix.PerfEventOpen(&attr, 0, -1, -1, unix.PERF_FLAG_FD_CLOEXEC); err == nil {
			c.fds[i] = fd
		}
	}
	return c
}

// read is the counts so far: instructions, cycles (0 when not counted).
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

// done closes the counters and unlocks the thread: the counts since start.
func (c *userCount) done(start [2]uint64) [2]uint64 {
	end := c.read()
	for _, fd := range c.fds {
		if fd >= 0 {
			_ = unix.Close(fd)
		}
	}
	runtime.UnlockOSThread()
	return [2]uint64{end[0] - start[0], end[1] - start[1]}
}

// userTotals adds up the threads' counts of a benchmark.
type userTotals struct {
	mu  sync.Mutex
	sum [2]uint64
}

// count runs f on a thread of its own, counted.
func (t *userTotals) count(f func()) {
	c := countThread()
	start := c.read()
	f()
	got := c.done(start)
	t.mu.Lock()
	t.sum[0] += got[0]
	t.sum[1] += got[1]
	t.mu.Unlock()
}

// report reports the counts per op: user-instr/op and user-cycles/op.
func (t *userTotals) report(b *testing.B) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.sum[0] > 0 {
		b.ReportMetric(float64(t.sum[0])/float64(b.N), "user-instr/op")
		b.ReportMetric(float64(t.sum[1])/float64(b.N), "user-cycles/op")
	}
}

// startCPU resets b's timer and counts the calling goroutine's thread
// until stop.
func startCPU(b *testing.B) *cpuTimer {
	c := countThread()
	b.ResetTimer()
	return &cpuTimer{b: b, c: c, start: c.read()}
}

type cpuTimer struct {
	b     *testing.B
	c     *userCount
	start [2]uint64
}

func (t *cpuTimer) stop() {
	got := t.c.done(t.start)
	t.b.StopTimer()
	tot := &userTotals{sum: got}
	tot.report(t.b)
}

// benchServer is a server whose UDP may reach loopback, every name being
// 127.0.0.1, and a slot of a user's.
func benchServer(b *testing.B) (*Server, *uotSlot) {
	b.Helper()
	s := &Server{
		Allow: func(a netip.Addr) bool { return a.IsLoopback() },
		Resolve: func(context.Context, string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
		},
		Log: slog.New(slog.DiscardHandler),
	}
	slot, _ := s.lim.uotTake("bench", func(error) {})
	if slot == nil {
		b.Fatal("no slot")
	}
	b.Cleanup(func() { s.lim.uotPut(slot) })
	return s, slot
}

// benchStream is a stream of s's in slot, as serveUoT and carryUDP make
// one.
func benchStream(s *Server, slot *uotSlot, traffic *Traffic) *uotStream {
	u := &uotStream{s: s, ctx: context.Background(), slot: slot, traffic: traffic,
		names: map[string]uotResolved{}, peers: map[netip.AddrPort]*pairTimes{}}
	u.touch()
	s.lim.uotRun(slot, u)
	return u
}

// benchSinks are n destinations on loopback that never read.
func benchSinks(b *testing.B, n int) []netip.AddrPort {
	b.Helper()
	out := make([]netip.AddrPort, n)
	for i := range out {
		pc, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			b.Fatal(err)
		}
		b.Cleanup(func() { pc.Close() })
		out[i] = pc.LocalAddr().(*net.UDPAddr).AddrPort()
	}
	return out
}

// cycleReader gives block over and over, left bytes in all, then io.EOF.
type cycleReader struct {
	block []byte
	off   int
	left  int
}

func (c *cycleReader) Read(p []byte) (int, error) {
	if c.left == 0 {
		return 0, io.EOF
	}
	n := copy(p[:min(len(p), c.left)], c.block[c.off:])
	c.off = (c.off + n) % len(c.block)
	c.left -= n
	return n, nil
}

// packetReader gives pkt over and over, each one when next lets it, then
// io.EOF.
type packetReader struct {
	pkt  []byte
	left []byte
	next func() bool
}

func (p *packetReader) Read(b []byte) (int, error) {
	if len(p.left) == 0 {
		if !p.next() {
			return 0, io.EOF
		}
		p.left = p.pkt
	}
	n := copy(b, p.left)
	p.left = p.left[n:]
	return n, nil
}

// benchUoTPackets is a block of a stream's packets of size bytes each, to
// the peers in turn (no address on a connected stream; a name's for
// named), and the length of one.
func benchUoTPackets(peers []netip.AddrPort, size int, connected, named bool) (block []byte, one int) {
	data := make([]byte, size)
	for _, p := range peers {
		var addr []byte
		switch {
		case connected:
		case named:
			addr = uotName("bench.test", p.Port())
		default:
			addr = append([]byte{0x00}, binary.BigEndian.AppendUint16(p.Addr().AsSlice(), p.Port())...)
		}
		pkt := append(addr, binary.BigEndian.AppendUint16(nil, uint16(size))...) //nolint:gosec // G115: ≤ 1400
		pkt = append(pkt, data...)
		one = len(pkt)
		block = append(block, pkt...)
	}
	return block, one
}

// UoT's way up: a client's packet read off the stream and sent to its
// destination. connected: the stream's own; peer: one address; peers:
// benchPeers addresses in turn; name: a name the stream knows.
func BenchmarkUoTUp(b *testing.B) {
	for _, kind := range []string{"connected", "peer", "peers", "name"} {
		for _, size := range benchSizes {
			b.Run(fmt.Sprintf("%s/%d", kind, size), func(b *testing.B) {
				s, slot := benchServer(b)
				u := benchStream(s, slot, new(Traffic))
				n := 1
				if kind == "peers" {
					n = benchPeers
				}
				peers := benchSinks(b, n)
				var to netip.AddrPort
				if kind == "connected" {
					to = peers[0]
				}
				conn, err := uotSocket(context.Background(), to)
				if err != nil {
					b.Fatal(err)
				}
				defer conn.Close()
				block, one := benchUoTPackets(peers, size, kind == "connected", kind == "name")
				// Each destination a pair, each name known, before the
				// timer starts.
				warm := &cycleReader{block: block, left: len(block)}
				if err := u.upstream(bufio.NewReaderSize(warm, 4<<10), conn, to); !errors.Is(err, io.EOF) {
					b.Fatal(err)
				}
				if len(u.peers) != n {
					b.Fatalf("%d pairs, want %d", len(u.peers), n)
				}
				b.SetBytes(int64(size))
				b.ReportAllocs()
				r := bufio.NewReaderSize(&cycleReader{block: block, left: b.N * one}, 4<<10)
				cpu := startCPU(b)
				if err := u.upstream(r, conn, to); !errors.Is(err, io.EOF) {
					b.Fatal(err)
				}
				cpu.stop()
			})
		}
	}
}

// packetCounter takes what a stream writes, frame bytes a packet, and
// counts the packets.
type packetCounter struct {
	frame int
	n     atomic.Int64
}

func (w *packetCounter) Write(p []byte) (int, error) {
	w.n.Add(int64(len(p) / w.frame))
	return len(p), nil
}

// benchWindow is how many packets a benchmark's source sends ahead of
// those the stream is done with (passed on or dropped): fewer than the
// socket's buffer holds, so that the kernel drops none and each op is a
// packet through.
const benchWindow = 32

// pace waits until done reaches want; past 10 s it fails b with the
// count, rather than wait for a packet that went missing.
func pace(b *testing.B, want int64, done func() int64) {
	for end := time.Now().Add(10 * time.Second); done() < want; {
		if time.Now().After(end) {
			b.Fatalf("%d of %d packets through", done(), want)
		}
		runtime.Gosched()
	}
}

// UoT's way down: an answer off the stream's socket, through its queue,
// written to the stream. connected: the stream's own destination answers;
// peer: one the stream sent to.
func BenchmarkUoTDown(b *testing.B) {
	for _, kind := range []string{"connected", "peer"} {
		for _, size := range benchSizes {
			b.Run(fmt.Sprintf("%s/%d", kind, size), func(b *testing.B) {
				s, slot := benchServer(b)
				u := benchStream(s, slot, new(Traffic))
				src, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
				if err != nil {
					b.Fatal(err)
				}
				defer src.Close()
				from := src.LocalAddr().(*net.UDPAddr).AddrPort()
				var to netip.AddrPort
				frame := 2 + size
				if kind == "connected" {
					to = from
				} else {
					frame += 1 + 4 + 2
				}
				if !u.mayReach(from) {
					b.Fatal("no pair")
				}
				conn, err := uotSocket(context.Background(), to)
				if err != nil {
					b.Fatal(err)
				}
				at := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), conn.LocalAddr().(*net.UDPAddr).AddrPort().Port())
				u.answers.wake = make(chan struct{}, 1)
				w := &packetCounter{frame: frame}
				done := func() int64 {
					u.answers.mu.Lock()
					defer u.answers.mu.Unlock()
					return w.n.Load() + u.answers.dropped
				}
				var helpers sync.WaitGroup
				var tot userTotals
				helpers.Go(func() { tot.count(func() { u.receive(conn, to) }) })
				helpers.Go(func() { tot.count(func() { u.deliver(w) }) })
				data := make([]byte, size)
				b.SetBytes(int64(size))
				b.ReportAllocs()
				b.ResetTimer()
				for i := range int64(b.N) {
					pace(b, i-benchWindow, done)
					if _, err := src.WriteToUDPAddrPort(data, at); err != nil {
						b.Fatal(err)
					}
				}
				pace(b, int64(b.N), done)
				b.StopTimer()
				_ = conn.Close()
				helpers.Wait()
				tot.report(b)
			})
		}
	}
}

// fakeH3 is a request's HTTP/3 stream as h3serve gives it, without QUIC:
// its content reads from r, and what is written to it goes; its datagrams
// are copied, as h3serve's queue copies them, and heard of at once.
type fakeH3 struct {
	r         io.Reader
	closeRead func() // what a read deadline does: the end of r
	limit     int
	buf       [1452]byte
	sent      func(int)
}

func (f *fakeH3) Read(b []byte) (int, error)  { return f.r.Read(b) }
func (f *fakeH3) Write(b []byte) (int, error) { return len(b), nil }
func (f *fakeH3) SetReadDeadline(time.Time) error {
	if f.closeRead != nil {
		f.closeRead()
	}
	return nil
}
func (f *fakeH3) SetWriteDeadline(time.Time) error { return nil }
func (f *fakeH3) SendDatagram(b []byte, n int) (bool, error) {
	if len(b) > f.limit {
		return true, nil
	}
	copy(f.buf[:], b)
	if f.sent != nil {
		f.sent(n)
	}
	return false, nil
}
func (f *fakeH3) OnSent(s func(int)) { f.sent = s }
func (f *fakeH3) Dropped() int64     { return 0 }
func (f *fakeH3) ReceiveDatagram(ctx context.Context) ([]byte, error) {
	<-ctx.Done()
	return nil, ctx.Err()
}
func (f *fakeH3) Close() error { return nil }
func (f *fakeH3) Reset()       {}

// fakeH3Limit is about what h3serve learns of quic-go for a client on
// IPv4 (packets of 1250 bytes): an answer of 1200 bytes goes as a capsule.
const fakeH3Limit = 1200

// benchUDPRequest is a datagram request of s's in slot, its socket not
// connected, as carryUDP makes one.
func benchUDPRequest(b *testing.B, s *Server, slot *uotSlot, st H3Stream) *udpRequest {
	b.Helper()
	u := benchStream(s, slot, new(Traffic))
	conn, err := uotSocket(context.Background(), netip.AddrPort{})
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() { conn.Close() })
	return &udpRequest{s: s, u: u, conn: conn, st: st, n: new(udpCounts), capsules: make(chan *udpAnswer, capsuleQueued),
		done: make(chan struct{}), failed: make(chan struct{}, 1)}
}

// connect-udp's way up: a client's HTTP datagram, from QUIC or (capsule)
// from a DATAGRAM capsule of the stream, sent to its destination. peer:
// one address; peers: benchPeers in turn; name: a name the request knows.
func BenchmarkUDPUp(b *testing.B) {
	for _, kind := range []string{"peer", "peers", "name", "capsule"} {
		for _, size := range benchSizes {
			b.Run(fmt.Sprintf("%s/%d", kind, size), func(b *testing.B) {
				s, slot := benchServer(b)
				n := 1
				if kind == "peers" {
					n = benchPeers
				}
				peers := benchSinks(b, n)
				data := make([]byte, size)
				var dgs [][]byte
				for _, p := range peers {
					dest := udpDest(p)
					if kind == "name" {
						dest = udpDestName("bench.test", p.Port())
					}
					dgs = append(dgs, udpDatagram(dest, data))
				}
				b.SetBytes(int64(size))
				b.ReportAllocs()
				if kind == "capsule" {
					c := appendVarint(append([]byte(nil), capsuleDatagram), uint64(len(dgs[0])))
					c = append(c, dgs[0]...)
					f := &fakeH3{}
					d := benchUDPRequest(b, s, slot, f)
					f.r = &cycleReader{block: c, left: len(c)}
					if err := d.readCapsules(); err != nil {
						b.Fatal(err)
					}
					f.r = &cycleReader{block: c, left: b.N * len(c)}
					cpu := startCPU(b)
					if err := d.readCapsules(); err != nil {
						b.Fatal(err)
					}
					cpu.stop()
				} else {
					d := benchUDPRequest(b, s, slot, nil)
					for _, dg := range dgs {
						d.upstream(dg, false)
					}
					cpu := startCPU(b)
					for i := range b.N {
						d.upstream(dgs[i%len(dgs)], false)
					}
					cpu.stop()
				}
				if got := len(slot.stream.peers); got != n {
					b.Fatalf("%d pairs, want %d", got, n)
				}
			})
		}
	}
}

// connect-udp's way down: an answer off the request's socket, framed and
// handed to the stream (fakeH3): as a datagram, or to the capsules'
// writer when it is too large for one.
func BenchmarkUDPDown(b *testing.B) {
	for _, size := range benchSizes {
		b.Run(fmt.Sprint(size), func(b *testing.B) {
			s, slot := benchServer(b)
			f := &fakeH3{limit: fakeH3Limit}
			d := benchUDPRequest(b, s, slot, f)
			down := passedDown(slot, d.n, &s.udp, d.u.traffic)
			d.st.OnSent(func(n int) { down(false, n) })
			src, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
			if err != nil {
				b.Fatal(err)
			}
			defer src.Close()
			if !d.u.mayReach(src.LocalAddr().(*net.UDPAddr).AddrPort()) {
				b.Fatal("no pair")
			}
			at := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), d.conn.(*net.UDPConn).LocalAddr().(*net.UDPAddr).AddrPort().Port())
			var helpers sync.WaitGroup
			var tot userTotals
			helpers.Go(func() { tot.count(d.receive) })
			d.startWriter = func() { helpers.Go(func() { tot.count(func() { d.writeCapsules(down) }) }) }
			data := make([]byte, size)
			b.SetBytes(int64(size))
			b.ReportAllocs()
			b.ResetTimer()
			// Through: passed on, or dropped for any reason.
			done := func() int64 {
				n := d.n.out.Load()
				for i := range d.n.dropped {
					n += d.n.dropped[i].Load()
				}
				return n
			}
			for i := range int64(b.N) {
				pace(b, i-benchWindow, done)
				if _, err := src.WriteToUDPAddrPort(data, at); err != nil {
					b.Fatal(err)
				}
			}
			pace(b, int64(b.N), done)
			b.StopTimer()
			close(d.done)
			_ = d.conn.Close()
			helpers.Wait()
			tot.report(b)
			if late, queue := d.n.dropped[dropLate].Load(), d.n.dropped[dropQueue].Load(); late+queue > 0 {
				b.Logf("dropped: %d late, %d queue", late, queue)
			}
		})
	}
}

// Requests on every core at once, each its own user's, sending 512 bytes
// to its own destination: what the process's shared counts (s.udp) cost
// beside each datagram's syscall. UoT, whose streams share nothing per
// packet, is the control.
func BenchmarkParallelUp(b *testing.B) {
	b.Run("udp", func(b *testing.B) {
		s, _ := benchServer(b)
		var users atomic.Int64
		b.SetBytes(512)
		b.RunParallel(func(pb *testing.PB) {
			slot, _ := s.lim.uotTake(fmt.Sprint("p", users.Add(1)), func(error) {})
			defer s.lim.uotPut(slot)
			d := benchUDPRequest(b, s, slot, nil)
			dg := udpDatagram(udpDest(benchSinks(b, 1)[0]), make([]byte, 512))
			for pb.Next() {
				d.upstream(dg, false)
			}
		})
	})
	b.Run("uot", func(b *testing.B) {
		s, _ := benchServer(b)
		var users atomic.Int64
		b.SetBytes(512)
		b.RunParallel(func(pb *testing.PB) {
			slot, _ := s.lim.uotTake(fmt.Sprint("p", users.Add(1)), func(error) {})
			defer s.lim.uotPut(slot)
			u := benchStream(s, slot, new(Traffic))
			conn, err := uotSocket(context.Background(), benchSinks(b, 1)[0])
			if err != nil {
				b.Error(err)
				return
			}
			defer conn.Close()
			block, _ := benchUoTPackets([]netip.AddrPort{{}}, 512, true, false)
			if err := u.upstream(bufio.NewReaderSize(&packetReader{pkt: block, next: pb.Next}, 4<<10), conn, benchSinks(b, 1)[0]); !errors.Is(err, io.EOF) {
				b.Error(err)
			}
		})
	})
}

// What a quiet stream holds while it waits: its goroutines, and the heap
// and stacks they and it hold, per stream (UoT: serveUoT's; connect-udp:
// carryUDP's, without what quic-go and h3serve hold of the request).
func BenchmarkIdleStream(b *testing.B) {
	const streams = 500
	type startFunc func(ctx context.Context, s *Server, slot *uotSlot, dest netip.AddrPort, ready chan<- struct{})
	measure := func(b *testing.B, start startFunc) {
		dest := benchSinks(b, 1)[0]
		for range b.N {
			s := &Server{Allow: func(a netip.Addr) bool { return a == dest.Addr() }, Log: slog.New(slog.DiscardHandler)}
			runtime.GC()
			var before runtime.MemStats
			runtime.ReadMemStats(&before)
			g0 := runtime.NumGoroutine()
			ctx, cancel := context.WithCancel(context.Background())
			var all sync.WaitGroup
			ready := make(chan struct{}, streams)
			for i := range streams {
				slot, _ := s.lim.uotTake(fmt.Sprint("u", i), func(error) {})
				all.Go(func() {
					start(ctx, s, slot, dest, ready)
					s.lim.uotPut(slot)
				})
			}
			for range streams {
				<-ready
			}
			// Each stream's helpers started and parked.
			time.Sleep(200 * time.Millisecond)
			runtime.GC()
			var after runtime.MemStats
			runtime.ReadMemStats(&after)
			g := runtime.NumGoroutine() - g0
			b.ReportMetric(float64(g)/streams, "goroutines/stream")
			// Live objects (exact after a collection) and stacks (in
			// spans, coarser).
			heap := int64(after.HeapAlloc) - int64(before.HeapAlloc)    //nolint:gosec // G115: a test's heap
			stack := int64(after.StackInuse) - int64(before.StackInuse) //nolint:gosec // G115: a test's stacks
			b.ReportMetric(float64(heap)/streams, "heap-B/stream")
			b.ReportMetric(float64(stack)/streams, "stack-B/stream")
			cancel()
			all.Wait()
		}
	}
	b.Run("uot", func(b *testing.B) {
		measure(b, func(ctx context.Context, s *Server, slot *uotSlot, dest netip.AddrPort, ready chan<- struct{}) {
			pr, pw := io.Pipe()
			defer pw.Close()
			go func() {
				// A connected stream's request and one packet: then quiet.
				_, _ = pw.Write(append([]byte{1}, socksAddr(dest)...))
				_, _ = pw.Write([]byte{0, 1, '?'})
				ready <- struct{}{}
			}()
			st := &stuckStream{Reader: pr, deadline: make(chan struct{})}
			_ = s.serveUoT(ctx, slot, nil, st, st)
		})
	})
	b.Run("udp", func(b *testing.B) {
		measure(b, func(ctx context.Context, s *Server, slot *uotSlot, _ netip.AddrPort, ready chan<- struct{}) {
			pr, pw := io.Pipe()
			defer pw.Close()
			conn, err := uotSocket(ctx, netip.AddrPort{})
			if err != nil {
				b.Error(err)
				ready <- struct{}{}
				return
			}
			defer conn.Close()
			ready <- struct{}{}
			s.carryUDP(ctx, slot, nil, conn, &fakeH3{r: pr, closeRead: func() { pr.Close() }, limit: fakeH3Limit})
		})
	})
}
