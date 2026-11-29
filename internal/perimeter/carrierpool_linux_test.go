//go:build linux

package perimeter

import (
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

// Linux answers on all of 127.0.0.0/8: sources of many /24s on loopback.

// carrierOn starts c on a free port.
func carrierOn(t *testing.T, c *TCPCarrier) uint16 {
	t.Helper()
	ln, err := net.Listen("tcp", ":0")
	if err != nil {
		t.Fatal(err)
	}
	port := uint16(ln.Addr().(*net.TCPAddr).Port)
	ln.Close()
	c.Reconcile([]uint16{port})
	if len(c.listeners) != 1 {
		t.Fatal("not listening")
	}
	return port
}

func dialFrom(t testing.TB, src string, port uint16) net.Conn {
	t.Helper()
	d := net.Dialer{LocalAddr: &net.TCPAddr{IP: net.ParseIP(src)}, Timeout: 2 * time.Second}
	conn, err := d.Dial("tcp", "127.0.0.1:"+strconv.Itoa(int(port)))
	if err != nil {
		t.Fatal(err)
	}
	return conn
}

// fate is what became of a connection that sent nothing, within wait:
// "refused" (closed at accept), "reset" (read and timed out) or "open".
func fate(conn net.Conn, wait time.Duration) string {
	_ = conn.SetReadDeadline(time.Now().Add(wait))
	_, err := conn.Read(make([]byte, 1))
	switch {
	case errors.Is(err, io.EOF):
		return "refused"
	case isTimeout(err):
		return "open"
	default:
		return "reset"
	}
}

// inFlight waits for c to hold n connections.
func waitInFlight(t *testing.T, c *TCPCarrier, n int) {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); ; {
		s, r, _, _, _ := c.inFlight.counts()
		if s+r == n {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("in flight %d+%d, want %d", s, r, n)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// waitGoroutines waits for the goroutines to be back to n.
func waitGoroutines(t *testing.T, n int) {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); runtime.NumGoroutine() > n; {
		if time.Now().After(deadline) {
			t.Fatalf("%d goroutines, %d before", runtime.NumGoroutine(), n)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// A source's fifth connection is closed at accept; a slot comes back when
// its connection ends, by the client's close or by the read deadline.
func TestTCPCarrierRelease(t *testing.T) {
	before := runtime.NumGoroutine()
	got := make(chan int, 16)
	c := &TCPCarrier{Handler: func(_, _ netip.Addr, pkt []byte) { got <- len(pkt) }, LenMax: func() int { return 160 },
		Log: quiet, ReadTimeout: 500 * time.Millisecond}
	port := carrierOn(t, c)
	var held []net.Conn
	for range sourceInFlight {
		held = append(held, dialFrom(t, "127.0.0.2", port))
	}
	waitInFlight(t, c, sourceInFlight)
	over := dialFrom(t, "127.0.0.2", port)
	if f := fate(over, 200*time.Millisecond); f != "refused" {
		t.Fatalf("over the source cap: %s", f)
	}
	over.Close()
	// One sends its packet and closes: its slot is back.
	held[0].Write(make([]byte, 100))
	held[0].Close()
	if n := <-got; n != 100 {
		t.Fatalf("handled %d bytes", n)
	}
	waitInFlight(t, c, sourceInFlight-1)
	again := dialFrom(t, "127.0.0.2", port)
	if f := fate(again, 100*time.Millisecond); f != "open" {
		t.Fatalf("after a close: %s", f)
	}
	held[0] = again
	// The rest time out, and are reset.
	for _, conn := range held {
		if f := fate(conn, 2*time.Second); f != "reset" {
			t.Fatalf("at the deadline: %s", f)
		}
		conn.Close()
	}
	waitInFlight(t, c, 0)
	c.Close()
	c.inFlight.empty(t)
	waitGoroutines(t, before)
}

// A connection accepted with the shared pool more than half full gets a
// second; the one accepted just before keeps its own deadline.
func TestTCPCarrierShortDeadline(t *testing.T) {
	c := &TCPCarrier{Handler: func(netip.Addr, netip.Addr, []byte) {}, LenMax: func() int { return 160 },
		Log: quiet, ReadTimeout: 3 * time.Second}
	port := carrierOn(t, c)
	defer c.Close()
	var held []net.Conn
	defer func() {
		for _, conn := range held {
			conn.Close()
		}
	}()
	for i := range sharedInFlight / 2 {
		held = append(held, dialFrom(t, fmt.Sprintf("127.1.%d.%d", i/32, i%32/4+1), port))
	}
	waitInFlight(t, c, sharedInFlight/2)
	last := dialFrom(t, "127.2.0.1", port) // brings the pool past half
	waitInFlight(t, c, sharedInFlight/2+1)
	short := dialFrom(t, "127.2.0.2", port)
	start := time.Now()
	if f := fate(short, 2500*time.Millisecond); f != "reset" || time.Since(start) > 2*time.Second {
		t.Fatalf("past half: %s after %v", f, time.Since(start))
	}
	if f := fate(last, 500*time.Millisecond); f != "open" {
		t.Fatalf("just before half: %s after %v", f, time.Since(start))
	}
	if f := fate(last, 3*time.Second); f != "reset" {
		t.Fatalf("just before half, at its deadline: %s", f)
	}
	short.Close()
	last.Close()
}

// The shared pool full of strangers, those of the device's /24 among
// them: the device's connection is taken on the reserve while the gate's
// lock is held; a stranger's is closed.
func TestTCPCarrierKnownUnderLock(t *testing.T) {
	before := runtime.NumGoroutine()
	g := NewGate(nil, quiet)
	dev := netip.MustParseAddr("127.1.0.200")
	g.mu.Lock()
	g.addrs["alice"] = map[netip.Addr]time.Time{dev: time.Now().Add(time.Minute)}
	g.knowLocked("alice", dev)
	g.mu.Unlock()
	c := &TCPCarrier{Handler: func(netip.Addr, netip.Addr, []byte) {}, LenMax: func() int { return 160 },
		Log: quiet, ReadTimeout: 5 * time.Second, Known: g.Known}
	port := carrierOn(t, c)
	var held []net.Conn
	for i := range sharedInFlight {
		held = append(held, dialFrom(t, fmt.Sprintf("127.1.%d.%d", i/32, i%32/4+1), port))
	}
	waitInFlight(t, c, sharedInFlight)
	g.mu.Lock()
	stranger := dialFrom(t, "127.1.0.201", port)
	if f := fate(stranger, 500*time.Millisecond); f != "refused" {
		t.Fatalf("a stranger, the pool full: %s", f)
	}
	stranger.Close()
	known := dialFrom(t, dev.String(), port)
	if f := fate(known, 300*time.Millisecond); f != "open" {
		t.Fatalf("the device, the pool full: %s", f)
	}
	g.mu.Unlock()
	if _, r, _, _, _ := c.inFlight.counts(); r != 1 || c.reservedUsed.Load() != 1 || c.sharedFull.Load() != 1 {
		t.Fatalf("reserved %d, used %d, shared full %d", r, c.reservedUsed.Load(), c.sharedFull.Load())
	}
	known.Close()
	for _, conn := range held {
		conn.Close()
	}
	waitInFlight(t, c, 0)
	c.Close()
	c.inFlight.empty(t)
	waitGoroutines(t, before)
}

// TestTCPCarrierMemory measures what a full carrier takes: 1024
// connections that each sent all but the end of a packet, so that each
// waits on its read; a bare packet of 512 bytes (the largest len_max) and
// a ClientHello that says 4096 (spa.TLSCarrierMax, read into one buffer).
// The Go heap and stacks of the process (the clients' share too); the
// kernel's, per connection, by SO_MEMINFO of one such socket (its buffers;
// this host's cgroup is v1, without socket accounting) and the sizes of
// a TCP socket's slab objects (/proc/slabinfo, where readable).
func TestTCPCarrierMemory(t *testing.T) {
	if testing.Short() {
		t.Skip("short")
	}
	for _, tc := range []struct {
		name string
		sent []byte
	}{
		{"bare", append([]byte{0x01}, make([]byte, 510)...)},
		{"ClientHello", append([]byte{0x16, 0x03, 0x01, 0x0f, 0xfb}, make([]byte, 506)...)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			before := runtime.NumGoroutine()
			c := &TCPCarrier{Handler: func(netip.Addr, netip.Addr, []byte) {}, LenMax: func() int { return 512 },
				Log: quiet, ReadTimeout: time.Minute, Known: func(netip.Addr) bool { return true }}
			port := carrierOn(t, c)
			goBefore := goMemory()
			var held []net.Conn
			// 4 sources a /24, 16 connections: no cap but the pools'.
			for i := range maxInFlight {
				conn := dialFrom(t, fmt.Sprintf("127.1.%d.%d", i/16, i%16/4+1), port)
				conn.Write(tc.sent)
				held = append(held, conn)
			}
			waitInFlight(t, c, maxInFlight)
			time.Sleep(500 * time.Millisecond) // all read
			goUsed := goMemory() - goBefore
			read, unread := socketBuffers(t, tc.sent)
			slab := socketSlab()
			t.Logf("%d connections: Go heap and stacks %.1f MiB (%.0f bytes each); kernel a connection: buffers %d bytes read, %d not yet, "+
				"slab objects %d bytes; in all, not yet read, %.1f MiB",
				maxInFlight, mib(goUsed), float64(goUsed)/maxInFlight, read, unread, slab, mib(goUsed+maxInFlight*(unread+slab)))
			if goUsed > 24<<20 {
				t.Errorf("Go heap and stacks %.1f MiB: over a third of rayspa's 64 MiB", mib(goUsed))
			}
			for _, conn := range held {
				conn.Close()
			}
			waitInFlight(t, c, 0)
			c.Close()
			c.inFlight.empty(t)
			waitGoroutines(t, before)
		})
	}
}

func mib(n int64) float64 { return float64(n) / (1 << 20) }

func goMemory() int64 {
	runtime.GC()
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	return int64(m.HeapInuse + m.StackInuse)
}

// socketBuffers is what an accepted socket that got sent holds in buffers
// by SO_MEMINFO (received and not read, forward allocated, queued to send,
// options), before it is read and once it is, as the carrier reads.
func socketBuffers(t *testing.T, sent []byte) (read, unread int64) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	client, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	server, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	raw, err := server.(*net.TCPConn).SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	meminfo := func() int64 {
		var info [unix.SK_MEMINFO_VARS]uint32
		var serr error
		raw.Control(func(fd uintptr) {
			size := uint32(unsafe.Sizeof(info))
			_, _, errno := unix.Syscall6(unix.SYS_GETSOCKOPT, fd, unix.SOL_SOCKET, unix.SO_MEMINFO,
				uintptr(unsafe.Pointer(&info[0])), uintptr(unsafe.Pointer(&size)), 0)
			if errno != 0 {
				serr = errno
			}
		})
		if serr != nil {
			t.Fatal(serr)
		}
		return int64(info[unix.SK_MEMINFO_RMEM_ALLOC]) + int64(info[unix.SK_MEMINFO_FWD_ALLOC]) +
			int64(info[unix.SK_MEMINFO_WMEM_QUEUED]) + int64(info[unix.SK_MEMINFO_OPTMEM])
	}
	client.Write(sent)
	time.Sleep(100 * time.Millisecond) // arrived
	unread = meminfo()
	if _, err := io.ReadFull(server, make([]byte, len(sent))); err != nil {
		t.Fatal(err)
	}
	return meminfo(), unread
}

// socketSlab is the size of an accepted TCP socket's slab objects by
// /proc/slabinfo: the socket (TCPv6 on a dual-stack listener, TCP on an
// IPv4 one, the larger), its inode, file, dentry and epoll entry. Zero
// where unreadable.
func socketSlab() int64 {
	b, err := os.ReadFile("/proc/slabinfo")
	if err != nil {
		return 0
	}
	size := map[string]int64{}
	for _, line := range strings.Split(string(b), "\n") {
		if f := strings.Fields(line); len(f) >= 4 {
			size[f[0]], _ = strconv.ParseInt(f[3], 10, 64)
		}
	}
	return max(size["TCP"], size["TCPv6"]) + size["sock_inode_cache"] + size["filp"] + size["dentry"] + size["eventpoll_epi"]
}
