//go:build linux

package perimeter

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/arngory/raycontrol/internal/spa"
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
// "reset" (refused at accept, or read and timed out: the same to the
// peer), "closed" (a graceful close, which the carrier never does) or
// "open".
func fate(conn net.Conn, wait time.Duration) string {
	_ = conn.SetReadDeadline(time.Now().Add(wait))
	_, err := conn.Read(make([]byte, 1))
	switch {
	case errors.Is(err, io.EOF):
		return "closed"
	case isTimeout(err):
		return "open"
	case errors.Is(err, syscall.ECONNRESET):
		return "reset"
	default:
		return err.Error()
	}
}

// refusedFate is the fate of a connection from src the carrier refuses:
// its reset may come before the dial returns.
func refusedFate(t *testing.T, src string, port uint16, wait time.Duration) string {
	t.Helper()
	d := net.Dialer{LocalAddr: &net.TCPAddr{IP: net.ParseIP(src)}, Timeout: 2 * time.Second}
	conn, err := d.Dial("tcp", "127.0.0.1:"+strconv.Itoa(int(port)))
	if errors.Is(err, syscall.ECONNRESET) {
		return "reset"
	}
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	return fate(conn, wait)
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
	if f := refusedFate(t, "127.0.0.2", port, 200*time.Millisecond); f != "reset" { // at once: its deadline is 500 ms
		t.Fatalf("over the source cap: %s", f)
	}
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
	if f := refusedFate(t, "127.1.0.201", port, 500*time.Millisecond); f != "reset" { // at once: its deadline is 5 s
		t.Fatalf("a stranger, the pool full: %s", f)
	}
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

// The largest knocks the carrier takes, bare and as a ClientHello with
// the longest server name, in one write and in many, pass its small
// receive window within the short deadline.
func TestTCPCarrierLargest(t *testing.T) {
	got := make(chan []byte, 4)
	c := &TCPCarrier{Handler: func(_, _ netip.Addr, pkt []byte) { got <- pkt }, LenMax: func() int { return spa.MaxPacketLen },
		Log: quiet, ReadTimeout: shortReadTimeout}
	port := carrierOn(t, c)
	defer c.Close()
	pkt := make([]byte, spa.MaxPacketLen)
	for i := range pkt {
		pkt[i] = byte(i) | 1 // not a ClientHello's first byte
	}
	hello, err := spa.TLSCarrierFor(pkt, strings.Repeat("a", 63)+"."+strings.Repeat("b", 63)+"."+strings.Repeat("c", 63)+"."+strings.Repeat("d", 61))
	if err != nil {
		t.Fatal(err)
	}
	for _, data := range [][]byte{pkt, hello} {
		for _, chunk := range []int{len(data), 7} {
			conn := dialFrom(t, "127.0.0.4", port)
			for rest := data; len(rest) > 0; {
				n := min(chunk, len(rest))
				if _, err := conn.Write(rest[:n]); err != nil {
					t.Fatal(err)
				}
				rest = rest[n:]
			}
			if data[0] != 0x16 {
				conn.(*net.TCPConn).CloseWrite()
			}
			select {
			case p := <-got:
				if !slices.Equal(p, pkt) {
					t.Fatalf("%d bytes in writes of %d: got %d", len(data), chunk, len(p))
				}
			case <-time.After(shortReadTimeout):
				t.Fatalf("%d bytes in writes of %d: nothing", len(data), chunk)
			}
			conn.Close()
		}
	}
	t.Logf("a ClientHello of %d bytes", len(hello))
}

// The carrier's connections inherit its listener's receive buffer.
func TestTCPCarrierRcvbuf(t *testing.T) {
	ln, err := carrierListen.Listen(t.Context(), "tcp", "127.0.0.1:0")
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
	if rb := rcvbuf(t, server); rb != 2*carrierRcvBuf || rb < 2*spa.TLSCarrierMax {
		t.Fatalf("rcvbuf %d, want %d (Linux doubles what is asked)", rb, 2*carrierRcvBuf)
	}
}

// TestTCPCarrierMemory measures what a full carrier takes: maxInFlight
// connections that each sent all but the end of a packet, so that each
// waits on its read: a bare packet of 512 bytes (the largest len_max), a
// ClientHello that says 4096 (spa.TLSCarrierMax, read into one buffer),
// and, where TCP_REPAIR is permitted, a gap at the first byte and as much
// after it as the window takes, never readable. The Go heap and stacks of
// the process (the clients' share too); the kernel buffers of the
// carrier's sockets by SO_MEMINFO (this host's cgroup is v1, without
// socket accounting); the sizes of a socket's slab objects
// (/proc/slabinfo, where readable).
func TestTCPCarrierMemory(t *testing.T) {
	if testing.Short() {
		t.Skip("short")
	}
	for _, tc := range []struct {
		name string
		sent []byte
		gap  bool
	}{
		{"bare", append([]byte{0x01}, make([]byte, 510)...), false},
		{"ClientHello", append([]byte{0x16, 0x03, 0x01, 0x0f, 0xfb}, make([]byte, 506)...), false},
		{"gap", make([]byte, 64<<10), true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// Each held to the end: the connections past half the shared
			// pool would be reset after a second.
			// A gap's connection ends at its deadline: it never sends the
			// end.
			timeout := time.Minute
			if tc.gap {
				timeout = 3 * time.Second
			}
			defer func(d time.Duration) { shortReadTimeout = d }(shortReadTimeout)
			shortReadTimeout = timeout
			before := runtime.NumGoroutine()
			start := time.Now()
			c := &TCPCarrier{Handler: func(netip.Addr, netip.Addr, []byte) {}, LenMax: func() int { return 512 },
				Log: quiet, ReadTimeout: timeout, Known: func(a netip.Addr) (uint64, bool) { return uint64(binary.BigEndian.Uint32(a.Unmap().AsSlice())), true }}
			port := carrierOn(t, c)
			defer c.Close()
			goBefore := goMemory()
			var held []net.Conn
			var gaps []int
			defer func() {
				for _, conn := range held {
					conn.Close()
				}
				for _, fd := range gaps {
					closeGap(fd)
				}
			}()
			// 4 sources a /24, 16 connections: no cap but the pools'.
			for i := range maxInFlight {
				src := fmt.Sprintf("127.1.%d.%d", i/16, i%16/4+1)
				if !tc.gap {
					conn := dialFrom(t, src, port)
					conn.Write(tc.sent)
					held = append(held, conn)
					continue
				}
				fd, err := gapConn(src, port)
				if errors.Is(err, errNoRepair) {
					t.Skip(err)
				}
				if err != nil {
					t.Fatal(err)
				}
				unix.Write(fd, tc.sent)
				gaps = append(gaps, fd)
			}
			waitInFlight(t, c, maxInFlight)
			t.Logf("connected in %v", time.Since(start).Round(time.Millisecond))
			time.Sleep(500 * time.Millisecond) // all read, or queued
			goUsed := goMemory() - goBefore
			kernel, socks := serverBuffers(t, port)
			if socks != maxInFlight {
				t.Fatalf("%d sockets on the port", socks)
			}
			slab := socketSlab()
			t.Logf("%d connections: Go heap and stacks %.1f MiB (%.0f bytes each); kernel buffers %.1f MiB (%d bytes each), "+
				"slab objects %d bytes each; in all %.1f MiB",
				maxInFlight, mib(goUsed), float64(goUsed)/maxInFlight, mib(kernel), kernel/maxInFlight, slab,
				mib(goUsed+kernel+maxInFlight*slab))
			if goUsed > 12<<20 || kernel > maxInFlight*(2*carrierRcvBuf+8<<10) {
				t.Errorf("Go heap and stacks %.1f MiB, kernel buffers %.1f MiB", mib(goUsed), mib(kernel))
			}
			for _, conn := range held {
				conn.Close()
			}
			held = nil
			for _, fd := range gaps {
				closeGap(fd)
			}
			gaps = nil
			if tc.gap {
				time.Sleep(time.Until(start.Add(timeout)))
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
