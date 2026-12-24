//go:build linux

package naive

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

// tcpDests dials real sockets, by the target's port: 1 reads nothing and
// tells its end, 3 sends without an end, 4 echoes. Each end the
// destination sees is its port in the channel.
func tcpDests(t *testing.T) (func(ctx context.Context, network, addr string) (net.Conn, error), <-chan string) {
	t.Helper()
	ended := make(chan string, 16)
	serve := func(c net.Conn, port string) {
		defer c.Close()
		switch port {
		case "1":
			for err := error(nil); err == nil; time.Sleep(20 * time.Millisecond) {
				_, err = c.Write([]byte{'.'}) // fails once reset
			}
		case "3":
			b := make([]byte, 32<<10)
			for err := error(nil); err == nil; _, err = c.Write(b) {
			}
		case "4":
			_, _ = io.Copy(c, c)
		}
		ended <- port
	}
	return func(ctx context.Context, _, addr string) (net.Conn, error) {
		_, port, _ := net.SplitHostPort(addr)
		// A listener a dial: two at once would take each other's.
		ln, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			return nil, err
		}
		defer ln.Close()
		c, err := (&net.Dialer{}).DialContext(ctx, "tcp4", ln.Addr().String())
		if err != nil {
			return nil, err
		}
		d, err := ln.Accept()
		if err != nil {
			return nil, err
		}
		go serve(d, port)
		return c, nil
	}, ended
}

// Near the bound of the host's TCP memory a download its client does not
// read and an upload its destination does not take are reset at both ends,
// and nothing else: not a download that moves, nor an idle tunnel. Nobody
// is refused for it.
func TestSockPressureEvicts(t *testing.T) {
	overProtos(t, func(t *testing.T) {
		dial, ended := tcpDests(t)
		h, _, try := memServerDial(t, 1<<30, dial)
		connect := mustConnect(t, try)
		stalled, _ := connect("pw", "192.0.2.1:3")
		upload, up := connect("pw", "192.0.2.1:1")
		pump(up)
		moving, _ := connect("other", "192.0.2.1:3")
		movingEnd := make(chan error, 1)
		go func() {
			_, err := io.Copy(io.Discard, moving.Body)
			movingEnd <- err
		}()
		idle, idleUp := connect("pw", "192.0.2.1:4")
		p := &paddedStream{r: idle.Body, w: idleUp}
		echo := func() {
			t.Helper()
			if _, err := p.Write([]byte("ping")); err != nil {
				t.Fatal(err)
			}
			b := make([]byte, 4)
			if _, err := io.ReadFull(p, b); err != nil || string(b) != "ping" {
				t.Fatalf("the idle tunnel: %q %v", b, err)
			}
		}
		echo()

		tn := h.tunnels()
		near, over := sockMark{60, 100, 80}, sockMark{100 << 20, 90 << 20, 1}
		start := mono()
		// The windows and the sockets fill, until the two stand still.
		deadline, still := time.Now().Add(30*time.Second), time.Now()
		var last [2]int64
		for time.Since(still) < 500*time.Millisecond {
			if time.Now().After(deadline) {
				t.Fatal("the stalled tunnels still move")
			}
			time.Sleep(20 * time.Millisecond)
			tn.lookSockets(start, near, 0)
			var now [2]int64
			tn.mu.Lock()
			for tm := range tn.all {
				if strings.HasPrefix(tm.g.key.user, "u5") {
					now[0] += tm.downWait.last
					now[1] += tm.upWait.last
				}
			}
			tn.mu.Unlock()
			if now != last || now[0] == 0 || now[1] == 0 {
				last, still = now, time.Now()
			}
		}
		// The moving download moves on between the looks, on whatever clock.
		time.Sleep(200 * time.Millisecond)
		tn.lookSockets(start+int64(stallSoon-time.Second), over, 0)
		if st := h.MemoryStats(); !st.Pressure || st.Evicted != 0 {
			t.Fatalf("before the grace: %+v, want pressure and no reset", st)
		}
		time.Sleep(200 * time.Millisecond)
		tn.lookSockets(start+int64(stallSoon), over, 0)
		if st := h.MemoryStats(); st.Evicted != 2 {
			t.Fatalf("after it: %+v, want 2 resets", st)
		}
		if err := endedWith(stalled.Body); !serverReset(t, err) {
			t.Fatalf("the stalled download: %v, want a reset", err)
		}
		if err := endedWith(upload.Body); !serverReset(t, err) {
			t.Fatalf("the stalled upload: %v, want a reset", err)
		}
		seen := map[string]int{}
		for range 2 {
			select {
			case port := <-ended:
				seen[port]++
			case <-time.After(5 * time.Second):
				t.Fatalf("the destinations saw %v end, want both", seen)
			}
		}
		if seen["1"] != 1 || seen["3"] != 1 {
			t.Fatalf("the destinations saw %v end", seen)
		}
		echo()
		select {
		case err := <-movingEnd:
			t.Fatalf("the moving download ended: %v", err)
		default:
		}
		// The host's memory is not the process's: a new tunnel is let in.
		if resp, _ := connect("pw", "192.0.2.1:4"); resp.StatusCode != http.StatusOK {
			t.Fatalf("under the host's pressure: %s", resp.Status)
		}
		tn.lookSockets(start+int64(stallSoon), sockMark{1, 90 << 20, 1}, 0)
		if h.MemoryStats().Pressure {
			t.Fatal("pressure below the second mark")
		}
	})
}

// endedWith reads the tunnel's download to its end, 5 s at most.
func endedWith(body io.Reader) error { return ended(body, 5*time.Second) }

// The scanner's tick takes the host's TCP memory from its readings: a
// stalled tunnel goes at the mark, and none without it.
func TestTickSockMark(t *testing.T) {
	tn, f := testTunnels(1 << 40)
	var got cancelled
	tm := tn.admit("u5", nil, false, got.fn("a"))
	tn.run(tm, sockPairFull(t))
	stall := func() {
		tn.sockNear = true
		tm.downWait = stallWait{since: mono() - int64(time.Hour), still: mono() - int64(time.Hour)}
	}
	stall()
	f.set(func(s *memSignals) { s.tcp = sockMark{89, 90, 60} })
	tn.tick()
	if st := tn.stats(); st.Pressure || st.Evicted != 0 {
		t.Fatalf("under the mark: %+v", st)
	}
	f.set(func(s *memSignals) { s.tcp = sockMark{90, 90, 60} })
	tn.tick()
	if st := tn.stats(); !st.Pressure || !got.evicted("a") {
		t.Fatalf("at the mark: %+v", st)
	}
	f.set(func(s *memSignals) { s.tcp = sockMark{61, 90, 60} })
	tn.tick()
	if !tn.stats().Pressure {
		t.Fatal("between the marks: no pressure")
	}
	f.set(func(s *memSignals) { s.tcp = sockMark{60, 90, 60} })
	tn.tick()
	if tn.stats().Pressure {
		t.Fatal("at the second mark: pressure")
	}
}

// What the unit's own round frees is not freed twice: with both marks
// reached at one look, the host's takes off what the round's downloads
// held.
func TestTickSockMarkAfterRound(t *testing.T) {
	const gl = 1000 << 20
	tn, f := testTunnels(1 << 40)
	var got cancelled
	stuck := tn.admit("u5", nil, false, got.fn("stuck"))
	tn.run(stuck, sockPairFull(t))
	stuck.down.Store(mono() - int64(time.Hour))
	other := tn.admit("u6", nil, false, got.fn("other"))
	tn.run(other, sockPairFull(t))
	other.downWait = stallWait{since: mono() - int64(time.Hour), still: mono() - int64(time.Hour)}
	tn.sockNear = true
	held := connMemory(stuck.out)
	f.set(func(s *memSignals) {
		s.limit, s.live = gl, gl*85/100+1
		s.tcp = sockMark{1000 + held, 1000, 1000}
	})
	tn.tick()
	if !got.evicted("stuck") || got.evicted("other") {
		t.Fatalf("reset: %v", got.errs)
	}
	// The mark is the reading's all the same: on until the memory is seen
	// at its second value.
	if !tn.sockPressure.Load() {
		t.Fatal("the round's reckoning put the mark out")
	}
}

// sockPairFull is a socket with 64 KiB received and unread.
func sockPairFull(t *testing.T) *net.TCPConn {
	t.Helper()
	c, d := sockPair(t)
	if _, err := d.Write(make([]byte, 64<<10)); err != nil {
		t.Fatal(err)
	}
	eventually(t, "the bytes did not come", func() bool { return connSockMem(c).in >= 64<<10 })
	return c
}

func sockPair(t *testing.T) (c, d *net.TCPConn) {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	a, err := net.Dial("tcp4", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { a.Close() })
	b, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { b.Close() })
	return a.(*net.TCPConn), b.(*net.TCPConn)
}

// A direction waits from the look its socket first held enough, as long as
// it does and little goes through.
func TestStallWait(t *testing.T) {
	at := func(s int) int64 { return int64(1000+s) * int64(time.Second) }
	type step struct {
		s           int
		held, moved int64
	}
	for name, c := range map[string]struct {
		steps      []step
		want, soon bool
	}{
		"still":              {[]step{{0, stallHeld, 5}, {15, stallHeld, 5}, {30, stallHeld, 5}}, true, true},
		"short of the grace": {[]step{{1, stallHeld, 5}, {30, stallHeld, 5}}, false, true},
		"just begun":         {[]step{{0, 0, 5}, {21, stallHeld, 5}, {30, stallHeld, 5}}, false, false},
		// Idle until now: what came just now does not count as waiting before.
		"idle, then a burst": {[]step{{0, 0, 5}, {29, 0, 5}, {30, 4 << 20, 5}}, false, false},
		"read out once":      {[]step{{0, stallHeld, 5}, {21, stallHeld - 1, 5}, {30, stallHeld, 5}}, false, false},
		"moves":              {[]step{{0, stallHeld, 0}, {15, stallHeld, stallMoved}, {30, stallHeld, stallMoved}}, false, true},
		// 10 KB/s, a quarter of a window of 256 KiB at a time.
		"slow":     {[]step{{0, stallHeld, 0}, {25, stallHeld, stallMoved}, {30, stallHeld, stallMoved + 64<<10}}, false, false},
		"trickles": {[]step{{0, stallHeld, 0}, {15, stallHeld, 1}, {30, stallHeld, stallMoved - 1}}, true, false},
	} {
		var tm tunnelMem
		for _, st := range c.steps {
			tm.downWait.look(at(st.s), st.held, st.moved)
		}
		if _, got := tm.stalled(at(30), passStalled); got != c.want {
			t.Errorf("%s: stalled %v, want %v", name, got, c.want)
		}
		if _, got := tm.stalled(at(30), passStill); got != c.soon {
			t.Errorf("%s: still %v, want %v", name, got, c.soon)
		}
	}
}

// The user whose sockets hold the most gives first, the longest stalled of
// theirs first, down to the level; a round has a bound.
func TestPickSockets(t *testing.T) {
	now := int64(10000 * time.Second)
	flow := func(user string, ago time.Duration, held int64) sockFlow {
		tm := &tunnelMem{}
		if ago > 0 {
			tm.downWait.since, tm.downWait.still = now-int64(ago), now-int64(ago)
		}
		return sockFlow{tm: tm, user: user, held: held}
	}
	trickle := func(user string, ago time.Duration, held int64) sockFlow {
		f := flow(user, ago, held)
		f.tm.downWait.still = now
		return f
	}
	a1, a2, a3 := flow("a", 40*time.Second, 10), flow("a", 60*time.Second, 10), flow("a", 50*time.Second, 10)
	b1, d1, d2 := flow("b", time.Hour, 15), flow("d", stallSoon, 25), flow("d", stallSoon-1, 25)
	h1, h2, h3 := trickle("h", 20*time.Second, 500), trickle("h", stallSoon, 500), trickle("h", stallSoon-1, 500)
	for name, c := range map[string]struct {
		flows     []sockFlow
		want, off int64
		out       []sockFlow
	}{
		"nothing":                   {[]sockFlow{a1, a2, a3, b1}, 0, 100, nil},
		"the most first":            {[]sockFlow{a1, a2, a3, b1}, 1, 100, []sockFlow{a2}},
		"to the level":              {[]sockFlow{a1, a2, a3, b1}, 15, 100, []sockFlow{a2, a3}},
		"both over it":              {[]sockFlow{a1, a2, a3, b1}, 25, 100, []sockFlow{a2, a3, b1}},
		"the grace, then the still": {[]sockFlow{d1, d2, a1, a2, a3}, 60, 100, []sockFlow{a2, a3, d1}},
		// One whose tunnels trickle pays, not the others for them.
		"a hoarder": {[]sockFlow{h1, h2, h3, a1, a2, a3, b1}, 900, 600, []sockFlow{h1, h2}},
		// Another process holds the memory: who holds little keeps it.
		"in vain":          {[]sockFlow{a1, a2, a3, b1}, 5000, 16 * 15, []sockFlow{a2, a3}},
		"moves, all of it": {[]sockFlow{flow("c", 0, 1000), b1}, 500, 500, nil},
	} {
		var out []*tunnelMem
		for _, f := range c.out {
			out = append(out, f.tm)
		}
		if got := pickSockets(c.flows, now, c.want, c.off); !slices.Equal(got, out) {
			t.Errorf("%s: %d picked, want %d", name, len(got), len(out))
			for _, tm := range got {
				i := slices.IndexFunc(c.flows, func(f sockFlow) bool { return f.tm == tm })
				t.Errorf("  %s's %d", c.flows[i].user, c.flows[i].held)
			}
		}
	}
	var many []sockFlow
	for range 3 * evictRound {
		many = append(many, flow("a", time.Minute, 10))
	}
	if n := len(pickSockets(many, now, 1<<30, 0)); n != evictRound {
		t.Errorf("a round of %d, want %d", n, evictRound)
	}
}

func TestStallLevel(t *testing.T) {
	for _, c := range []struct {
		held             []int64
		want, off, level int64
	}{
		{[]int64{30, 15}, 15, 160, 15},
		{[]int64{30, 15}, 25, 160, 10},
		{[]int64{100, 1, 1}, 50, 160, 50},
		{[]int64{30, 15}, 44, 1600, 100}, // nor nearly
		{[]int64{30, 15}, 45, 1600, 100}, // all of it is not enough
		{nil, 45, 1600, 100},
		// Many with little each, but the tunnels' all the same: each gives.
		{slices.Repeat([]int64{10}, 100), 500, 600, 5},
		{slices.Repeat([]int64{10}, 100), 990, 600, 3},
	} {
		held := map[string]int64{}
		for i, n := range c.held {
			held[strconv.Itoa(i)] = n
		}
		if got := stallLevel(held, c.want, c.off); got != c.level {
			t.Errorf("%v less %d: level %d, want %d", c.held, c.want, got, c.level)
		}
	}
}

// An upload moves as its destination takes it, not as the socket does:
// after the last write, and between two, the kernel sends what it queued.
func TestStallUploadProgress(t *testing.T) {
	c, d := sockPair(t)
	_ = d.SetReadBuffer(64 << 10)
	tn, _ := testTunnels(1 << 40)
	tm := tn.admit("u5", nil, false, func(error) {})
	tn.run(tm, c)
	b := make([]byte, 32<<10)
	for { // until the socket takes no more
		_ = c.SetWriteDeadline(time.Now().Add(300 * time.Millisecond))
		n, err := c.Write(b)
		tm.upN.Add(int64(n))
		if errors.Is(err, os.ErrDeadlineExceeded) {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	_ = c.CloseWrite()
	now, near := mono(), sockMark{60, 100, 80}
	tn.lookSockets(now, near, 0)
	tn.lookSockets(now+int64(stallSoon), near, 0)
	if _, ok := tm.stalled(now+int64(stallSoon), passStill); !ok {
		t.Fatalf("an upload nobody reads is not still: %+v", connSockMem(c))
	}
	// Reads some, and the kernel sends as much more.
	if _, err := io.CopyN(io.Discard, d, 512<<10); err != nil {
		t.Fatal(err)
	}
	from := tm.upWait.last
	eventually(t, "what the destination took did not count", func() bool {
		tn.lookSockets(now+int64(stallSoon), near, 0)
		return tm.upWait.last > from
	})
	if _, ok := tm.stalled(now+int64(stallSoon), passStill); ok {
		t.Fatal("an upload that moves is still")
	}
	// Far from the mark nothing is looked at, and the waits begin anew.
	tn.lookSockets(now, sockMark{10, 100, 80}, 0)
	if tm.upWait != (stallWait{}) || tn.sockNear {
		t.Fatalf("far from the mark: %+v", tm.upWait)
	}
}

// What an ended tunnel left queued to a destination that takes none of it
// does not hold the host's memory for long.
func TestEndDest(t *testing.T) {
	d := destLinger
	destLinger = 300 * time.Millisecond
	t.Cleanup(func() { destLinger = d })
	c, peer := sockPair(t)
	_ = c.SetWriteDeadline(time.Now().Add(300 * time.Millisecond))
	if _, err := c.Write(make([]byte, 32<<20)); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("the peer took it all: %v", err)
	}
	pair := fmt.Sprintf(":%04X 0100007F:%04X ", c.LocalAddr().(*net.TCPAddr).Port, peer.LocalAddr().(*net.TCPAddr).Port)
	queued := func() bool {
		b, err := os.ReadFile("/proc/self/net/tcp")
		if err != nil {
			t.Fatal(err)
		}
		return strings.Contains(string(b), pair)
	}
	if !queued() {
		t.Fatal("the socket is not in /proc/net/tcp")
	}
	endDest(c)
	if !queued() {
		t.Fatal("what was queued went at once")
	}
	eventually(t, "what was queued stays", func() bool { return !queued() })
}

func TestTCPMark(t *testing.T) {
	dir := t.TempDir()
	const stat = "sockets: used 251\nTCP: inuse 12 orphan 0 tw 3 alloc 14 mem 900\nUDP: inuse 4 mem 7\n"
	for name, c := range map[string]struct {
		stat, mem string
		want      sockMark
	}{
		"the kernel's":    {stat, "5000\t7000\t10000\n", sockMark{900 * 4096, 6300 * 4096, 5000 * 4096}},
		"low near mid":    {stat, "7000 7000 10000", sockMark{900 * 4096, 6300 * 4096, 5250 * 4096}},
		"no TCP line":     {"sockets: used 1\n", "5000 7000 10000", sockMark{}},
		"TCP6 is not TCP": {"TCP6: inuse 1 mem 5\n", "5000 7000 10000", sockMark{}},
		"no mem":          {"TCP: inuse 1\n", "5000 7000 10000", sockMark{}},
		"not numbers":     {stat, "a b c", sockMark{}},
		"two numbers":     {stat, "5000 7000", sockMark{}},
		"zeros":           {stat, "0 0 0", sockMark{}},
		"overflow":        {stat, "5000 9223372036854775807 9223372036854775807", sockMark{}},
		"negative":        {"TCP: mem -5\n", "5000 7000 10000", sockMark{}},
	} {
		s, m := filepath.Join(dir, "sockstat"), filepath.Join(dir, "tcp_mem")
		for f, text := range map[string]string{s: c.stat, m: c.mem} {
			if err := os.WriteFile(f, []byte(text), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		if got := tcpMark(s, m, 4096); got != c.want {
			t.Errorf("%s: %+v, want %+v", name, got, c.want)
		}
	}
	if got := tcpMark(filepath.Join(dir, "sockstat"), filepath.Join(dir, "none"), 4096); got != (sockMark{}) {
		t.Errorf("no tcp_mem: %+v", got)
	}
}

// The scanner's look at 10^4 tunnels near the host's mark, ten a socket
// with bytes queued both ways: three syscalls each, not under the
// registry's lock.
func BenchmarkSockLook(b *testing.B) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		b.Fatal(err)
	}
	defer ln.Close()
	tn, _ := testTunnels(1 << 40)
	for i := range 1000 {
		c, err := net.Dial("tcp4", ln.Addr().String())
		if err != nil {
			b.Fatal(err)
		}
		defer c.Close()
		d, err := ln.Accept()
		if err != nil {
			b.Fatal(err)
		}
		defer d.Close()
		_ = c.SetWriteDeadline(time.Now().Add(time.Millisecond))
		_, _ = c.Write(make([]byte, 8<<20)) // until the socket takes no more
		_, _ = d.Write(make([]byte, 32<<10))
		for range 10 {
			tn.run(tn.admit("u"+strconv.Itoa(i%26), nil, false, func(error) {}), c)
		}
	}
	b.ReportAllocs()
	for b.Loop() {
		tn.lookSockets(mono(), sockMark{100, 90, 60}, 0)
	}
}
