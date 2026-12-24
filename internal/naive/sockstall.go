package naive

import (
	"cmp"
	"math"
	"net"
	"os"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// The host's TCP memory (docs/spec/memory-v1.md §2.1, §5). A tunnel whose
// client does not read its download, or whose destination does not take
// the upload, costs the process little, but its destination's socket holds
// 0.2 to 1.2 MiB of the kernel's memory. Past the middle of
// net.ipv4.tcp_mem (27 MiB on a host of 512 MiB, 55 on one of 1 GiB) the
// kernel stops every TCP socket's window from growing, of all processes,
// until it falls under the least one: every connection of the host crawls.
// The unit's own marks (tick) may be far off then.
//
// So near that bound (tcpMark), from half of it on, each look of the
// scanner asks the tunnels' sockets what they hold and what the
// destination took. A direction waits while at every look its socket holds
// stallHeld or more and less than stallMoved went through since it began
// to. At the mark tunnels are reset until what they held brings the memory
// to the mark's second value, evictRound a look at most, of the users
// whose sockets hold more than the level at which that would be reached
// (stallLevel), the one who holds the most first: those that waited for
// stallGrace, the longest first; then those of which nothing went through
// for stallSoon; then those that waited for stallSoon and trickle. A user
// under the level loses nothing. An idle tunnel is never reset: nothing
// waits in its socket. It changes neither admission nor the windows: the
// memory is not the process's.
//
// The same as niko-server's nikoserver/hystall.go, which has it for
// Hysteria2: a fix in one goes into the other.
const (
	// stallGrace: a client opens a stream's window by a quarter or a half
	// at a time, some MiB, so one that reads slowly looks still between
	// two.
	stallGrace = 30 * time.Second
	// stallSoon: the host crawls meanwhile, so the second pass does not
	// wait that out: of a user over the level it takes such a reader too
	// (3 MiB at a time, half of Chromium's window over HTTP/3, under 300
	// KB/s), after all that waited for stallGrace.
	stallSoon = 10 * time.Second
	// stallHeld: what 1024 tunnels of a user (limits.go) may hold unseen,
	// 8 MiB, is well under the least mark.
	stallHeld = 8 << 10
	// stallMoved: 8.7 KB/s over stallGrace, 26 over stallSoon.
	stallMoved = 256 << 10
)

// sockMark is the host's TCP memory: resets begin with used at on and go
// on until it is at off. Zeros: not known.
type sockMark struct{ used, on, off int64 }

// sockMem is what the kernel holds for a TCP socket: received and unread,
// queued to send, and all of it with what it allocated ahead; and the
// bytes, not their memory, that the peer has not acknowledged.
type sockMem struct{ in, out, all, unacked int64 }

// connSockMem is a connection's; zeros when it cannot be read.
func connSockMem(c net.Conn) (m sockMem) {
	sc, ok := c.(syscall.Conn)
	if !ok {
		return sockMem{}
	}
	rc, err := sc.SyscallConn()
	if err != nil {
		return sockMem{}
	}
	if rc.Control(func(fd uintptr) { m, err = readSockMem(fd) }) != nil || err != nil {
		return sockMem{}
	}
	return m
}

// stallWait is since when a direction's bytes wait and the count then, and
// since when the count is the same (mono). The scanner's own.
type stallWait struct {
	since, from int64 // since 0: they do not
	still, last int64
}

// look notes a direction's state: held bytes wait in the socket, moved
// went through so far.
func (w *stallWait) look(now, held, moved int64) {
	switch {
	case held < stallHeld:
		w.since = 0
	case w.since == 0 || moved-w.from >= stallMoved:
		w.since, w.from = now, moved
		w.still, w.last = now, moved
	case moved != w.last:
		w.still, w.last = now, moved
	}
}

// sockFlow is a tunnel at one look.
type sockFlow struct {
	tm   *tunnelMem
	user string
	out  net.Conn
	held int64
}

// lookSockets is one look at the host's TCP memory and, from half of its
// mark on, at the tunnels' sockets. freed is what this tick's round of the
// unit's marks has let go of m.used already.
func (t *tunnels) lookSockets(now int64, m sockMark, freed int64) {
	on := m.on > 0 && (m.used >= m.on || t.sockPressure.Load() && m.used > m.off)
	t.sockPressure.Store(on)
	near := on || m.on > 0 && m.used >= m.on/2
	if !near && !t.sockNear {
		return
	}
	t.sockNear = near
	flows := t.flows[:0]
	t.mu.Lock()
	for tm := range t.all {
		switch {
		case !near:
			tm.downWait, tm.upWait = stallWait{}, stallWait{}
		case !tm.gone && tm.out != nil:
			flows = append(flows, sockFlow{tm: tm, user: tm.g.key.user, out: tm.out})
		}
	}
	t.mu.Unlock()
	for i := range flows {
		f := &flows[i]
		s := connSockMem(f.out)
		f.held = s.all
		f.tm.downWait.look(now, s.in, f.tm.downN.Load())
		// What the destination took, not what the socket did: the kernel
		// drains up to 4 MiB to a slow one while the copy waits, or after
		// the client's end.
		f.tm.upWait.look(now, s.out, f.tm.upN.Load()-s.unacked)
	}
	if on {
		t.evict(pickSockets(flows, now, m.used-m.off-freed, m.off))
	}
	clear(flows) // what ended is not kept alive
	t.flows = flows
}

// The passes of pickSockets over the tunnels, in their order.
const (
	passStalled = iota // waits for stallGrace
	passStill          // nothing went through for stallSoon
	passTrickle        // waits for stallSoon
	passes
)

// stalled is since when the tunnel is what the pass takes, and whether it
// is.
func (tm *tunnelMem) stalled(now int64, pass int) (since int64, ok bool) {
	for _, w := range []stallWait{tm.downWait, tm.upWait} {
		at, grace := w.since, stallSoon
		switch pass {
		case passStalled:
			grace = stallGrace
		case passStill:
			at = w.still
		}
		if w.since != 0 && now-at >= int64(grace) && (!ok || at < since) {
			since, ok = at, true
		}
	}
	return since, ok
}

// stallLevel is how much each user's sockets may hold for all of them to
// hold want less: who holds more gives down to it. It is never under a
// user's share of half of off, the mark's second value, over memShares
// users at least: with all of them under that the tunnels hold less than
// half of off, another process the rest, and resetting them would be in
// vain.
func stallLevel(held map[string]int64, want, off int64) int64 {
	floor := off / 2 / int64(max(len(held), memShares))
	sizes := make([]int64, 0, len(held))
	var left int64
	for _, n := range held {
		sizes = append(sizes, n)
		left += n
	}
	if left -= want; left <= 0 {
		return floor
	}
	slices.Sort(sizes)
	for i, n := range sizes {
		share := left / int64(len(sizes)-i)
		if n > share {
			return max(share, floor)
		}
		left -= n
	}
	return math.MaxInt64 // want is 0
}

// pickSockets are the tunnels to reset to free want bytes of the sockets'
// memory and come to off: each time the longest stalled, by the pass, of
// the user whose sockets, the moving ones too, hold the most then, while
// over the level.
func pickSockets(flows []sockFlow, now, want, off int64) []*tunnelMem {
	held := map[string]int64{}
	for _, f := range flows {
		held[f.user] += f.held
	}
	level := stallLevel(held, want, off)
	type stalled struct {
		sockFlow
		since int64
	}
	var out []*tunnelMem
	picked := map[*tunnelMem]bool{}
	for pass := range passes {
		byUser := map[string][]stalled{}
		for _, f := range flows {
			if held[f.user] <= level || picked[f.tm] {
				continue
			}
			if since, ok := f.tm.stalled(now, pass); ok {
				byUser[f.user] = append(byUser[f.user], stalled{f, since})
			}
		}
		for _, l := range byUser {
			slices.SortFunc(l, func(a, b stalled) int {
				return cmp.Or(cmp.Compare(a.since, b.since), cmp.Compare(b.held, a.held))
			})
		}
		for want > 0 && len(out) < evictRound && len(byUser) > 0 {
			var most string
			first := true
			for user := range byUser {
				if first || held[user] > held[most] {
					most, first = user, false
				}
			}
			f := byUser[most][0]
			out, picked[f.tm] = append(out, f.tm), true
			want -= f.held
			held[most] -= f.held
			if byUser[most] = byUser[most][1:]; len(byUser[most]) == 0 || held[most] <= level {
				delete(byUser, most)
			}
		}
	}
	return out
}

// Where the host's TCP memory is read: its use and the kernel's bounds,
// both in pages, IPv6's in them too. A network namespace of its own has no
// tcp_mem: no mark then, nor off Linux.
const (
	sockstatFile = "/proc/net/sockstat"
	tcpMemFile   = "/proc/sys/net/ipv4/tcp_mem"
)

// tcpMark is the mark of the host's TCP memory: on at 9/10 of tcp_mem's
// middle, before the kernel's own pressure, off at the least of the
// three, where the kernel's ends, or 3/4 of the middle.
func tcpMark(sockstat, tcpMem string, page int64) sockMark {
	b, err := os.ReadFile(tcpMem) //nolint:gosec // G304: tcpMemFile, or a test's
	if err != nil {
		return sockMark{}
	}
	f := strings.Fields(string(b))
	if len(f) != 3 {
		return sockMark{}
	}
	low, err1 := strconv.ParseInt(f[0], 10, 64)
	mid, err2 := strconv.ParseInt(f[1], 10, 64)
	if err1 != nil || err2 != nil || low <= 0 || mid <= 0 || mid > math.MaxInt64/page/10 {
		return sockMark{}
	}
	b, err = os.ReadFile(sockstat) //nolint:gosec // G304: sockstatFile, or a test's
	if err != nil {
		return sockMark{}
	}
	for line := range strings.SplitSeq(string(b), "\n") {
		rest, ok := strings.CutPrefix(line, "TCP: ")
		if !ok {
			continue
		}
		f := strings.Fields(rest)
		for i := 0; i+1 < len(f); i += 2 {
			if f[i] == "mem" {
				used, err := strconv.ParseInt(f[i+1], 10, 64)
				if err != nil || used < 0 || used > math.MaxInt64/page {
					return sockMark{}
				}
				return sockMark{used * page, mid * page / 10 * 9, min(low, mid/4*3) * page}
			}
		}
	}
	return sockMark{}
}
