package naive

import (
	"cmp"
	"context"
	"io"
	"log/slog"
	"maps"
	"math"
	"net"
	"os"
	"runtime/metrics"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/arngory/raycontrol/internal/memlimit"
	"github.com/arngory/raycontrol/internal/site"
)

// The memory of TCP tunnels (docs/spec/memory-v1.md §5). HTTP/2 puts what a
// client uploads into the stream's buffer whether the handler reads it or
// not, up to the stream's window, and QUIC holds it in its packets: a
// tunnel whose destination does not take the upload holds that much of the
// process, and so does a stream still waiting for its dial. Every TCP
// tunnel is charged, from its admission to its end:
//
//   - tunnelCost (F), what a tunnel holds: its upload's copy buffer,
//     goroutines, the stream's state, and its download's buffer, which it
//     takes only while its destination's bytes come (copyDown) but may
//     hold at any time;
//   - and, while it is pending (admitted, its copy not started) or its
//     upload's write to the destination is blocked, its window part (W),
//     over HTTP/2 also from its copy's start until a look of the scanner
//     a tick later (settled) sees that write not blocked: a write blocks
//     unseen until the next look, and a burst of CONNECTs would be
//     weighed at F each meanwhile, its uploads filling their windows past
//     the budget within the tick:
//     HTTP/2's stream window, all of a connection's within the connection
//     window; HTTP/3's h3Packets times the stream's window within the
//     connection's (as far as AllowH3Window let it grow), all of a
//     connection's within h3Packets times the connection's window;
//   - over HTTP/3, a connection with an upload of the user's not ended is
//     the user's for its window at least (groupState.charge): QUIC keeps
//     what comes out of order until the gap is filled, unseen;
//   - a stream blocked on its download to the client holds no more of the
//     process: what it holds is the destination socket's kernel memory
//     (SO_MEMINFO), read only when a round of evictions ranks it.
//
// Two marks, and a third of the host's TCP memory (sockstall.go):
//
//  1. at the budget B (MemoryBudget) or under pressure, a new CONNECT of a
//     user whose charge is its fair share or more (B over the users with a
//     tunnel, memShares of them at least) is refused 429, and HTTP/3
//     connections' windows grow no more. Nothing is cut: it bounds
//     admission, not memory;
//  2. under pressure (a heap and sockets near the Go limit or the cgroup's
//     throttle, or the charge at 1.5 B) the scanner resets the streams that
//     hold memory and do not move, those of the users over their share
//     first (evict). A stream that is neither pending nor in a write is
//     never reset, an idle SSH session or websocket stays, but for an
//     HTTP/3 one of a user over its share whose upload's read has waited
//     long, the last resort (classReading).
const (
	// tunnelCost (F) is what a TCP tunnel holds of the heap and the
	// stacks, measured by TestTunnelCost on loopback (Go 1.27, amd64, 200
	// tunnels, the client in another process, the median of three rounds):
	// idle, HTTP/2 53 KiB, HTTP/3 50-52 KiB a tunnel of live objects and
	// stacks (two goroutines), its upload's 32 KiB copy buffer among them;
	// and its download's buffer, 32 KiB, taken only while the
	// destination's bytes come (copyDown) but charged always: every tunnel
	// may be moving at once, or blocked in its download's write. 82-85 KiB
	// (85-90 KiB before the pool, with both buffers held and three
	// goroutines); rounded up, a margin of 11-14 KiB.
	tunnelCost = 96 << 10
	// processCost (P) is what the process holds of its unit's memory past
	// its tunnels' charge: the runtime, the binary's heap, TLS and QUIC
	// state, garbage not yet collected. test/vm/pressure.sh naive-h2, a
	// full burst of HTTP/2 tunnels: the unit's memory.current past the
	// charge 13 MiB on the bench's VM of 512 MiB, 23 MiB on 1 GiB; rounded
	// up.
	processCost = 24 << 20
	// quic-go's windows (h3serve leaves them as they are): a stream's at
	// most, a connection's to start with and at most.
	h3StreamWindowMax = 6 << 20
	h3ConnWindow      = 768 << 10
	h3ConnWindowMax   = 15 << 20
	// h3Packets: quic-go holds a STREAM frame of 128 bytes or more in a
	// packet buffer of its own, up to 11 times a window
	// (niko-server's hymem.go).
	h3Packets = 11
	// memShares: the fair share is B over this many users at least.
	memShares = 8
	// evictRound bounds the streams one round resets (K).
	evictRound = 64
	// memEvery is the scanner's tick.
	memEvery = time.Second
	// settled: an HTTP/2 tunnel's window part stays counted from its
	// copy's start whatever its write until a look this long after (the
	// scanner's tick, so 1-2 s): no look before it would have seen a write
	// blocked since.
	settled = memEvery
	// memWaitLooks bounds the looks a round of the heap's waits for a GC
	// while its mark is still exceeded.
	memWaitLooks = 5
	// memWarnEvery bounds the warnings of refusals and evictions.
	memWarnEvery = time.Minute
)

// evictGrace: a stream blocked this long is stuck rather than slow, as a
// UoT stream silent that long is quiet (quietAfter). Tests shorten it.
var evictGrace = quietAfter

// The marks of pressure (percent): on at the first, off at the second.
const (
	liveOn, liveOff                         = 85, 70   // live heap, stacks, sockets of the Go limit
	goalOn, goalOff                         = 95, 85   // the heap's goal, stacks, sockets of the throttle
	chargeOn, chargeOff                     = 150, 125 // the charge of B
	triggerLive, triggerGoal, triggerCharge = 0, 1, 2
)

// MemoryBudget is naive's budget for its tunnels in a process of memory l:
// half of what the base of its cgroup's limit (memlimit.Limits.Base, the
// less of memory.high and 15/16 of memory.max) leaves past processCost,
// no floor: 0 when the base is processCost or less, at the budget from
// the start (a user's first tunnel only, the charge no trigger); without
// a limit an eighth of the host's memory, 32 MiB to 2 GiB.
func MemoryBudget(l memlimit.Limits) int64 {
	if b := l.Base(); b > 0 {
		return max(b-processCost, 0) / 2
	}
	return min(max(l.MemTotal/8, 32<<20), 2<<30)
}

// memSignals are what the scanner weighs: the runtime's live heap, its
// goal, the goroutines' stacks, its memory limit (0: none) and its GC
// cycles; the cgroup's socket buffers (memory.stat's sock) and where the
// kernel throttles it (memlimit.Limits.Throttle, 0: no limit).
type memSignals struct {
	live, goal, stacks, limit int64
	cycles                    uint64
	sock, throttle            int64
	tcp                       sockMark // the host's TCP memory (sockstall.go)
}

// MemoryStats are the tunnels' charge and what it did since the process
// started, as the stats socket gives them (TrafficSnapshot.Memory):
// counts only.
type MemoryStats struct {
	Budget   int64 `json:"budget"`   // B, bytes
	Charge   int64 `json:"charge"`   // the TCP tunnels' charge now, bytes
	Pressure bool  `json:"pressure"` // the second mark is on, or the host's TCP memory's
	Refused  int64 `json:"refused"`  // CONNECTs refused 429 at the budget
	Evicted  int64 `json:"evicted"`  // tunnels reset under pressure
	// HalfClosedIdle: tunnels reset when the client had ended its upload
	// and the destination sent nothing for halfCloseIdle (from v0.37.3).
	HalfClosedIdle int64 `json:"half_closed_idle"`
}

// tunnels are a server's TCP tunnels and their charge (Server.tunnels
// sets the budget and the readers at first use).
type tunnels struct {
	mu     sync.Mutex
	budget int64
	all    map[*tunnelMem]bool
	users  map[string]*memUser
	groups map[groupKey]*memGroup     // of streams on a known connection
	byConn map[any]map[*memGroup]bool // HTTP/3's groups by connection
	grants map[any]int64              // HTTP/3 connections' window growth granted
	charge int64                      // all users'

	pressure         atomic.Bool
	heapPressure     atomic.Bool // trigger 1 or 2: real memory, not the charge
	refused, evicted atomic.Int64
	halfClosedIdle   atomic.Int64 // MemoryStats.HalfClosedIdle
	read             func() memSignals

	// The scanner's own (one goroutine): the triggers' state; after a
	// round of the heap's, the wait for a GC (heapWait: gcAt once the
	// round's tunnels have gone, at the next look) and what that round saw
	// of the heap and reckoned to free; the warning's; the candidates'
	// slice, used again.
	on        [3]bool
	heapWait  bool
	gcSet     bool
	gcAt      uint64
	heapSeen  [2]int64 // the live heap and the goal, stacks with each, less sockets
	heapFreed int64    // of the heap: F and window parts, not the sockets' memory
	waitTicks int      // looks since, the mark exceeded and no round
	warnAt    time.Time
	warned    [2]int64 // refused, evicted at the last warning
	warnLog   *slog.Logger
	cands     []memCand
	// sockPressure: the host's TCP memory is at its mark (lookSockets);
	// sockNear and flows are the scanner's own.
	sockPressure atomic.Bool
	sockNear     bool
	flows        []sockFlow
}

type memUser struct {
	charge  int64
	streams int
	// worst is what its HTTP/3 connections with an upload open may hold
	// past their charge: up to h3Packets windows each, out of order.
	// Counted against its share while the heap is under pressure only.
	worst int64
}

// groupKey is a user's streams on one connection: their window parts are
// within the connection's window.
type groupKey struct {
	user string
	conn any
}

type memGroup struct {
	key       groupKey
	user      *memUser
	h3        bool
	streams   int
	counted   int   // streams with their window part
	uploading int   // streams whose upload has not ended
	w         int64 // the group's window part as charged
	worst     int64 // and what it may hold past that (memUser.worst)
}

// tunnelMem is one TCP tunnel in the registry. up and down are when its
// write to the destination and to the client began (mono), 0 out of one;
// rd when its read of the client's upload began, over HTTP/3 only: the
// tunnel's own goroutines set them, two stores a write or a read, no lock.
type tunnelMem struct {
	up, down, rd atomic.Int64
	// upN and downN are the bytes written to the destination's socket and
	// to the client (stampWriter).
	upN, downN atomic.Int64
	// ended: the client ended its upload, the destination got its end
	// (CloseWrite); the download's reads wait halfCloseIdle at most. cut:
	// the upload was cut short, the destination got a reset, and the stream
	// gets one. own: the download ended with the stream alive, and the
	// handler closes the destination.
	ended, cut, own atomic.Bool

	// Under tunnels.mu; what every scan reads first, next to the atomics.
	ran       int64 // its copy began (mono), 0 before
	pend      bool  // admitted, its copy not started
	count     bool  // its window part counted
	uploading bool  // its upload has not ended
	gone      bool  // evicted, or ended: charges nothing
	h3        bool  // g.h3, here for the scan
	g         *memGroup
	cancel    context.CancelCauseFunc
	at        int64 // admitted (mono)
	out       net.Conn

	downWait, upWait stallWait // the scanner's own (lookSockets)
}

// tunnels is the server's registry, its budget from s.Memory (the
// process's limits when nil) at first use.
func (s *Server) tunnels() *tunnels {
	s.memOnce.Do(func() {
		t := &s.mem
		l := s.Memory
		if l == nil {
			r := memlimit.Read(memlimit.System)
			l = &r
		}
		if t.budget == 0 {
			t.budget = MemoryBudget(*l)
		}
		if t.read == nil {
			t.read = runtimeSignals(*l)
		}
		t.warnLog = s.Log
	})
	return &s.mem
}

// shareLocked is a user's fair share of the budget.
func (t *tunnels) shareLocked() int64 {
	return t.budget / int64(max(memShares, len(t.users)))
}

// groupState is what a group's window part is reckoned from.
type groupState struct {
	h3                 bool
	counted, uploading int64
	w, limit, win      int64
}

// charge is the group's window part: its counted streams' within the cap;
// over HTTP/3 the connection's window at least while an upload of the
// group's has not ended. QUIC keeps what comes out of order in its packets
// until the gap is filled, unseen by the handler, which waits in its read
// meanwhile: a connection holds up to its window so.
func (g groupState) charge() int64 {
	n := min(g.limit, g.counted*g.w)
	if g.h3 && g.uploading > 0 {
		n = max(n, g.win)
	}
	return n
}

// stateLocked is g's as it is now: HTTP/2's stream window, all of a
// connection's within its window; HTTP/3's h3Packets times the stream's
// window within the connection's (as far as AllowH3Window let it grow), all
// of a connection's within h3Packets times its window.
func (t *tunnels) stateLocked(g *memGroup) groupState {
	gs := groupState{h3: g.h3, counted: int64(g.counted), uploading: int64(g.uploading)}
	if !g.h3 {
		gs.w, gs.limit = site.StreamWindow, site.ConnWindow
		return gs
	}
	gs.win = h3ConnWindow
	if g.key.conn != nil {
		gs.win = min(gs.win+t.grants[g.key.conn], h3ConnWindowMax)
	}
	gs.w, gs.limit = h3Packets*min(h3StreamWindowMax, gs.win), h3Packets*gs.win
	return gs
}

// recountLocked sets g's window part anew.
func (t *tunnels) recountLocked(g *memGroup) {
	gs := t.stateLocked(g)
	n := gs.charge()
	t.addLocked(g.user, n-g.w)
	g.w = n
	var worst int64
	if gs.h3 && gs.uploading > 0 {
		worst = max(gs.limit-n, 0)
	}
	g.user.worst += worst - g.worst
	g.worst = worst
}

// chargeLocked is u's charge as its share is weighed against: with its
// HTTP/3 connections' worst while the heap is under pressure.
func (t *tunnels) chargeLocked(u *memUser) int64 {
	if t.heapPressure.Load() {
		return u.charge + u.worst
	}
	return u.charge
}

func (t *tunnels) addLocked(u *memUser, n int64) {
	u.charge += n
	t.charge += n
}

// admit registers a TCP tunnel of user on conn (nil: none known), pending,
// unless the charge is at the budget, or there is pressure, and the
// user's is at its fair share: then nil, the refusal counted. The check
// and the charge are one step under the lock: a burst of CONNECTs is
// weighed one by one, each charged.
func (t *tunnels) admit(user string, conn any, h3 bool, cancel context.CancelCauseFunc) *tunnelMem {
	t.mu.Lock()
	defer t.mu.Unlock()
	u := t.users[user]
	if (t.charge >= t.budget || t.pressure.Load()) && u != nil && t.chargeLocked(u) >= t.shareLocked() {
		t.refused.Add(1)
		return nil
	}
	if t.users == nil {
		t.all, t.users, t.groups = map[*tunnelMem]bool{}, map[string]*memUser{}, map[groupKey]*memGroup{}
		t.byConn = map[any]map[*memGroup]bool{}
	}
	if u == nil {
		u = &memUser{}
		t.users[user] = u
	}
	var g *memGroup
	if conn != nil {
		g = t.groups[groupKey{user, conn}]
	}
	if g == nil {
		g = &memGroup{key: groupKey{user, conn}, user: u, h3: h3}
		if conn != nil {
			t.groups[g.key] = g
			if h3 {
				if t.byConn[conn] == nil {
					t.byConn[conn] = map[*memGroup]bool{}
				}
				t.byConn[conn][g] = true
			}
		}
	}
	tm := &tunnelMem{g: g, cancel: cancel, at: mono(), h3: h3, pend: true, count: true, uploading: true}
	t.all[tm] = true
	u.streams++
	g.streams++
	g.counted++
	g.uploading++
	t.addLocked(u, tunnelCost)
	t.recountLocked(g)
	return tm
}

// run notes that the tunnel's copy starts, to out: it is no longer
// pending. Over HTTP/2 its window part stays counted until settled.
func (t *tunnels) run(tm *tunnelMem, out net.Conn) {
	t.mu.Lock()
	defer t.mu.Unlock()
	tm.out, tm.pend, tm.ran = out, false, mono()
	t.setCountLocked(tm, t.countsLocked(tm, mono()))
}

// countsLocked says whether tm's window part counts at now: pending, its
// upload's write blocked, or over HTTP/2 not settled yet.
func (t *tunnels) countsLocked(tm *tunnelMem, now int64) bool {
	return tm.pend || tm.up.Load() != 0 || !tm.h3 && now-tm.ran < int64(settled)
}

// uploaded notes that the tunnel's upload ended.
func (t *tunnels) uploaded(tm *tunnelMem) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.endUploadLocked(tm)
}

func (t *tunnels) endUploadLocked(tm *tunnelMem) {
	if tm.gone || !tm.uploading {
		return
	}
	tm.uploading = false
	tm.g.uploading--
	t.recountLocked(tm.g)
}

func (t *tunnels) setCountLocked(tm *tunnelMem, count bool) {
	if tm.gone || tm.count == count {
		return
	}
	tm.count = count
	if count {
		tm.g.counted++
	} else {
		tm.g.counted--
	}
	t.recountLocked(tm.g)
}

// leave takes the tunnel out at its end.
func (t *tunnels) leave(tm *tunnelMem) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.dropLocked(tm)
	delete(t.all, tm)
	g := tm.g
	if g.streams--; g.streams == 0 && t.groups[g.key] == g {
		delete(t.groups, g.key)
		if gs := t.byConn[g.key.conn]; gs != nil {
			delete(gs, g)
			if len(gs) == 0 {
				delete(t.byConn, g.key.conn)
			}
		}
	}
	if g.user.streams--; g.user.streams == 0 {
		delete(t.users, g.key.user)
	}
	tm.out = nil
}

// dropLocked takes the tunnel's charge off, once.
func (t *tunnels) dropLocked(tm *tunnelMem) {
	if tm.gone {
		return
	}
	t.setCountLocked(tm, false)
	t.endUploadLocked(tm)
	tm.gone = true
	t.addLocked(tm.g.user, -tunnelCost)
}

// grow is HTTP/3's window hook (Server.AllowH3Window): a connection's
// window grows while the charge is under the budget and there is no
// pressure, and what it grew by sizes its streams' window parts at once.
// Its record goes when done does.
func (t *tunnels) grow(conn any, done <-chan struct{}, delta uint64) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	if conn == nil || t.charge >= t.budget || t.pressure.Load() {
		return false
	}
	if t.grants == nil {
		t.grants = map[any]int64{}
	}
	had, ok := t.grants[conn]
	if !ok {
		go func() {
			<-done
			t.mu.Lock()
			defer t.mu.Unlock()
			delete(t.grants, conn)
			// Its streams' window parts are of the first window now.
			for g := range t.byConn[conn] {
				t.recountLocked(g)
			}
		}()
	}
	t.grants[conn] = min(had+int64(min(delta, h3ConnWindowMax)), h3ConnWindowMax)
	for g := range t.byConn[conn] {
		t.recountLocked(g)
	}
	return true
}

func (t *tunnels) stats() MemoryStats {
	t.mu.Lock()
	charge := t.charge
	t.mu.Unlock()
	return MemoryStats{Budget: t.budget, Charge: charge, Pressure: t.pressure.Load() || t.sockPressure.Load(), Refused: t.refused.Load(), Evicted: t.evicted.Load(),
		HalfClosedIdle: t.halfClosedIdle.Load()}
}

// memCand is a stream a round may reset, as the scan saw it.
type memCand struct {
	tm        *tunnelMem
	user      string
	class     int   // classStuck, classPending, classSlow, classReading, classActive
	since     int64 // blocked, admitted or reading since (mono)
	down      bool  // only its download blocked: its socket's memory ranks it
	counted   bool  // its window part counted
	uploading bool
	held      int64 // its socket's memory (SO_MEMINFO), when down
	out       net.Conn
	g         *memGroup
}

const (
	classStuck   = iota // blocked evictGrace or longer
	classPending        // admitted, its copy not started
	classSlow           // blocked less than evictGrace
	// classReading: over HTTP/3, neither pending nor blocked, its read of
	// the upload waiting evictGrace or longer: what came out of order may
	// be in QUIC's packets (groupState.charge).
	classReading
	// classActive: under the heap's pressure only, any other HTTP/3
	// stream with its upload open: one that frees 32 KiB of what waits out
	// of order now and then reads as moving (stampReader). Taken of a user
	// over its share by its worst (memUser.worst) only.
	classActive
	classes
)

// memSnapshot is what a round weighs: the streams it may reset, the
// users' charges, the charge, the share and the groups.
type memSnapshot struct {
	cands  []memCand
	users  map[string]int64
	charge int64
	share  int64
	groups map[*memGroup]*groupState
}

// scan counts every stream's window part anew from its state, in one pass
// under the lock reading atomics only, and gives what a round weighs when
// collect says one may come (the streams only then).
func (t *tunnels) scan(collect func(charge int64) bool) memSnapshot {
	t.mu.Lock()
	defer t.mu.Unlock()
	snap := memSnapshot{charge: t.charge, share: t.shareLocked()}
	want := collect(t.charge)
	now, grace := mono(), int64(evictGrace)
	heapPressure := t.heapPressure.Load()
	cands := t.cands[:0]
	for tm := range t.all {
		if tm.gone {
			continue
		}
		up := tm.up.Load()
		t.setCountLocked(tm, t.countsLocked(tm, now))
		if !want {
			continue
		}
		c := memCand{tm: tm, user: tm.g.key.user, g: tm.g, out: tm.out, counted: tm.count, uploading: tm.uploading}
		down, rd := tm.down.Load(), tm.rd.Load()
		switch since := min(nonzero(up), nonzero(down)); {
		case tm.pend:
			c.class, c.since = classPending, tm.at
		case since != math.MaxInt64:
			c.since, c.down = since, up == 0
			c.class = classSlow
			if now-since >= grace {
				c.class = classStuck
			}
		case tm.g.h3 && tm.uploading && rd != 0 && now-rd >= grace:
			c.class, c.since = classReading, rd
		case heapPressure && tm.g.h3 && tm.uploading:
			c.class, c.since = classActive, nonzero(rd)
			if rd == 0 {
				c.since = now
			}
		default:
			continue // idle: never reset
		}
		cands = append(cands, c)
	}
	t.cands = cands // cleared after the round (tick)
	snap.charge = t.charge
	if !want {
		return snap
	}
	snap.cands = cands
	snap.users = make(map[string]int64, len(t.users))
	for name, u := range t.users {
		snap.users[name] = t.chargeLocked(u)
	}
	snap.groups = map[*memGroup]*groupState{}
	for i := range cands {
		if g := cands[i].g; snap.groups[g] == nil {
			gs := t.stateLocked(g)
			snap.groups[g] = &gs
		}
	}
	return snap
}

// snapshot is scan with the streams, whatever the readings.
func (t *tunnels) snapshot() memSnapshot {
	return t.scan(func(int64) bool { return true })
}

func nonzero(v int64) int64 {
	if v == 0 {
		return math.MaxInt64
	}
	return v
}

// tick is one look of the scanner: the triggers, and under pressure a
// round of resets.
func (t *tunnels) tick() {
	sig := t.read()
	budget := t.budget
	// The three triggers (spec/memory-v1.md §5): the live heap, stacks and
	// sockets against the Go limit; the heap's goal (within the limit),
	// stacks and sockets against the cgroup's throttle; the charge against
	// the budget. Each on at its first mark, off at its second.
	heapLive := sig.live + sig.stacks
	heapGoal := sig.goal
	if sig.limit > 0 {
		heapGoal = min(heapGoal, sig.limit)
	}
	heapGoal += sig.stacks
	over := func(v, of, on int64) bool { return of > 0 && v*100 >= of*on }
	var need [3]int64
	mark := func(i int, v, of, on, off int64) {
		switch {
		case of <= 0:
			t.on[i] = false
			return
		case v*100 >= of*on:
			t.on[i] = true
		case v*100 <= of*off:
			t.on[i] = false
		}
		need[i] = v - of*on/100
	}
	mark(triggerLive, heapLive+sig.sock, sig.limit, liveOn, liveOff)
	mark(triggerGoal, heapGoal+sig.sock, sig.throttle, goalOn, goalOff)
	// Under the heap's pressure, admission and the round weigh a user with
	// its HTTP/3 connections' worst (memUser.worst): users each within
	// their share by the charge cannot refill what rounds reset.
	t.heapPressure.Store(t.on[triggerLive] || t.on[triggerGoal])
	snap := t.scan(func(charge int64) bool {
		return t.pressure.Load() || t.on[triggerLive] || t.on[triggerGoal] || over(charge, budget, chargeOn)
	})
	mark(triggerCharge, snap.charge, budget, chargeOn, chargeOff)
	t.pressure.Store(t.on[triggerLive] || t.on[triggerGoal] || t.on[triggerCharge])
	// After a round of the heap's what it freed shows only once a GC has
	// run past the tunnels' end: two cycles from the look after the round
	// (by then the reset tunnels have gone, a write that stood within its
	// second). Meanwhile the heap is taken as that round saw it, less what
	// it reckoned to free, and only the sockets' growth since brings a round.
	// The sockets' memory a round freed is in the fresh sock already: only
	// its heap part is taken off. At most memWaitLooks looks go by so while
	// the mark is still exceeded; then a round comes, GC or none. The
	// charge's rounds do not wait.
	heap := max(need[triggerLive], need[triggerGoal], 0)
	waiting := t.heapWait
	if waiting {
		if !t.gcSet {
			t.gcAt, t.gcSet = sig.cycles, true
		}
		var l, g int64
		if sig.limit > 0 {
			l = t.heapSeen[0] + sig.sock - t.heapFreed - sig.limit*liveOn/100
		}
		if sig.throttle > 0 {
			g = t.heapSeen[1] + sig.sock - t.heapFreed - sig.throttle*goalOn/100
		}
		switch reckoned := min(heap, max(l, g, 0)); {
		case sig.cycles >= t.gcAt+2:
			waiting, t.heapWait = false, false
		case reckoned == 0 && heap > 0 && t.waitTicks+1 >= memWaitLooks:
			waiting, t.heapWait = false, false // waited long enough: the fresh heap
		case reckoned == 0 && heap > 0:
			t.waitTicks++
			heap = 0
		default:
			heap = reckoned
		}
	}
	var freed int64 // of the sockets, the host's too: seen a look later
	if want := max(heap, need[triggerCharge]); want > 0 && len(snap.cands) > 0 {
		list, freedHeap, freedSock := pick(snap, want, heap)
		t.evict(list)
		freed = freedSock
		if heap > 0 {
			if waiting {
				t.heapFreed += freedHeap
			} else {
				t.heapSeen, t.heapFreed = [2]int64{heapLive, heapGoal}, freedHeap
			}
			t.heapWait, t.gcSet, t.waitTicks = true, false, 0
		}
	}
	// What the round weighed is not kept alive past it: ended tunnels,
	// closed connections.
	clear(t.cands[:cap(t.cands)])
	t.lookSockets(mono(), sig.tcp, freed)
	t.warn(snap.charge, budget)
}

// pick chooses the streams to reset, at most evictRound, until what they
// are reckoned to free (their charge, and a download's socket memory)
// reaches want, and says what that is. The users over their fair share
// come first, the largest first; of a user, the streams blocked evictGrace
// or longer, the longest first; then its pending ones and those blocked
// less, only from a user at twice its share or more, or once no user over
// its share has a stream blocked that long. Once none of theirs is pending
// or blocked, their HTTP/3 streams whose upload's read has waited
// evictGrace or longer (classReading), the longest first, the largest user
// first: the one exception to an idle stream never reset; under the heap's
// pressure then the rest of their HTTP/3 streams with an upload open
// (classActive), the longest since their stamp first. Then the users within their share, while
// want is not met, the largest charge first: of each its streams blocked
// evictGrace or longer, and while heapWant (the heap's and the sockets'
// part of want, real memory, not the charge's) is not met its HTTP/3
// streams reading that long: their charge is what they are expected to
// hold, up to h3Packets times more may wait out of order. A download's are
// ranked by their socket's memory, after the streams that hold their
// window part. It says what they are reckoned to free of the heap (F and
// window parts) and of the sockets (a download's).
func pick(snap memSnapshot, want, heapWant int64) (list []*tunnelMem, freedHeap, freedSock int64) {
	eff := maps.Clone(snap.users)
	for i := range snap.cands {
		c := &snap.cands[i]
		if c.down && c.out != nil {
			c.held = connMemory(c.out)
			eff[c.user] += c.held
		}
	}
	byUser := map[string]*[classes][]*memCand{}
	for i := range snap.cands {
		c := &snap.cands[i]
		if byUser[c.user] == nil {
			byUser[c.user] = new([classes][]*memCand)
		}
		byUser[c.user][c.class] = append(byUser[c.user][c.class], c)
	}
	var over, under []string
	for name := range byUser {
		if eff[name] > snap.share {
			over = append(over, name)
		} else {
			under = append(under, name)
		}
	}
	largest := func(a, b string) int { return cmp.Compare(eff[b], eff[a]) }
	slices.SortFunc(over, largest)
	slices.SortFunc(under, largest)
	for _, classes := range byUser {
		for _, list := range classes {
			slices.SortFunc(list, func(a, b *memCand) int {
				switch {
				case a.down != b.down: // the window's holders first
					if a.down {
						return 1
					}
					return -1
				case a.down && a.held != b.held:
					return cmp.Compare(b.held, a.held)
				}
				return cmp.Compare(a.since, b.since)
			})
		}
	}
	var out []*tunnelMem
	var freed int64
	taken := map[*memCand]bool{}
	full := func() bool { return len(out) >= evictRound || freed >= want }
	take := func(list []*memCand, until ...int64) {
		for _, c := range list {
			if full() || len(until) > 0 && freed >= until[0] {
				return
			}
			if taken[c] {
				continue
			}
			taken[c] = true
			out = append(out, c.tm)
			// Its window part: what the group's comes down by.
			g := snap.groups[c.g]
			before := g.charge()
			if c.counted {
				g.counted--
			}
			if c.uploading {
				g.uploading--
			}
			heap := tunnelCost + before - g.charge()
			freed += heap + c.held
			freedHeap += heap
			freedSock += c.held
		}
	}
	for _, name := range over {
		take(byUser[name][classStuck])
		if eff[name] >= 2*snap.share {
			take(byUser[name][classPending])
			take(byUser[name][classSlow])
		}
	}
	for _, name := range over {
		take(byUser[name][classPending])
		take(byUser[name][classSlow])
	}
	for _, name := range over {
		take(byUser[name][classReading])
		take(byUser[name][classActive], heapWant)
	}
	for _, name := range under {
		take(byUser[name][classStuck])
		take(byUser[name][classReading], heapWant)
	}
	return out, freedHeap, freedSock
}

// evict resets the streams: their charge goes at once, and their tunnels
// end with errEvicted, a reset to the client (Server.tunnel).
func (t *tunnels) evict(list []*tunnelMem) {
	if len(list) == 0 {
		return
	}
	var cancels []context.CancelCauseFunc
	t.mu.Lock()
	for _, tm := range list {
		if tm.gone {
			continue
		}
		t.dropLocked(tm)
		t.evicted.Add(1)
		cancels = append(cancels, tm.cancel)
	}
	t.mu.Unlock()
	for _, cancel := range cancels {
		cancel(errEvicted)
	}
}

// warn says, at most once in memWarnEvery, how many CONNECTs were refused
// at the budget and how many tunnels reset under pressure since it last
// did, when any were: counts only, nobody and nowhere.
func (t *tunnels) warn(charge, budget int64) {
	refused, evicted := t.refused.Load(), t.evicted.Load()
	if t.warnLog == nil || refused == t.warned[0] && evicted == t.warned[1] || time.Since(t.warnAt) < memWarnEvery {
		return
	}
	t.warnLog.Warn("naive: TCP tunnels at the memory budget", "refused", refused-t.warned[0], "evicted", evicted-t.warned[1],
		"charge_mib", charge>>20, "budget_mib", budget>>20, "pressure", t.pressure.Load(), "host_tcp", t.sockPressure.Load())
	t.warnAt, t.warned = time.Now(), [2]int64{refused, evicted}
}

// connMemory is what the kernel holds for a destination's socket
// (SO_MEMINFO); 0 when it cannot be read, or off Linux.
func connMemory(c net.Conn) int64 { return connSockMem(c).all }

// runtimeSignals reads the runtime's metrics and the cgroup's sock for a
// process of memory l.
func runtimeSignals(l memlimit.Limits) func() memSignals {
	stat := memlimit.StatFile(memlimit.System)
	throttle := l.Throttle()
	samples := []metrics.Sample{{Name: "/gc/heap/live:bytes"}, {Name: "/gc/heap/goal:bytes"},
		{Name: "/memory/classes/heap/stacks:bytes"}, {Name: "/gc/gomemlimit:bytes"}, {Name: "/gc/cycles/total:gc-cycles"}}
	var mu sync.Mutex
	return func() memSignals {
		mu.Lock()
		defer mu.Unlock()
		metrics.Read(samples)
		v := func(i int) int64 {
			if samples[i].Value.Kind() != metrics.KindUint64 {
				return 0
			}
			return int64(min(samples[i].Value.Uint64(), math.MaxInt64))
		}
		sig := memSignals{live: v(0), goal: v(1), stacks: v(2), limit: v(3), throttle: throttle}
		if sig.limit == math.MaxInt64 {
			sig.limit = 0 // no Go limit
		}
		if samples[4].Value.Kind() == metrics.KindUint64 {
			sig.cycles = samples[4].Value.Uint64()
		}
		if stat != "" {
			sig.sock, _ = memlimit.Sock(stat)
		}
		sig.tcp = tcpMark(sockstatFile, tcpMemFile, int64(os.Getpagesize()))
		return sig
	}
}

// AllowH3Window is the HTTP/3 server's window hook (h3serve.Options.Window
// in cmd/rayd): a connection's receive window grows only while the
// tunnels' charge is under the budget and there is no pressure. conn is
// the connection, as H3Conn gives it to a request.
func (s *Server) AllowH3Window(conn any, done <-chan struct{}, delta uint64) bool {
	return s.tunnels().grow(conn, done, delta)
}

// MemoryStats are the tunnels' charge and what it did, for the stats
// socket.
func (s *Server) MemoryStats() MemoryStats { return s.tunnels().stats() }

// WatchMemory runs the tunnels' scanner every memEvery until ctx ends: the
// pressure, and the resets under it (spec/memory-v1.md §5).
func (s *Server) WatchMemory(ctx context.Context) {
	t := s.tunnels()
	tk := time.NewTicker(memEvery)
	defer tk.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tk.C:
			t.tick()
		}
	}
}

// stampReader notes in since when the upload began to wait, and 0 once
// readMoved bytes have come since: an upload that trickles (a client that
// fills one gap of what it sent out of order at a time) waits as long as an
// idle one. One goroutine reads; since is read by the scanner.
type stampReader struct {
	r     io.Reader
	since *atomic.Int64
	set   bool
	got   int
}

// readMoved is what an HTTP/3 upload brings within evictGrace to be
// moving rather than waiting.
const readMoved = 32 << 10

func (s *stampReader) Read(b []byte) (int, error) {
	if !s.set {
		s.since.Store(mono())
		s.set, s.got = true, 0
	}
	n, err := s.r.Read(b)
	if s.got += n; s.got >= readMoved {
		s.since.Store(0)
		s.set = false
	}
	return n, err
}

// stampWriter notes when each write began in since, and 0 once it is
// done: a write in progress is a tunnel blocked that long. n counts the
// bytes through.
type stampWriter struct {
	w        io.Writer
	since, n *atomic.Int64
}

func (s stampWriter) Write(b []byte) (int, error) {
	s.since.Store(mono())
	n, err := s.w.Write(b)
	s.since.Store(0)
	s.n.Add(int64(max(n, 0)))
	return n, err
}
