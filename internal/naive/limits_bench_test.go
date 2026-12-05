package naive

import (
	"context"
	"fmt"
	"net/netip"
	"runtime"
	"sync/atomic"
	"testing"
	"time"
)

// benchLimits is limits with users × streams UoT streams, each with peers
// pairs that do not end while the benchmark runs, and journal ended pairs
// a user, and a CONNECT open each; the clock is c.
func benchLimits(b *testing.B, users, streams, peers, journal int, c *fakeClock) *limits {
	b.Helper()
	// Only what a node can hold: newPair refuses a user's pairs past
	// pairsPerUser, uotTake streams past uotPerUser and uotPerService.
	if streams*peers+journal > pairsPerUser || streams > uotPerUser || users*streams > uotPerService {
		b.Fatalf("users=%d streams=%d peers=%d journal=%d: past the limits", users, streams, peers, journal)
	}
	l := &limits{now: c.now, sleep: c.sleep, ctMax: func() (uint64, error) { return 1 << 30, nil }}
	far := monoAt(c.t.Add(1000 * time.Hour))
	s := &Server{}
	for i := range users {
		name := fmt.Sprintf("u%d", i)
		for range streams {
			slot, kind := l.uotTake(name, func(error) {})
			if slot == nil {
				b.Fatalf("no slot: %s", kind)
			}
			st := &uotStream{s: s, slot: slot, peers: make(map[netip.AddrPort]*pairTimes, peers)}
			for p := range peers {
				st.peers[dest(p)] = &pairTimes{first: far, sent: far, any: far, answered: true}
			}
			l.uotRun(slot, st)
		}
		l.mu.Lock()
		u := l.userLocked(name, c.t)
		u.tcp = 1 // a CONNECT open: kept by the sweep
		for range journal {
			u.journal = append(u.journal, far)
		}
		l.recountLocked(u, c.t)
		l.mu.Unlock()
	}
	return l
}

// lockProbe tries limits.mu over and over until stop (TryLock: spinning,
// not asleep in the mutex's queue, whose wake-up would be measured too),
// which says how long in all it found it held: what the CONNECTs and new
// pairs of the process wait meanwhile. The longest span would say more,
// but on a busy host it is the scheduler's.
func lockProbe(l *limits) (stop func() time.Duration) {
	done := make(chan struct{})
	var held time.Duration
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		var since time.Time
		for {
			select {
			case <-done:
				return
			default:
			}
			if l.mu.TryLock() {
				l.mu.Unlock()
				if !since.IsZero() {
					held += time.Since(since)
					since = time.Time{}
				}
			} else if since.IsZero() {
				since = time.Now()
			}
		}
	}()
	return func() time.Duration {
		close(done)
		<-finished
		return held
	}
}

// The 10 s sweep ages every user's pairs: every live stream's and the
// journal's. Each op is one sweep, set off by a call as any (attempt),
// with every stream's pairs due for ageing (a second since the last), the
// most it does; held-ns/op is how long limits.mu was held in it
// (lockProbe). uotPerService (4096) bounds the streams; the conntrack
// ceiling (nf_conntrack_max/4) bounds the pairs: 65536 at the 262144 of a
// host with 4 GiB and more.
func BenchmarkLimitsSweep(b *testing.B) {
	for _, c := range []struct{ users, streams, peers, journal int }{
		{100, 0, 0, 0},    // TCP only
		{1000, 0, 0, 0},   // TCP only
		{100, 4, 16, 64},  // realistic
		{1000, 4, 16, 64}, // the service's streams, all used
		{16, 256, 4, 0},   // users at their stream limit, pairsPerUser each
		{64, 64, 16, 0},   // 4096 streams, 65536 pairs: the ceiling at 262144
		{1000, 4, 64, 0},  // 256k pairs: a 1M nf_conntrack_max's ceiling
	} {
		b.Run(fmt.Sprintf("users=%d/streams=%d/peers=%d/journal=%d", c.users, c.streams, c.peers, c.journal), func(b *testing.B) {
			clk := &fakeClock{t: time.Unix(1_700_000_000, 0)}
			l := benchLimits(b, c.users, c.streams, c.peers, c.journal, clk)
			var now atomic.Pointer[time.Time]
			now.Store(&clk.t)
			l.now = func() time.Time { return *now.Load() }
			runtime.GC()
			stop := lockProbe(l)
			b.ReportAllocs()
			for b.Loop() {
				t := now.Load().Add(11 * time.Second)
				now.Store(&t)
				if !l.attempt("u0") {
					b.Fatal("refused")
				}
			}
			b.ReportMetric(float64(stop().Nanoseconds())/float64(b.N), "held-ns/op")
		})
	}
}

// At the process's ceiling of pairs, a new pair ages every user's pairs
// first, once a second at most (newPair): each op is one, a second on, of
// a user past its fair share (refused); held-ns/op as in
// BenchmarkLimitsSweep.
func BenchmarkNewPairAtCeiling(b *testing.B) {
	for _, c := range []struct{ users, streams, peers int }{{100, 4, 16}, {64, 64, 15}, {1000, 4, 64}} {
		b.Run(fmt.Sprintf("users=%d/streams=%d/peers=%d", c.users, c.streams, c.peers), func(b *testing.B) {
			clk := &fakeClock{t: time.Unix(1_700_000_000, 0)}
			l := benchLimits(b, c.users, c.streams, c.peers, 0, clk)
			pairs := c.users * c.streams * c.peers
			l.ctMax = func() (uint64, error) { return uint64(4 * pairs), nil }
			var now atomic.Pointer[time.Time]
			now.Store(&clk.t)
			l.now = func() time.Time { return *now.Load() }
			// u0 holds one more pair than the others: past its share.
			l.mu.Lock()
			var slot *uotSlot
			for s := range l.users["u0"].slots {
				slot = s
			}
			slot.stream.peers[dest(1<<15)] = &pairTimes{first: 1 << 62, sent: 1 << 62, any: 1 << 62, answered: true}
			l.recountLocked(l.users["u0"], clk.t)
			l.mu.Unlock()
			runtime.GC()
			stop := lockProbe(l)
			b.ReportAllocs()
			for b.Loop() {
				t := now.Load().Add(ageEvery)
				now.Store(&t)
				l.mu.Lock()
				l.users["u0"].peers = bucket{uotPeerBurst, t}
				l.mu.Unlock()
				if l.newPair(slot) {
					b.Fatal("admitted past the ceiling")
				}
			}
			b.ReportMetric(float64(stop().Nanoseconds())/float64(b.N), "held-ns/op")
		})
	}
}

// A UoT stream's end recounts its user's pairs (uotPut): a take and a put
// of a stream of one user who has slots streams already, of peers pairs
// each. "stale": a second goes by at each, every stream is aged; "fresh":
// none, only counted.
func BenchmarkUotPut(b *testing.B) {
	for _, step := range []struct {
		name string
		d    time.Duration
	}{{"fresh", 0}, {"stale", ageEvery}} {
		for _, c := range []struct{ slots, peers int }{{1, 16}, {16, 16}, {255, 4}, {64, 16}} {
			b.Run(fmt.Sprintf("%s/slots=%d/peers=%d", step.name, c.slots, c.peers), func(b *testing.B) {
				clk := &fakeClock{t: time.Unix(1_700_000_000, 0)}
				l := benchLimits(b, 1, c.slots, c.peers, 0, clk)
				s := &Server{}
				b.ReportAllocs()
				for b.Loop() {
					clk.t = clk.t.Add(step.d)
					slot, kind := l.uotTake("u0", func(error) {})
					if slot == nil {
						b.Fatal(kind)
					}
					l.uotRun(slot, &uotStream{s: s, slot: slot, peers: map[netip.AddrPort]*pairTimes{}})
					l.uotPut(slot)
				}
			})
		}
	}
}

// A CONNECT's place and first attempt (tcpStart) and its end (done), from
// GOMAXPROCS goroutines at once: each of its own user ("users"), or all of
// one ("one"). The clock moves 40 ms at each reading, so that the
// attempts' bucket (30 a second) never runs dry.
func BenchmarkTCPStart(b *testing.B) {
	for _, one := range []bool{false, true} {
		name := "users"
		if one {
			name = "one"
		}
		b.Run(name, func(b *testing.B) {
			var tick atomic.Int64
			base := time.Unix(1_700_000_000, 0)
			l := &limits{now: func() time.Time { return base.Add(time.Duration(tick.Add(1)) * 40 * time.Millisecond) }}
			var id atomic.Int64
			ctx := context.Background()
			b.ReportAllocs()
			b.RunParallel(func(pb *testing.PB) {
				user := "u0"
				if !one {
					user = fmt.Sprintf("u%d", id.Add(1))
				}
				for pb.Next() {
					done, kind := l.tcpStart(ctx, user)
					if done == nil {
						b.Fatal(kind)
					}
					done()
				}
			})
		})
	}
}
