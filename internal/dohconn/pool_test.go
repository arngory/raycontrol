package dohconn

import (
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/arngory/raycontrol/internal/deploy"
	"github.com/arngory/raycontrol/internal/memlimit"
)

// raydLimits are rayd serve's limits on a host of total bytes as rayctl
// apply sizes its unit (deploy.MemoryOf, MemoryHigh 7/8 of MemoryMax).
func raydLimits(total int64) memlimit.Limits {
	rayd := deploy.MemoryOf(total).Rayd
	return memlimit.Limits{Max: rayd, High: deploy.MemoryHigh(rayd), MemTotal: total}
}

// The pool in the DoH unit, which has rayd's MemoryMax (deploy.Memory):
// shares of 7/8 of it (its base)
// that are half of it together, at their prices: strangers (two HTTP/2
// and one HTTP/3 together at least) and requests a tenth each, TCP
// handshakes a 48th, QUIC Initials a 16th, promoted connections the rest,
// a quarter at most.
func TestSizesOfUnits(t *testing.T) {
	for _, c := range []struct {
		host                                      int64
		budgetKiB, h2, h3, hs, initials, promoted int64
	}{
		{512 << 20, 19712, 3, 2, 49, 149, 43},
		{1 << 30, 20643, 3, 2, 89, 268, 116},
		{4 << 30, 45875, 8, 5, 199, 597, 258},
	} {
		l := raydLimits(c.host)
		s := SizesOf(l)
		base := l.Base()
		got := []int64{s.Budget >> 10, s.Budget / ConnHold, s.Budget / H3Hold, int64(s.Handshakes), int64(s.Initials), int64(s.Promoted)}
		want := []int64{c.budgetKiB, c.h2, c.h3, c.hs, c.initials, c.promoted}
		total := sizesTotal(s)
		if fmt.Sprint(got) != fmt.Sprint(want) || s.Held != base/10 || s.Queue != s.Handshakes || s.Budget < 2*ConnHold+H3Hold ||
			total > base/2 {
			t.Errorf("host %d MiB: D %d KiB, %d HTTP/2 or %d HTTP/3 strangers, %d handshakes, %d Initials, %d promoted, %d KiB in all; want %v, %d KiB at most",
				c.host>>20, got[0], got[1], got[2], got[3], got[4], got[5], total>>10, want, base/2>>10)
		}
		t.Logf("host %d MiB, rayd %d MiB, base %.1f MiB: D %.1f MiB (%d HTTP/2 or %d HTTP/3 strangers), requests %.1f MiB, "+
			"%d handshakes and %d waiting, %d Initials in 5 s, %d promoted; %.1f MiB in all",
			c.host>>20, l.Max>>20, float64(base)/(1<<20), float64(s.Budget)/(1<<20), s.Budget/ConnHold, s.Budget/H3Hold,
			float64(s.Held)/(1<<20), s.Handshakes, s.Queue, s.Initials, s.Promoted, float64(total)/(1<<20))
	}
}

// sizesTotal is what the pool's bounds let DoH hold, at their prices.
func sizesTotal(s Sizes) int64 {
	return s.Budget + s.Held + int64(s.Promoted)*PromotedHold + int64(s.Handshakes)*HandshakeHold + int64(s.Initials)*PreAcceptHold
}

// Without a cgroup's limit the base is the host's memory over 8, 128 MiB
// to 1 GiB.
func TestSizesOfNoLimit(t *testing.T) {
	for _, c := range []struct{ total, base int64 }{
		{0, 128 << 20}, {256 << 20, 128 << 20}, {1 << 30, 128 << 20}, {64 << 30, 1 << 30},
	} {
		s := SizesOf(memlimit.Limits{MemTotal: c.total})
		if s.Budget != max(c.base/10, 2*ConnHold+H3Hold) || s.Promoted == 0 || sizesTotal(s) > c.base/2 {
			t.Errorf("host %d MiB: %+v, want a base of %d MiB", c.total>>20, s, c.base>>20)
		}
	}
}

// testPool is a pool on a clock of the test's.
type testPool struct {
	*Pool
	t      *testing.T
	mu     sync.Mutex
	clock  time.Time
	closed map[string]bool
}

func newTestPool(t *testing.T, s Sizes) *testPool {
	tp := &testPool{t: t, clock: time.Unix(1e9, 0), closed: map[string]bool{}}
	tp.Pool = New(s, nil)
	tp.grace = 0
	tp.now = func() time.Time {
		tp.mu.Lock()
		defer tp.mu.Unlock()
		return tp.clock
	}
	return tp
}

func (tp *testPool) wait(d time.Duration) {
	tp.mu.Lock()
	tp.clock = tp.clock.Add(d)
	tp.mu.Unlock()
}

// admit takes a TCP connection, its handshake begun; nil without room.
func (tp *testPool) admit(name string, price int64) *entry {
	tp.Pool.mu.Lock()
	defer tp.Pool.mu.Unlock()
	if tp.handshakes >= tp.sizes.Handshakes || !tp.roomLocked(price, tp.now()) {
		return nil
	}
	return tp.admitLocked(price, func() {
		tp.mu.Lock()
		defer tp.mu.Unlock()
		if tp.closed[name] {
			tp.t.Errorf("%s closed twice", name)
		}
		tp.closed[name] = true
	})
}

// choose is handshaken without its wait or its closes: c a stranger,
// charged, and the victims of its place, or false (c waits).
func (tp *testPool) choose(c *entry) ([]*entry, bool) {
	tp.Pool.mu.Lock()
	defer tp.Pool.mu.Unlock()
	if c.class == handshaking {
		tp.handshakes--
		c.class = stranger
		tp.strangers++
		tp.chargeLocked(c)
	}
	return tp.fitLocked(c, tp.now())
}

// place tries once to give c its place, as handshaken does without its
// wait: false leaves it waiting.
func (tp *testPool) place(c *entry) bool {
	victims, ok := tp.choose(c)
	tp.closeVictims(victims)
	return ok
}

// conn admits a connection and places it; it fails the test without room
// for it.
func (tp *testPool) conn(name string, price int64) *entry {
	tp.t.Helper()
	c := tp.admit(name, price)
	if c == nil || !tp.place(c) {
		tp.t.Fatalf("%s: no room", name)
	}
	return c
}

// gone are the names closed since the last call.
func (tp *testPool) gone() map[string]bool {
	tp.mu.Lock()
	defer tp.mu.Unlock()
	out := tp.closed
	tp.closed = map[string]bool{}
	return out
}

func (tp *testPool) expect(what string, names ...string) {
	tp.t.Helper()
	got := tp.gone()
	want := map[string]bool{}
	for _, n := range names {
		want[n] = true
	}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		tp.t.Errorf("%s: closed %v, want %v", what, got, want)
	}
}

// A full pool: a newcomer takes the place of the oldest stranger Young old
// or older, one with no request in flight before one with; while all are
// younger there is no room, and the newcomer waits: nobody is closed.
func TestStrangerEviction(t *testing.T) {
	tp := newTestPool(t, Sizes{Initials: 1000, Held: 1 << 30, Budget: 4 * ConnHold, Handshakes: 100, Promoted: 100})
	cs := map[string]*entry{}
	for _, name := range []string{"a", "b", "c", "d"} {
		cs[name] = tp.conn(name, ConnHold)
		tp.wait(100 * time.Millisecond)
	}
	if tp.admit("e", ConnHold) != nil {
		t.Fatal("room for a fifth while all four are young")
	}
	// One whose handshake began while there was room waits for a place.
	tp.wait(Young - 400*time.Millisecond) // a is Young old now
	end := cs["a"].begin()
	e := tp.admit("e", ConnHold)
	tp.wait(-time.Second)
	if e == nil || tp.place(e) {
		t.Fatal("e placed with every stranger young")
	}
	tp.expect("all young")
	tp.wait(time.Second + 200*time.Millisecond)
	// Old enough: a is the oldest, but has a request in flight: b, idle,
	// goes for e.
	if !tp.place(e) {
		t.Fatal("e has no place")
	}
	tp.expect("a busy", "b")
	end()
	tp.wait(Young)
	tp.conn("f", ConnHold)
	tp.expect("a idle", "a")
	// Every candidate busy: the oldest of them still goes.
	for _, n := range []string{"c", "d"} {
		defer cs[n].begin()()
	}
	defer e.begin()()
	tp.conn("g", ConnHold)
	tp.expect("c, d and e busy, f young", "c")
	if st := tp.Stats(); st.Strangers != 4 || st.Evicted != 3 || st.Refused != 0 || st.Handshakes != 0 {
		t.Errorf("%+v", st)
	}
}

// Handshakes past Sizes.Handshakes have no room; a handshake's end frees
// its place.
func TestHandshakeRoom(t *testing.T) {
	tp := newTestPool(t, Sizes{Initials: 1000, Held: 1 << 30, Budget: 10 * ConnHold, Handshakes: 2, Promoted: 10})
	a, b := tp.admit("a", ConnHold), tp.admit("b", ConnHold)
	if a == nil || b == nil || tp.admit("c", ConnHold) != nil {
		t.Fatal("the handshakes' bound")
	}
	tp.place(a)
	if tp.admit("c", ConnHold) == nil {
		t.Fatal("no room after a handshake ended")
	}
	b.gone()
	if st := tp.Stats(); st.Handshakes != 1 || st.Strangers != 1 {
		t.Errorf("%+v", st)
	}
}

// An HTTP/3 stranger is priced at H3Hold: it takes the place of as many
// HTTP/2 ones as its price needs, or of none when they are not enough.
func TestStrangerPrices(t *testing.T) {
	tp := newTestPool(t, Sizes{Initials: 1000, Held: 1 << 30, Budget: H3Hold + ConnHold, Handshakes: 100, Promoted: 100})
	tp.conn("a", ConnHold)
	tp.wait(10 * time.Millisecond)
	tp.conn("b", ConnHold)
	tp.wait(Young)
	tp.conn("h3", H3Hold)
	tp.expect("13.75 MiB: two of 5.5 and one of 8.25 do not fit", "a")
	// A second one: what is old enough is b alone, not enough.
	if tp.admit("h3b", H3Hold) != nil {
		t.Error("room for a second HTTP/3 stranger")
	}
}

// promoteBy promotes c by token k.
func promoteBy(c *entry, k byte) { c.promote([16]byte{k}) }

// Promotion: a stranger whose query is accepted leaves the strangers for
// good. Past PerToken of a token, the oldest of its with no request in
// flight is closed; past Sizes.Promoted, the oldest of all; with all of
// them busy, none is.
func TestPromotedCaps(t *testing.T) {
	tp := newTestPool(t, Sizes{Initials: 1000, Held: 1 << 30, Budget: 20 * ConnHold, Handshakes: 100, Promoted: 6})
	var as []*entry
	for i := range PerToken {
		c := tp.conn(fmt.Sprint("a", i), ConnHold)
		promoteBy(c, 'a')
		as = append(as, c)
		tp.wait(time.Second)
	}
	if st := tp.Stats(); st.Strangers != 0 || st.Promoted != PerToken {
		t.Fatalf("%+v", st)
	}
	end := as[0].begin()
	c := tp.conn("a4", ConnHold)
	func() {
		defer c.begin()()
		promoteBy(c, 'a')
	}()
	tp.expect("a's fifth, a0 busy", "a1")
	end()
	// Another token: under its own cap, past the total.
	for i := range 3 {
		tp.wait(time.Second)
		promoteBy(tp.conn(fmt.Sprint("b", i), ConnHold), 'b')
	}
	tp.expect("past the total: the oldest idle of all", "a0")
	// All busy: none is closed, the cap is loose.
	tp.Pool.mu.Lock()
	for o := range tp.promotedOf {
		o.active++
	}
	tp.Pool.mu.Unlock()
	promoteBy(tp.conn("b3", ConnHold), 'b')
	tp.expect("all busy")
	if st := tp.Stats(); st.Promoted != 7 || st.Closed != 2 {
		t.Errorf("%+v", st)
	}
	// A query seen before its handshake's end: promoted from the
	// handshake; the end changes nothing.
	early := tp.admit("early", ConnHold)
	promoteBy(early, 'c')
	early.handshaken()
	tp.expect("early past the total: b3, idle, goes", "b3")
	if st := tp.Stats(); st.Promoted != 7 || st.Handshakes != 0 || st.Strangers != 0 {
		t.Errorf("promoted in its handshake: %+v", st)
	}
}

// A promoted connection takes the token of its latest query: after a
// rotation the old token's revocation leaves it, the new one's closes it.
func TestRekey(t *testing.T) {
	tp := newTestPool(t, Sizes{Initials: 1000, Held: 1 << 30, Budget: 20 * ConnHold, Handshakes: 100, Promoted: 100})
	c := tp.conn("c", ConnHold)
	promoteBy(c, 'a')
	promoteBy(c, 'b')
	tp.Revoked([16]byte{'a'})
	tp.expect("the old token revoked")
	tp.Revoked([16]byte{'b'})
	tp.expect("the new one revoked", "c")
}

// A token taken away closes the connections it promoted: at once those
// with no request in flight, the others as their last request ends.
// Another token's stay.
func TestRevoked(t *testing.T) {
	tp := newTestPool(t, Sizes{Initials: 1000, Held: 1 << 30, Budget: 20 * ConnHold, Handshakes: 100, Promoted: 100})
	var as []*entry
	for i := range 3 {
		c := tp.conn(fmt.Sprint("a", i), ConnHold)
		promoteBy(c, 'a')
		as = append(as, c)
	}
	promoteBy(tp.conn("b", ConnHold), 'b')
	end := as[0].begin()
	end2 := as[0].begin()
	tp.Revoked([16]byte{'a'})
	tp.expect("a revoked", "a1", "a2")
	end()
	tp.expect("a0's first request ended")
	end2()
	tp.expect("a0's last request ended", "a0")
	if st := tp.Stats(); st.Promoted != 1 || st.Closed != 3 {
		t.Errorf("%+v", st)
	}
}

// A victim chosen with no request in flight that has one by the time it
// would be closed is closed when that ends instead.
func TestVictimBusyAfterChoice(t *testing.T) {
	tp := newTestPool(t, Sizes{Initials: 1000, Held: 1 << 30, Budget: 2 * ConnHold, Handshakes: 100, Promoted: 100})
	v := tp.conn("v", ConnHold)
	tp.wait(Young)
	n := tp.admit("n", ConnHold)
	tp.conn("o", ConnHold)
	victims, ok := tp.choose(n)
	if !ok || len(victims) != 1 || victims[0] != v {
		t.Fatalf("victims %v", victims)
	}
	end := v.begin() // between the choice and the close
	tp.closeVictims(victims)
	tp.expect("a request began")
	end()
	tp.expect("it ended", "v")
}

// The pool under many goroutines at once: what it counts stays its own.
func TestPoolRace(t *testing.T) {
	p := New(Sizes{Initials: 1000, Held: 1 << 30, Budget: 8 * ConnHold, Handshakes: 16, Promoted: 8}, nil)
	p.young = 0
	var wg sync.WaitGroup
	for g := range 16 {
		wg.Go(func() {
			for i := range 200 {
				p.mu.Lock()
				if p.handshakes >= p.sizes.Handshakes || !p.roomLocked(ConnHold, p.now()) {
					p.mu.Unlock()
					continue
				}
				c := p.admitLocked(ConnHold, func() {})
				p.mu.Unlock()
				c.handshaken()
				end := c.begin()
				if i%3 == 0 {
					promoteBy(c, byte(g))
				}
				if i%7 == 0 {
					p.Revoked([16]byte{byte(g)})
				}
				end()
				c.gone()
			}
		})
	}
	wg.Wait()
	if st := p.Stats(); st.Handshakes != 0 || st.Strangers != 0 || st.Promoted != 0 || p.charge != 0 || len(p.byKey) != 0 || len(p.chargedOf) != 0 {
		t.Errorf("%+v, charge %d, %d keys", st, p.charge, len(p.byKey))
	}
}
