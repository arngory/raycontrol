package dohconn

import (
	"fmt"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/arngory/raycontrol/internal/deploy"
	"github.com/arngory/raycontrol/internal/memlimit"
)

// rayd's pool in its unit as rayctl apply sizes it (deploy.MemoryOf,
// MemoryHigh 7/8 of MemoryMax): D a quarter of 7/8 of rayd's MemoryMax,
// promoted connections half of it at ConnHold each.
func TestSizesOfUnits(t *testing.T) {
	for _, c := range []struct {
		host                                  int64
		budgetMiB, strangers, share, hs, prom int
	}{
		{512 << 20, 28, 12, 3, 74, 24},
		{1 << 30, 50, 22, 5, 134, 44},
		{4 << 30, 112, 49, 12, 298, 99},
	} {
		rayd := deploy.MemoryOf(c.host).Rayd
		l := memlimit.Limits{Max: rayd, High: deploy.MemoryHigh(rayd), MemTotal: c.host}
		s := SizesOf(l)
		got := []int{int(s.Budget >> 20), int(s.Budget / ConnHold), s.share(), s.Handshakes, s.Promoted}
		want := []int{c.budgetMiB, c.strangers, c.share, c.hs, c.prom}
		if fmt.Sprint(got) != fmt.Sprint(want) || s.Budget != l.Base()/4 {
			t.Errorf("host %d MiB, rayd %d MiB: D %d MiB, %d strangers, a source %d, %d handshakes, %d promoted; want %v",
				c.host>>20, rayd>>20, got[0], got[1], got[2], got[3], got[4], want)
		}
		t.Logf("host %d MiB, rayd %d MiB: D %.1f MiB, %d HTTP/2 or %d HTTP/3 strangers, %d a source, %d handshakes, %d promoted",
			c.host>>20, rayd>>20, float64(s.Budget)/(1<<20), s.Budget/ConnHold, s.Budget/H3Hold, s.share(), s.Handshakes, s.Promoted)
	}
}

// Without a cgroup's limit: the host's memory over 32, 16 to 256 MiB.
func TestSizesOfNoLimit(t *testing.T) {
	for _, c := range []struct{ total, want int64 }{
		{0, 16 << 20}, {256 << 20, 16 << 20}, {1 << 30, 32 << 20}, {64 << 30, 256 << 20},
	} {
		s := SizesOf(memlimit.Limits{MemTotal: c.total})
		if s.Budget != c.want || s.Promoted != int(2*c.want/ConnHold) {
			t.Errorf("host %d MiB: %+v, want D %d MiB", c.total>>20, s, c.want>>20)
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
	names  map[*entry]string
}

func newTestPool(t *testing.T, s Sizes) *testPool {
	tp := &testPool{t: t, clock: time.Unix(1e9, 0), closed: map[string]bool{}, names: map[*entry]string{}}
	tp.Pool = New(s, nil)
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

// conn admits a connection from addr of price and finishes its
// handshake; nil when it was closed at accept.
func (tp *testPool) conn(name, addr string, price int64) *entry {
	tp.t.Helper()
	c := tp.admit(netip.MustParseAddr(addr), price, func() {
		tp.mu.Lock()
		defer tp.mu.Unlock()
		if tp.closed[name] {
			tp.t.Errorf("%s closed twice", name)
		}
		tp.closed[name] = true
	})
	if c == nil {
		return nil
	}
	tp.names[c] = name
	c.handshaken()
	return c
}

// gone are the names closed since the last call, in no order.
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

// A full pool: a newcomer takes the place of the oldest stranger 2 s old
// or older, one with no request in flight before one with; when all are
// younger, nobody goes and the newcomer is closed.
func TestStrangerEviction(t *testing.T) {
	tp := newTestPool(t, Sizes{Budget: 4 * ConnHold, Handshakes: 100, Promoted: 100})
	addrs := []string{"192.0.2.1", "192.0.2.2", "192.0.2.3", "192.0.2.4", "192.0.2.5", "192.0.2.6", "192.0.2.7"}
	cs := map[string]*entry{}
	for i, name := range []string{"a", "b", "c", "d"} {
		cs[name] = tp.conn(name, addrs[i], ConnHold)
		tp.wait(100 * time.Millisecond)
	}
	tp.expect("four in a pool of four")
	// All younger than Young: the newcomer is closed, nobody else.
	tp.conn("e", addrs[4], ConnHold)
	tp.expect("all young", "e")
	if st := tp.Stats(); st.Strangers != 4 || st.Refused != 1 || st.Evicted != 0 {
		t.Errorf("%+v", st)
	}
	// Old enough: the oldest goes, but a has a request in flight, so b.
	tp.wait(Young)
	end := cs["a"].begin()
	tp.conn("f", addrs[5], ConnHold)
	tp.expect("a busy", "b")
	end()
	tp.wait(10 * time.Millisecond)
	// Now a, idle again, is the oldest.
	tp.conn("g", addrs[6], ConnHold)
	tp.expect("a idle", "a")
	tp.wait(10 * time.Millisecond)
	// Every candidate busy: the oldest of them still goes.
	for _, n := range []string{"c", "d"} {
		defer cs[n].begin()()
	}
	tp.conn("h", addrs[0], ConnHold)
	tp.expect("c and d busy, f and g young", "c")
	tp.wait(Young)
	// f, g and h are idle and old now: f goes before the busy d.
	tp.conn("i", addrs[1], ConnHold)
	tp.expect("f idle", "f")
	if st := tp.Stats(); st.Strangers != 4 || st.Evicted != 4 || st.Refused != 1 {
		t.Errorf("%+v", st)
	}
}

// An HTTP/3 stranger is priced at H3Hold: it takes the place of as many
// HTTP/2 ones as its price needs, or of none when they are not enough.
func TestStrangerPrices(t *testing.T) {
	tp := newTestPool(t, Sizes{Budget: H3Hold + ConnHold, Handshakes: 100, Promoted: 100})
	n := int(tp.sizes.Budget / ConnHold)
	for i := range n {
		tp.conn(fmt.Sprint(i), fmt.Sprintf("198.51.100.%d", i+1), ConnHold)
	}
	tp.wait(Young)
	tp.conn("h3", "203.0.113.1", H3Hold)
	// 4 of 2.25 MiB and one of 8.25 in 10.5 MiB: three go.
	if got := len(tp.gone()); n != 4 || got != 3 {
		t.Errorf("an HTTP/3 stranger closed %d HTTP/2 ones of %d", got, n)
	}
	// A second one: what is old enough is one HTTP/2 stranger, not enough.
	tp.conn("h3b", "203.0.113.2", H3Hold)
	tp.expect("not enough old ones", "h3b")
}

// One source holds a quarter of the strangers at most, two at least: past
// that its own oldest goes, else the newcomer. An IPv6 source is its /64.
// A relay's address is no source: its strangers count in the budget only.
func TestStrangerShare(t *testing.T) {
	tp := newTestPool(t, Sizes{Budget: 12 * ConnHold, Handshakes: 100, Promoted: 100})
	if tp.sizes.share() != 3 {
		t.Fatalf("share %d", tp.sizes.share())
	}
	tp.conn("other", "192.0.2.200", ConnHold)
	for i, a := range []string{"2001:db8:1:2::1", "2001:db8:1:2::2", "2001:db8:1:2:ffff::3"} {
		tp.wait(10 * time.Millisecond)
		tp.conn(fmt.Sprint("v6-", i), a, ConnHold)
	}
	tp.expect("three of one /64")
	tp.conn("v6-young", "2001:db8:1:2::4", ConnHold)
	tp.expect("the /64's fourth, its own all young", "v6-young")
	tp.conn("next64", "2001:db8:1:3::1", ConnHold)
	tp.expect("another /64")
	tp.wait(Young)
	tp.conn("v6-3", "2001:db8:1:2::5", ConnHold)
	tp.expect("the /64's own oldest, not the pool's", "v6-0")
	// IPv4: the address; IPv4 in IPv6 is the same address.
	for i := range 3 {
		tp.conn(fmt.Sprint("v4-", i), "203.0.113.9", ConnHold)
	}
	tp.conn("v4-mapped", "::ffff:203.0.113.9", ConnHold)
	tp.expect("the address's fourth, its own young", "v4-mapped")
	// A relay: past a source's share, within the budget.
	tp.SetRelays([]netip.Addr{netip.MustParseAddr("198.51.100.7")})
	for i := range 4 {
		tp.conn(fmt.Sprint("relay-", i), "198.51.100.7", ConnHold)
	}
	tp.expect("four of a relay")
	if st := tp.Stats(); st.Strangers != 12 {
		t.Fatalf("%+v", st)
	}
	// The budget full: the oldest of all goes, for a relay's too.
	tp.conn("relay-4", "198.51.100.7", ConnHold)
	tp.expect("the pool full", "other")
	tp.wait(Young)
	for i := range 4 {
		tp.conn(fmt.Sprint("v4-more-", i), "203.0.113.9", ConnHold)
	}
	// Three of its old ones go, then its own are all young: the fourth is.
	tp.expect("a source's own oldest each time", "v4-0", "v4-1", "v4-2", "v4-more-3")
}

// Promotion: a stranger whose query is accepted leaves the strangers for
// good. Past Sizes.Promoted the oldest promoted connection with no request
// in flight is closed; with all of them busy, none is.
func TestPromotedCap(t *testing.T) {
	tp := newTestPool(t, Sizes{Budget: 4 * ConnHold, Handshakes: 100, Promoted: 3})
	var ps []*entry
	for i := range 3 {
		c := tp.conn(fmt.Sprint("p", i), fmt.Sprintf("192.0.2.%d", i+1), ConnHold)
		c.promote()
		ps = append(ps, c)
		tp.wait(time.Second)
	}
	if st := tp.Stats(); st.Strangers != 0 || st.Promoted != 3 {
		t.Fatalf("%+v", st)
	}
	// A promoted connection is no stranger: four strangers more fit.
	for i := range 4 {
		tp.conn(fmt.Sprint("s", i), fmt.Sprintf("198.51.100.%d", i+1), ConnHold)
		tp.wait(10 * time.Millisecond)
	}
	tp.expect("strangers beside the promoted")
	// p0 has a query in flight: p1 goes.
	end := ps[0].begin()
	tp.wait(Young)
	c := tp.conn("p3", "203.0.113.1", ConnHold)
	tp.expect("a stranger for p3", "s0")
	func() {
		defer c.begin()() // the query being accepted
		c.promote()
	}()
	tp.expect("p0 busy", "p1")
	// All busy: none is closed, the cap is loose.
	defer ps[2].begin()()
	defer c.begin()()
	d := tp.conn("p4", "203.0.113.2", ConnHold)
	tp.expect("room for p4")
	defer d.begin()()
	d.promote()
	tp.expect("all promoted busy")
	if st := tp.Stats(); st.Promoted != 4 || st.Closed != 1 {
		t.Errorf("%+v", st)
	}
	end()
	// A query seen before its handshake's end: promoted from the
	// handshake (p0, idle now, goes for it), and the end changes nothing.
	early := tp.admit(netip.MustParseAddr("203.0.113.3"), ConnHold, func() { tp.closed["early"] = true })
	tp.names[early] = "early"
	early.promote()
	early.handshaken()
	tp.expect("promoted in its handshake", "p0")
	if st := tp.Stats(); st.Promoted != 4 || st.Handshakes != 0 || st.Strangers != 3 || st.Closed != 2 {
		t.Errorf("promoted in its handshake: %+v", st)
	}
	// Promotion again is nothing; a closed one leaves.
	early.promote()
	early.gone()
	if st := tp.Stats(); st.Promoted != 3 {
		t.Errorf("%+v", st)
	}
}

// Handshakes past Sizes.Handshakes are closed at accept; those that never
// finish take nothing of the strangers' budget.
func TestHandshakeCap(t *testing.T) {
	tp := newTestPool(t, Sizes{Budget: 2 * ConnHold, Handshakes: 3, Promoted: 10})
	var hs []*entry
	for i := range 5 {
		if c := tp.admit(netip.MustParseAddr("192.0.2.1"), ConnHold, func() {}); c != nil {
			hs = append(hs, c)
		} else if i < 3 {
			t.Fatalf("handshake %d refused", i)
		}
	}
	if st := tp.Stats(); len(hs) != 3 || st.Handshakes != 3 || st.Strangers != 0 || st.Refused != 2 {
		t.Fatalf("%d admitted, %+v", len(hs), st)
	}
	hs[0].gone()
	if tp.conn("next", "192.0.2.2", ConnHold) == nil {
		t.Fatal("a handshake refused below the cap")
	}
	if st := tp.Stats(); st.Handshakes != 2 || st.Strangers != 1 {
		t.Fatalf("%+v", st)
	}
	// A stranger without a place is closed, its handshake's place freed.
	tp.conn("next2", "192.0.2.3", ConnHold)
	tp.conn("next3", "192.0.2.4", ConnHold)
	tp.expect("the strangers full", "next3")
	if st := tp.Stats(); st.Handshakes != 2 || st.Strangers != 2 {
		t.Fatalf("%+v", st)
	}
}

// The pool under many goroutines at once: what it counts stays its own.
func TestPoolRace(t *testing.T) {
	p := New(Sizes{Budget: 8 * ConnHold, Handshakes: 16, Promoted: 8}, nil)
	p.young = 0
	var wg sync.WaitGroup
	for g := range 16 {
		wg.Go(func() {
			for i := range 200 {
				c := p.admit(netip.AddrFrom4([4]byte{192, 0, 2, byte(g)}), ConnHold, func() {})
				if c == nil {
					continue
				}
				c.handshaken()
				end := c.begin()
				if i%3 == 0 {
					c.promote()
				}
				end()
				c.gone()
			}
		})
	}
	wg.Wait()
	if st := p.Stats(); st.Handshakes != 0 || st.Strangers != 0 || st.Promoted != 0 || p.charge != 0 || len(p.sources) != 0 {
		t.Errorf("%+v, charge %d, %d sources", st, p.charge, len(p.sources))
	}
}
