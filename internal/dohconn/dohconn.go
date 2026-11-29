// Package dohconn bounds the connections of rayd's DoH (docs/spec/memory-v1.md
// §5, DoH). Before a token, a connection is anybody's, and still holds the
// process: over HTTP/2 a read buffer as large as its largest frame (the
// server takes 1 MiB frames) and a header block left without END_HEADERS,
// for up to the idle time; over HTTP/3 what QUIC keeps of its window. Each
// connection is in one of three classes:
//
//   - handshaking: its TLS or QUIC handshake has not finished. At most
//     Sizes.Handshakes of them, a newcomer past that is closed at accept.
//   - a stranger: handshake done, no query accepted yet. Their price
//     (ConnHold an HTTP/2 one, H3Hold an HTTP/3 one) fits in Sizes.Budget:
//     a new stranger past it takes the place of the oldest one at least
//     Young old, one with no request in flight first. When every stranger
//     is younger, none goes and the newcomer is closed: a client is a
//     stranger for its handshake and its first query, and this keeps that
//     time its own. One source (an IPv4 address, an IPv6 /64) has a quarter
//     of the strangers at most, two at least; a relay's address (SetRelays)
//     any number of them.
//   - promoted: its first query with a token is accepted (Accepted), and
//     it is out of the strangers for good. Sizes.Promoted of them at most,
//     loosely: past it the oldest one with no request in flight is closed.
//
// A connection with an accepted query in flight is never closed here.
// What the package logs is counts only: no address, no key, no name.
package dohconn

import (
	"context"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/arngory/raycontrol/internal/memlimit"
)

const (
	// ConnHold (H) is what one HTTP/2 connection without a token holds of
	// the process: a read buffer of the largest frame (1 MiB) and a header
	// block left without END_HEADERS (its fields, 1 MiB at most), with
	// what the connection has of its own. TestConnHold measures 2145-2166
	// KiB (Go 1.27, amd64, loopback, client and server together); a Go
	// whose framing holds more fails that test rather than move the bound
	// in silence. Not the worst: Go 1.27 counts "trailer" fields against
	// a budget of their own and the hpack decoder keeps the start of an
	// unfinished literal, which together hold 5.1 MiB (worstHold).
	ConnHold = 9 << 18 // 2.25 MiB
	// HandshakeHold is what a handshake that does not finish holds: the
	// TLS state, its goroutines and buffers. TestHandshakeHold measures
	// 31-33 KiB (Go 1.27, amd64, a ClientHello with X25519MLKEM768 and
	// nothing after the server's flight).
	HandshakeHold = 48 << 10
	// H3Hold is an HTTP/3 stranger's price: quic-go's first connection
	// window (DoH3's never grows: h3serve.Options.Window), times the 11
	// packet buffers quic-go may hold of a window (as naive counts it).
	H3Hold = h3Packets * h3ConnWindow
	// Young: a stranger younger than this is never closed for another.
	Young = 2 * time.Second

	h3ConnWindow = 768 << 10
	h3Packets    = 11
	// minShare is the least number of strangers of one source.
	minShare = 2
	// warnEvery bounds the warnings.
	warnEvery = time.Minute
)

// Sizes are the pool's bounds.
type Sizes struct {
	Budget     int64 // D: the strangers' price
	Handshakes int   // handshakes not finished
	Promoted   int   // promoted connections, loosely
}

// SizesOf are the bounds in a process of memory l (rayd serve's, as
// memlimit.Start read it): D a quarter of its cgroup's base
// (memlimit.Limits.Base); without one the host's memory over 32, 16 to
// 256 MiB. Handshakes are D/8 at HandshakeHold each, promoted connections
// half the base at ConnHold each (2 D without a base).
func SizesOf(l memlimit.Limits) Sizes {
	base := l.Base()
	d, p := base/4, base/2
	if base <= 0 {
		d = min(max(l.MemTotal/32, 16<<20), 256<<20)
		p = 2 * d
	}
	return Sizes{Budget: d, Handshakes: int(d / 8 / HandshakeHold), Promoted: int(p / ConnHold)}
}

// share is how many strangers one source may hold: a quarter of the
// HTTP/2 strangers the budget takes, minShare at least.
func (s Sizes) share() int { return max(int(s.Budget/ConnHold)/4, minShare) }

// The classes of a connection.
const (
	handshaking = iota
	stranger
	promoted
	gone
)

// entry is one connection of the pool.
type entry struct {
	p      *Pool
	src    netip.Prefix
	relay  bool
	price  int64
	since  time.Time // accepted; a stranger's: since its handshake finished
	class  int
	active int // requests in flight
	close  func()
}

// Pool is the DoH connections of a process: one for all its DoH services.
type Pool struct {
	sizes Sizes
	log   *slog.Logger
	now   func() time.Time
	young time.Duration

	relays atomic.Pointer[map[netip.Addr]bool]

	mu          sync.Mutex
	handshakes  int
	strangers   map[*entry]bool
	charge      int64 // the strangers' price
	sources     map[netip.Prefix]int
	promotedSet map[*entry]bool
	quic        map[any]*entry // HTTP/3 connections by their *quic.Conn

	evicted, refused, closed atomic.Int64
	warnAt                   time.Time
	warned                   [3]int64
}

// New is a pool of sizes; log takes its warnings (nil: none).
func New(sizes Sizes, log *slog.Logger) *Pool {
	return &Pool{sizes: sizes, log: log, now: time.Now, young: Young,
		strangers: map[*entry]bool{}, sources: map[netip.Prefix]int{}, promotedSet: map[*entry]bool{}, quic: map[any]*entry{}}
}

// SetRelays are the relays' addresses (relay-v1): their strangers count
// in the budget, not against a source's share.
func (p *Pool) SetRelays(addrs []netip.Addr) {
	m := make(map[netip.Addr]bool, len(addrs))
	for _, a := range addrs {
		m[a.Unmap()] = true
	}
	p.relays.Store(&m)
}

// Stats are what the pool did since it started, and what it holds: counts
// only.
type Stats struct {
	Handshakes, Strangers, Promoted int
	Evicted                         int64 // strangers closed for a newcomer
	Refused                         int64 // newcomers closed: at accept, or as strangers
	Closed                          int64 // promoted connections closed past Sizes.Promoted
}

// Stats are the pool's counts now.
func (p *Pool) Stats() Stats {
	p.mu.Lock()
	defer p.mu.Unlock()
	return Stats{Handshakes: p.handshakes, Strangers: len(p.strangers), Promoted: len(p.promotedSet),
		Evicted: p.evicted.Load(), Refused: p.refused.Load(), Closed: p.closed.Load()}
}

// sourceOf is the source a connection counts under: an IPv4 address, an
// IPv6 /64.
func sourceOf(a netip.Addr) netip.Prefix {
	a = a.Unmap()
	bits := 32
	if a.Is6() {
		bits = 64
	}
	pr, _ := a.Prefix(bits)
	return pr
}

// addrOf is a remote address's IP; the zero Addr for one without.
func addrOf(a net.Addr) netip.Addr {
	switch a := a.(type) {
	case *net.TCPAddr:
		return a.AddrPort().Addr().Unmap()
	case *net.UDPAddr:
		return a.AddrPort().Addr().Unmap()
	}
	if a == nil {
		return netip.Addr{}
	}
	ap, _ := netip.ParseAddrPort(a.String())
	return ap.Addr().Unmap()
}

// admit takes a connection just accepted, of price as a stranger, closed
// by close; nil when the handshakes are full (the caller closes it).
func (p *Pool) admit(addr netip.Addr, price int64, close func()) *entry {
	p.mu.Lock()
	if p.handshakes >= p.sizes.Handshakes {
		p.mu.Unlock()
		p.refused.Add(1)
		p.warn()
		return nil
	}
	p.handshakes++
	c := &entry{p: p, src: sourceOf(addr), price: price, since: p.now(), class: handshaking, close: close}
	if m := p.relays.Load(); m != nil {
		c.relay = (*m)[addr.Unmap()]
	}
	p.mu.Unlock()
	return c
}

// handshaken makes c a stranger: its handshake finished. Past the budget,
// or its source's share, an older stranger goes for it; when none may, c
// does.
func (c *entry) handshaken() {
	p := c.p
	p.mu.Lock()
	if c.class != handshaking {
		p.mu.Unlock()
		return
	}
	p.handshakes--
	now := p.now()
	victims, ok := p.placeLocked(c, now)
	var closes []func()
	if ok {
		for _, v := range victims {
			p.dropLocked(v)
			closes = append(closes, v.close)
		}
		c.class, c.since = stranger, now
		p.strangers[c] = true
		p.charge += c.price
		if !c.relay {
			p.sources[c.src]++
		}
		p.evicted.Add(int64(len(victims)))
	} else {
		c.class = gone
		closes = append(closes, c.close)
		p.refused.Add(1)
	}
	p.mu.Unlock()
	for _, f := range closes {
		f()
	}
	if len(closes) > 0 {
		p.warn()
	}
}

// placeLocked chooses the strangers that go for c: false when there are
// not enough of them old enough, and then none goes.
func (p *Pool) placeLocked(c *entry, now time.Time) ([]*entry, bool) {
	var out []*entry
	taken := map[*entry]bool{}
	// Its source's share first: the source's own oldest goes.
	if !c.relay && p.sources[c.src] >= p.sizes.share() {
		v := p.oldestLocked(now, taken, func(s *entry) bool { return !s.relay && s.src == c.src })
		if v == nil {
			return nil, false
		}
		out = append(out, v)
		taken[v] = true
	}
	charge := p.charge
	for _, v := range out {
		charge -= v.price
	}
	for charge+c.price > p.sizes.Budget {
		v := p.oldestLocked(now, taken, func(*entry) bool { return true })
		if v == nil {
			return nil, false
		}
		out = append(out, v)
		taken[v] = true
		charge -= v.price
	}
	return out, true
}

// oldestLocked is the oldest stranger of those ok takes, at least young
// old and not in taken: one with no request in flight first; nil for none.
func (p *Pool) oldestLocked(now time.Time, taken map[*entry]bool, ok func(*entry) bool) *entry {
	var best *entry
	for s := range p.strangers {
		if taken[s] || !ok(s) || now.Sub(s.since) < p.young {
			continue
		}
		if best == nil || better(s, best) {
			best = s
		}
	}
	return best
}

// better reports whether a goes before b: idle before busy, then older.
func better(a, b *entry) bool {
	if (a.active == 0) != (b.active == 0) {
		return a.active == 0
	}
	return a.since.Before(b.since)
}

// dropLocked takes c out of its class, once.
func (p *Pool) dropLocked(c *entry) {
	switch c.class {
	case handshaking:
		p.handshakes--
	case stranger:
		delete(p.strangers, c)
		p.charge -= c.price
		if !c.relay {
			if p.sources[c.src]--; p.sources[c.src] <= 0 {
				delete(p.sources, c.src)
			}
		}
	case promoted:
		delete(p.promotedSet, c)
	}
	c.class = gone
}

// gone takes c out of the pool: it closed.
func (c *entry) gone() {
	c.p.mu.Lock()
	defer c.p.mu.Unlock()
	c.p.dropLocked(c)
}

// promote moves c out of the strangers for good: a query of its was
// accepted. Past Sizes.Promoted the oldest promoted connection with no
// request in flight is closed. A query may come before the handshake's end
// is seen here (handshaken): c is promoted from its handshake then.
func (c *entry) promote() {
	p := c.p
	p.mu.Lock()
	if c.class != stranger && c.class != handshaking {
		p.mu.Unlock()
		return
	}
	p.dropLocked(c)
	c.class = promoted
	p.promotedSet[c] = true
	var victim *entry
	if len(p.promotedSet) > p.sizes.Promoted {
		for o := range p.promotedSet {
			if o != c && o.active == 0 && (victim == nil || o.since.Before(victim.since)) {
				victim = o
			}
		}
		if victim != nil {
			p.dropLocked(victim)
			p.closed.Add(1)
		}
	}
	p.mu.Unlock()
	if victim != nil {
		victim.close()
		p.warn()
	}
}

// begin notes a request in flight on c until the end it returns.
func (c *entry) begin() (end func()) {
	c.p.mu.Lock()
	c.active++
	c.p.mu.Unlock()
	return func() {
		c.p.mu.Lock()
		c.active--
		c.p.mu.Unlock()
	}
}

// warn says, at most once in warnEvery, how many connections the pool
// closed since it last did, when it closed any: counts only.
func (p *Pool) warn() {
	if p.log == nil {
		return
	}
	n := [3]int64{p.evicted.Load(), p.refused.Load(), p.closed.Load()}
	p.mu.Lock()
	if n == p.warned || p.now().Sub(p.warnAt) < warnEvery {
		p.mu.Unlock()
		return
	}
	was := p.warned
	p.warnAt, p.warned = p.now(), n
	hs, st, pr := p.handshakes, len(p.strangers), len(p.promotedSet)
	p.mu.Unlock()
	p.log.Warn("doh: connections at their bounds", "strangers_evicted", n[0]-was[0], "newcomers_refused", n[1]-was[1],
		"promoted_closed", n[2]-was[2], "handshakes", hs, "strangers", st, "promoted", pr)
}

type connKey struct{}

// connOf is the pool's connection of a request's context: HTTP/2's from
// ConnContext, HTTP/3's by its QUIC connection; nil for none.
func (p *Pool) connOf(ctx context.Context) *entry {
	if c, ok := ctx.Value(connKey{}).(*entry); ok && c.p == p {
		return c
	}
	if qc := h3Conn(ctx); qc != nil {
		p.mu.Lock()
		defer p.mu.Unlock()
		return p.quic[qc]
	}
	return nil
}

// Accepted is doh.Handler's hook at a query it accepts: the request's
// connection is promoted.
func (p *Pool) Accepted(r *http.Request) {
	if c := p.connOf(r.Context()); c != nil {
		c.promote()
	}
}

// Handler is h with each request in flight noted on its connection: a
// stranger with one goes after those without, a promoted connection with
// one is never closed.
func (p *Pool) Handler(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if c := p.connOf(r.Context()); c != nil {
			defer c.begin()()
		}
		h.ServeHTTP(w, r)
	})
}
