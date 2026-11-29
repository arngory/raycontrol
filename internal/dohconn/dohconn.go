// Package dohconn bounds the connections of rayd's DoH (docs/spec/memory-v1.md
// §5, DoH). Before a token, a connection is anybody's, and still holds the
// process: over HTTP/2 a read buffer as large as its largest frame (the
// server takes 1 MiB frames) and a header block left without END_HEADERS,
// for up to the idle time; over HTTP/3 what QUIC keeps of its window. Each
// connection is in one of three classes:
//
//   - handshaking: its TLS or QUIC handshake has not finished. At most
//     Sizes.Handshakes of them.
//   - a stranger: handshake done, no query accepted yet. Their price
//     (ConnHold an HTTP/2 one, H3Hold an HTTP/3 one) fits in Sizes.Budget:
//     a new stranger past it takes the place of the oldest one at least
//     Young old, one with no request in flight first.
//   - promoted: a query of its with a token is accepted (Accepted), and it
//     is out of the strangers for good. PerToken of them a token, and
//     Sizes.Promoted in all, loosely: past either the oldest one with no
//     request in flight is closed. A token taken away (Revoked) closes its
//     connections, each once it has no request in flight.
//
// Where there is no room, a newcomer waits, as a server that is slow to
// accept: over TCP in a queue of Sizes.Queue for Young at most, over QUIC
// as its Initial packets dropped (Packets) until its client sends them
// again; a stranger whose handshake ended without a place waits Young for
// one, its socket not read. Only past those is a newcomer closed. The
// requests of a connection not promoted are priced too, while they are in
// flight: twice their header's bytes, 4 KiB at least, within a budget of
// their own as large as D (Handler).
//
// A connection with an accepted query in flight is never closed here.
// What the package logs is counts only: no address, no key, no name.
package dohconn

import (
	"context"
	"log/slog"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"github.com/arngory/raycontrol/internal/memlimit"
)

const (
	// ConnHold (H) is what one HTTP/2 connection without a token may hold
	// of the process at worst: a read buffer of the largest frame (1 MiB),
	// and a header block left without END_HEADERS: its fields to the header
	// list's bound, as many "trailer" fields again (Go 1.27 counts them
	// against a budget of their own) and the start of a literal as long as
	// a string may be, which the hpack decoder keeps. TestConnHold
	// measures 5246-5265 KiB (Go 1.27, amd64, loopback, client and server
	// together; 2145-2183 KiB without the trailers and the literal), under
	// the race detector too (5201-5261 KiB): a Go whose framing holds more
	// fails that test rather than move the bound in silence.
	ConnHold = 11 << 19 // 5.5 MiB
	// HandshakeHold is what a handshake that does not finish holds: the
	// TLS state, its goroutines and buffers. TestHandshakeHold measures
	// 31-33 KiB (Go 1.27, amd64, a ClientHello with X25519MLKEM768 and
	// nothing after the server's flight).
	HandshakeHold = 48 << 10
	// H3Hold is an HTTP/3 stranger's price: quic-go's first connection
	// window (DoH3's never grows: h3serve.Options.Window), times the 11
	// packet buffers quic-go may hold of a window (as naive counts it).
	H3Hold = h3Packets * h3ConnWindow
	// PromotedHold is what an ordinary promoted connection costs, which
	// Sizes.Promoted counts by: its buffers, not the worst a token holder
	// can make it hold (PerToken bounds that).
	PromotedHold = 256 << 10
	// PerToken bounds the promoted connections of one token, HTTP/2 and
	// HTTP/3 together.
	PerToken = 4
	// Young: a stranger younger than this is never closed for another, and
	// a newcomer waits this long at most.
	Young = 2 * time.Second
	// RequestFloor is the least price of a request in flight.
	RequestFloor = 4 << 10

	h3ConnWindow = 768 << 10
	h3Packets    = 11
	// warnEvery bounds the warnings.
	warnEvery = time.Minute
	// closeGrace is how long a connection closed as its last request ends
	// waits: what that request's handler wrote goes out first.
	closeGrace = time.Second
)

// Sizes are the pool's bounds.
type Sizes struct {
	Budget     int64 // D: the strangers' price, and the requests' of those not promoted
	Handshakes int   // handshakes not finished
	Queue      int   // TCP connections waiting to be accepted
	Promoted   int   // promoted connections, loosely
}

// SizesOf are the bounds in a process of memory l (rayd serve's, as
// memlimit.Start read it): D a quarter of its cgroup's base
// (memlimit.Limits.Base); without one the host's memory over 32, 16 to
// 256 MiB. Handshakes are D/8 at HandshakeHold each, as many may wait to
// be accepted, promoted connections half the base at PromotedHold each
// (2 D without a base).
func SizesOf(l memlimit.Limits) Sizes {
	base := l.Base()
	d, p := base/4, base/2
	if base <= 0 {
		d = min(max(l.MemTotal/32, 16<<20), 256<<20)
		p = 2 * d
	}
	hs := int(d / 8 / HandshakeHold)
	return Sizes{Budget: d, Handshakes: hs, Queue: hs, Promoted: int(p / PromotedHold)}
}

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
	price  int64
	since  time.Time // accepted; a stranger's: since its handshake finished
	class  int
	active int // requests in flight
	key    [16]byte
	keyed  bool // key is its token's: promoted by it
	// idleClose: closed once it has no request in flight (its token
	// revoked, or a request began after it was chosen to go).
	idleClose bool
	// pickedIdle: chosen to go while it had no request in flight.
	pickedIdle bool
	shut       sync.Once
	close      func()
}

// end closes the connection, once.
func (c *entry) end() { c.shut.Do(c.close) }

// Pool is the DoH connections of a process: one for all its DoH services.
type Pool struct {
	sizes Sizes
	log   *slog.Logger
	now   func() time.Time
	young time.Duration // Young
	queue time.Duration // how long a newcomer waits at most: Young
	grace time.Duration // closeGrace

	mu         sync.Mutex
	changed    chan struct{} // closed and made anew when room may have come
	handshakes int           // handshaking, and those waiting for a place
	pendingH3  []time.Time   // QUIC Initials let in, their connections not yet accepted
	strangers  map[*entry]bool
	charge     int64 // the strangers' price
	held       int64 // the price of the requests in flight of those not promoted
	promotedOf map[*entry]bool
	byKey      map[[16]byte]map[*entry]bool
	quic       map[any]*entry // HTTP/3 connections by their *quic.Conn
	queued     int            // TCP connections waiting in Listeners

	evicted, refused, closed, aborted, dropped atomic.Int64
	warnAt                                     time.Time
	warned                                     [5]int64
}

// New is a pool of sizes; log takes its warnings (nil: none).
func New(sizes Sizes, log *slog.Logger) *Pool {
	return &Pool{sizes: sizes, log: log, now: time.Now, young: Young, queue: Young, grace: closeGrace, changed: make(chan struct{}),
		strangers: map[*entry]bool{}, promotedOf: map[*entry]bool{}, byKey: map[[16]byte]map[*entry]bool{}, quic: map[any]*entry{}}
}

// Stats are what the pool holds, and what it did since it started: counts
// only.
type Stats struct {
	Handshakes, Strangers, Promoted, Queued int
	Held                                    int64 // the price of requests in flight of connections not promoted
	Evicted                                 int64 // strangers closed for a newcomer
	Refused                                 int64 // newcomers closed past the waits' bounds
	Closed                                  int64 // promoted connections closed: past the caps, or revoked
	Aborted                                 int64 // requests aborted past D
	Dropped                                 int64 // QUIC Initials dropped while there was no room
}

// Stats are the pool's counts now.
func (p *Pool) Stats() Stats {
	p.mu.Lock()
	defer p.mu.Unlock()
	return Stats{Handshakes: p.handshakes + len(p.pendingH3), Strangers: len(p.strangers), Promoted: len(p.promotedOf), Queued: p.queued,
		Held: p.held, Evicted: p.evicted.Load(), Refused: p.refused.Load(), Closed: p.closed.Load(), Aborted: p.aborted.Load(),
		Dropped: p.dropped.Load()}
}

// notifyLocked wakes whoever waits for room.
func (p *Pool) notifyLocked() {
	close(p.changed)
	p.changed = make(chan struct{})
}

// waitLocked is what a waiter for room waits on: a change, or the time a
// stranger is old enough to go (zero for none). p.mu is held.
func (p *Pool) waitLocked(now time.Time) (<-chan struct{}, time.Time) {
	var at time.Time
	for s := range p.strangers {
		if t := s.since.Add(p.young); t.After(now) && (at.IsZero() || t.Before(at)) {
			at = t
		}
	}
	return p.changed, at
}

// sleep waits for ch, or until the earlier of a and b that is not zero.
func sleep(ch <-chan struct{}, a, b time.Time, now time.Time) {
	t := a
	if t.IsZero() || !b.IsZero() && b.Before(t) {
		t = b
	}
	if t.IsZero() {
		<-ch
		return
	}
	timer := time.NewTimer(max(t.Sub(now), time.Millisecond))
	defer timer.Stop()
	select {
	case <-ch:
	case <-timer.C:
	}
}

// roomLocked reports whether a newcomer of price may begin its handshake:
// a handshake's place, and a stranger's place free or one to be had.
func (p *Pool) roomLocked(price int64, now time.Time) bool {
	return p.handshakes+len(p.pendingH3) < p.sizes.Handshakes && p.placeableLocked(price, now)
}

// placeableLocked reports whether a stranger of price has a place, free
// or of strangers old enough to go.
func (p *Pool) placeableLocked(price int64, now time.Time) bool {
	need := p.charge + price - p.sizes.Budget
	for s := range p.strangers {
		if need <= 0 {
			break
		}
		if now.Sub(s.since) >= p.young {
			need -= s.price
		}
	}
	return need <= 0
}

// admitLocked takes a connection whose handshake begins.
func (p *Pool) admitLocked(price int64, close func(), now time.Time) *entry {
	p.handshakes++
	return &entry{p: p, price: price, since: now, class: handshaking, close: close}
}

// handshaken makes c a stranger: its handshake finished. Past the budget
// older strangers go for it; when not enough are old enough, it waits for
// a place up to Young (gate, when not nil, stops its reads meanwhile and
// lets them go after), and past that it is closed.
func (c *entry) handshaken(gate func(on bool)) {
	p := c.p
	deadline := p.now().Add(p.queue)
	gated := false
	defer func() {
		if gated {
			gate(false)
		}
	}()
	for {
		p.mu.Lock()
		now := p.now()
		if c.class != handshaking {
			p.mu.Unlock()
			return
		}
		if victims, ok := p.placeLocked(c, now); ok {
			p.strangerLocked(c, victims, now)
			p.mu.Unlock()
			p.closeVictims(victims)
			return
		}
		if !now.Before(deadline) {
			p.dropLocked(c)
			p.refused.Add(1)
			p.mu.Unlock()
			c.end()
			p.warn()
			return
		}
		ch, at := p.waitLocked(now)
		p.mu.Unlock()
		if !gated && gate != nil {
			gate(true)
			gated = true
		}
		sleep(ch, at, deadline, now)
	}
}

// strangerLocked makes c a stranger, victims gone for it.
func (p *Pool) strangerLocked(c *entry, victims []*entry, now time.Time) {
	p.handshakes--
	c.class, c.since = stranger, now
	p.strangers[c] = true
	p.charge += c.price
	p.evicted.Add(int64(len(victims)))
}

// placeLocked chooses the strangers that go for c, out of the pool at once:
// false when not enough are old enough, and then none goes.
func (p *Pool) placeLocked(c *entry, now time.Time) ([]*entry, bool) {
	if p.charge+c.price <= p.sizes.Budget {
		return nil, true
	}
	if !p.placeableLocked(c.price, now) {
		return nil, false
	}
	var out []*entry
	for charge := p.charge; charge+c.price > p.sizes.Budget; {
		v := p.oldestLocked(now)
		v.pickedIdle = v.active == 0
		out = append(out, v)
		charge -= v.price
		p.dropLocked(v)
	}
	return out, true
}

// oldestLocked is the oldest stranger at least young old: one with no
// request in flight first. placeableLocked said there is one.
func (p *Pool) oldestLocked(now time.Time) *entry {
	var best *entry
	for s := range p.strangers {
		if now.Sub(s.since) >= p.young && (best == nil || better(s, best)) {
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

// closeVictims closes the connections chosen to go, each out of the pool
// already. One with no request in flight when chosen that has one now (it
// began between the choice and here) is closed when that ends instead. The
// window that is left is between this look and the close itself: a request
// whose frames are read in it is cut off.
func (p *Pool) closeVictims(vs []*entry) {
	for _, v := range vs {
		p.mu.Lock()
		later := v.active > 0 && v.pickedIdle
		if later {
			v.idleClose = true
		}
		p.mu.Unlock()
		if !later {
			v.end()
		}
	}
	if len(vs) > 0 {
		p.warn()
	}
}

// dropLocked takes c out of its class, once, and wakes the waiters.
func (p *Pool) dropLocked(c *entry) {
	switch c.class {
	case handshaking:
		p.handshakes--
	case stranger:
		delete(p.strangers, c)
		p.charge -= c.price
	case promoted:
		delete(p.promotedOf, c)
		if c.keyed {
			if m := p.byKey[c.key]; m != nil {
				if delete(m, c); len(m) == 0 {
					delete(p.byKey, c.key)
				}
			}
		}
	}
	c.class = gone
	p.notifyLocked()
}

// gone takes c out of the pool: it closed.
func (c *entry) gone() {
	c.p.mu.Lock()
	defer c.p.mu.Unlock()
	if c.class != gone {
		c.p.dropLocked(c)
	}
}

// promote moves c out of the strangers for good: a query of its with the
// token of key was accepted. Past PerToken of key's, or Sizes.Promoted in
// all, the oldest of those with no request in flight is closed. A query
// may come before the handshake's end is seen here (handshaken): c is
// promoted from its handshake then.
func (c *entry) promote(key [16]byte) {
	p := c.p
	p.mu.Lock()
	if c.class != stranger && c.class != handshaking {
		p.mu.Unlock()
		return
	}
	p.dropLocked(c)
	c.class, c.key, c.keyed = promoted, key, true
	p.promotedOf[c] = true
	if p.byKey[key] == nil {
		p.byKey[key] = map[*entry]bool{}
	}
	p.byKey[key][c] = true
	var victims []*entry
	if v := oldestIdle(p.byKey[key], c); len(p.byKey[key]) > PerToken && v != nil {
		p.dropLocked(v)
		victims = append(victims, v)
	}
	if v := oldestIdle(p.promotedOf, c); len(p.promotedOf) > p.sizes.Promoted && v != nil {
		p.dropLocked(v)
		victims = append(victims, v)
	}
	for _, v := range victims {
		v.pickedIdle = true
	}
	p.closed.Add(int64(len(victims)))
	p.mu.Unlock()
	p.closeVictims(victims)
}

// oldestIdle is the oldest of set with no request in flight, but c; nil
// for none.
func oldestIdle(set map[*entry]bool, c *entry) *entry {
	var v *entry
	for o := range set {
		if o != c && o.active == 0 && (v == nil || o.since.Before(v.since)) {
			v = o
		}
	}
	return v
}

// Revoked is doh.Handler's hook at a token it no longer accepts (a revoked
// device's): the connections that token promoted are closed, each once it
// has no request in flight.
func (p *Pool) Revoked(key [16]byte) {
	p.mu.Lock()
	var now []*entry
	for c := range p.byKey[key] {
		if c.active == 0 {
			now = append(now, c)
		} else {
			c.idleClose = true
		}
	}
	for _, c := range now {
		p.dropLocked(c)
	}
	p.closed.Add(int64(len(now)))
	p.mu.Unlock()
	for _, c := range now {
		c.end()
	}
}

// begin notes a request in flight on c until the done it returns: one
// that ends the last of a connection to be closed when idle closes it.
func (c *entry) begin() (done func()) {
	p := c.p
	p.mu.Lock()
	c.active++
	p.mu.Unlock()
	return func() {
		p.mu.Lock()
		c.active--
		last := c.active == 0 && c.idleClose
		if last {
			if c.class != gone {
				p.dropLocked(c)
				p.closed.Add(1)
			}
		}
		p.mu.Unlock()
		if last {
			// The answer its handler wrote goes out after the handler
			// returns: closeGrace for it. A request that begins meanwhile
			// is cut off with the connection.
			if p.grace > 0 {
				time.AfterFunc(p.grace, c.end)
			} else {
				c.end()
			}
		}
	}
}

// warn says, at most once in warnEvery, what the pool closed, aborted and
// dropped since it last did, when it did any: counts only.
func (p *Pool) warn() {
	if p.log == nil {
		return
	}
	n := [5]int64{p.evicted.Load(), p.refused.Load(), p.closed.Load(), p.aborted.Load(), p.dropped.Load()}
	p.mu.Lock()
	if n == p.warned || p.now().Sub(p.warnAt) < warnEvery {
		p.mu.Unlock()
		return
	}
	was := p.warned
	p.warnAt, p.warned = p.now(), n
	hs, st, pr := p.handshakes, len(p.strangers), len(p.promotedOf)
	p.mu.Unlock()
	p.log.Warn("doh: connections at their bounds", "strangers_evicted", n[0]-was[0], "newcomers_refused", n[1]-was[1],
		"promoted_closed", n[2]-was[2], "requests_aborted", n[3]-was[3], "initials_dropped", n[4]-was[4],
		"handshakes", hs, "strangers", st, "promoted", pr)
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

// Accepted is doh.Handler's hook at a query it accepts, with its token's
// key (a hash of it): the request's connection is promoted.
func (p *Pool) Accepted(r *http.Request, key [16]byte) {
	if c := p.connOf(r.Context()); c != nil {
		c.promote(key)
	}
}

// Handler is h with each request in flight noted on its connection: a
// stranger with one goes after those without, a promoted connection with
// one is never closed. The request of a connection not promoted is priced
// while it is in flight, at twice its header's bytes (requestBytes) and
// RequestFloor at least, within D: past it the request is aborted (a
// reset of its stream) as the site's silent answer aborts those past its
// own bound. A probe's requests, of a few hundred bytes, never come near
// it; requests of a MiB of header each do.
func (p *Pool) Handler(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c := p.connOf(r.Context())
		if c == nil {
			h.ServeHTTP(w, r)
			return
		}
		defer c.begin()()
		p.mu.Lock()
		var price int64
		if c.class != promoted {
			price = max(2*requestBytes(r), RequestFloor)
			if p.held+price > p.sizes.Budget {
				p.mu.Unlock()
				p.aborted.Add(1)
				p.warn()
				panic(http.ErrAbortHandler)
			}
			p.held += price
		}
		p.mu.Unlock()
		if price > 0 {
			defer func() {
				p.mu.Lock()
				p.held -= price
				p.mu.Unlock()
			}()
		}
		h.ServeHTTP(w, r)
	})
}

// requestBytes are the bytes of r's header as it came: the names and
// values of its fields, the trailers it declared, its target.
func requestBytes(r *http.Request) int64 {
	n := len(r.Host) + len(r.RequestURI) + len(r.Method)
	for k, vs := range r.Header {
		for _, v := range vs {
			n += len(k) + len(v)
		}
	}
	for k := range r.Trailer {
		n += len(k)
	}
	return int64(n)
}
