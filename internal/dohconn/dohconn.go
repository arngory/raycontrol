// Package dohconn bounds what rayd's DoH holds of the process
// (docs/spec/memory-v1.md §5, DoH): half of rayd's base at most, in all.
// Before a token, a connection is anybody's, and still holds the process:
// over HTTP/2 a read buffer as large as its largest frame (the server takes
// 1 MiB frames) and a header block left without END_HEADERS, for up to the
// idle time; over HTTP/3 what QUIC keeps of its window. Each connection is
// in one of three classes:
//
//   - handshaking: its TLS or QUIC handshake has not finished. At most
//     Sizes.Handshakes of TCP's, and Sizes.QUIC of QUIC's with the Initials
//     let in for new ones (Packets).
//   - a stranger: handshake done, no query accepted yet. Their price
//     (ConnHold an HTTP/2 one, H3Hold an HTTP/3 one, charged from its
//     accept or from its Initial) fits in Sizes.Budget: a newcomer past it
//     takes the place of the oldest one at least Young old, one with no
//     request in flight first.
//   - promoted: a query of its with a token is accepted (Accepted), and it
//     is out of the strangers for good. PerToken of them a token, and
//     Sizes.Promoted in all, loosely: past either the oldest one with no
//     request in flight is closed. A token taken away (Revoked) closes its
//     connections, each once it has no request in flight.
//
// Where there is no room, a newcomer waits, as a server that is slow to
// accept: over TCP in a queue of Sizes.Queue for Young at most, over QUIC
// as its Initial packets dropped until its client sends them again; a
// connection whose handshake ended without a place waits Young for one, not
// read (TCP: its handshake's last step waits, before net/http reads
// anything of it) or not served (QUIC: Ready). Only past those is a
// newcomer closed. Every request that is not an accepted query is priced
// while it is in flight, within Sizes.Held (Handler).
//
// A connection with an accepted query in flight is never closed here.
// What the package logs is counts only: no address, no key, no name.
package dohconn

import (
	"context"
	"log/slog"
	"net/http"
	"net/netip"
	"slices"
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
	// HandshakeHold is what a TLS handshake that does not finish holds: its
	// state, its goroutines and buffers, the configuration of its own
	// (Pool.TLSConfig). TestHandshakeHold measures 34-35 KiB (Go 1.27,
	// amd64, a ClientHello with X25519MLKEM768 and nothing after the
	// server's flight).
	HandshakeHold = 48 << 10
	// H3Hold is an HTTP/3 stranger's price: quic-go's first connection
	// window (DoH3's never grows: h3serve.Options.Window), times the 11
	// packet buffers quic-go may hold of a window (as naive counts it).
	H3Hold = h3Packets * h3ConnWindow
	// PromotedHold is what an idle promoted connection holds after its
	// queries: twice what TestPromotedHold measures, rounded up (Go 1.27,
	// amd64, loopback, client and server together: HTTP/2 68-99 KiB,
	// HTTP/3 134-165 KiB). Sizes.Promoted counts by it: the worst a token
	// holder can make one hold is PerToken's to bound.
	PromotedHold = 384 << 10
	// PerToken bounds the promoted connections of one token, HTTP/2 and
	// HTTP/3 together.
	PerToken = 4
	// Young: a stranger younger than this is never closed for another, and
	// a newcomer waits this long at most.
	Young = 2 * time.Second
	// RequestFloor is the least price of a request in flight; one that
	// declares trailers costs TrailersPrice, the bound of what its header
	// keeps alive (net/http's header list: http.DefaultMaxHeaderBytes).
	RequestFloor  = 4 << 10
	TrailersPrice = 2 * http.DefaultMaxHeaderBytes

	h3ConnWindow = 768 << 10
	h3Packets    = 11
	// warnEvery bounds the warnings.
	warnEvery = time.Minute
	// closeGrace is how long a connection closed as its last request ends
	// waits: what that request's handler wrote goes out first.
	closeGrace = time.Second
	// pendingWait is how long an Initial let in keeps its place before its
	// connection is accepted.
	pendingWait = time.Second
)

// Sizes are the pool's bounds.
type Sizes struct {
	Budget     int64 // D: the strangers' price, and the Initials' let in
	Held       int64 // the price of requests in flight
	Handshakes int   // TCP handshakes not finished
	Queue      int   // TCP connections waiting to be accepted
	QUIC       int   // QUIC handshakes not finished, and Initials let in for new ones
	Promoted   int   // promoted connections, loosely
}

// SizesOf are the bounds in a process of memory l (rayd serve's, as
// memlimit.Start read it), shares of its cgroup's base
// (memlimit.Limits.Base) that are half of it together: strangers and
// requests a sixth each, promoted connections an eighth at PromotedHold
// each, handshakes of TCP and of QUIC a 48th each at HandshakeHold, as many
// waiting to be accepted. Without a limit the base is the host's memory
// over 8, 64 MiB to 1 GiB.
func SizesOf(l memlimit.Limits) Sizes {
	base := l.Base()
	if base <= 0 {
		base = min(max(l.MemTotal/8, 64<<20), 1<<30)
	}
	hs := int(base / 48 / HandshakeHold)
	return Sizes{Budget: base / 6, Held: base / 6, Handshakes: hs, Queue: hs, QUIC: hs, Promoted: int(base / 8 / PromotedHold)}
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
	h3     bool
	price  int64
	class  int
	active int // requests in flight
	// charged: its price is in the strangers' charge (a stranger; an
	// HTTP/3 one from its accept). placed: the charge took it within D;
	// since then (placedAt) it is a candidate to go for a newcomer, once
	// Young old.
	charged, placed bool
	placedAt        time.Time
	ready           chan struct{} // closed once placed, or gone
	key             [16]byte
	keyed           bool // key is its token's: promoted by it
	// idleClose: closed once it has no request in flight (its token
	// revoked, or a request began after it was chosen to go);
	// pickedIdle: chosen to go while it had no request in flight.
	idleClose, pickedIdle bool
	shut                  sync.Once
	close                 func()
}

// end closes the connection, once.
func (c *entry) end() { c.shut.Do(c.close) }

// pendingH3 is an Initial let in for a new QUIC connection: its place
// among QUIC's handshakes, and, when there was room, its price.
type pendingH3 struct {
	at       time.Time
	ip       netip.Addr
	reserved bool
}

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
	handshakes int           // TCP's handshaking
	h3hs       int           // QUIC's handshaking
	pending    []pendingH3
	chargedOf  map[*entry]bool
	charge     int64 // the price of chargedOf and of the pending reserved
	strangers  int
	held       int64 // the price of requests in flight
	promotedOf map[*entry]bool
	byKey      map[[16]byte]map[*entry]bool
	quic       map[any]*entry // HTTP/3 connections by their *quic.Conn
	queued     int            // TCP connections waiting in Listeners

	idmu sync.Mutex
	ids  map[string]time.Time // QUIC connection IDs known (Packets), until

	evicted, refused, closed, aborted, dropped atomic.Int64
	warnAt                                     time.Time
	warned                                     [5]int64
}

// New is a pool of sizes; log takes its warnings (nil: none).
func New(sizes Sizes, log *slog.Logger) *Pool {
	return &Pool{sizes: sizes, log: log, now: time.Now, young: Young, queue: Young, grace: closeGrace, changed: make(chan struct{}),
		chargedOf: map[*entry]bool{}, promotedOf: map[*entry]bool{}, byKey: map[[16]byte]map[*entry]bool{}, quic: map[any]*entry{}}
}

// Stats are what the pool holds, and what it did since it started: counts
// only.
type Stats struct {
	Handshakes, QUIC, Strangers, Promoted, Queued int
	Charge                                        int64 // the strangers' price, and that of the Initials let in
	Held                                          int64 // the price of requests in flight
	Evicted                                       int64 // strangers closed for a newcomer
	Refused                                       int64 // newcomers closed past the waits' bounds
	Closed                                        int64 // promoted connections closed: past the caps, or revoked
	Aborted                                       int64 // requests aborted past Sizes.Held
	Dropped                                       int64 // QUIC Initials dropped while there was no room
}

// Stats are the pool's counts now.
func (p *Pool) Stats() Stats {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.lapseLocked(p.now())
	return Stats{Handshakes: p.handshakes, QUIC: p.h3hs + len(p.pending), Strangers: p.strangers, Promoted: len(p.promotedOf),
		Queued: p.queued, Charge: p.charge, Held: p.held, Evicted: p.evicted.Load(), Refused: p.refused.Load(),
		Closed: p.closed.Load(), Aborted: p.aborted.Load(), Dropped: p.dropped.Load()}
}

// notifyLocked wakes whoever waits for room.
func (p *Pool) notifyLocked() {
	close(p.changed)
	p.changed = make(chan struct{})
}

// waitLocked is what a waiter for room waits on: a change, or the time a
// placed connection is old enough to go (zero for none).
func (p *Pool) waitLocked(now time.Time) (<-chan struct{}, time.Time) {
	var at time.Time
	for s := range p.chargedOf {
		if t := s.placedAt.Add(p.young); s.placed && t.After(now) && (at.IsZero() || t.Before(at)) {
			at = t
		}
	}
	if len(p.pending) > 0 {
		if t := p.pending[0].at.Add(pendingWait); at.IsZero() || t.Before(at) {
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

// candidatesLocked are those that may go for c, the first to go first:
// placed, Young old or older, idle before busy, then oldest.
func (p *Pool) candidatesLocked(c *entry, now time.Time) []*entry {
	var out []*entry
	for s := range p.chargedOf {
		if s != c && s.placed && now.Sub(s.placedAt) >= p.young {
			out = append(out, s)
		}
	}
	slices.SortFunc(out, func(a, b *entry) int {
		if (a.active == 0) != (b.active == 0) {
			if a.active == 0 {
				return -1
			}
			return 1
		}
		return a.placedAt.Compare(b.placedAt)
	})
	return out
}

// roomLocked reports whether price more fits in D, with those that may go
// for it gone.
func (p *Pool) roomLocked(price int64, now time.Time) bool {
	need := p.charge + price - p.sizes.Budget
	for _, s := range p.candidatesLocked(nil, now) {
		if need <= 0 {
			break
		}
		need -= s.price
	}
	return need <= 0
}

// admitLocked takes a TCP connection whose handshake begins.
func (p *Pool) admitLocked(price int64, close func()) *entry {
	p.handshakes++
	return &entry{p: p, price: price, class: handshaking, close: close, ready: make(chan struct{})}
}

// chargeLocked puts c's price in the charge, once.
func (p *Pool) chargeLocked(c *entry) {
	if !c.charged {
		c.charged = true
		p.chargedOf[c] = true
		p.charge += c.price
	}
}

// fitLocked places c, charged, within D: false when those that may go for
// it are not enough, and then none goes; else the ones that go, out of the
// pool already.
func (p *Pool) fitLocked(c *entry, now time.Time) ([]*entry, bool) {
	if c.placed {
		return nil, true
	}
	var out []*entry
	need := p.charge - p.sizes.Budget
	if need > 0 {
		for _, s := range p.candidatesLocked(c, now) {
			if need <= 0 {
				break
			}
			out = append(out, s)
			need -= s.price
		}
		if need > 0 {
			return nil, false
		}
	}
	for _, v := range out {
		v.pickedIdle = v.active == 0
		p.dropLocked(v)
	}
	p.evicted.Add(int64(len(out)))
	c.placed, c.placedAt = true, now
	close(c.ready)
	return out, true
}

// handshaken makes c a stranger: its handshake finished. Past D older ones
// go for it; when not enough are old enough, it waits for a place up to
// the pool's wait (the caller does not read it, or serve it, meanwhile),
// and past that it is closed. It reports whether c has its place.
func (c *entry) handshaken() bool {
	p := c.p
	p.mu.Lock()
	if c.class != handshaking {
		ok := c.class != gone
		p.mu.Unlock()
		return ok
	}
	if c.h3 {
		p.h3hs--
	} else {
		p.handshakes--
	}
	c.class = stranger
	p.strangers++
	p.chargeLocked(c)
	p.notifyLocked() // a handshake's place
	deadline := p.now().Add(p.queue)
	p.mu.Unlock()
	return c.wait(deadline)
}

// wait waits for c's place until deadline: closed past it.
func (c *entry) wait(deadline time.Time) bool {
	p := c.p
	for {
		p.mu.Lock()
		now := p.now()
		if c.class == gone {
			p.mu.Unlock()
			return false
		}
		if victims, ok := p.fitLocked(c, now); ok {
			p.mu.Unlock()
			p.closeVictims(victims)
			return true
		}
		if !now.Before(deadline) {
			p.dropLocked(c)
			p.refused.Add(1)
			p.mu.Unlock()
			c.end()
			p.warn()
			return false
		}
		ch, at := p.waitLocked(now)
		p.mu.Unlock()
		sleep(ch, at, deadline, now)
	}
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

// unclassLocked takes c out of its class's counts and the charge.
func (p *Pool) unclassLocked(c *entry) {
	switch c.class {
	case handshaking:
		if c.h3 {
			p.h3hs--
		} else {
			p.handshakes--
		}
	case stranger:
		p.strangers--
	case promoted:
		delete(p.promotedOf, c)
		p.unkeyLocked(c)
	}
	if c.charged {
		c.charged = false
		delete(p.chargedOf, c)
		p.charge -= c.price
	}
	p.notifyLocked()
}

func (p *Pool) unkeyLocked(c *entry) {
	if !c.keyed {
		return
	}
	if m := p.byKey[c.key]; m != nil {
		if delete(m, c); len(m) == 0 {
			delete(p.byKey, c.key)
		}
	}
	c.keyed = false
}

// dropLocked takes c out of the pool, once.
func (p *Pool) dropLocked(c *entry) {
	if c.class == gone {
		return
	}
	p.unclassLocked(c)
	c.class = gone
	if !c.placed {
		close(c.ready)
	}
}

// gone takes c out of the pool: it closed.
func (c *entry) gone() {
	c.p.mu.Lock()
	defer c.p.mu.Unlock()
	c.p.dropLocked(c)
}

// promote takes c out of the strangers for good: a query of its with the
// token of key was accepted. A promoted one takes the token of its latest
// query (after a rotation, the next token's). Past PerToken of key's, or
// Sizes.Promoted in all, the oldest of those with no request in flight is
// closed.
func (c *entry) promote(key [16]byte) {
	p := c.p
	p.mu.Lock()
	switch {
	case c.class == gone, c.class == promoted && c.keyed && c.key == key:
		p.mu.Unlock()
		return
	case c.class == promoted:
		p.unkeyLocked(c)
	default:
		p.unclassLocked(c)
		c.class = promoted
		p.promotedOf[c] = true
		if !c.placed {
			c.placed, c.placedAt = true, p.now()
			close(c.ready)
		}
	}
	c.key, c.keyed = key, true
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
		if o != c && o.active == 0 && (v == nil || o.placedAt.Before(v.placedAt)) {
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

// begin notes a request in flight on c until the done it returns: the last
// of a connection to be closed when idle closes it, closeGrace after.
func (c *entry) begin() (done func()) {
	p := c.p
	p.mu.Lock()
	c.active++
	p.mu.Unlock()
	return func() {
		p.mu.Lock()
		c.active--
		last := c.active == 0 && c.idleClose
		if last && c.class != gone {
			p.dropLocked(c)
			p.closed.Add(1)
		}
		p.mu.Unlock()
		if last {
			// The answer its handler wrote goes out after the handler
			// returns. A request that begins meanwhile is cut off with
			// the connection.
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
	hs, st, pr := p.handshakes+p.h3hs, p.strangers, len(p.promotedOf)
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

// heldKey keeps a request's price in its context, for Accepted to give
// back.
type heldKey struct{}

type heldPrice struct{ n int64 }

// Accepted is doh.Handler's hook at a query it accepts, with its token's
// key (a hash of it): the query's price is given back, and its connection
// is promoted.
func (p *Pool) Accepted(r *http.Request, key [16]byte) {
	if h, ok := r.Context().Value(heldKey{}).(*heldPrice); ok {
		p.mu.Lock()
		p.held -= h.n
		h.n = 0
		p.mu.Unlock()
	}
	if c := p.connOf(r.Context()); c != nil {
		c.promote(key)
	}
}

// Handler is h with each request in flight noted on its connection: a
// stranger with one goes after those without, a promoted connection with
// one is never closed. Every request of a pool's connection is priced
// while it is in flight, whatever its connection's class, until doh
// accepts its query (Accepted gives the price back): twice its header's
// bytes (requestBytes), RequestFloor at least; one that declares trailers
// TrailersPrice. Past Sizes.Held it is aborted (a reset of its stream) as
// the site's silent answer aborts those past its own bound. A probe's
// requests, of a few hundred bytes, never come near it; requests of a MiB
// of header each do.
func (p *Pool) Handler(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c := p.connOf(r.Context())
		if c == nil {
			h.ServeHTTP(w, r)
			return
		}
		defer c.begin()()
		price := max(2*requestBytes(r), RequestFloor)
		if len(r.Trailer) > 0 {
			price = TrailersPrice
		}
		p.mu.Lock()
		if p.held+price > p.sizes.Held {
			p.mu.Unlock()
			p.aborted.Add(1)
			p.warn()
			panic(http.ErrAbortHandler)
		}
		p.held += price
		p.mu.Unlock()
		hp := &heldPrice{price}
		defer func() {
			p.mu.Lock()
			p.held -= hp.n
			hp.n = 0
			p.mu.Unlock()
		}()
		h.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), heldKey{}, hp)))
	})
}

// requestBytes are the bytes of r's header as it came: the names and
// values of its fields, its target.
func requestBytes(r *http.Request) int64 {
	n := len(r.Host) + len(r.RequestURI) + len(r.Method)
	for k, vs := range r.Header {
		for _, v := range vs {
			n += len(k) + len(v)
		}
	}
	return int64(n)
}

// lapseLocked lets go of the Initials' places past pendingWait.
func (p *Pool) lapseLocked(now time.Time) {
	i := 0
	for i < len(p.pending) && now.Sub(p.pending[i].at) >= pendingWait {
		if p.pending[i].reserved {
			p.charge -= H3Hold
		}
		i++
	}
	if i > 0 {
		p.pending = slices.Clone(p.pending[i:])
		p.notifyLocked()
	}
}

// letIn takes a place for a new QUIC connection from ip, if there is room:
// one at a time for an address, Sizes.QUIC with QUIC's handshakes, and its
// price in D, reserved when it fits as it is, else when those that may go
// for it are enough. Its Initial goes in then. The place is its
// connection's once accepted (AcceptH3), and lapses after pendingWait.
func (p *Pool) letIn(ip netip.Addr) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	now := p.now()
	p.lapseLocked(now)
	if p.h3hs+len(p.pending) >= p.sizes.QUIC || slices.ContainsFunc(p.pending, func(q pendingH3) bool { return q.ip == ip }) {
		return false
	}
	reserved := p.charge+H3Hold <= p.sizes.Budget
	if !reserved && !p.roomLocked(H3Hold, now) {
		return false
	}
	if reserved {
		p.charge += H3Hold
	}
	p.pending = append(p.pending, pendingH3{at: now, ip: ip, reserved: reserved})
	return true
}

// takePendingLocked takes the place let in for ip: whether it had its price
// reserved (then the charge has it).
func (p *Pool) takePendingLocked(ip netip.Addr, now time.Time) (found, reserved bool) {
	p.lapseLocked(now)
	i := slices.IndexFunc(p.pending, func(q pendingH3) bool { return q.ip == ip })
	if i < 0 {
		return false, false
	}
	reserved = p.pending[i].reserved
	p.pending = slices.Delete(p.pending, i, i+1)
	return true, reserved
}
