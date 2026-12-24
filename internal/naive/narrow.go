package naive

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"time"

	"github.com/arngory/raycontrol/internal/relaydest"
)

// A narrowed stream is one the Gate lets on to some destinations only: the
// unattested class of the relay's entry (spec/relay-entry-v1.md §7.1,
// item 2). This process dials it itself, never the socket helper: the
// kernel holds the process's own sockets to the same subnets (§9.1).

const (
	// firstWait is how long the start of a narrowed stream may stay
	// undecided, from its first byte (§7.4, item 2). A client that says
	// nothing waits for no one: its destination may speak first.
	firstWait = 10 * time.Second
	// maxLooks bounds the looks at one start: each reads it again whole.
	maxLooks = 256
)

type narrowKey struct{}

// narrow marks ctx's stream as narrowed to d; nil: not narrowed.
func narrow(ctx context.Context, d *relaydest.Destinations) context.Context {
	if d == nil {
		return ctx
	}
	return context.WithValue(ctx, narrowKey{}, d)
}

// narrowed is what ctx's stream is held to; nil when it is not.
func narrowed(ctx context.Context) *relaydest.Destinations {
	d, _ := ctx.Value(narrowKey{}).(*relaydest.Destinations)
	return d
}

// reaches reports whether a stream of ctx may go to a: a public address,
// and for a narrowed stream one of its destinations.
func (s *Server) reaches(ctx context.Context, a netip.Addr) bool {
	if !s.allowed(a) {
		return false
	}
	d := narrowed(ctx)
	return d == nil || d.Addr(a)
}

// outside reports whether a narrowed stream's host has addresses and none
// of them is its destination: a 403, before any 200 (§7.4, item 1). A name
// that does not resolve is not: the dial, which finds the answer in the
// cache, says that.
func (s *Server) outside(ctx context.Context, user, host string, paid bool) bool {
	addrs := make([]netip.Addr, 0, 1)
	if a, err := netip.ParseAddr(host); err == nil {
		addrs = append(addrs, a)
	} else if addrs, err = s.lookupName(ctx, user, host, paid); err != nil || len(addrs) == 0 {
		return false
	}
	for _, a := range addrs {
		if s.reaches(ctx, a.Unmap()) {
			return false
		}
	}
	return true
}

// errFirstBytes ends a narrowed stream whose first bytes name another
// destination than it may have.
var errFirstBytes = errors.New("naive: first bytes refused")

// firstReader holds the start of an upload back until it is known to name
// a destination the stream may have (§7.4): nothing of a refused one is
// passed on. refuse ends the stream.
type firstReader struct {
	r      io.Reader
	look   func(b []byte, eof bool) relaydest.Verdict
	refuse func()
	wait   time.Duration

	buf    []byte
	err    error // r's, after buf
	passed bool
}

// firstCheck is the reader for a narrowed stream's upload to out: r itself
// when its destination needs no check (an address of the country's, asked
// for as an address).
func (s *Server) firstCheck(d *relaydest.Destinations, host string, out net.Conn, r io.Reader, refuse func()) io.Reader {
	f := relaydest.First{Name: host}
	if _, err := netip.ParseAddr(host); err == nil {
		to, err := netip.ParseAddrPort(out.RemoteAddr().String())
		if err == nil && d.Country(to.Addr()) {
			return r
		}
		f = relaydest.First{Strict: true}
	}
	wait := s.firstWait
	if wait == 0 {
		wait = firstWait
	}
	return &firstReader{r: r, refuse: refuse, wait: wait,
		look: func(b []byte, eof bool) relaydest.Verdict { return f.Look(d, b, eof) }}
}

func (f *firstReader) Read(p []byte) (int, error) {
	if !f.passed {
		if err := f.hold(); err != nil {
			return 0, err
		}
		f.passed = true
	}
	if len(f.buf) > 0 {
		n := copy(p, f.buf)
		if f.buf = f.buf[n:]; len(f.buf) == 0 {
			f.buf = nil
		}
		return n, nil
	}
	if f.err != nil {
		return 0, f.err
	}
	return f.r.Read(p)
}

// hold reads until the start is decided.
func (f *firstReader) hold() error {
	var timer *time.Timer
	defer func() {
		if timer != nil {
			timer.Stop()
		}
	}()
	b := make([]byte, 0, 2048)
	for range maxLooks {
		if len(b) == cap(b) {
			grown := make([]byte, len(b), min(2*cap(b), relaydest.MaxFirst))
			copy(grown, b)
			b = grown
		}
		n, err := f.r.Read(b[len(b):cap(b)])
		b = b[:len(b)+n]
		if len(b) == 0 && err == nil {
			continue
		}
		if len(b) > 0 && timer == nil {
			// The read cannot be given a time of its own: the stream's
			// end, which refuse is, ends it.
			timer = time.AfterFunc(f.wait, f.refuse)
		}
		if len(b) == 0 {
			f.err = err // ended with nothing said
			return nil
		}
		switch f.look(b, err != nil) {
		case relaydest.Pass:
			if timer != nil && !timer.Stop() {
				return errFirstBytes // its time was over first
			}
			f.buf, f.err = b, err
			return nil
		case relaydest.Refuse:
			f.refuse()
			return errFirstBytes
		}
		if len(b) >= relaydest.MaxFirst {
			break
		}
	}
	f.refuse()
	return errFirstBytes
}
