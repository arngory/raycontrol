package dohconn

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"time"

	"github.com/quic-go/quic-go"

	"github.com/arngory/raycontrol/internal/h3serve"
)

// h3Conn is a request's QUIC connection (h3serve.Conn); nil for none.
func h3Conn(ctx context.Context) any {
	if qc := h3serve.Conn(ctx); qc != nil {
		return qc
	}
	return nil
}

// ipOf is a remote address's IP; the zero Addr for one without.
func ipOf(a net.Addr) netip.Addr {
	switch a := a.(type) {
	case *net.UDPAddr:
		return a.AddrPort().Addr().Unmap()
	case *net.TCPAddr:
		return a.AddrPort().Addr().Unmap()
	}
	if a == nil {
		return netip.Addr{}
	}
	ap, _ := netip.ParseAddrPort(a.String())
	return ap.Addr().Unmap()
}

// AcceptH3 is h3serve.Options.Accept for DoH3: qc is in the pool from its
// accept, its price charged then (the place its Initial reserved, when it
// did: then it has its place), a stranger once its handshake finishes, out
// as it ends. One without a place waits for one, Young at most from its
// handshake's end, its streams not served (ReadyH3); past that it is closed
// as an idle one is (h3serve.CloseIdle), as is a stranger that goes for
// another. It refuses none: what waits, waits before its Initial is let in.
func (p *Pool) AcceptH3(qc *quic.Conn) bool {
	p.mu.Lock()
	now := p.now()
	c := &entry{p: p, h3: true, price: H3Hold, class: handshaking, close: func() { h3serve.CloseIdle(qc) }, ready: make(chan struct{})}
	p.h3hs++
	if _, reserved := p.takePendingLocked(ipOf(qc.RemoteAddr()), now); reserved {
		c.charged = true
		p.chargedOf[c] = true // its price is in the charge since its Initial
		c.placed, c.placedAt = true, now
		close(c.ready)
	} else {
		p.chargeLocked(c)
		if p.charge <= p.sizes.Budget {
			c.placed, c.placedAt = true, now
			close(c.ready)
		}
	}
	p.quic[qc] = c
	p.mu.Unlock()
	context.AfterFunc(qc.Context(), func() {
		p.mu.Lock()
		defer p.mu.Unlock()
		delete(p.quic, qc)
		p.dropLocked(c)
	})
	go func() {
		select {
		case <-qc.HandshakeComplete():
			c.handshaken()
		case <-qc.Context().Done():
		}
	}()
	return true
}

// ReadyH3 is h3serve.Options.Ready for DoH3: qc's requests are served once
// it has its place; false when it is closed first.
func (p *Pool) ReadyH3(qc *quic.Conn) bool {
	p.mu.Lock()
	c := p.quic[qc]
	p.mu.Unlock()
	if c == nil {
		return false
	}
	select {
	case <-c.ready:
	case <-qc.Context().Done():
		return false
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	return c.class != gone
}

// Packets is DoH3's socket with the pool's room on it: a client's Initial
// that begins a connection is dropped while there is no room (letIn), as a
// packet lost; the client sends it again (its PTO, a second, then two)
// within quic-go's 5 s of handshake idle time. An Initial begins a
// connection when its destination connection ID is none the pool knows:
// those of the Initials it let in, and those the server issues (ConnIDs:
// a client's later Initials carry one), each for idsKept.
func (p *Pool) Packets(pc net.PacketConn) net.PacketConn {
	return &packets{PacketConn: pc, p: p}
}

type packets struct {
	net.PacketConn
	p *Pool
}

// idsKept is how long a connection ID stays known: past any handshake
// (quic-go's 5 s).
const idsKept = 10 * time.Second

// maxIDs bounds the IDs kept; past it those past their time go, and if all
// are in it, the oldest.
const maxIDs = 1 << 14

// minInitial is the least datagram of a client's first Initial (RFC 9000
// §14.1): quic-go drops a shorter one, and it takes no place.
const minInitial = 1200

// longHeader parses a long-header packet: whether it is an Initial (QUIC
// v1, v2), and its destination connection ID.
func longHeader(b []byte) (initial bool, dcid []byte, ok bool) {
	if len(b) < 6 || b[0]&0xc0 != 0xc0 {
		return false, nil, false
	}
	typ := b[0] >> 4 & 3
	switch binary.BigEndian.Uint32(b[1:5]) {
	case 1:
		initial = typ == 0
	case 0x6b3343cf:
		initial = typ == 1
	}
	n := int(b[5])
	if n > 20 || len(b) < 6+n {
		return false, nil, false
	}
	return initial, b[6 : 6+n], true
}

// know keeps id known.
func (p *Pool) know(id []byte, now time.Time) {
	p.idmu.Lock()
	defer p.idmu.Unlock()
	if p.ids == nil {
		p.ids = map[string]time.Time{}
	}
	if len(p.ids) >= maxIDs {
		var oldest string
		var at time.Time
		for k, until := range p.ids {
			if now.After(until) {
				delete(p.ids, k)
			} else if oldest == "" || until.Before(at) {
				oldest, at = k, until
			}
		}
		if len(p.ids) >= maxIDs {
			delete(p.ids, oldest)
		}
	}
	p.ids[string(id)] = now.Add(idsKept)
}

func (p *Pool) known(id []byte, now time.Time) bool {
	p.idmu.Lock()
	defer p.idmu.Unlock()
	until, ok := p.ids[string(id)]
	return ok && now.Before(until)
}

func (c *packets) ReadFrom(b []byte) (int, net.Addr, error) {
	for {
		n, addr, err := c.PacketConn.ReadFrom(b)
		if err != nil || n < minInitial {
			return n, addr, err
		}
		initial, dcid, ok := longHeader(b[:n])
		now := time.Now()
		if !ok || !initial || c.p.known(dcid, now) {
			return n, addr, err
		}
		if c.p.letIn(ipOf(addr)) {
			c.p.know(dcid, now)
			return n, addr, err
		}
		c.p.dropped.Add(1)
		c.p.warn()
	}
}

// ConnIDs is g (random IDs of h3serve.ConnIDLen when nil) with each ID it
// makes known to Packets: the server's own, which a client's Initials
// carry once it has one.
func (p *Pool) ConnIDs(g quic.ConnectionIDGenerator) quic.ConnectionIDGenerator {
	if g == nil {
		g = randomIDs{}
	}
	r := &recordIDs{g: g, p: p}
	if a, ok := g.(interface{ Ahead([]byte) bool }); ok {
		return &aheadIDs{recordIDs: r, ahead: a.Ahead}
	}
	return r
}

type recordIDs struct {
	g quic.ConnectionIDGenerator
	p *Pool
}

func (r *recordIDs) GenerateConnectionID() (quic.ConnectionID, error) {
	id, err := r.g.GenerateConnectionID()
	if err == nil {
		r.p.know(id.Bytes(), time.Now())
	}
	return id, err
}

func (r *recordIDs) ConnectionIDLen() int { return r.g.ConnectionIDLen() }

// aheadIDs keeps the generator's Ahead (h3serve's aheadConn asks it).
type aheadIDs struct {
	*recordIDs
	ahead func([]byte) bool
}

func (a *aheadIDs) Ahead(id []byte) bool { return a.ahead(id) }

// randomIDs are random connection IDs of h3serve.ConnIDLen, as quic-go
// makes them without a generator.
type randomIDs struct{}

func (randomIDs) GenerateConnectionID() (quic.ConnectionID, error) {
	var b [h3serve.ConnIDLen]byte
	if _, err := rand.Read(b[:]); err != nil {
		return quic.ConnectionID{}, err
	}
	return quic.ConnectionIDFromBytes(b[:]), nil
}

func (randomIDs) ConnectionIDLen() int { return h3serve.ConnIDLen }

func (c *packets) SetReadBuffer(bytes int) error {
	if s, ok := c.PacketConn.(interface{ SetReadBuffer(int) error }); ok {
		return s.SetReadBuffer(bytes)
	}
	return errors.New("dohconn: the socket has no read buffer to size")
}

func (c *packets) SetWriteBuffer(bytes int) error {
	if s, ok := c.PacketConn.(interface{ SetWriteBuffer(int) error }); ok {
		return s.SetWriteBuffer(bytes)
	}
	return errors.New("dohconn: the socket has no write buffer to size")
}
