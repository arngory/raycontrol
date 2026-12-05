package dohconn

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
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

// AcceptH3 is h3serve.Options.Accept for DoH3: qc is a stranger from its
// accept, its price H3Hold in D (HTTP/2's and HTTP/3's together), out as
// it ends. Past D the oldest strangers at least Young old (of either
// transport, those with no request in flight first; a stranger has no
// accepted query) go for it, as many as its price needs; when those are
// not enough, none goes and qc is refused: h3serve closes it at once, as
// an idle connection is closed (h3serve.CloseIdle). No QUIC newcomer
// waits. Handshakes before the accept are bounded by the Initials let in
// (Initials): quic-go (v0.66.0) has no bound of its own to set.
func (p *Pool) AcceptH3(qc *quic.Conn) bool {
	p.mu.Lock()
	now := p.now()
	need := p.charge + H3Hold - p.sizes.Budget
	var victims []*entry
	if need > 0 { // else none need go: no candidates sorted
		for _, s := range p.candidatesLocked(nil, now) {
			if need <= 0 {
				break
			}
			victims = append(victims, s)
			need -= s.price
		}
	}
	if need > 0 {
		p.mu.Unlock()
		p.refused.Add(1)
		p.warn()
		return false
	}
	for _, v := range victims {
		v.pickedIdle = v.active == 0
		p.dropLocked(v)
	}
	p.evicted.Add(int64(len(victims)))
	c := &entry{p: p, price: H3Hold, class: stranger, close: func() { h3serve.CloseIdle(qc) }}
	p.strangers++
	p.chargeLocked(c)
	c.placed, c.placedAt = true, now
	p.quic[qc] = c
	p.mu.Unlock()
	context.AfterFunc(qc.Context(), func() {
		p.mu.Lock()
		defer p.mu.Unlock()
		delete(p.quic, qc)
		p.dropLocked(c)
	})
	if len(victims) > 0 {
		// Not in h3serve's accept loop: a close waits for its connection.
		go p.closeVictims(victims)
	}
	return true
}

// Initials is DoH3's socket with a bound on new QUIC handshakes: quic-go
// makes a connection for each Initial with a new destination ID and keeps
// it for its 5 s of handshake idle time, unaccepted and uncounted, even
// when the rest of its ClientHello never comes. A client's first Initial
// is a datagram of 1200 bytes at least (RFC 9000 §14.1): those take a
// token each, Sizes.Initials of them in initialWindow and as many at once;
// one past the tokens is dropped, as a packet lost, and its client sends
// it again (its PTO, a second, then two). Every other packet goes in as it
// comes: a shorter Initial, a Handshake packet, a short header. What goes
// on the wire is quic-go's.
func (p *Pool) Initials(pc net.PacketConn) net.PacketConn {
	return &initials{PacketConn: pc, p: p}
}

// initialWindow is the window of Sizes.Initials: quic-go's handshake idle
// time, which an unfinished handshake lasts.
const initialWindow = 5 * time.Second

// minInitial is the least datagram of a client's Initial (RFC 9000 §14.1).
const minInitial = 1200

type initials struct {
	net.PacketConn
	p *Pool
}

// isInitial reports whether a datagram begins with a long-header Initial
// (QUIC v1, v2).
func isInitial(b []byte) bool {
	if len(b) < 5 || b[0]&0xc0 != 0xc0 {
		return false
	}
	typ := b[0] >> 4 & 3
	switch binary.BigEndian.Uint32(b[1:5]) {
	case 1:
		return typ == 0
	case 0x6b3343cf:
		return typ == 1
	}
	return false
}

func (c *initials) ReadFrom(b []byte) (int, net.Addr, error) {
	for {
		n, addr, err := c.PacketConn.ReadFrom(b)
		if err != nil || n < minInitial || !isInitial(b[:n]) || c.p.initialToken() {
			return n, addr, err
		}
		c.p.dropped.Add(1)
		c.p.warn()
	}
}

func (c *initials) SetReadBuffer(bytes int) error {
	if s, ok := c.PacketConn.(interface{ SetReadBuffer(int) error }); ok {
		return s.SetReadBuffer(bytes)
	}
	return errors.New("dohconn: the socket has no read buffer to size")
}

func (c *initials) SetWriteBuffer(bytes int) error {
	if s, ok := c.PacketConn.(interface{ SetWriteBuffer(int) error }); ok {
		return s.SetWriteBuffer(bytes)
	}
	return errors.New("dohconn: the socket has no write buffer to size")
}

// initialToken takes a token of the Initials' bucket: Sizes.Initials, a
// token back every initialWindow over that; false when there is none.
func (p *Pool) initialToken() bool {
	p.bmu.Lock()
	defer p.bmu.Unlock()
	now := time.Now()
	burst := float64(p.sizes.Initials)
	if p.bucketAt.IsZero() {
		p.tokens, p.bucketAt = burst, now
	}
	p.tokens = min(burst, p.tokens+burst*now.Sub(p.bucketAt).Seconds()/initialWindow.Seconds())
	p.bucketAt = now
	if p.tokens < 1 {
		return false
	}
	p.tokens--
	return true
}
