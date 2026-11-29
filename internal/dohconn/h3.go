package dohconn

import (
	"context"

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
// accept, its price H3Hold in D, out as it ends. Past D the oldest
// strangers at least Young old with no request in flight (of either
// transport) go for it, as many as its price needs; when those are not
// enough, none goes and qc is refused: h3serve closes it at once, as an
// idle connection is closed (h3serve.CloseIdle). No QUIC newcomer waits.
// Handshakes before the accept are quic-go's (its queue of 32 accepted
// connections, its 5 s of handshake idle time): quic-go v0.64.1 has no
// bound of handshakes to set.
func (p *Pool) AcceptH3(qc *quic.Conn) bool {
	p.mu.Lock()
	now := p.now()
	need := p.charge + H3Hold - p.sizes.Budget
	var victims []*entry
	for _, s := range p.candidatesLocked(nil, now) {
		if need <= 0 {
			break
		}
		if s.active == 0 {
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
		v.pickedIdle = true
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
