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

// AcceptH3 is h3serve.Options.Accept for DoH3: qc is in the pool from its
// accept, a stranger once its handshake finishes, out as it ends. False
// past Sizes.Handshakes (h3serve closes it). A stranger that goes for
// another, or one with no place, is closed as an idle one is
// (h3serve.CloseIdle).
func (p *Pool) AcceptH3(qc *quic.Conn) bool {
	c := p.admit(addrOf(qc.RemoteAddr()), H3Hold, func() { h3serve.CloseIdle(qc) })
	if c == nil {
		return false
	}
	p.mu.Lock()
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
