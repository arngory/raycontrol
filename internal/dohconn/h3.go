package dohconn

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"sync"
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

// AcceptH3 is h3serve.Options.Accept for DoH3: qc is in the pool from its
// accept, a stranger once its handshake finishes (waiting Young for a
// place at most, then closed), out as it ends. It takes the place its
// Initial was let in for (Packets), and refuses none: what waits, waits
// before its Initial is let in. A stranger that goes for another is closed
// as an idle one is (h3serve.CloseIdle).
func (p *Pool) AcceptH3(qc *quic.Conn) bool {
	p.mu.Lock()
	if len(p.pendingH3) > 0 {
		p.pendingH3 = p.pendingH3[1:]
	}
	c := p.admitLocked(H3Hold, func() { h3serve.CloseIdle(qc) }, p.now())
	p.quic[qc] = c
	p.mu.Unlock()
	context.AfterFunc(qc.Context(), func() {
		p.mu.Lock()
		defer p.mu.Unlock()
		delete(p.quic, qc)
		if c.class != gone {
			p.dropLocked(c)
		}
	})
	go func() {
		select {
		case <-qc.HandshakeComplete():
			c.handshaken(nil)
		case <-qc.Context().Done():
		}
	}()
	return true
}

// initialWait is how long an Initial let in keeps its place before its
// connection is accepted: quic-go's handshake idle time.
const initialWait = 5 * time.Second

// minInitial is the least datagram of a client's first Initial (RFC 9000
// §14.1): quic-go drops a shorter one, and it takes no place.
const minInitial = 1200

// Packets is DoH3's socket with the pool's room on it: a client's Initial
// that begins a connection is dropped while there is no room
// (roomLocked), as a packet lost; the client sends it again (its PTO, a
// second, then two) within quic-go's 5 s of handshake idle time. An
// Initial begins a connection when it comes from an address the socket
// has not let in, nor sent to, lately (idsKept): a handshake under way
// keeps its client's address, so its Initials, and every other packet, go
// in as they come.
func (p *Pool) Packets(pc net.PacketConn) net.PacketConn {
	return &packets{PacketConn: pc, p: p, peers: map[string]time.Time{}}
}

type packets struct {
	net.PacketConn
	p     *Pool
	mu    sync.Mutex
	peers map[string]time.Time // addresses known, until
}

// idsKept is how long an address stays known, past any handshake.
const idsKept = 2 * initialWait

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

// know keeps addr known; it forgets what is past its time when many are.
func (c *packets) know(addr net.Addr, now time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.peers) >= 1024 {
		for k, until := range c.peers {
			if now.After(until) {
				delete(c.peers, k)
			}
		}
	}
	c.peers[addr.String()] = now.Add(idsKept)
}

func (c *packets) known(addr net.Addr, now time.Time) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	until, ok := c.peers[addr.String()]
	return ok && now.Before(until)
}

func (c *packets) ReadFrom(b []byte) (int, net.Addr, error) {
	for {
		n, addr, err := c.PacketConn.ReadFrom(b)
		if err != nil || n < minInitial || !isInitial(b[:n]) {
			return n, addr, err
		}
		now := time.Now()
		if c.known(addr, now) {
			return n, addr, err
		}
		if c.p.letIn() {
			c.know(addr, now)
			return n, addr, err
		}
		c.p.dropped.Add(1)
		c.p.warn()
	}
}

func (c *packets) WriteTo(b []byte, addr net.Addr) (int, error) {
	if len(b) > 0 && b[0]&0x80 != 0 {
		c.know(addr, time.Now())
	}
	return c.PacketConn.WriteTo(b, addr)
}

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

// letIn takes a handshake's place for a new QUIC connection, if there is
// room: its Initial goes in. The place is its connection's once accepted
// (AcceptH3), and lapses after initialWait.
func (p *Pool) letIn() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	now := p.now()
	for len(p.pendingH3) > 0 && now.Sub(p.pendingH3[0]) >= initialWait {
		p.pendingH3 = p.pendingH3[1:]
	}
	if !p.roomLocked(H3Hold, now) {
		return false
	}
	p.pendingH3 = append(p.pendingH3, now)
	return true
}
