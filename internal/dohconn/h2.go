package dohconn

import (
	"context"
	"crypto/tls"
	"net"
	"sync"
)

// Listener is ln with its connections in the pool: one accepted past
// Sizes.Handshakes is closed at once, and Accept takes the next. The
// http.Server that serves it has ConnContext as its own, to know when a
// handshake finishes and which connection a request is on.
func (p *Pool) Listener(ln net.Listener) net.Listener { return &listener{Listener: ln, p: p} }

type listener struct {
	net.Listener
	p *Pool
}

func (l *listener) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		pc := l.p.admit(addrOf(c.RemoteAddr()), ConnHold, func() { _ = c.Close() })
		if pc == nil {
			_ = c.Close()
			continue
		}
		return &tcpConn{Conn: c, pc: pc}, nil
	}
}

// tcpConn is an accepted connection of the pool; it leaves the pool as it
// closes. It is what TLS runs over, so nothing of it is on the wire.
type tcpConn struct {
	net.Conn
	pc   *entry
	once sync.Once
}

func (c *tcpConn) Close() error {
	c.once.Do(c.pc.gone)
	return c.Conn.Close()
}

// ConnContext is the http.Server's ConnContext for a Listener's
// connections: the connection is a stranger once its handshake finishes,
// and its requests find it. The handshake is net/http's, as ever: the
// goroutine here waits for its end (tls.Conn takes one handshake, and
// gives each caller its result), under the deadline net/http sets.
func (p *Pool) ConnContext(ctx context.Context, c net.Conn) context.Context {
	nc := c
	if t, ok := c.(interface{ NetConn() net.Conn }); ok {
		nc = t.NetConn()
	}
	pc, ok := nc.(*tcpConn)
	if !ok || pc.pc.p != p {
		return ctx
	}
	if tc, ok := c.(*tls.Conn); ok {
		go func() {
			if tc.HandshakeContext(ctx) == nil {
				pc.pc.handshaken()
			}
		}()
	} else {
		pc.pc.handshaken()
	}
	return context.WithValue(ctx, connKey{}, pc.pc)
}
