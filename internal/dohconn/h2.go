package dohconn

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"sync"
	"time"
)

// Listener is ln with its connections in the pool. A connection is taken
// from ln as it comes and waits, unread, until there is room for its
// handshake (roomLocked): Sizes.Queue of them for Young at most, as a
// server slow to accept; past either it is closed. The http.Server that
// serves it has ConnContext as its own, to know when a handshake finishes
// and which connection a request is on.
func (p *Pool) Listener(ln net.Listener) net.Listener {
	return &listener{Listener: ln, p: p}
}

type listener struct {
	net.Listener
	p     *Pool
	start sync.Once
	// under p.mu
	queue  []waiting
	err    error // the next Accept's
	closed bool  // ln is closed: err for good
}

type waiting struct {
	c  net.Conn
	at time.Time
}

// take moves ln's connections into the queue as they come.
func (l *listener) take() {
	p := l.p
	for {
		c, err := l.Listener.Accept()
		p.mu.Lock()
		if err != nil {
			l.err = err
			l.closed = l.closed || errors.Is(err, net.ErrClosed)
			done := l.closed
			p.notifyLocked()
			p.mu.Unlock()
			if done {
				return
			}
			time.Sleep(10 * time.Millisecond)
			continue
		}
		full := len(l.queue) >= max(p.sizes.Queue, 1)
		if !full {
			l.queue = append(l.queue, waiting{c, p.now()})
			p.queued++
			p.notifyLocked()
		}
		p.mu.Unlock()
		if full {
			p.refused.Add(1)
			_ = c.Close()
			p.warn()
		}
	}
}

func (l *listener) Accept() (net.Conn, error) {
	p := l.p
	l.start.Do(func() { go l.take() })
	for {
		p.mu.Lock()
		now := p.now()
		var c net.Conn
		var e *entry
		var err error
		switch {
		case l.err != nil:
			err = l.err
			if !l.closed {
				l.err = nil
			}
		case len(l.queue) > 0 && p.handshakes < p.sizes.Handshakes && p.roomLocked(ConnHold, now):
			// The first in the queue, if room came as its time ended.
			c = l.queue[0].c
			l.queue = l.queue[1:]
			p.queued--
			e = p.admitLocked(ConnHold, func() { _ = c.Close() })
		}
		var late []net.Conn
		for e == nil && len(l.queue) > 0 && now.Sub(l.queue[0].at) >= p.queue {
			late = append(late, l.queue[0].c)
			l.queue = l.queue[1:]
			p.queued--
		}
		ch, at := p.waitLocked(now)
		var deadline time.Time
		if len(l.queue) > 0 {
			deadline = l.queue[0].at.Add(p.queue)
		}
		p.mu.Unlock()
		for _, lc := range late {
			p.refused.Add(1)
			_ = lc.Close()
		}
		if len(late) > 0 {
			p.warn()
		}
		if err != nil {
			return nil, err
		}
		if e != nil {
			return &tcpConn{Conn: c, pc: e}, nil
		}
		sleep(ch, at, deadline, now)
	}
}

// Close closes ln and the connections that wait.
func (l *listener) Close() error {
	err := l.Listener.Close()
	l.p.mu.Lock()
	q := l.queue
	l.queue = nil
	l.p.queued -= len(q)
	l.p.mu.Unlock()
	for _, w := range q {
		_ = w.c.Close()
	}
	return err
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

// SetWriteDeadline is the socket's; a deadline that is past cuts its
// writes off, which TLS does once it has sent close_notify
// (tls.Conn.CloseWrite): the connection is closing, and leaves the pool
// then (net/http keeps an HTTP/1 one 500 ms after, unread).
func (c *tcpConn) SetWriteDeadline(t time.Time) error {
	if !t.IsZero() && !t.After(time.Now()) {
		c.once.Do(c.pc.gone)
	}
	return c.Conn.SetWriteDeadline(t)
}

// TLSConfig is base for a Listener's connections: each handshake has a
// configuration of its own (GetConfigForClient), base's but for
// VerifyConnection, where the server's handshake, its flight sent and the
// client's last one not read, waits for the connection's place
// (handshaken): nothing of a connection without one is read, by TLS or by
// net/http. One that gets none is closed there. The handshake on the wire
// is base's, its session tickets too (a configuration from
// GetConfigForClient takes the original's keys).
func (p *Pool) TLSConfig(base *tls.Config) *tls.Config {
	cfg := base.Clone()
	cfg.GetConfigForClient = func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
		tc, ok := hello.Conn.(*tcpConn)
		if !ok || tc.pc.p != p {
			return nil, nil
		}
		own := base.Clone()
		own.VerifyConnection = func(tls.ConnectionState) error {
			tc.pc.handshaken()
			return nil
		}
		return own, nil
	}
	return cfg
}

// ConnContext is the http.Server's ConnContext for a Listener's
// connections: their requests find them. A connection over no TLS of
// TLSConfig is a stranger at once.
func (p *Pool) ConnContext(ctx context.Context, c net.Conn) context.Context {
	nc := c
	if t, ok := c.(interface{ NetConn() net.Conn }); ok {
		nc = t.NetConn()
	}
	tc, ok := nc.(*tcpConn)
	if !ok || tc.pc.p != p {
		return ctx
	}
	if _, ok := c.(*tls.Conn); !ok {
		go tc.pc.handshaken()
	}
	return context.WithValue(ctx, connKey{}, tc.pc)
}
