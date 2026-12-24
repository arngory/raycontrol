// Package dohlink is what rayd and a DoH process say to each other (rayd
// doh, docs/spec/memory-v1.md §5): the process listens on a unix socket in
// its runtime directory, rayd connects and gives it all it serves with, the
// site's certificate and key, the answer to strangers, the keys of DoH3 and
// the tokens. The process has no file of any of it.
//
// A device revoked is refused from the next query once the API has answered
// (R4-37): rayd's Forget returns when the process has said that it answers
// no query from the tokens it had; it asks for new ones by itself.
//
// While rayd is away the process goes on with the last tokens it was given,
// if none were to be forgotten since: a token goes only through rayd. A
// connection made anew counts as a Forget.
package dohlink

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"reflect"
	"slices"
	"sync"
	"time"

	"golang.org/x/sys/unix"
)

// Config is what a DoH process serves with.
type Config struct {
	Answer   string // the site's answer to strangers (site.Answers)
	Chain    []byte // the site's certificate chain, PEM
	Key      []byte // its key, PKCS#8 DER
	ResetKey []byte `json:",omitempty"` // DoH3's key of stateless resets, 32 bytes; none: no resets
	Label    int    `json:",omitempty"` // of DoH3's connection IDs, and its key; 0: random IDs
	LabelKey []byte `json:",omitempty"`
	Roots    []byte // what the upstreams' certificates are verified with, PEM: the node's roots
}

// message is a line of the link, either way. One of the fields is set.
type message struct {
	// rayd's, each answered with Done of its ID.
	ID     uint64  `json:",omitempty"`
	Config *Config `json:",omitempty"`
	Stop   bool    `json:",omitempty"` // serve nothing until the next Config
	Forget bool    `json:",omitempty"`
	// rayd's answer to Want.
	Tokens []string `json:",omitempty"`
	For    uint64   `json:",omitempty"`
	Err    string   `json:",omitempty"`
	// The process's.
	Done uint64 `json:",omitempty"`
	Want uint64 `json:",omitempty"`
}

// Times of rayd's side.
const (
	dialTimeout = 500 * time.Millisecond
	// ackTimeout bounds how long a change waits for the process: one that
	// does not answer in it is hung, and is said to be.
	ackTimeout  = 2 * time.Second
	loadTimeout = 5 * time.Second
	redial      = 500 * time.Millisecond
	// writeTimeout: a peer that reads nothing holds no one for longer.
	writeTimeout = 2 * time.Second
)

// conn is a connection with its messages.
type conn struct {
	*net.UnixConn
	wmu  sync.Mutex
	done chan struct{}
	once sync.Once
}

func newConn(c *net.UnixConn) *conn { return &conn{UnixConn: c, done: make(chan struct{})} }

func (c *conn) end() {
	c.once.Do(func() {
		close(c.done)
		_ = c.Close()
	})
}

func (c *conn) send(m message) error {
	b, err := json.Marshal(m)
	if err != nil {
		return err
	}
	c.wmu.Lock()
	defer c.wmu.Unlock()
	_ = c.SetWriteDeadline(time.Now().Add(writeTimeout))
	if _, err = c.Write(append(b, '\n')); err != nil {
		c.end() // half a line may be out
	}
	return err
}

// read gives each message to f until the connection ends.
func (c *conn) read(f func(message)) {
	defer c.end()
	d := json.NewDecoder(c)
	for {
		var m message
		if d.Decode(&m) != nil {
			return
		}
		f(m)
	}
}

func peerUID(c *net.UnixConn) int {
	raw, err := c.SyscallConn()
	if err != nil {
		return -1
	}
	uid := -1
	_ = raw.Control(func(fd uintptr) {
		if cred, err := unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED); err == nil { //nolint:gosec // G115: a descriptor
			uid = int(cred.Uid)
		}
	})
	return uid
}

// Client is rayd's side, one for a service.
type Client struct {
	Path string
	UID  int // the process's user: the key goes to no one else
	// Tokens are those the service accepts now.
	Tokens func(ctx context.Context) (map[string]bool, error)
	Log    *slog.Logger

	dial sync.Mutex // one dial at a time
	conf sync.Mutex // one configuration at a time

	mu  sync.Mutex
	c   *conn
	cfg *Config
	// refused: the process did not take cfg, or did not answer.
	refused bool
	next    uint64
	acks    map[uint64]chan string
	closed  bool
}

// Set gives the process what it serves with; nil: it stops serving. The
// same again sends nothing, unless the process did not take it.
func (l *Client) Set(cfg *Config) {
	l.mu.Lock()
	same := reflect.DeepEqual(l.cfg, cfg) && !l.refused
	l.cfg = cfg
	c := l.c
	l.mu.Unlock()
	switch {
	case c == nil:
		_, _ = l.connect() // sends it; Run says what is wrong
	case !same:
		l.configure(c)
	}
}

// configure sends the newest configuration, one at a time: the last one the
// process takes is the last one set.
func (l *Client) configure(c *conn) {
	l.conf.Lock()
	defer l.conf.Unlock()
	l.mu.Lock()
	cfg := l.cfg
	l.mu.Unlock()
	err := l.ask(c, message{Config: cfg, Stop: cfg == nil})
	l.mu.Lock()
	l.refused = err != nil
	l.mu.Unlock()
	if err != nil {
		l.Log.Error("doh: the process does not take what it is to serve with", "err", err)
	}
}

// Forget returns once the process answers no query from the tokens it had.
// A process that is not there has none.
func (l *Client) Forget() {
	var err error
	for range 2 { // once more for a connection that ended, its process perhaps running
		var c *conn
		if c, err = l.connect(); err != nil {
			break
		}
		// On a new connection too: it may be Run's, and the Forget it began
		// with from before the change this one is for.
		if err = l.ask(c, message{Forget: true}); err == nil {
			return
		}
	}
	if !errors.Is(err, errAway) {
		l.Log.Warn("doh: the process does not answer; it may take a token just revoked until it does", "err", err)
	}
}

// Run keeps the connection until ctx ends.
func (l *Client) Run(ctx context.Context) {
	defer func() {
		l.mu.Lock()
		l.closed = true
		c := l.c
		l.mu.Unlock()
		if c != nil {
			c.end()
		}
	}()
	said := ""
	for {
		c, err := l.connect()
		if err != nil {
			if e := err.Error(); e != said && !errors.Is(err, errAway) {
				l.Log.Warn("doh: no connection to the process", "err", err)
				said = e
			}
			select {
			case <-ctx.Done():
				return
			case <-time.After(redial):
			}
			continue
		}
		select {
		case <-ctx.Done():
			return
		case <-c.done:
		}
	}
}

// errAway: no process listens.
var errAway = errors.New("the DoH process is not running")

// connect is the connection there is, or a new one with its configuration
// taken by the process.
func (l *Client) connect() (*conn, error) {
	l.dial.Lock()
	defer l.dial.Unlock()
	l.mu.Lock()
	c, closed := l.c, l.closed
	l.mu.Unlock()
	if closed {
		return nil, errAway
	}
	if c != nil {
		return c, nil
	}
	d := net.Dialer{Timeout: dialTimeout}
	nc, err := d.Dial("unix", l.Path)
	if errors.Is(err, os.ErrNotExist) || errors.Is(err, unix.ECONNREFUSED) {
		return nil, errAway
	}
	if err != nil {
		return nil, err
	}
	uc := nc.(*net.UnixConn)
	if uid := peerUID(uc); uid != l.UID {
		_ = uc.Close()
		return nil, fmt.Errorf("UID %d listens on %s, want %d", uid, l.Path, l.UID)
	}
	c = newConn(uc)
	go func() {
		c.read(func(m message) { l.take(c, m) })
		l.mu.Lock()
		defer l.mu.Unlock()
		if l.c == c {
			l.c = nil
		}
	}()
	// Forget first: once this returns, with a configuration that is refused
	// too, the tokens from before the connection are not in use.
	if err := l.ask(c, message{Forget: true}); err != nil {
		c.end()
		return nil, err
	}
	l.mu.Lock()
	l.c = c
	l.mu.Unlock()
	l.configure(c)
	return c, nil
}

// ask sends m and waits for the process to have done it.
func (l *Client) ask(c *conn, m message) error {
	ch := make(chan string, 1)
	l.mu.Lock()
	l.next++
	m.ID = l.next
	if l.acks == nil {
		l.acks = map[uint64]chan string{}
	}
	l.acks[m.ID] = ch
	l.mu.Unlock()
	defer func() {
		l.mu.Lock()
		defer l.mu.Unlock()
		delete(l.acks, m.ID)
	}()
	if err := c.send(m); err != nil {
		return err
	}
	t := time.NewTimer(ackTimeout)
	defer t.Stop()
	select {
	case e := <-ch:
		if e != "" {
			return errors.New(e)
		}
		return nil
	case <-c.done:
		return io.ErrUnexpectedEOF
	case <-t.C:
		c.end()
		return fmt.Errorf("no answer in %v", ackTimeout)
	}
}

func (l *Client) take(c *conn, m message) {
	switch {
	case m.Done != 0:
		l.mu.Lock()
		ch := l.acks[m.Done]
		l.mu.Unlock()
		if ch != nil {
			select {
			case ch <- m.Err:
			default:
			}
		}
	case m.Want != 0:
		// Not here: a Forget's answer comes while the database is read.
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), loadTimeout)
			defer cancel()
			a := message{For: m.Want}
			t, err := l.Tokens(ctx)
			if err != nil {
				a.Err = err.Error()
			}
			for tok := range t {
				a.Tokens = append(a.Tokens, tok)
			}
			slices.Sort(a.Tokens)
			_ = c.send(a)
		}()
	}
}

// Server is the process's side.
type Server struct {
	UID int // rayd's: no one else is heard
	// Apply takes a configuration, nil to serve nothing.
	Apply func(*Config) error
	// Forget makes the process answer no query from the tokens it has
	// (doh.Handler.Forget): it asks Tokens again.
	Forget func()
	Log    *slog.Logger

	mu     sync.Mutex
	c      *conn
	joined chan struct{} // closed and replaced when a connection comes
	last   map[string]bool
	forgot uint64 // Forgets so far
	asked  uint64
	waits  map[uint64]chan message
}

// Serve hears rayd on ln until it closes.
func (s *Server) Serve(ln *net.UnixListener) error {
	for {
		uc, err := ln.AcceptUnix()
		if errors.Is(err, net.ErrClosed) {
			return nil
		}
		if err != nil {
			s.Log.Warn("doh: the control socket", "err", err)
			time.Sleep(100 * time.Millisecond)
			continue
		}
		if uid := peerUID(uc); uid != s.UID {
			s.Log.Warn("doh: refused a connection to the control socket", "uid", uid, "want", s.UID)
			_ = uc.Close()
			continue
		}
		c := newConn(uc)
		s.mu.Lock()
		old := s.c
		s.c = c
		s.forget() // rayd may have changed the tokens while it was away
		if s.joined != nil {
			close(s.joined)
			s.joined = nil
		}
		s.mu.Unlock()
		if old != nil {
			old.end()
		}
		s.Forget()
		go func() {
			c.read(func(m message) { s.take(c, m) })
			s.mu.Lock()
			defer s.mu.Unlock()
			if s.c == c {
				s.c = nil
			}
		}()
	}
}

func (s *Server) take(c *conn, m message) {
	switch {
	case m.For != 0:
		s.mu.Lock()
		ch := s.waits[m.For]
		s.mu.Unlock()
		if ch != nil {
			select {
			case ch <- m:
			default:
			}
		}
		return
	case m.ID == 0:
		return
	}
	a := message{Done: m.ID}
	switch {
	case m.Forget:
		s.mu.Lock()
		s.forget()
		s.mu.Unlock()
		s.Forget()
	case m.Stop, m.Config != nil:
		if err := s.Apply(m.Config); err != nil {
			a.Err = err.Error()
		}
	}
	_ = c.send(a)
}

// forget drops the last tokens, and those on their way; s.mu is held.
func (s *Server) forget() {
	s.forgot++
	s.last = nil
}

// want asks c for the tokens and waits for them.
func (s *Server) want(ctx context.Context, c *conn, id uint64, ch chan message) (message, error) {
	if c.send(message{Want: id}) != nil {
		return message{}, io.ErrUnexpectedEOF
	}
	select {
	case m := <-ch:
		return m, nil
	case <-c.done:
		return message{}, io.ErrUnexpectedEOF
	case <-ctx.Done():
		return message{}, ctx.Err()
	}
}

// Tokens are those rayd has now, asked of it; the last ones while it is
// away, unless they were to be forgotten. It is a doh.Handler's Tokens, of
// which one runs at a time.
func (s *Server) Tokens(ctx context.Context) (map[string]bool, error) {
	for {
		s.mu.Lock()
		c, gen := s.c, s.forgot
		if c == nil {
			if s.last != nil {
				defer s.mu.Unlock()
				return s.last, nil
			}
			if s.joined == nil {
				s.joined = make(chan struct{})
			}
			joined := s.joined
			s.mu.Unlock()
			select {
			case <-joined:
				continue
			case <-ctx.Done():
				return nil, errors.New("rayd has not connected")
			}
		}
		s.asked++
		id, ch := s.asked, make(chan message, 1)
		if s.waits == nil {
			s.waits = map[uint64]chan message{}
		}
		s.waits[id] = ch
		s.mu.Unlock()
		m, err := s.want(ctx, c, id, ch)
		s.mu.Lock()
		delete(s.waits, id)
		s.mu.Unlock()
		switch {
		case errors.Is(err, io.ErrUnexpectedEOF):
			// rayd went away: as without it.
			s.mu.Lock()
			if s.c == c {
				s.c = nil
			}
			s.mu.Unlock()
			continue
		case err != nil:
			return nil, err
		case m.Err != "":
			return nil, errors.New(m.Err)
		}
		t := make(map[string]bool, len(m.Tokens))
		for _, tok := range m.Tokens {
			t[tok] = true
		}
		s.mu.Lock()
		if s.forgot == gen {
			s.last = t
		}
		s.mu.Unlock()
		return t, nil
	}
}
