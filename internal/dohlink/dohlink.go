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
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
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
	// ackTimeout bounds the wait for one answer: a process that does not
	// give it in that time is hung, and its connection is given up.
	ackTimeout = 2 * time.Second
	// callTimeout bounds Set and Forget, whatever the process does: a call
	// of the API waits for them.
	callTimeout = 3 * time.Second
	loadTimeout = 5 * time.Second
	redial      = 500 * time.Millisecond
	// writeTimeout: a peer that reads nothing holds no one for longer.
	writeTimeout = 2 * time.Second
)

// The longest line each side takes. The process faces the internet: what it
// says to rayd is a number or two and an error, and no more is read.
const (
	maxFromProcess = 4 << 10
	maxFromRayd    = 64 << 20
	maxErr         = 1 << 10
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

// read gives each message to f until the connection ends, or a line is
// longer than most or not a message.
func (c *conn) read(most int, f func(message)) {
	defer c.end()
	sc := bufio.NewScanner(c)
	sc.Buffer(nil, most)
	for sc.Scan() {
		var m message
		if json.Unmarshal(sc.Bytes(), &m) != nil {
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

// Client is rayd's side, one for a service. One goroutine (Run) has the
// connection; Set and Forget say what is wanted and wait until it is done.
type Client struct {
	Path string
	UID  int // the process's user: the key goes to no one else
	// Tokens are those the service accepts now.
	Tokens func(ctx context.Context) (map[string]bool, error)
	Log    *slog.Logger

	mu      sync.Mutex
	kick    chan struct{} // closed and replaced when something is wanted
	changed chan struct{} // closed and replaced when something is done
	cfg     *Config
	// want and done count what was asked for and what the process has done
	// of it; one that is not running has done it all (errAway).
	cfgWant, cfgDone       uint64
	forgetWant, forgetDone uint64
	refused                bool   // the process did not take cfg
	ended                  bool   // Run is over: nothing more is done
	fail                   error  // why the last try failed; nil: none did
	next                   uint64 // message IDs
	acks                   map[uint64]chan string
}

// wake closes *c for those who wait on it; l.mu is held.
func wake(c *chan struct{}) {
	if *c != nil {
		close(*c)
		*c = nil
	}
}

// on is the channel of the next wake of *c; l.mu is held.
func on(c *chan struct{}) <-chan struct{} {
	if *c == nil {
		*c = make(chan struct{})
	}
	return *c
}

// Set gives the process what it serves with; nil: it stops serving. The
// same again sends nothing, unless the process did not take it. It returns
// when the process has it, has refused it (said in the log) or is not
// running, or after callTimeout; whether nothing is left to be done.
func (l *Client) Set(cfg *Config) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.cfgWant == 0 || l.refused || !reflect.DeepEqual(l.cfg, cfg) {
		l.cfg, l.refused = cfg, false
		l.cfgWant++
		wake(&l.kick)
	}
	return l.wait(&l.cfgDone, l.cfgWant) && !l.refused
}

// Forget returns once the process answers no query from the tokens it had
// (one that is not running has none), or after callTimeout, said in the
// log. Calls at one time share one message. After Run it does nothing.
func (l *Client) Forget() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.forgetWant++
	wake(&l.kick)
	if !l.wait(&l.forgetDone, l.forgetWant) && !l.ended {
		l.Log.Warn("doh: the process does not answer; it may take a token just revoked until it does", "err", l.fail)
	}
}

// wait waits for *done to reach want; l.mu is held, and let go meanwhile.
func (l *Client) wait(done *uint64, want uint64) bool {
	t := time.NewTimer(callTimeout)
	defer t.Stop()
	for *done < want && !l.ended {
		c := on(&l.changed)
		l.mu.Unlock()
		select {
		case <-c:
		case <-t.C:
			l.mu.Lock()
			return *done >= want
		}
		l.mu.Lock()
	}
	return *done >= want
}

// Run keeps the connection and does what is wanted, until ctx ends. Set and
// Forget work only while it runs.
func (l *Client) Run(ctx context.Context) {
	var c *conn
	defer func() {
		if c != nil {
			c.end()
		}
		l.did(func() { l.ended = true })
	}()
	said := ""
	worked := false // the process has done something over c
	for ctx.Err() == nil {
		l.mu.Lock()
		kick := on(&l.kick)
		l.mu.Unlock()
		var err error
		if c == nil {
			worked = false
			c, err = l.connect()
		}
		if err == nil {
			err = l.work(c)
		}
		if err == nil {
			said, worked = "", true
			select {
			case <-ctx.Done():
				return
			case <-kick:
				continue
			case <-c.done:
			}
		} else if e := err.Error(); e != said && !errors.Is(err, errAway) {
			l.Log.Warn("doh: the link to the process", "err", err)
			said = e
		}
		if c != nil {
			c.end()
			c = nil
		}
		if worked {
			continue // it ended: another process may listen already
		}
		select {
		case <-ctx.Done():
		case <-kick:
		case <-time.After(redial):
		}
	}
}

// work does what is wanted and not done: what must be forgotten first.
func (l *Client) work(c *conn) error {
	for {
		l.mu.Lock()
		forget, cfgN, cfg := l.forgetWant, l.cfgWant, l.cfg
		doForget, doCfg := forget > l.forgetDone, cfgN > l.cfgDone
		l.mu.Unlock()
		var err error
		switch {
		case doForget:
			if err = l.ask(c, message{Forget: true}); err == nil {
				l.did(func() { l.forgetDone = forget })
			}
		case doCfg:
			err = l.ask(c, message{Config: cfg, Stop: cfg == nil})
			var no refusal
			if refused := errors.As(err, &no); err == nil || refused {
				if refused {
					l.Log.Error("doh: the process does not take what it is to serve with", "err", err)
				}
				err = nil
				l.did(func() { l.cfgDone, l.refused = cfgN, refused && cfgN == l.cfgWant })
			}
		default:
			return nil
		}
		if err != nil {
			l.did(func() { l.fail = err })
			return err
		}
	}
}

func (l *Client) did(f func()) {
	l.mu.Lock()
	defer l.mu.Unlock()
	f()
	wake(&l.changed)
}

// errAway: no process listens.
var errAway = errors.New("the DoH process is not running")

// refusal is the process's error about what it was given.
type refusal string

func (r refusal) Error() string { return string(r) }

// connect makes a connection: all that is wanted is to be done on it, what
// is to be forgotten too (the process may have tokens of before).
func (l *Client) connect() (*conn, error) {
	l.mu.Lock()
	forget, cfg := l.forgetWant, l.cfgWant
	l.mu.Unlock()
	d := net.Dialer{Timeout: dialTimeout}
	nc, err := d.Dial("unix", l.Path)
	if errors.Is(err, os.ErrNotExist) || errors.Is(err, unix.ECONNREFUSED) {
		// Nothing runs: no token to forget, nothing to give until it does.
		l.did(func() { l.forgetDone, l.cfgDone, l.fail = forget, cfg, errAway })
		return nil, errAway
	}
	if err == nil {
		if uid := peerUID(nc.(*net.UnixConn)); uid != l.UID {
			_ = nc.Close()
			err = fmt.Errorf("UID %d listens on %s, want %d", uid, l.Path, l.UID)
		}
	}
	if err != nil {
		l.did(func() { l.fail = err })
		return nil, err
	}
	c := newConn(nc.(*net.UnixConn))
	wants := make(chan uint64, 1)
	go l.answer(c, wants)
	go c.read(maxFromProcess, func(m message) { l.take(m, wants) })
	l.mu.Lock()
	l.forgetWant++
	if l.cfgWant > 0 {
		l.cfgWant++
	}
	l.mu.Unlock()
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
		return io.ErrUnexpectedEOF
	}
	t := time.NewTimer(ackTimeout)
	defer t.Stop()
	select {
	case e := <-ch:
		if e != "" {
			return refusal(e)
		}
		return nil
	case <-c.done:
		return io.ErrUnexpectedEOF
	case <-t.C:
		return fmt.Errorf("no answer in %v", ackTimeout)
	}
}

func (l *Client) take(m message, wants chan uint64) {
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
		// The last one only: the process gave up the one before.
		select {
		case <-wants:
		default:
		}
		wants <- m.Want // its one sender is this
	}
}

// answer reads the tokens for c, one time after another, beside its
// messages: a Forget's answer comes while the database is read.
func (l *Client) answer(c *conn, wants <-chan uint64) {
	for {
		a := message{}
		select {
		case <-c.done:
			return
		case a.For = <-wants:
		}
		ctx, cancel := context.WithTimeout(context.Background(), loadTimeout)
		t, err := l.Tokens(ctx)
		cancel()
		if err != nil {
			a.Err = err.Error()
		}
		a.Tokens = slices.Sorted(maps.Keys(t))
		_ = c.send(a)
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
			c.read(maxFromRayd, func(m message) { s.take(c, m) })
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
			a.Err = a.Err[:min(len(a.Err), maxErr)]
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
