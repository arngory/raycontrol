// Package xhttpb is XHTTP form B's server (docs/spec/xhttp-b-v1.md): it
// takes XHTTP packet-up, as a CDN passes it on, apart into plain streams
// for Xray. A session's POSTs, each a numbered piece of the upload, come in
// any order and by any connection of the CDN's, and go to one connection to
// Xray in their order; what Xray answers is the body of the session's GET.
// Nothing gets that far without a user's token in the path, and what is
// held for a stream, a user and all of them is bounded here: Xray sees a
// VLESS stream, and its own XHTTP server is not used.
package xhttpb

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"log/slog"
	"math/rand/v2"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Limits bound what the server holds. Zero fields take DefaultLimits'.
type Limits struct {
	Post     int           // a POST's body
	Ahead    int           // bytes of a session held for an earlier piece, or for Xray to read
	Bytes    int           // upload bytes held by all sessions; a user has a quarter at most
	Sessions int           // a user's live sessions
	Rate     float64       // a user's new sessions a second
	Burst    int           // and at once
	BodyWait time.Duration // the reading of a body
	Wait     time.Duration // a piece's wait for room: less than a CDN waits for an answer
	Orphan   time.Duration // a session without its GET, or whose next piece does not come
	Stall    time.Duration // a write to a client that takes nothing
	Tick     time.Duration // a framed download silent for two of them gets an empty frame at the next
}

// DefaultLimits are §6's.
var DefaultLimits = Limits{
	Post: 1 << 20, Ahead: 2 << 20, Bytes: 32 << 20,
	Sessions: 1024, Rate: 50, Burst: 1000,
	BodyWait: 30 * time.Second, Wait: 90 * time.Second, Orphan: 30 * time.Second, Stall: 2 * time.Minute, Tick: 30 * time.Second,
}

// The padding of an answer's headers, as Xray's server has it by default.
const minPadding, maxPadding = 100, 1000

// framed is the last segment of a download's path that asks for frames
// (§4.1): two bytes of length, the first one the high, and as many of the
// stream; none is a frame that only keeps the CDN from cutting a silent
// download, and 0xFFFF is the stream's end: a body that ends without it was
// cut, by the CDN perhaps. Xray's client does not ask, and gets the stream as it is.
const framed = "f1"

// maxID bounds a session's id: Xray's client sends a UUID.
const maxID = 64

// Server is form B's http.Handler.
type Server struct {
	// User is the user whose token a path begins with; "" for none.
	User func(token string) string
	// Dial opens a stream to Xray for a user.
	Dial func(ctx context.Context, user string) (net.Conn, error)
	// Answer serves whatever has no token: the site's answer.
	Answer http.Handler
	Limits Limits
	Log    *slog.Logger // never who, where or a token

	once sync.Once
	lim  Limits
	pool *budget

	mu    sync.Mutex
	users map[string]*user
}

type user struct {
	live     int
	tokens   float64 // of new sessions, at last
	last     time.Time
	pool     *budget             // its share of the server's
	sessions map[string]*session // ended ones too, for Orphan
}

// session is one stream: its upload put in order, and its connection.
type session struct {
	u       *user
	mu      sync.Mutex
	conn    net.Conn // nil until dialed
	dialed  chan struct{}
	next    uint64            // the piece Xray gets next
	held    map[uint64][]byte // the pieces from next on
	bytes   int
	writing bool          // someone writes held pieces out
	moved   chan struct{} // closed and replaced when next moves
	got     bool          // its GET has come
	reap    *time.Timer
	ended   chan struct{}
	over    bool
}

var (
	errEnded = errors.New("xhttpb: the session has ended")
	errBusy  = errors.New("xhttpb: over a limit")
	errPiece = errors.New("xhttpb: a piece that cannot be taken")
)

func (s *Server) init() {
	s.once.Do(func() {
		l, d := s.Limits, DefaultLimits
		for _, f := range []struct{ to, from *int }{{&l.Post, &d.Post}, {&l.Ahead, &d.Ahead}, {&l.Bytes, &d.Bytes}, {&l.Sessions, &d.Sessions}, {&l.Burst, &d.Burst}} {
			if *f.to == 0 {
				*f.to = *f.from
			}
		}
		for _, f := range []struct{ to, from *time.Duration }{{&l.BodyWait, &d.BodyWait}, {&l.Wait, &d.Wait}, {&l.Orphan, &d.Orphan}, {&l.Stall, &d.Stall}, {&l.Tick, &d.Tick}} {
			if *f.to == 0 {
				*f.to = *f.from
			}
		}
		if l.Rate == 0 {
			l.Rate = d.Rate
		}
		if s.Log == nil {
			s.Log = slog.New(slog.DiscardHandler)
		}
		s.lim, s.pool, s.users = l, newBudget(l.Bytes), map[string]*user{}
	})
}

// ServeHTTP serves /<token>/<session> (GET, the download; with /f1 after it
// in frames) and
// /<token>/<session>/<seq> (a piece of the upload, in the body).
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.init()
	parts := strings.Split(strings.TrimPrefix(r.URL.Path, "/"), "/")
	name := s.User(parts[0])
	if name == "" {
		s.Answer.ServeHTTP(w, r)
		return
	}
	h := w.Header()
	h.Set("Cache-Control", "no-store")
	h.Set("X-Padding", strings.Repeat("X", minPadding+rand.IntN(maxPadding-minPadding+1))) //nolint:gosec // G404: a length, not a secret
	switch {
	case len(parts) < 2 || len(parts) > 3 || parts[1] == "" || len(parts[1]) > maxID:
		w.WriteHeader(http.StatusBadRequest)
	case len(parts) == 2 && r.Method == http.MethodGet:
		s.download(w, r, name, parts[1], false)
	case len(parts) == 3 && r.Method == http.MethodGet && parts[2] == framed:
		s.download(w, r, name, parts[1], true)
	case len(parts) == 3 && r.Method == http.MethodPost:
		seq, err := strconv.ParseUint(parts[2], 10, 63)
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		w.WriteHeader(s.upload(w, r, name, parts[1], seq))
	default:
		// stream-up and stream-one among them: a CDN may hold their
		// bodies back whole.
		w.WriteHeader(http.StatusBadRequest)
	}
}

// session is the one of an id, made and dialed when it is new.
func (s *Server) session(name, id string) (*session, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	u := s.users[name]
	if u == nil {
		u = &user{tokens: float64(s.lim.Burst), last: time.Now(), pool: newBudget(max(s.lim.Bytes/4, s.lim.Post)), sessions: map[string]*session{}}
		s.users[name] = u
	}
	if x := u.sessions[id]; x != nil {
		return x, nil
	}
	if u.refill(s.lim); u.live >= s.lim.Sessions || u.tokens < 1 {
		return nil, errBusy
	}
	u.tokens--
	x := &session{u: u, dialed: make(chan struct{}), held: map[uint64][]byte{}, moved: make(chan struct{}), ended: make(chan struct{})}
	x.reap = time.AfterFunc(s.lim.Orphan, func() { s.end(name, id, x) })
	u.sessions[id] = x
	u.live++
	go s.dial(name, id, x)
	return x, nil
}

func (u *user) refill(l Limits) {
	now := time.Now()
	u.tokens = min(u.tokens+now.Sub(u.last).Seconds()*l.Rate, float64(l.Burst))
	u.last = now
}

// take takes n bytes of the user's share and of the server's.
func (s *Server) take(ctx context.Context, u *user, n int) bool {
	if !u.pool.take(ctx, n) {
		return false
	}
	if !s.pool.take(ctx, n) {
		u.pool.put(n)
		return false
	}
	return true
}

func (s *Server) put(u *user, n int) {
	s.pool.put(n)
	u.pool.put(n)
}

func (s *Server) dial(name, id string, x *session) {
	ctx, cancel := context.WithTimeout(context.Background(), s.lim.BodyWait)
	defer cancel()
	c, err := s.Dial(ctx, name)
	x.mu.Lock()
	if err == nil && x.over {
		x.mu.Unlock()
		_ = c.Close()
		return
	}
	x.conn = c
	x.mu.Unlock()
	if err != nil {
		s.Log.Warn("xhttp: Xray does not answer", "err", err)
		s.end(name, id, x)
		return
	}
	close(x.dialed)
	s.write(name, id, x)
}

// end closes a session. Its id is remembered for Orphan: a piece that comes
// late, or that the CDN sends again, is no new session's.
func (s *Server) end(name, id string, x *session) {
	x.mu.Lock()
	if x.over {
		x.mu.Unlock()
		return
	}
	x.over = true
	x.reap.Stop()
	close(x.ended)
	c, held := x.conn, x.bytes
	x.held, x.bytes = nil, 0
	x.mu.Unlock()
	s.put(x.u, held)
	if c != nil {
		_ = c.Close()
	}
	s.mu.Lock()
	s.users[name].live--
	s.mu.Unlock()
	time.AfterFunc(s.lim.Orphan, func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		u := s.users[name]
		delete(u.sessions, id)
		if u.refill(s.lim); len(u.sessions) == 0 && u.tokens >= float64(s.lim.Burst) {
			delete(s.users, name)
		}
	})
}

// download answers a session's GET with what Xray sends, as it comes.
func (s *Server) download(w http.ResponseWriter, r *http.Request, name, id string, frames bool) {
	x, err := s.session(name, id)
	if err != nil {
		w.WriteHeader(http.StatusTooManyRequests)
		return
	}
	x.mu.Lock()
	switch {
	case x.over:
		x.mu.Unlock()
		w.WriteHeader(http.StatusGone)
		return
	case x.got:
		// The CDN's second try, or somebody's: the bytes went to the first.
		x.mu.Unlock()
		w.WriteHeader(http.StatusConflict)
		return
	}
	x.got = true
	s.watch(x)
	x.mu.Unlock()
	defer s.end(name, id, x)

	h := w.Header()
	h.Set("Content-Type", "text/event-stream") // what a CDN does not hold back
	h.Set("X-Accel-Buffering", "no")
	rc := http.NewResponseController(w)
	w.WriteHeader(http.StatusOK)
	if rc.Flush() != nil {
		return
	}
	select {
	case <-x.dialed:
	case <-x.ended:
		panic(http.ErrAbortHandler)
	case <-r.Context().Done():
		return
	}
	stop := context.AfterFunc(r.Context(), func() { s.end(name, id, x) })
	defer stop()
	write := func(b []byte) bool {
		_ = rc.SetWriteDeadline(time.Now().Add(s.lim.Stall))
		_, err := w.Write(b)
		return err == nil && rc.Flush() == nil
	}
	b := make([]byte, 2+(32<<10))
	last := time.Now()
	for {
		if frames {
			// The ticks are the clock's, the same for all: a phone's idle
			// streams wake it together.
			_ = x.conn.SetReadDeadline(time.Now().Truncate(s.lim.Tick).Add(s.lim.Tick))
		}
		n, err := x.conn.Read(b[2:])
		if n > 0 {
			out := b[2 : 2+n]
			if frames {
				binary.BigEndian.PutUint16(b, uint16(n)) //nolint:gosec // G115: at most 32 KiB
				out = b[:2+n]
			}
			if !write(out) {
				return
			}
			last = time.Now()
		}
		switch {
		case err == nil:
		case frames && errors.Is(err, os.ErrDeadlineExceeded):
			if time.Since(last) >= 2*s.lim.Tick {
				if !write([]byte{0, 0}) {
					return
				}
				last = time.Now()
			}
		case errors.Is(err, io.EOF):
			if frames {
				write([]byte{0xff, 0xff})
			}
			return
		default:
			panic(http.ErrAbortHandler) // cut, and the client is to know it
		}
	}
}

// HTTP2 is the server's h2 for the listener. The unread body of a piece
// that waits for room takes of the connection's window, which a CDN shares
// between its clients: a stream's part of it is small, so that some sixty
// must wait at once to stop the others.
func HTTP2() *http.HTTP2Config {
	return &http.HTTP2Config{MaxConcurrentStreams: 250, MaxReceiveBufferPerConnection: 4<<20 - 1, MaxReceiveBufferPerStream: 64 << 10,
		MaxReadFrameSize: 16 << 10, SendPingTimeout: 90 * time.Second, PingTimeout: 15 * time.Second, WriteByteTimeout: 2 * time.Minute}
}

// upload takes a piece and gives the answer's status. A piece the session
// has no room for waits unread: so a client faster than Xray is held back.
// Once read it is answered. One that was taken already is answered as it
// was, for a CDN may send a request again.
func (s *Server) upload(w http.ResponseWriter, r *http.Request, name, id string, seq uint64) int {
	if r.ContentLength > int64(s.lim.Post) {
		return http.StatusRequestEntityTooLarge
	}
	x, err := s.session(name, id)
	if err != nil {
		return http.StatusTooManyRequests
	}
	size := int(r.ContentLength)
	if size < 0 {
		size = s.lim.Post
	}
	ctx, cancel := context.WithTimeout(r.Context(), s.lim.Wait)
	defer cancel()
	// Its place in the order first: what is far ahead waits outside, with
	// nothing read of it.
	if dup, err := s.turn(ctx, x, seq, size); err != nil {
		return status(err)
	} else if dup {
		return http.StatusOK
	}
	if !s.take(ctx, x.u, size) {
		return http.StatusServiceUnavailable
	}
	_ = http.NewResponseController(w).SetReadDeadline(time.Now().Add(s.lim.BodyWait))
	b := make([]byte, size)
	n, err := io.ReadFull(r.Body, b)
	if r.ContentLength < 0 && (errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, io.EOF)) {
		err = nil
	} else if r.ContentLength < 0 && err == nil {
		if k, _ := r.Body.Read(make([]byte, 1)); k > 0 {
			s.put(x.u, size)
			return http.StatusRequestEntityTooLarge
		}
	}
	if err != nil {
		s.put(x.u, size)
		return http.StatusBadRequest
	}
	if n < size {
		b = append(make([]byte, 0, n), b[:n]...)
		s.put(x.u, size-n)
	}
	x.mu.Lock()
	switch {
	case x.over:
		x.mu.Unlock()
		s.put(x.u, n)
		return http.StatusGone
	case seq < x.next || x.held[seq] != nil:
		x.mu.Unlock()
		s.put(x.u, n)
		return http.StatusOK
	}
	x.held[seq] = b
	x.bytes += n
	x.mu.Unlock()
	go s.write(name, id, x)
	return http.StatusOK
}

func status(err error) int {
	switch {
	case errors.Is(err, errEnded):
		return http.StatusGone
	case errors.Is(err, errPiece):
		return http.StatusBadRequest
	}
	return http.StatusServiceUnavailable
}

// maxAhead bounds how far a piece's number may be ahead of the next one's.
const maxAhead = 1024

// turn waits until a session has room for a piece. The next one always has:
// the others wait for it.
func (s *Server) turn(ctx context.Context, x *session, seq uint64, size int) (dup bool, err error) {
	for {
		x.mu.Lock()
		over, moved := x.over, x.moved
		dup = seq < x.next || x.held[seq] != nil
		ok := seq == x.next || x.bytes+size <= s.lim.Ahead
		far := seq >= x.next && seq-x.next > maxAhead
		x.mu.Unlock()
		switch {
		case over:
			return false, errEnded
		case far:
			return false, errPiece
		case dup || ok:
			return dup, nil
		}
		if err := wait(ctx, x, moved); err != nil {
			return false, err
		}
	}
}

func wait(ctx context.Context, x *session, moved chan struct{}) error {
	select {
	case <-moved:
		return nil
	case <-x.ended:
		return errEnded
	case <-ctx.Done():
		return ctx.Err()
	}
}

// watch ends a session that has no GET, or holds pieces behind one that does
// not come, in Orphan. x.mu is held.
func (s *Server) watch(x *session) {
	if x.over {
		return
	}
	if gap := len(x.held) > 0 && x.held[x.next] == nil && !x.writing; x.got && !gap {
		x.reap.Stop()
	} else if x.got {
		x.reap.Reset(s.lim.Orphan)
	}
}

// write gives Xray the pieces that are next, by one goroutine at a time.
func (s *Server) write(name, id string, x *session) {
	x.mu.Lock()
	defer x.mu.Unlock()
	if x.writing || x.conn == nil {
		return
	}
	for !x.over {
		b, ok := x.held[x.next]
		if !ok {
			break
		}
		x.writing = true
		x.mu.Unlock()
		_, err := x.conn.Write(b)
		x.mu.Lock()
		x.writing = false
		if x.over {
			return
		}
		if err != nil {
			go s.end(name, id, x)
			return
		}
		delete(x.held, x.next)
		x.next++
		x.bytes -= len(b)
		s.put(x.u, len(b))
		close(x.moved)
		x.moved = make(chan struct{})
	}
	s.watch(x)
}
