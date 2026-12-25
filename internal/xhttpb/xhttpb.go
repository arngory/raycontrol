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
	crand "crypto/rand"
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
	Posts    int           // a user's requests with a piece at once; all users' are Bytes over a stream's window
	Sessions int           // a user's live sessions
	Rate     float64       // a user's new sessions a second
	Burst    int           // and at once
	BodyWait time.Duration // the reading of a body
	Wait     time.Duration // a piece's wait for its turn, or for Xray: less than a CDN waits for an answer
	Orphan   time.Duration // a session without its GET, or whose next piece does not come; Xray's end of one whose client left
	Stall    time.Duration // a write to a client that takes nothing
	Tick     time.Duration // a framed download silent for two of them gets an empty frame at the next
}

// DefaultLimits are §6's.
var DefaultLimits = Limits{
	Post: 1 << 20, Ahead: 2 << 20, Bytes: 32 << 20,
	Posts: 128, Sessions: 1024, Rate: 50, Burst: 1000,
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

// probe is the path, in a session's place, of an answer that shows a new
// connection good before sessions go on it (§4.2): networks freeze some of
// a CDN's connections after the first 16-25 KiB. Its length is another one
// each time, so that connections do not all begin alike.
const (
	probe              = "probe"
	minProbe, maxProbe = 48 << 10, 64 << 10
	probeRate          = 1.0 // a user's a second, all devices'
	probeBurst         = 60
)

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
	// Waits are Limits' Tick and Wait as they are now, by the CDN's timeout
	// (Edge.Waits); nil or zero ones: Limits'.
	Waits func() (tick, wait time.Duration)
	Log   *slog.Logger // never who, where or a token

	once sync.Once
	lim  Limits

	// mu is taken with a session's held, never the other way round.
	mu    sync.Mutex
	free  int // of Bytes
	posts int // requests with a piece now
	users map[string]*user
	tried map[string]*bucket // the users' probes, as many as there are users
}

// bucket is a user's allowance of probes at last.
type bucket struct {
	tokens float64
	last   time.Time
}

type user struct {
	live     int
	tokens   float64 // of new sessions, at last
	last     time.Time
	free     int                 // of its share of Bytes
	posts    int                 // its requests with a piece now
	sessions map[string]*session // ended ones too, for Orphan
}

// session is one stream: its upload put in order, and its connection. A
// piece is read into memory and answered at once while there is room for
// it. One without room waits unread, and once it is the next it goes to
// Xray as it is read, with none held: so what came early never keeps the
// next one out.
type session struct {
	u       *user
	mu      sync.Mutex
	conn    net.Conn // nil until dialed
	dialed  chan struct{}
	next    uint64            // the piece Xray gets next
	off     int               // bytes of it that Xray has, of a request that broke off
	held    map[uint64][]byte // the pieces from next on
	reading map[uint64]bool   // those being read into memory
	waits   map[uint64]int    // the requests that wait unread, by their pieces
	bytes   int               // of both
	writing bool              // someone writes to Xray
	deaf    bool              // Xray takes no more; what it has sent still goes down
	moved   chan struct{}     // closed and replaced when any of it changes
	got     bool              // its GET has come
	left    bool              // and gone, before Xray's end (finish)
	shut    bool              // no piece is taken any more: Xray has all there were
	reap    *time.Timer
	ended   chan struct{}
	over    bool
}

// signal wakes the pieces that wait. x.mu is held.
func (x *session) signal() {
	close(x.moved)
	x.moved = make(chan struct{})
}

var (
	errBusy = errors.New("xhttpb: over a limit")
	errSlow = errors.New("xhttpb: Xray does not take it")
)

// lingerDown is how much of a download nobody reads any more is still taken
// from Xray once it has the whole upload, for its end to be seen: an
// application that left in the middle of a large one has it stopped. More
// than a unix socket holds both ways (208 KiB each, Linux's default): a
// destination that answers all it is sent has its answers to the upload's
// last bytes taken, or Xray would drop those bytes with them.
const lingerDown = 512 << 10

// streamWindow is what a request's unread body may hold: h2's window of it.
const streamWindow = 64 << 10

func (s *Server) init() {
	s.once.Do(func() {
		l, d := s.Limits, DefaultLimits
		for _, f := range []struct{ to, from *int }{{&l.Post, &d.Post}, {&l.Ahead, &d.Ahead}, {&l.Bytes, &d.Bytes}, {&l.Posts, &d.Posts}, {&l.Sessions, &d.Sessions}, {&l.Burst, &d.Burst}} {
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
		s.lim, s.free, s.users, s.tried = l, l.Bytes, map[string]*user{}, map[string]*bucket{}
	})
}

// tick and wait are the limits' for what begins now.
func (s *Server) tick() time.Duration {
	if s.Waits != nil {
		if t, _ := s.Waits(); t > 0 {
			return t
		}
	}
	return s.lim.Tick
}

func (s *Server) wait() time.Duration {
	if s.Waits != nil {
		if _, t := s.Waits(); t > 0 {
			return t
		}
	}
	return s.lim.Wait
}

// ServeHTTP serves /<token>/<session> (GET, the download; with /f1 after it
// in frames), /<token>/<session>/<seq> (a piece of the upload, in the body)
// and /<token>/probe.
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
	case len(parts) == 2 && r.Method == http.MethodGet && parts[1] == probe:
		s.probe(w, name)
	case len(parts) == 2 && r.Method == http.MethodGet:
		s.download(w, r, parts[0], name, parts[1], false)
	case len(parts) == 3 && r.Method == http.MethodGet && parts[2] == framed:
		s.download(w, r, parts[0], name, parts[1], true)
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

// probe answers with random bytes, of a length the client is told.
func (s *Server) probe(w http.ResponseWriter, name string) {
	s.mu.Lock()
	now := time.Now()
	t := s.tried[name]
	if t == nil {
		t = &bucket{probeBurst, now}
		s.tried[name] = t
	}
	t.tokens = min(t.tokens+now.Sub(t.last).Seconds()*probeRate, probeBurst)
	t.last = now
	ok := t.tokens >= 1
	if ok {
		t.tokens--
	}
	s.mu.Unlock()
	if !ok {
		w.WriteHeader(http.StatusTooManyRequests)
		return
	}
	b := make([]byte, minProbe+rand.IntN(maxProbe-minProbe+1)) //nolint:gosec // G404: a length, not a secret
	_, _ = crand.Read(b)
	h := w.Header()
	h.Set("Cache-Control", "no-store, no-transform")
	h.Set("Content-Type", "application/octet-stream")
	h.Set("Content-Length", strconv.Itoa(len(b)))
	rc := http.NewResponseController(w)
	_ = rc.SetWriteDeadline(time.Now().Add(s.lim.Stall))
	_, _ = w.Write(b)
	_ = rc.Flush()
	_ = rc.SetWriteDeadline(time.Time{}) // the connection is the CDN's, for others too
}

// session is the one of an id, made and dialed when it is new.
func (s *Server) session(name, id string) (*session, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	u := s.users[name]
	if u == nil {
		u = &user{tokens: float64(s.lim.Burst), last: time.Now(), free: s.lim.Bytes / 4, sessions: map[string]*session{}}
		s.users[name] = u
	}
	if x := u.sessions[id]; x != nil {
		return x, nil
	}
	if u.refill(s.lim); u.live >= s.lim.Sessions || u.tokens < 1 {
		return nil, errBusy
	}
	u.tokens--
	x := &session{u: u, dialed: make(chan struct{}), held: map[uint64][]byte{}, reading: map[uint64]bool{}, waits: map[uint64]int{}, moved: make(chan struct{}), ended: make(chan struct{})}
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

// take takes n bytes of the user's share and of the server's, if they are
// there.
func (s *Server) take(u *user, n int) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if u.free < n || s.free < n {
		return false
	}
	u.free, s.free = u.free-n, s.free-n
	return true
}

func (s *Server) put(u *user, n int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	u.free, s.free = u.free+n, s.free+n
}

// enter counts a request with a piece in, and leave out: each may hold a
// stream's window unread, whatever the bytes above.
func (s *Server) enter(u *user) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if u.posts >= s.lim.Posts || s.posts >= max(s.lim.Bytes/streamWindow, s.lim.Posts) {
		return false
	}
	u.posts++
	s.posts++
	return true
}

func (s *Server) leave(u *user) {
	s.mu.Lock()
	defer s.mu.Unlock()
	u.posts--
	s.posts--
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
	x.signal()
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
	c := x.conn
	s.drop(x)
	x.mu.Unlock()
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

// drop lets go of the pieces held; those being read are their readers'.
// x.mu is held.
func (s *Server) drop(x *session) {
	for seq, b := range x.held {
		x.bytes -= len(b)
		s.put(x.u, len(b))
		delete(x.held, seq)
	}
}

// finish ends a session whose GET is gone while Xray's stream is open. The
// pieces taken were answered 200, and a client that has sent all it had
// closes with nothing more to wait for: they go to Xray first, within Wait,
// with those that wait here for room or come meanwhile, and then the
// stream's end, which Xray passes on once it has written them all; its own
// end is waited for up to Orphan. A token that is let in no more ends it at
// once. An upload that was cut, by a piece that never came, is ended so
// too, but Xray and the destination cannot tell: a unix socket that closes
// is the stream's end to its reader either way.
func (s *Server) finish(token, name, id string, x *session) {
	defer s.end(name, id, x)
	x.mu.Lock()
	x.left = true
	x.reap.Stop()
	x.signal()
	x.mu.Unlock()
	late := time.NewTimer(s.lim.Wait)
	defer late.Stop()
	look := time.NewTicker(time.Second)
	defer look.Stop()
	var down chan struct{} // closed once Xray's side has ended
	told := false          // of the upload's end
	for s.User(token) == name {
		x.mu.Lock()
		_, held := x.held[x.next]
		if !held && !x.writing && !x.reading[x.next] && x.waits[x.next] == 0 {
			x.shut = true
		}
		whole := len(x.held) == 0 && len(x.reading) == 0 && x.off == 0 && !x.deaf && !x.over
		shut, conn, moved := x.shut, x.conn, x.moved
		x.mu.Unlock()
		if conn != nil && down == nil {
			down = make(chan struct{})
			go func() {
				defer close(down)
				x.discard(conn)
			}()
		}
		if shut && !told {
			c, ok := conn.(interface{ CloseWrite() error })
			if !whole || !ok || c.CloseWrite() != nil {
				return
			}
			told = true
			late.Reset(s.lim.Orphan)
		}
		select {
		case <-moved:
		case <-look.C:
		case <-down:
			return
		case <-x.ended:
			return
		case <-late.C:
			return
		}
	}
}

// discard reads what Xray still sends to a client that is gone: all of it
// while the upload is being written, for a destination that is not read
// from may take nothing either, and lingerDown after that.
func (x *session) discard(c net.Conn) {
	b := make([]byte, 4<<10)
	for n := 0; n < lingerDown; {
		k, err := c.Read(b)
		switch {
		case errors.Is(err, os.ErrDeadlineExceeded):
			_ = c.SetReadDeadline(time.Time{}) // the download's, or its wake
		case err != nil:
			return
		}
		x.mu.Lock()
		if x.shut {
			n += k
		}
		x.mu.Unlock()
	}
}

// download answers a session's GET with what Xray sends, as it comes.
func (s *Server) download(w http.ResponseWriter, r *http.Request, token, name, id string, frames bool) {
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
	over := false // Xray's stream is
	defer func() {
		if over {
			s.end(name, id, x)
		} else {
			go s.finish(token, name, id, x)
		}
	}()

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
		panic(http.ErrAbortHandler)
	}
	// A client that is gone wakes the read below; the deadline is in the
	// past from then on, for the read sets one only before it looks.
	stop := context.AfterFunc(r.Context(), func() { _ = x.conn.SetReadDeadline(time.Unix(1, 0)) })
	defer stop()
	write := func(b []byte) bool {
		_ = rc.SetWriteDeadline(time.Now().Add(s.lim.Stall))
		_, err := w.Write(b)
		if err != nil || rc.Flush() != nil {
			return false
		}
		// Or a stream silent for longer is cut by it, with nothing to write.
		return rc.SetWriteDeadline(time.Time{}) == nil
	}
	b := make([]byte, 2+(32<<10))
	last, tick := time.Now(), s.tick()
	for {
		if frames {
			// The ticks are the clock's, the same for all: a phone's idle
			// streams wake it together.
			tick = s.tick()
			_ = x.conn.SetReadDeadline(time.Now().Truncate(tick).Add(tick))
		}
		if r.Context().Err() != nil {
			panic(http.ErrAbortHandler)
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
		case r.Context().Err() != nil && errors.Is(err, os.ErrDeadlineExceeded):
			// The client is gone, or its token is: that one is still there,
			// and is to know that the download was cut.
			panic(http.ErrAbortHandler)
		case frames && errors.Is(err, os.ErrDeadlineExceeded):
			if time.Since(last) >= 2*tick {
				if !write([]byte{0, 0}) {
					return
				}
				last = time.Now()
			}
		case errors.Is(err, io.EOF):
			over = true
			if frames {
				write([]byte{0xff, 0xff})
			}
			return
		default:
			over = true
			panic(http.ErrAbortHandler) // cut, and the client is to know it
		}
	}
}

// HTTP2 is the server's h2 for the listener. The unread body of a piece
// that waits takes of the connection's window, which a CDN shares between
// its clients: the window has room for that of every stream, so that none
// of them can stop the others.
func HTTP2() *http.HTTP2Config {
	const streams = 250
	return &http.HTTP2Config{MaxConcurrentStreams: streams, MaxReceiveBufferPerConnection: (streams + 6) * streamWindow, MaxReceiveBufferPerStream: streamWindow,
		MaxReadFrameSize: 16 << 10, SendPingTimeout: 90 * time.Second, PingTimeout: 15 * time.Second, WriteByteTimeout: 2 * time.Minute}
}

// maxAhead bounds how far a piece's number may be ahead of the next one's.
const maxAhead = 1024

// upload takes a piece and gives the answer's status. One that was taken
// already is answered as it was, for a CDN may send a request again.
func (s *Server) upload(w http.ResponseWriter, r *http.Request, name, id string, seq uint64) int {
	if r.ContentLength > int64(s.lim.Post) {
		return http.StatusRequestEntityTooLarge
	}
	x, err := s.session(name, id)
	if err != nil {
		return http.StatusTooManyRequests
	}
	if !s.enter(x.u) {
		return http.StatusServiceUnavailable
	}
	defer s.leave(x.u)
	size := int(r.ContentLength)
	if size < 0 {
		size = s.lim.Post
	}
	ctx, cancel := context.WithTimeout(r.Context(), s.wait())
	defer cancel()
	waited := false
	for {
		x.mu.Lock()
		if waited {
			x.unwait(seq)
		}
		_, held := x.held[seq]
		switch {
		case x.over:
			x.mu.Unlock()
			return http.StatusGone
		case seq < x.next || held || x.deaf:
			// Of a deaf Xray's too: an error would have the client drop
			// the download, whose rest is on its way.
			x.mu.Unlock()
			return http.StatusOK
		case x.shut:
			x.mu.Unlock()
			return http.StatusGone
		case seq-x.next > maxAhead:
			x.mu.Unlock()
			return http.StatusBadRequest
		case x.reading[seq]:
			// Another request with it: this one is needed if that fails.
		case x.bytes+size <= s.lim.Ahead && s.take(x.u, size):
			x.bytes += size
			x.reading[seq] = true
			x.mu.Unlock()
			return s.hold(w, r, name, id, x, seq, size)
		case seq == x.next && !x.writing && x.conn != nil:
			x.writing = true
			skip := x.off
			s.watch(x)
			x.mu.Unlock()
			return s.pass(ctx, w, r, name, id, x, skip)
		}
		moved := x.moved
		x.waits[seq]++
		waited = true
		x.mu.Unlock()
		select {
		case <-moved:
			continue
		case <-x.ended:
			return http.StatusGone
		case <-ctx.Done():
		}
		x.mu.Lock()
		x.unwait(seq)
		x.signal()
		x.mu.Unlock()
		return http.StatusServiceUnavailable
	}
}

// unwait is for a request with piece seq that waits no more. x.mu is held.
func (x *session) unwait(seq uint64) {
	if x.waits[seq]--; x.waits[seq] == 0 {
		delete(x.waits, seq)
	}
}

// hold reads a piece, of size bytes at most, into memory taken for it.
func (s *Server) hold(w http.ResponseWriter, r *http.Request, name, id string, x *session, seq uint64, size int) int {
	_ = http.NewResponseController(w).SetReadDeadline(time.Now().Add(s.lim.BodyWait))
	var b []byte
	var err error
	if r.ContentLength >= 0 {
		b = make([]byte, size)
		_, err = io.ReadFull(r.Body, b)
	} else {
		b, err = io.ReadAll(io.LimitReader(r.Body, int64(size)+1))
	}
	x.mu.Lock()
	defer x.mu.Unlock()
	delete(x.reading, seq)
	defer x.signal()
	code := http.StatusOK
	switch {
	case err != nil:
		code = http.StatusBadRequest
	case len(b) > size:
		code = http.StatusRequestEntityTooLarge
	case x.over:
		code = http.StatusGone
	case x.deaf:
	default:
		x.held[seq] = b
		x.bytes -= size - len(b)
		s.put(x.u, size-len(b))
		s.watch(x)
		go s.write(name, id, x)
		return code
	}
	x.bytes -= size
	s.put(x.u, size)
	s.watch(x)
	return code
}

// pass gives Xray the next piece as it is read, but for the skip bytes
// that it has from a request that broke off. It is the writer.
func (s *Server) pass(ctx context.Context, w http.ResponseWriter, r *http.Request, name, id string, x *session, skip int) (code int) {
	done := false
	defer func() {
		x.mu.Lock()
		x.writing = false
		if done {
			x.next, x.off = x.next+1, 0
		}
		x.signal()
		s.watch(x)
		x.mu.Unlock()
		s.write(name, id, x)
	}()
	rc := http.NewResponseController(w)
	b := make([]byte, 32<<10)
	for total := 0; ; {
		_ = rc.SetReadDeadline(time.Now().Add(s.lim.BodyWait))
		n, err := r.Body.Read(b)
		if total += n; total > s.lim.Post {
			s.end(name, id, x) // Xray has a part of what is no piece
			return http.StatusRequestEntityTooLarge
		}
		out := b[min(skip, n):n]
		skip -= n - len(out)
		if len(out) > 0 {
			k, werr := s.send(ctx, x.conn, out)
			x.mu.Lock()
			x.off += k
			x.mu.Unlock()
			switch {
			case errors.Is(werr, errSlow):
				return http.StatusServiceUnavailable
			case werr != nil:
				s.deafen(name, id, x)
				return http.StatusOK
			}
		}
		switch {
		case errors.Is(err, io.EOF) && skip == 0:
			done = true
			return http.StatusOK
		case err != nil:
			return http.StatusBadRequest
		case ctx.Err() != nil:
			return http.StatusServiceUnavailable
		}
	}
}

// send writes b to Xray while ctx lasts: errSlow when it ends first.
func (s *Server) send(ctx context.Context, c net.Conn, b []byte) (sent int, err error) {
	defer func() { _ = c.SetWriteDeadline(time.Time{}) }()
	for {
		_ = c.SetWriteDeadline(time.Now().Add(time.Second))
		n, err := c.Write(b[sent:])
		sent += n
		switch {
		case err == nil:
			return sent, nil
		case !errors.Is(err, os.ErrDeadlineExceeded):
			return sent, err
		case ctx.Err() != nil:
			return sent, errSlow
		}
	}
}

// deafen is for a write that failed: Xray has closed the stream. What it
// had sent before is still to be read, and the download ends with it; a
// session without one ends here.
func (s *Server) deafen(name, id string, x *session) {
	x.mu.Lock()
	x.deaf = true
	s.drop(x)
	x.signal()
	got := x.got
	x.mu.Unlock()
	if !got {
		s.end(name, id, x)
	}
}

// watch ends a session that has no GET, or holds pieces behind one that does
// not come, in Orphan. x.mu is held.
func (s *Server) watch(x *session) {
	if x.over || !x.got || x.left {
		return
	}
	_, next := x.held[x.next]
	if gap := len(x.held) > 0 && !next && !x.reading[x.next] && !x.writing; gap {
		x.reap.Reset(s.lim.Orphan)
	} else {
		x.reap.Stop()
	}
}

// write gives Xray the pieces that are next, by one goroutine at a time.
func (s *Server) write(name, id string, x *session) {
	x.mu.Lock()
	defer x.mu.Unlock()
	if x.writing || x.conn == nil {
		return
	}
	for !x.over && !x.deaf {
		b, ok := x.held[x.next]
		if !ok {
			break
		}
		x.writing = true
		conn, rest := x.conn, b[min(x.off, len(b)):]
		x.mu.Unlock()
		_, err := conn.Write(rest)
		x.mu.Lock()
		x.writing = false
		if x.over {
			return
		}
		if err != nil {
			x.mu.Unlock()
			s.deafen(name, id, x)
			x.mu.Lock()
			return
		}
		delete(x.held, x.next)
		x.next, x.off = x.next+1, 0
		x.bytes -= len(b)
		s.put(x.u, len(b))
		x.signal()
	}
	s.watch(x)
}
