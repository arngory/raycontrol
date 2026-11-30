package dohconn

import (
	"bytes"
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
)

// settledHeld is the heap held above before, measured again until it is
// at most bound or 3 s have passed, the least of the measurements: what
// connections closed for others let go (their goroutines end, their
// buffers become garbage) takes a moment on a busy CI runner, where once
// 33,712 KiB were still held at the first look; a hold that is real does
// not go away.
func settledHeld(before, bound int64) int64 {
	held := heapNow() - before
	for deadline := time.Now().Add(3 * time.Second); held > bound && time.Now().Before(deadline); {
		time.Sleep(100 * time.Millisecond)
		held = min(held, heapNow()-before)
	}
	return held
}

// heapNow is the process's heap and stacks in use, after two GCs.
func heapNow() int64 {
	runtime.GC()
	runtime.GC()
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	return int64(m.HeapInuse + m.StackInuse) //nolint:gosec // G115: a test's heap
}

// hpackField is a header field as a literal never indexed with a new
// name (RFC 7541 §6.2.3), its value of n bytes, without Huffman: what the
// server decodes is what was sent.
func hpackField(name string, value []byte) []byte {
	var b []byte
	b = append(b, 0x10)
	b = hpackInt(b, 7, uint64(len(name)))
	b = append(b, name...)
	b = hpackInt(b, 7, uint64(len(value)))
	return append(b, value...)
}

// hpackInt appends n as an HPACK integer of an n-bit prefix (§5.1), the
// prefix's flags 0.
func hpackInt(b []byte, prefix uint, n uint64) []byte {
	limit := uint64(1)<<prefix - 1
	if n < limit {
		return append(b, byte(n))
	}
	b = append(b, byte(limit))
	for n -= limit; n >= 128; n >>= 7 {
		b = append(b, byte(n%128+128))
	}
	return append(b, byte(n))
}

// holdingConn is an HTTP/2 connection that holds of the server what one
// without a token may until its idle time: a frame of an unknown type of
// the largest size the server takes (its read buffer), then a request's
// header block left without END_HEADERS, its fields to the header list's
// bound; with worst, what ConnHold counts: fields of "trailer" (which Go
// 1.27 counts against a budget of their own) as much again, and the start
// of a literal as long as a string may be, whose rest never comes (the
// hpack decoder keeps what came of it). It gives the connection, held
// open.
// holdingBlocks are holdingConn's header block, its trailers' fields and
// its unfinished literal, made once: the measurements count no client's
// garbage.
var holdingBlocks = sync.OnceValue(func() (b struct{ block, trailers, lit []byte }) {
	var block, trailers, lit []byte
	const list = http.DefaultMaxHeaderBytes + 320 // the server's SETTINGS_MAX_HEADER_LIST_SIZE
	var enc bytes.Buffer
	he := hpack.NewEncoder(&enc)
	for _, f := range []hpack.HeaderField{{Name: ":method", Value: "GET"}, {Name: ":scheme", Value: "https"},
		{Name: ":authority", Value: "doh.test"}, {Name: ":path", Value: "/"}} {
		_ = he.WriteField(f)
	}
	block = enc.Bytes()
	value := []byte(strings.Repeat("a", 4000))
	fieldSize := len("x-a") + len(value) + 32
	for range (list - 200) / fieldSize {
		block = append(block, hpackField("x-a", value)...)
	}
	tSize := len("trailer") + len(value) + 32
	for range (list - 200) / tSize {
		trailers = append(trailers, hpackField("trailer", value)...)
	}
	lit = hpackInt(append(hpackInt([]byte{0x10}, 7, 3), "x-b"...), 7, list)
	lit = append(lit, make([]byte, list-200)...)
	b.block, b.trailers, b.lit = block, trailers, lit
	return b
})

// frame1M is holdingConn's frame of an unknown type, made once.
var frame1M = make([]byte, 1<<20)

func holdingConn(t *testing.T, addr string, worst bool) net.Conn {
	t.Helper()
	c, err := tls.Dial("tcp", addr, clientTLS("h2"))
	if err != nil {
		t.Fatal(err)
	}
	_ = c.SetDeadline(time.Now().Add(30 * time.Second))
	if _, err := io.WriteString(c, http2.ClientPreface); err != nil {
		t.Fatal(err)
	}
	fr := http2.NewFramer(c, c)
	if err := fr.WriteSettings(); err != nil {
		t.Fatal(err)
	}
	const frame = 1 << 20 // the server's SETTINGS_MAX_FRAME_SIZE
	if err := fr.WriteRawFrame(0xfa, 0, 0, frame1M); err != nil {
		t.Fatal(err)
	}
	hb := holdingBlocks()
	block, trailers, lit := hb.block, hb.trailers, hb.lit
	// The first fragment, then the trailers' fields, each in frames the
	// server takes.
	write := func(first bool, frag []byte) {
		t.Helper()
		var err error
		if first {
			err = fr.WriteHeaders(http2.HeadersFrameParam{StreamID: 1, BlockFragment: frag, EndStream: true})
		} else {
			err = fr.WriteContinuation(1, false, frag)
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	for i := 0; i < len(block); i += frame {
		write(i == 0, block[i:min(i+frame, len(block))])
	}
	if !worst {
		return c
	}
	for i := 0; i < len(trailers); i += frame {
		write(false, trailers[i:min(i+frame, len(trailers))])
	}
	// What is left of both budgets is 6626 bytes: a fragment may be twice
	// that, and the decoder keeps a literal's start whatever its length.
	const step = 8 << 10
	for i := 0; i < len(lit); i += step {
		write(false, lit[i:min(i+step, len(lit))])
	}
	return c
}

// holdPer is what each of n connections that open makes the process hold,
// client and server together (the client's end is a few KiB of it), with
// one opened before for the pools of both; during runs while they are
// open.
func holdPer[C io.Closer](t *testing.T, n int, open func() C, during func()) int64 {
	t.Helper()
	conns := []C{open()}
	defer func() {
		for _, c := range conns {
			c.Close()
		}
	}()
	time.Sleep(200 * time.Millisecond)
	before := heapNow()
	for range n {
		conns = append(conns, open())
	}
	time.Sleep(500 * time.Millisecond)
	per := (heapNow() - before) / int64(n)
	during()
	return per
}

// unbounded are sizes no test here reaches.
var unbounded = Sizes{Held: 1 << 30, Budget: 1 << 40, Handshakes: 1 << 20, Queue: 1 << 20, Promoted: 1 << 20, Initials: 1 << 20}

// TestConnHold measures what an HTTP/2 connection without a token holds
// at worst (holdingConn with worst): under ConnHold. What it holds without
// the trailers and the literal is logged. Under the race detector too,
// which CI runs: the hold is buffers of a MiB, which it does not make
// larger (5201-5261 KiB with it).
func TestConnHold(t *testing.T) {
	if testing.Short() {
		t.Skip("a measurement: not with -short")
	}
	const n = 24
	for _, worst := range []bool{false, true} {
		p := New(unbounded, nil)
		addr := serveH2(t, p, http.NotFoundHandler())
		per := holdPer(t, n, func() net.Conn { return holdingConn(t, addr, worst) }, func() {
			if st := p.Stats(); st.Strangers != n+1 || st.Handshakes != 0 {
				t.Errorf("%d strangers and %d handshakes, want %d and none", st.Strangers, st.Handshakes, n+1)
			}
		})
		t.Logf("worst %v: %d KiB a connection (ConnHold is %d KiB)", worst, per>>10, ConnHold>>10)
		if worst && per > ConnHold {
			t.Errorf("a connection without a token holds %d KiB, more than ConnHold (%d KiB)", per>>10, ConnHold>>10)
		}
	}
}

// clientHello is a ClientHello of a DoH client (X25519MLKEM768, h2): one
// TLS record, as it goes on the wire.
func clientHello(t *testing.T) []byte {
	t.Helper()
	a, b := net.Pipe()
	defer a.Close()
	go func() {
		_ = tls.Client(b, clientTLS("h2")).Handshake()
		b.Close()
	}()
	head := make([]byte, 5)
	if _, err := io.ReadFull(a, head); err != nil {
		t.Fatal(err)
	}
	rec := make([]byte, int(head[3])<<8|int(head[4]))
	if _, err := io.ReadFull(a, rec); err != nil {
		t.Fatal(err)
	}
	return append(head, rec...)
}

// silentConn connects and sends nothing: a handshake that never begins,
// until net/http's deadline (ReadHeaderTimeout).
func silentConn(t *testing.T, addr string) net.Conn {
	t.Helper()
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// stalledHandshake sends the server a ClientHello and nothing after: the
// server sends its flight and waits for the client's Finished, until
// net/http's deadline (ReadHeaderTimeout).
func stalledHandshake(t *testing.T, addr string, hello []byte) net.Conn {
	t.Helper()
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Write(hello); err != nil {
		t.Fatal(err)
	}
	return c
}

// TestHandshakeHold measures what a TLS handshake that does not finish
// holds of the server: under HandshakeHold. The client is a socket that
// sent a ClientHello, a KiB of its own.
func TestHandshakeHold(t *testing.T) {
	if testing.Short() || raceDetector {
		t.Skip("a measurement: not with -short or -race")
	}
	const n = 200
	p := New(unbounded, nil)
	addr := serveH2(t, p, http.NotFoundHandler())
	hello := clientHello(t)
	per := holdPer(t, n, func() net.Conn { return stalledHandshake(t, addr, hello) }, func() {
		// Past the server's flight a handshake has its place (TLSConfig):
		// a stranger, whose client never sends its Finished.
		if st := p.Stats(); st.Handshakes+st.Strangers != n+1 {
			t.Errorf("%d handshakes and %d strangers, want %d", st.Handshakes, st.Strangers, n+1)
		}
	})
	t.Logf("%d KiB a handshake (HandshakeHold is %d KiB)", per>>10, HandshakeHold>>10)
	if per > HandshakeHold {
		t.Errorf("a handshake that does not finish holds %d KiB, more than HandshakeHold (%d KiB)", per>>10, HandshakeHold>>10)
	}
}

// With the pool, connections without a token hold no more than the
// budget: three times as many as it takes come, each holding what
// ConnHold counts, older ones out (the pool's Young is short here), and
// what the process holds after is D and a margin of 8 MiB (the clients'
// ends, a few KiB each, and what the GC has not given back of those
// closed; without the pool, 62 MiB). Handshakes that never begin past
// Sizes.Handshakes wait, Sizes.Queue of them, and the others are closed:
// six times as many as it takes hold Handshakes × HandshakeHold and 1 MiB,
// and those that waited are closed after Young.
func TestPoolHeap(t *testing.T) {
	if testing.Short() || raceDetector {
		t.Skip("a measurement: not with -short or -race")
	}
	const strangers, handshakes = 4, 64
	const margin, hsMargin = 8 << 20, 1 << 20
	sizes := Sizes{Initials: 1000, Held: 1 << 30, Budget: strangers * ConnHold, Handshakes: handshakes, Queue: handshakes, Promoted: 100}
	t.Run("strangers", func(t *testing.T) {
		p := New(sizes, nil)
		p.young = 20 * time.Millisecond
		addr := serveH2(t, p, http.NotFoundHandler())
		// One first, on a server of its own: what both sides' pools keep.
		warm := holdingConn(t, serveH2(t, New(sizes, nil), http.NotFoundHandler()), true)
		time.Sleep(200 * time.Millisecond)
		before := heapNow()
		var conns []net.Conn
		for range 3 * strangers {
			conns = append(conns, holdingConn(t, addr, true))
			time.Sleep(2 * p.young)
		}
		time.Sleep(500 * time.Millisecond)
		held := settledHeld(before, sizes.Budget+margin)
		st := p.Stats()
		t.Logf("%d connections: %d strangers, %d closed for others, %d refused; %d KiB held (D %d KiB)",
			len(conns), st.Strangers, st.Evicted, st.Refused, held>>10, sizes.Budget>>10)
		if st.Strangers > strangers || held > sizes.Budget+margin {
			t.Errorf("%d strangers holding %d KiB, past D (%d KiB) and the margin", st.Strangers, held>>10, sizes.Budget>>10)
		}
		for _, c := range conns {
			c.Close()
		}
		warm.Close()
	})
	t.Run("handshakes", func(t *testing.T) {
		p := New(sizes, nil)
		p.queue = 500 * time.Millisecond
		addr := serveH2(t, p, http.NotFoundHandler())
		before := heapNow()
		var conns []net.Conn
		for range 6 * handshakes {
			conns = append(conns, silentConn(t, addr))
		}
		eventually(t, "the handshakes taken", func() bool {
			st := p.Stats()
			return st.Handshakes+st.Queued+int(st.Refused) == len(conns)
		})
		held := heapNow() - before
		st := p.Stats()
		bound := int64(handshakes*HandshakeHold) + hsMargin
		t.Logf("%d handshakes: %d taken, %d waiting, %d closed; %d KiB held (%d × HandshakeHold is %d KiB)",
			len(conns), st.Handshakes, st.Queued, st.Refused, held>>10, handshakes, handshakes*HandshakeHold>>10)
		if st.Handshakes > handshakes || st.Queued > handshakes || st.Strangers != 0 || held > bound {
			t.Errorf("%+v holding %d KiB, past %d KiB", st, held>>10, bound>>10)
		}
		eventually(t, "those that waited closed", func() bool {
			st := p.Stats()
			return st.Queued == 0 && st.Refused == int64(len(conns)-handshakes)
		})
		for _, c := range conns {
			c.Close()
		}
	})
}

// closerFunc is a func as an io.Closer.
type closerFunc func() error

func (f closerFunc) Close() error { return f() }

// TestPromotedHold measures what an idle promoted connection holds, client
// and server together, after one answered query: under PromotedHold, the
// price the pool counts a promoted connection at, which is about twice the
// measurement (HTTP/2 62-128 KiB, HTTP/3 134-199 KiB). HTTP/2 and HTTP/3.
func TestPromotedHold(t *testing.T) {
	if testing.Short() || raceDetector {
		t.Skip("a measurement: not with -short or -race")
	}
	const n = 24
	for _, proto := range []string{"h2", "h3"} {
		p := New(unbounded, nil)
		h, _, set := dohHandler(t, p)
		var tokens []string
		for i := range n + 1 {
			tokens = append(tokens, tokenN(i+1)) // one a connection: PerToken is not reached
		}
		set(tokens...)
		next := 0
		var addr string
		if proto == "h2" {
			addr = serveH2(t, p, h)
		} else {
			addr = serveH3(t, p, h)
		}
		open := func() io.Closer {
			var rt http.RoundTripper
			base := "https://" + addr
			var closeRT func()
			if proto == "h2" {
				tr := &http.Transport{ForceAttemptHTTP2: true, TLSClientConfig: clientTLS("h2"), MaxConnsPerHost: 1}
				rt, closeRT = tr, tr.CloseIdleConnections
			} else {
				tr := h3Client(t, addr)
				rt, closeRT, base = tr, func() { _ = tr.Close() }, "https://doh.test"
			}
			next++
			if code, err := queryAs(rt, base, 7, tokens[next-1]); err != nil || code != http.StatusOK {
				t.Fatalf("%s: %d %v", proto, code, err)
			}
			return closerFunc(func() error { closeRT(); return nil })
		}
		per := holdPer(t, n, open, func() {
			if st := p.Stats(); st.Promoted != n+1 {
				t.Errorf("%s: %+v, want %d promoted", proto, st, n+1)
			}
		})
		t.Logf("%s: %d KiB an idle promoted connection (PromotedHold is %d KiB)", proto, per>>10, PromotedHold>>10)
		if per > PromotedHold {
			t.Errorf("%s: an idle promoted connection holds %d KiB, more than PromotedHold (%d KiB)", proto, per>>10, PromotedHold>>10)
		}
	}
}

// A connection whose handshake ends without a place waits in its
// handshake's last step: nothing of what its client sends is read, not a
// frame of a MiB; only once it has a place, or is closed, does net/http
// read it. Here five come at once with room for one: all begin their
// handshakes, one has the place, four wait. They begin them before any
// sends its ClientHello: once the first has its place, D is full and there
// is no room for a handshake to begin (Listener), so one taken later waits
// in the queue, its ClientHello unread, and never comes to the last step.
func TestWaitReadsNothing(t *testing.T) {
	if testing.Short() || raceDetector {
		t.Skip("a measurement: not with -short or -race")
	}
	const waiting = 4
	p := New(Sizes{Initials: 1000, Held: 1 << 30, Budget: 2 * ConnHold, Handshakes: 100, Queue: 100, Promoted: 100}, nil)
	p.young, p.queue = 3*time.Second, 3*time.Second
	addr := serveH2(t, p, http.NotFoundHandler())
	holder, err := tls.Dial("tcp", addr, clientTLS("h2"))
	if err != nil {
		t.Fatal(err)
	}
	defer holder.Close()
	eventually(t, "a stranger", func() bool { return p.Stats().Strangers == 1 })
	holdingBlocks() // the client's buffers, before the count
	before := heapNow()
	var conns []net.Conn
	defer func() {
		for _, c := range conns {
			c.Close()
		}
	}()
	for range waiting + 1 {
		conns = append(conns, silentConn(t, addr))
	}
	eventually(t, "the newcomers' handshakes begun", func() bool { return p.Stats().Handshakes == waiting+1 })
	for _, nc := range conns {
		go func() {
			c := tls.Client(nc, clientTLS("h2"))
			if c.Handshake() == nil {
				fr := http2.NewFramer(c, c)
				_, _ = io.WriteString(c, http2.ClientPreface)
				_ = fr.WriteSettings()
				_ = fr.WriteRawFrame(0xfa, 0, 0, frame1M)
			}
		}()
	}
	eventually(t, "the newcomers waiting", func() bool { return p.Stats().Strangers == 2+waiting })
	time.Sleep(time.Second)
	held := heapNow() - before
	t.Logf("%d connections waiting with a frame of a MiB each sent: %d KiB held", waiting, held>>10)
	if held > (1<<20)+waiting<<20/2 { // the one placed may read its frame
		t.Errorf("%d KiB held by %d connections waiting: their frames were read", held>>10, waiting)
	}
}

// firstInitials are the first datagrams of n QUIC clients of DoH3 (each a
// new connection, X25519MLKEM768: its ClientHello takes two Initials, this
// is the first), caught on a socket that answers nothing.
func firstInitials(t *testing.T, n int) [][]byte {
	t.Helper()
	var out [][]byte
	buf := make([]byte, 2048)
	for range n {
		// A sink of its own: the client's second Initial stays in it.
		sink, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		udp, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		tr := &quic.Transport{Conn: udp}
		ctx, cancel := context.WithCancel(context.Background())
		go func() { _, _ = tr.Dial(ctx, sink.LocalAddr(), clientTLS("h3"), &quic.Config{}) }()
		_ = sink.SetReadDeadline(time.Now().Add(5 * time.Second))
		m, _, err := sink.ReadFrom(buf)
		cancel()
		_ = tr.Close()
		sink.Close()
		if err != nil {
			t.Fatal(err)
		}
		if m < minInitial || !isInitial(buf[:m]) {
			t.Fatalf("a client's first datagram of %d bytes is no Initial", m)
		}
		out = append(out, append([]byte(nil), buf[:m]...))
	}
	return out
}

// TestPreAcceptHold measures what a QUIC connection holds of the server
// before its accept, made by a client's first Initial alone (the rest of
// its ClientHello never comes, and quic-go keeps it for its handshake idle
// time): under PreAcceptHold. All the Initials come from one socket, a
// connection each.
func TestPreAcceptHold(t *testing.T) {
	if testing.Short() || raceDetector {
		t.Skip("a measurement: not with -short or -race")
	}
	const n = 200
	p := New(unbounded, nil)
	addr := serveH3(t, p, http.NotFoundHandler())
	raddr, _ := net.ResolveUDPAddr("udp", addr)
	hellos := firstInitials(t, n+1)
	from, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer from.Close()
	if _, err := from.WriteTo(hellos[0], raddr); err != nil { // the server's pools
		t.Fatal(err)
	}
	time.Sleep(200 * time.Millisecond)
	before := heapNow()
	for _, h := range hellos[1:] {
		if _, err := from.WriteTo(h, raddr); err != nil {
			t.Fatal(err)
		}
	}
	time.Sleep(500 * time.Millisecond)
	per := (heapNow() - before) / n
	t.Logf("%d KiB a connection before its accept (PreAcceptHold is %d KiB)", per>>10, PreAcceptHold>>10)
	if per > PreAcceptHold {
		t.Errorf("a connection before its accept holds %d KiB, more than PreAcceptHold (%d KiB)", per>>10, PreAcceptHold>>10)
	}
	if st := p.Stats(); st.Strangers != 0 || st.Dropped != 0 {
		t.Errorf("%+v: connections accepted, or Initials dropped", st)
	}
}
