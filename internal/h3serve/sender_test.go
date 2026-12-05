package h3serve

import (
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
)

// stalling is a server's socket that drops what it sends while stall is
// set: a client that acknowledges nothing.
type stalling struct {
	net.PacketConn
	stall atomic.Bool
}

func (s *stalling) WriteTo(b []byte, a net.Addr) (int, error) {
	if s.stall.Load() {
		return len(b), nil
	}
	return s.PacketConn.WriteTo(b, a)
}

// newStalling is a server's socket of loopback that can stall.
func newStalling(t testing.TB) *stalling {
	t.Helper()
	raw, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	return &stalling{PacketConn: raw}
}

// serveStalling serves h with datagrams on pc, and gives a client's
// connection to it, whose QUIC takes datagrams; its HTTP/3 SETTINGS
// announce them unless noH3Datagrams. The connection takes 300 requests
// at once (the benchmarks' 256). The server ends with the test.
func serveStalling(t testing.TB, pc *stalling, h http.Handler, noH3Datagrams ...bool) *http3.ClientConn {
	t.Helper()
	cert := selfSigned(t)
	ctx, stop := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- Serve(ctx, pc, func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return &cert, nil }, h,
			Options{Idle: time.Minute, MaxStreams: 300, PendingStreams: 10, MaxHeaderBytes: 16 << 10, Datagrams: true})
	}()
	qc, err := quic.DialAddr(t.Context(), pc.LocalAddr().String(), &tls.Config{InsecureSkipVerify: true, //nolint:gosec // G402: the test's own server
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768}, NextProtos: []string{http3.NextProtoH3}},
		&quic.Config{EnableDatagrams: true, MaxIdleTimeout: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = qc.CloseWithError(0, "")
		stop()
		<-done
	})
	return (&http3.Transport{EnableDatagrams: len(noH3Datagrams) == 0 || !noH3Datagrams[0]}).NewClientConn(qc)
}

// connectUDP opens a connect-udp request on cc, and does not wait for its
// answer.
func connectUDP(t testing.TB, cc *http3.ClientConn) *http3.RequestStream {
	t.Helper()
	rs, err := cc.OpenRequestStream(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	req, _ := http.NewRequest(http.MethodConnect, "https://h3.test/x", nil)
	req.Proto = "connect-udp"
	if err := rs.SendRequestHeader(req); err != nil {
		t.Fatal(err)
	}
	return rs
}

// stall fills the connection's queue in quic-go with datagrams of st
// while the client acknowledges nothing, until the sender waits there:
// what it hears of stops growing. full is a datagram of a whole packet.
func stall(pc *stalling, st *Stream, full []byte, heard func() int) {
	pc.stall.Store(true)
	for i := range 400 {
		_, _ = st.SendDatagram(full, -i)
		time.Sleep(time.Millisecond)
	}
	for last := -1; last != heard(); {
		last = heard()
		time.Sleep(300 * time.Millisecond)
	}
}

// A request never waits for its datagrams, however stalled its connection:
// with quic-go's queue full and the sender waiting there, SendDatagram
// returns at once; the stream's queue keeps the newest StreamQueued, the
// oldest giving way, and counts what it dropped; its end drops the rest.
// "Too large" is told before anything is copied, from the limit learned of
// quic-go.
func TestSenderNeverWaits(t *testing.T) {
	pc := newStalling(t)
	type result struct {
		took             time.Duration
		kept             []int
		droppedBefore    int64
		queuedBefore     int // fillers still in the queue
		dropped, atClose int64
		limit            int
		tooLarge         bool
	}
	results := make(chan result, 1)
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		take, ok := Datagrams(r.Context(), w)
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		st := take()
		var mu sync.Mutex
		heard := 0
		st.OnSent(func(int) {
			mu.Lock()
			heard++
			mu.Unlock()
		})
		heardNow := func() int {
			mu.Lock()
			defer mu.Unlock()
			return heard
		}
		var res result
		res.limit = st.snd.limit()
		res.tooLarge, _ = st.SendDatagram(make([]byte, res.limit), 0) // the quarter stream ID too
		// Datagrams of a whole packet each: a probe quic-go sends while
		// nothing is acknowledged takes one or two, not a queue's worth.
		full := make([]byte, res.limit-len(st.qid))
		stall(pc, st, full, heardNow)
		res.droppedBefore = st.Dropped()
		st.mu.Lock()
		res.queuedBefore = st.n
		st.mu.Unlock()
		start := time.Now()
		for i := 1; i <= 200; i++ {
			if tooLarge, err := st.SendDatagram(full, i); tooLarge || err != nil {
				t.Errorf("marked %d: %v %v", i, tooLarge, err)
			}
		}
		res.took = time.Since(start)
		st.mu.Lock()
		for i := range st.n {
			res.kept = append(res.kept, st.ring[(st.head+i)%len(st.ring)].n)
		}
		st.mu.Unlock()
		res.dropped = st.Dropped()
		st.Reset()
		res.atClose = st.Dropped()
		results <- res
	})
	connectUDP(t, serveStalling(t, pc, h))
	var res result
	select {
	case res = <-results:
	case <-time.After(30 * time.Second):
		t.Fatal("the handler waited")
	}
	// IPv4: packets of 1250 bytes, less what QUIC takes.
	if res.limit <= 1100 || res.limit >= MaxPacketSize || !res.tooLarge {
		t.Errorf("the limit learned: %d; a datagram of it with its stream ID too large: %v", res.limit, res.tooLarge)
	}
	if res.took > 100*time.Millisecond {
		t.Errorf("200 datagrams queued in %v", res.took)
	}
	// The newest are kept, in order. The sender waits, but a probe of
	// quic-go's may still let a datagram or two go meanwhile.
	const slack = 4
	kept := len(res.kept)
	if kept < StreamQueued-slack || kept > StreamQueued || res.kept[kept-1] != 200 {
		t.Errorf("kept %v, want the newest %d", res.kept, StreamQueued)
	}
	for i := 1; i < kept; i++ {
		if res.kept[i] != res.kept[i-1]+1 {
			t.Errorf("kept %v: not the newest in order", res.kept)
			break
		}
	}
	// Every datagram queued is kept, or pushed one out: the fillers still
	// there, then the marked ones.
	if got, want := res.dropped-res.droppedBefore, int64(res.queuedBefore+200-kept); got < want-slack || got > want {
		t.Errorf("%d dropped of %d fillers and 200 marked, %d kept, want %d", got, res.queuedBefore, kept, want)
	}
	if got := res.atClose - res.dropped; got > int64(kept) || got < int64(kept)-slack {
		t.Errorf("%d dropped at the end, %d were kept", got, kept)
	}
}

// A request that ends while the connection's sender waits for good leaves
// nothing with it: its queue empties and it leaves the sender's turn,
// which holds the open requests only, however many came and went. (A
// stream that ended stayed in the turn until the sender came to it, which
// a stalled sender never does.)
func TestSenderForgetsEndedStreams(t *testing.T) {
	pc := newStalling(t)
	var snd *sender
	stalled := make(chan struct{})
	var first sync.Once
	ended := make(chan struct{}, 64)
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		take, ok := Datagrams(r.Context(), w)
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		st := take()
		full := make([]byte, st.snd.limit()-len(st.qid))
		isFirst := false
		first.Do(func() { isFirst = true })
		if isFirst {
			// The first stays open, and stalls the sender.
			var heard atomic.Int64
			st.OnSent(func(int) { heard.Add(1) })
			stall(pc, st, full, func() int { return int(heard.Load()) })
			snd = st.snd
			close(stalled)
			<-r.Context().Done()
			return
		}
		for range 3 {
			_, _ = st.SendDatagram(full, 0)
		}
		st.Reset()
		ended <- struct{}{}
	})
	cc := serveStalling(t, pc, h)
	connectUDP(t, cc)
	select {
	case <-stalled:
	case <-time.After(30 * time.Second):
		t.Fatal("not stalled")
	}
	const n = 50
	for range n {
		connectUDP(t, cc)
		select {
		case <-ended:
		case <-time.After(10 * time.Second):
			t.Fatal("a request did not end")
		}
	}
	snd.mu.Lock()
	inTurn := 0
	for d := snd.first; d != nil; d = d.next {
		inTurn++
	}
	snd.mu.Unlock()
	// The first, when it is not in the sender's hand.
	if inTurn > 1 {
		t.Errorf("%d streams in the sender's turn after %d ended, one open", inTurn, n)
	}
}

// The sender takes the requests' queues in turn, one datagram each: with
// two streams' queues full while it waits, what goes once the client
// acknowledges again alternates between them, and each queue drains to
// its end. (A sender that took from the back of the turn, or a stream
// that did not come back to it with datagrams left, would not.)
func TestSenderRoundRobin(t *testing.T) {
	pc := newStalling(t)
	var mu sync.Mutex
	var order []int // whose (1 or 2) each marked datagram the sender took was
	fillers := 0
	heard := func() int {
		mu.Lock()
		defer mu.Unlock()
		return len(order)
	}
	streams := make(chan *Stream, 2)
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		take, ok := Datagrams(r.Context(), w)
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		streams <- take()
		<-r.Context().Done()
	})
	cc := serveStalling(t, pc, h)
	connectUDP(t, cc)
	a := <-streams
	connectUDP(t, cc)
	b := <-streams
	for i, st := range []*Stream{a, b} {
		st.OnSent(func(n int) {
			mu.Lock()
			defer mu.Unlock()
			if n <= 0 {
				fillers++
				return
			}
			order = append(order, i+1)
		})
	}
	// The sender stalls on a's fillers; what is left of them goes, so
	// that a's queue holds the marked ones only.
	full := make([]byte, a.snd.limit()-len(a.qid))
	stall(pc, a, full, func() int {
		mu.Lock()
		defer mu.Unlock()
		return fillers
	})
	a.mu.Lock()
	for a.n > 0 {
		datagramBufs.Put(a.ring[a.head].d)
		a.ring[a.head] = queued{}
		a.head = (a.head + 1) % len(a.ring)
		a.n--
	}
	a.mu.Unlock()
	const each = 10
	for i := 1; i <= each; i++ {
		_, _ = a.SendDatagram(full, i)
	}
	for i := 1; i <= each; i++ {
		_, _ = b.SendDatagram(full, i)
	}
	pc.stall.Store(false)
	for end := time.Now().Add(20 * time.Second); heard() < 2*each && time.Now().Before(end); {
		time.Sleep(10 * time.Millisecond)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(order) < 2*each {
		t.Fatalf("%d of %d went: %v", len(order), 2*each, order)
	}
	// In turn: the same stream twice in a row only where the sender held
	// a filler of a's when it stalled.
	runs := 0
	for i := 1; i < len(order); i++ {
		if order[i] == order[i-1] {
			runs++
		}
	}
	if runs > 2 {
		t.Errorf("not in turn: %v", order)
	}
}

// The turn is a queue: streams come out in the order they came in, and a
// stream taken out of it (it ended) leaves from the front, the middle or
// the back without disturbing the others, once; taken out twice, or when
// the sender holds it, it changes nothing.
func TestSenderTurnList(t *testing.T) {
	snd := newSender()
	st := make([]*Stream, 5)
	for i := range st {
		st[i] = &Stream{}
		snd.push(st[i])
	}
	snd.remove(st[2]) // the middle
	snd.remove(st[0]) // the front
	snd.remove(st[4]) // the back
	snd.remove(st[2]) // again
	held := snd.next()
	snd.remove(held) // the sender holds it
	snd.push(st[0])
	var got []*Stream
	got = append(got, held)
	for snd.first != nil {
		got = append(got, snd.next())
	}
	if want := []*Stream{st[1], st[3], st[0]}; !slices.Equal(got, want) {
		t.Fatalf("the turn gave %v, want %v", got, want)
	}
	if snd.last != nil {
		t.Fatal("the turn's last left behind")
	}
	for i, d := range st {
		if d.listed || d.prev != nil || d.next != nil {
			t.Errorf("stream %d still linked", i)
		}
	}
}

// A client whose QUIC takes datagrams but whose HTTP/3 SETTINGS do not
// announce them gets no stream of datagrams: no HTTP datagram may be sent
// to it (RFC 9297 §2.1.1). (The transport parameter alone does not do.)
func TestDatagramsNeedSettings(t *testing.T) {
	got := make(chan bool, 1)
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, ok := Datagrams(r.Context(), w)
		got <- ok
		w.WriteHeader(http.StatusNotFound)
	})
	connectUDP(t, serveStalling(t, newStalling(t), h, true))
	select {
	case ok := <-got:
		if ok {
			t.Fatal("a stream of datagrams for a client without SETTINGS_H3_DATAGRAM")
		}
	case <-time.After(SettingsWait + 5*time.Second):
		t.Fatal("no answer")
	}
}
