package naive

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/arngory/raycontrol/internal/attest"
)

// DialConfirmed (the relay's entry): every TCP attempt of a stream goes
// through it with the confirmation its connection holds for the stream's
// user; a stream of a connection without one dials nothing and gets the
// honest connect's "denied", as a destination the policy does not let out.
func TestDialConfirmed(t *testing.T) {
	overProtos(t, func(t *testing.T) {
		var mu sync.Mutex
		var got []Confirmation
		var addrs []netip.AddrPort
		e := newAttestEnv(t, func(s *Server) {
			s.Dial = nil
			s.Allow = func(netip.Addr) bool { return true }
			s.DialConfirmed = func(_ context.Context, conf Confirmation, a netip.AddrPort) (net.Conn, error) {
				mu.Lock()
				got, addrs = append(got, conf), append(addrs, a)
				mu.Unlock()
				c, peer := net.Pipe()
				go func() { _, _ = io.Copy(io.Discard, peer); peer.Close() }()
				return c, nil
			}
		})
		calls := func() ([]Confirmation, []netip.AddrPort) {
			mu.Lock()
			defer mu.Unlock()
			return append([]Confirmation(nil), got...), append([]netip.AddrPort(nil), addrs...)
		}
		d := newDevice(t)
		e.fa.register("u5", d, true)
		// consider without deny: an untagged stream is let on, and finds no
		// confirmation to dial under.
		resp, _, err := e.connect(e.tr, "192.0.2.1:443", req{ack: true})
		if err != nil {
			t.Fatal(err)
		}
		if resp.StatusCode != 502 || resp.Header.Get(AckHeader) != ackDenied {
			t.Fatalf("unconfirmed: %s %q; want 502 %q", resp.Status, resp.Header.Get(AckHeader), ackDenied)
		}
		if c, _ := calls(); len(c) != 0 {
			t.Fatalf("dialed %d times without a confirmation", len(c))
		}
		if st := e.prove(e.tr, "pw", d.good(t)); st != attest.StatusOK {
			t.Fatalf("status %#x", st)
		}
		resp, _, err = e.connect(e.tr, "192.0.2.1:443", req{tag: "plain", ack: true})
		wantPass(t, "confirmed", resp, err)
		c, a := calls()
		if len(c) != 1 || c[0].Key != d.id || a[0] != netip.MustParseAddrPort("192.0.2.1:443") {
			t.Fatalf("dialed %v to %v; want once, under %x", c, a, d.id[:4])
		}
		// Another user's stream on the same connection holds no
		// confirmation of its own.
		resp, _, err = e.connect(e.tr, "192.0.2.1:443", req{pw: "pw6", ack: true})
		if err != nil {
			t.Fatal(err)
		}
		if resp.StatusCode != 502 || resp.Header.Get(AckHeader) != ackDenied {
			t.Fatalf("another user's stream: %s %q", resp.Status, resp.Header.Get(AckHeader))
		}
		if c, _ := calls(); len(c) != 1 {
			t.Fatalf("dialed %d times", len(c))
		}
		// The key gone: the confirmation no longer stands.
		e.fa.forget(d)
		resp, _, err = e.connect(e.tr, "192.0.2.1:443", req{ack: true})
		if err != nil {
			t.Fatal(err)
		}
		if resp.StatusCode != 502 {
			t.Fatalf("the key gone: %s", resp.Status)
		}
		if c, _ := calls(); len(c) != 1 {
			t.Fatalf("dialed %d times", len(c))
		}
	})
}

// anyAlive is a Prover whose confirmations stand whoever asks, as the
// entry's helper client's: the user is the server's to check.
type anyAlive struct{ Prover }

func (anyAlive) Alive(int64, Confirmation) bool { return true }

// A confirmation is its user's: another user's stream on the same
// connection does not dial under it, though the Prover would say it
// stands (the entry's helper client does not know users).
func TestDialConfirmedUser(t *testing.T) {
	overProtos(t, func(t *testing.T) {
		var mu sync.Mutex
		dials := 0
		e := newAttestEnv(t, func(s *Server) {
			s.Dial = nil
			s.Allow = func(netip.Addr) bool { return true }
			s.Prover = anyAlive{localProver{s}}
			s.DialConfirmed = func(context.Context, Confirmation, netip.AddrPort) (net.Conn, error) {
				mu.Lock()
				dials++
				mu.Unlock()
				c, peer := net.Pipe()
				go func() { _, _ = io.Copy(io.Discard, peer); peer.Close() }()
				return c, nil
			}
		})
		d := newDevice(t)
		e.fa.register("u5", d, true)
		if st := e.prove(e.tr, "pw", d.good(t)); st != attest.StatusOK {
			t.Fatalf("status %#x", st)
		}
		resp, _, err := e.connect(e.tr, "192.0.2.1:443", req{pw: "pw6", ack: true})
		if err != nil {
			t.Fatal(err)
		}
		mu.Lock()
		n := dials
		mu.Unlock()
		if resp.StatusCode != 502 || n != 0 {
			t.Fatalf("u6's stream on u5's confirmed connection: %s, %d dials", resp.Status, n)
		}
	})
}

// The session's refusals (the entry's helper: 0x05, 0x06): with niko-ack,
// 403 attest-required and 429; the session ended drops the connection's
// confirmation, so that its next tagged stream is refused before any dial;
// neither tries another address.
func TestDialConfirmedSession(t *testing.T) {
	overProtos(t, func(t *testing.T) {
		var mu sync.Mutex
		dials := 0
		var answer error
		e := newAttestEnv(t, func(s *Server) {
			s.Dial = nil
			s.Allow = func(netip.Addr) bool { return true }
			s.DialConfirmed = func(context.Context, Confirmation, netip.AddrPort) (net.Conn, error) {
				mu.Lock()
				defer mu.Unlock()
				dials++
				return nil, answer
			}
			// Two addresses of one family and one of the other: a session's
			// refusal tries one.
			s.Resolve = func(context.Context, string) ([]netip.Addr, error) {
				return []netip.Addr{netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.2"),
					netip.MustParseAddr("2001:db8::1")}, nil
			}
		})
		set := func(err error) {
			mu.Lock()
			answer, dials = err, 0
			mu.Unlock()
		}
		count := func() int {
			mu.Lock()
			defer mu.Unlock()
			return dials
		}
		d := newDevice(t)
		e.fa.register("u5", d, true)
		if st := e.prove(e.tr, "pw", d.good(t)); st != attest.StatusOK {
			t.Fatalf("status %#x", st)
		}
		set(fmt.Errorf("helper: %w", ErrSessionLimit))
		resp, _, err := e.connect(e.tr, "two.example:443", req{tag: "plain", ack: true})
		if err != nil {
			t.Fatal(err)
		}
		if resp.StatusCode != 429 || count() != 1 {
			t.Fatalf("at the session's limit: %s, %d dials; want 429 after one", resp.Status, count())
		}
		set(fmt.Errorf("helper: %w", ErrNoHelper))
		resp, _, err = e.connect(e.tr, "two.example:443", req{tag: "plain", ack: true})
		if err != nil {
			t.Fatal(err)
		}
		if resp.StatusCode != http.StatusServiceUnavailable || resp.Header.Get(AckHeader) != "" || resp.Header.Get("Padding") == "" || count() != 1 {
			t.Fatalf("no helper: %s %v, %d dials; want 503 with no niko-ack after one", resp.Status, resp.Header, count())
		}
		set(fmt.Errorf("helper: %w", ErrSessionEnded))
		resp, _, err = e.connect(e.tr, "two.example:443", req{tag: "plain", ack: true})
		if err != nil {
			t.Fatal(err)
		}
		wantRefused(t, "the session ended", resp, refusedAttestRequired)
		if count() != 1 {
			t.Fatalf("%d dials; want one", count())
		}
		resp, _, err = e.connect(e.tr, "192.0.2.1:443", req{tag: "plain"})
		if err != nil {
			t.Fatal(err)
		}
		wantRefused(t, "the next stream", resp, refusedAttestRequired)
		if count() != 1 {
			t.Fatalf("the next stream dialed: %d", count())
		}
	})
}

// A connect-udp request of a server whose confirmed streams another
// process carries (the relay's entry): its one socket is that process's,
// under the connection's confirmation, never one of the server's own. The
// session's refusals are a CONNECT's: 403 attest-required, after which the
// connection is confirmed no more, and 429; any other is 503. The socket's
// end resets the request.
func TestSocketConfirmed(t *testing.T) {
	fa := &fakeAttest{}
	fa.setPolicy(nil)
	d := newDevice(t)
	fa.register("u5", d, true)
	echo := udpEcho(t)
	var mu sync.Mutex
	var answer error
	var sockets []*endedSocket
	var confs []Confirmation
	h, c := udpServer(t, func(h *Server) {
		h.Attest = fa
		h.Prover = anyAlive{localProver{h}}
		h.udpSocket = func(context.Context) (*net.UDPConn, error) {
			t.Error("a socket of the server's own")
			return nil, errors.New("no")
		}
		h.DialConfirmed = func(context.Context, Confirmation, netip.AddrPort) (net.Conn, error) { return nil, errNotConfirmed }
		h.SocketConfirmed = func(ctx context.Context, conf Confirmation) (UDPSocket, error) {
			mu.Lock()
			defer mu.Unlock()
			confs = append(confs, conf)
			if answer != nil {
				return nil, fmt.Errorf("helper: %w", answer)
			}
			u, err := ListenUDP(ctx)
			if err != nil {
				return nil, err
			}
			s := &endedSocket{UDPConn: u}
			sockets = append(sockets, s)
			return s, nil
		}
	})
	calls := func(err error) int {
		mu.Lock()
		defer mu.Unlock()
		answer = err
		return len(confs)
	}
	open := func(pw, tag string) *udpReq {
		o := udpRequestOf{password: pw}
		if tag != "" {
			o.header = http.Header{AppSetHeader: {tag}}
		}
		return c.open(o)
	}
	// Let on without a confirmation (no gate here): no socket at all.
	if q := open("", ""); q.resp.StatusCode != http.StatusForbidden || q.resp.Header.Get(RefusedHeader) != refusedAttestRequired {
		t.Fatalf("not confirmed: %s", q.resp.Status)
	}
	if st := proveH3(t, c.cc, "pw", d); st != attest.StatusOK {
		t.Fatalf("status %#x", st)
	}
	// Another user on the same connection: not its confirmation.
	if q := open("other", ""); q.resp.StatusCode != http.StatusForbidden || calls(nil) != 0 {
		t.Fatalf("u6 on u5's confirmed connection: %s", q.resp.Status)
	}
	q := open("", "plain")
	if q.resp.StatusCode != http.StatusOK {
		t.Fatalf("confirmed: %s", q.resp.Status)
	}
	q.send(udpDest(echo), []byte("hi"))
	if g := q.recv(); string(g.data) != "hi" || g.from != echo {
		t.Fatalf("%q from %v", g.data, g.from)
	}
	mu.Lock()
	if confs[0].Key != d.id {
		t.Errorf("under the confirmation %+v", confs[0])
	}
	s := sockets[0]
	mu.Unlock()
	// The session's end closes the socket: the request resets.
	s.end.Store(true)
	_ = s.Close()
	if err := q.ended(); !isReset(err) {
		t.Fatalf("the socket ended: %v", err)
	}
	calls(ErrSessionLimit)
	if q := open("", "plain"); q.resp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("at the session's limit: %s", q.resp.Status)
	}
	calls(errors.New("down"))
	if q := open("", "plain"); q.resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("no socket: %s", q.resp.Status)
	}
	n := calls(ErrSessionEnded)
	for i := range 2 {
		// The second is refused before any socket is asked for.
		if q := open("", "plain"); q.resp.StatusCode != http.StatusForbidden || q.resp.Header.Get(RefusedHeader) != refusedAttestRequired {
			t.Fatalf("the session ended, request %d: %s", i, q.resp.Status)
		}
	}
	if got := calls(nil); got != n+1 {
		t.Fatalf("%d sockets asked for after the session's end, want 1", got-n)
	}
	// Places are given back, and what was refused is counted.
	if st := h.UDPStats(); st.Requests != 1 || st.Refused != 2 {
		t.Fatalf("%+v", st)
	}
	// DialConfirmed alone: none.
	h.SocketConfirmed = nil
	if _, err := h.openUDP(t.Context(), "u5"); err == nil {
		t.Fatal("a socket of the server's own")
	}
}

// endedSocket reads as the helper's when the session ends it.
type endedSocket struct {
	*net.UDPConn
	end atomic.Bool
}

func (s *endedSocket) ReadFromUDPAddrPort(b []byte) (int, netip.AddrPort, error) {
	n, from, err := s.UDPConn.ReadFromUDPAddrPort(b)
	if err != nil && s.end.Load() {
		err = ErrSessionEnded
	}
	return n, from, err
}
