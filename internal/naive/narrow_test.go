package naive

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/arngory/raycontrol/internal/relaydest"
)

// asked is a connection to a test's destination that says it is to the
// address the server asked for.
type asked struct {
	net.Conn
	to netip.AddrPort
}

func (a asked) RemoteAddr() net.Addr { return net.TCPAddrFromAddrPort(a.to) }
func (a asked) CloseWrite() error    { return a.Conn.(*net.TCPConn).CloseWrite() }

// narrowEnv is a server whose every stream is narrowed: the country is
// 192.0.2.0/24, an inside-only set has bank.test and 198.51.100.0/24. Its
// destinations greet when greet is set, and keep what they get.
type narrowEnv struct {
	*attestEnv
	mu     sync.Mutex
	dialed []netip.AddrPort
	got    []byte
	ended  bool // the destination saw a clean end
	closed chan struct{}
}

func newNarrowEnv(t *testing.T, greet string, wait time.Duration, more ...func(*Server)) *narrowEnv {
	t.Helper()
	n := &narrowEnv{closed: make(chan struct{}, 8)}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer func() { c.Close(); n.closed <- struct{}{} }()
				_, _ = io.WriteString(c, greet)
				b := make([]byte, 4096)
				for {
					k, err := c.Read(b)
					n.mu.Lock()
					n.got = append(n.got, b[:k]...)
					n.ended = n.ended || errors.Is(err, io.EOF)
					n.mu.Unlock()
					if err != nil {
						return
					}
				}
			}()
		}
	}()
	d := relaydest.NewDestinations([]string{"bank.test"}, []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24")},
		[]netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")})
	names := map[string][]string{"home.test": {"192.0.2.1"}, "far.test": {"203.0.113.1"}, "both.test": {"203.0.113.1", "192.0.2.7"},
		"bank.test": {"198.51.100.1"}, "local.test": {"127.0.0.1"}}
	n.attestEnv = newAttestEnv(t, func(s *Server) {
		s.Attest, s.Dial = nil, nil
		s.firstWait = wait
		s.Allow = func(a netip.Addr) bool { return !a.IsLoopback() }
		s.Resolve = func(_ context.Context, name string) ([]netip.Addr, error) {
			var out []netip.Addr
			for _, a := range names[strings.TrimSuffix(name, ".")] {
				out = append(out, netip.MustParseAddr(a))
			}
			if out == nil {
				return nil, &net.DNSError{Err: "no such host", Name: name, IsNotFound: true}
			}
			return out, nil
		}
		s.Gate = func(*http.Request, string, bool) (string, *relaydest.Destinations) { return "", d }
		// Class 1's way out: never a narrowed stream's.
		s.DialConfirmed = func(context.Context, Confirmation, netip.AddrPort) (net.Conn, error) {
			t.Error("a narrowed stream dialed by the helper")
			return nil, errNotConfirmed
		}
		s.dialAddr = func(ctx context.Context, a netip.AddrPort) (net.Conn, error) {
			n.mu.Lock()
			n.dialed = append(n.dialed, a)
			n.mu.Unlock()
			c, err := (&net.Dialer{}).DialContext(ctx, "tcp", ln.Addr().String())
			if err != nil {
				return nil, err
			}
			return asked{c, a}, nil
		}
		for _, m := range more {
			m(s)
		}
	})
	return n
}

func (n *narrowEnv) state() (dialed []netip.AddrPort, got string, ended bool) {
	n.mu.Lock()
	defer n.mu.Unlock()
	return slices.Clone(n.dialed), string(n.got), n.ended
}

// A narrowed stream's destination is decided before its 200: a 403 when
// none of its addresses is one it may have, with nothing dialed; of
// several, only those it may have are dialed.
func TestNarrowedDestination(t *testing.T) {
	overProtos(t, func(t *testing.T) {
		n := newNarrowEnv(t, "", 0)
		for _, target := range []string{"far.test:443", "203.0.113.1:443", "local.test:443", "127.0.0.1:443", "[2001:db8::1]:443"} {
			for _, ack := range []bool{false, true} {
				resp, _, err := n.connect(n.tr, target, req{ack: ack})
				if err != nil {
					t.Fatal(err)
				}
				wantRefused(t, target, resp, "policy")
			}
		}
		if d, _, _ := n.state(); len(d) != 0 {
			t.Fatalf("dialed %v", d)
		}
		// No answer of the resolver's is the dial's failure, as ever.
		resp, _, err := n.connect(n.tr, "none.test:443", req{ack: true})
		if err != nil || resp.StatusCode != http.StatusBadGateway {
			t.Fatalf("a name that does not resolve: %v %v", resp, err)
		}
		resp, _, err = n.connect(n.tr, "both.test:443", req{ack: true})
		wantPass(t, "a name with one address it may have", resp, err)
		if d, _, _ := n.state(); len(d) != 1 || d[0] != netip.MustParseAddrPort("192.0.2.7:443") {
			t.Fatalf("dialed %v", d)
		}
	})
}

// Nothing of a stream goes to its destination before its first bytes are
// known to name what it may have; what names another thing is reset, and
// what is let on arrives whole.
func TestNarrowedFirstBytes(t *testing.T) {
	overProtos(t, func(t *testing.T) {
		for _, c := range []struct {
			what, target string
			parts        []string
			end, pass    bool
		}{
			{"its own name", "home.test:80", []string{"GET / HTTP/1.1\r\nHost: home.test\r\n\r\n"}, false, true},
			{"in pieces", "home.test:80", []string{"GE", "T / HTTP/1.1\r\nHo", "st: home.test\r\n", "\r\nbody"}, false, true},
			{"a listed name", "home.test:80", []string{"GET / HTTP/1.1\r\nHost: a.bank.test\r\n\r\n"}, false, true},
			{"another name", "home.test:80", []string{"GET / HTTP/1.1\r\nHost: far.test\r\n\r\n"}, false, false},
			{"another name in pieces", "home.test:80", []string{"GET / HTTP/1.1\r\nHost: ", "far.test\r\n\r\n"}, false, false},
			{"another protocol", "home.test:22", []string{"SSH-2.0-x\r\n"}, false, true},
			{"a short word and the end", "home.test:79", []string{"QUIT"}, true, true},
			{"the country's address, any name", "192.0.2.9:80", []string{"GET / HTTP/1.1\r\nHost: far.test\r\n\r\n"}, false, true},
			{"a set's address, a listed name", "198.51.100.9:80", []string{"GET / HTTP/1.1\r\nHost: bank.test\r\n\r\n"}, false, true},
			{"a set's address, another name", "198.51.100.9:80", []string{"GET / HTTP/1.1\r\nHost: far.test\r\n\r\n"}, false, false},
			{"a set's address, no name", "198.51.100.9:22", []string{"SSH-2.0-x\r\n"}, false, false},
		} {
			n := newNarrowEnv(t, "", 0)
			resp, s, err := n.connect(n.tr, c.target, req{ack: true})
			wantPass(t, c.what, resp, err)
			for i, p := range c.parts {
				if _, err := s.Write([]byte(p)); err != nil && c.pass {
					t.Fatalf("%s: %v", c.what, err)
				}
				if i < len(c.parts)-1 {
					time.Sleep(20 * time.Millisecond)
					if _, got, _ := n.state(); got != "" {
						t.Fatalf("%s: %q passed on undecided", c.what, got)
					}
				}
			}
			if c.end {
				s.w.(io.Closer).Close()
			}
			if c.pass {
				want := strings.Join(c.parts, "")
				eventually(t, c.what+": the destination's bytes", func() bool { _, got, _ := n.state(); return got == want })
				continue
			}
			select {
			case <-n.closed:
			case <-time.After(5 * time.Second):
				t.Fatalf("%s: the destination still open", c.what)
			}
			if _, got, _ := n.state(); got != "" {
				t.Fatalf("%s: the destination got %q", c.what, got)
			}
			if _, err := io.Copy(io.Discard, resp.Body); err == nil {
				t.Fatalf("%s: the stream ended cleanly", c.what)
			}
		}
	})
}

// A destination that speaks first is heard at once; a client that began
// and does not go on is reset at its time, one that said nothing is not.
func TestNarrowedFirstWait(t *testing.T) {
	overProtos(t, func(t *testing.T) {
		n := newNarrowEnv(t, "220 hello\r\n", 100*time.Millisecond)
		resp, s, err := n.connect(n.tr, "home.test:25", req{ack: true})
		wantPass(t, "a stream", resp, err)
		b := make([]byte, 11)
		if _, err := io.ReadFull(s, b); err != nil || string(b) != "220 hello\r\n" {
			t.Fatalf("the destination's first word: %q %v", b, err)
		}
		time.Sleep(300 * time.Millisecond)
		select {
		case <-n.closed:
			t.Fatal("a silent client's stream ended")
		default:
		}
		if _, err := s.Write([]byte("GET / HTTP/1.1\r\nHost: ")); err != nil {
			t.Fatal(err)
		}
		select {
		case <-n.closed:
		case <-time.After(5 * time.Second):
			t.Fatal("an undecided stream outlived its time")
		}
		if _, got, _ := n.state(); got != "" {
			t.Fatalf("the destination got %q", got)
		}
		if _, err := io.Copy(io.Discard, resp.Body); err == nil {
			t.Fatal("the stream ended cleanly")
		}
	})
}

// A narrowed connect-udp request has a socket of this process's own, and
// each datagram's address is asked about; a name goes to the first of its
// addresses it may have.
func TestNarrowedUDP(t *testing.T) {
	n := newNarrowEnv(t, "", 0)
	n.h.SocketConfirmed = func(context.Context, Confirmation) (UDPSocket, error) {
		t.Error("a narrowed request's socket is the helper's")
		return nil, errNotConfirmed
	}
	_, d := n.h.Gate(nil, "", false)
	ctx := narrow(t.Context(), d)
	c, err := n.h.openUDP(ctx, "u5")
	if err != nil {
		t.Fatal(err)
	}
	c.Close()
	slot, _ := n.h.lim.uotTake("u5", func(error) {})
	defer n.h.lim.uotPut(slot)
	u := &uotStream{s: n.h, ctx: ctx, slot: slot, names: map[string]uotResolved{}}
	for a, want := range map[string]bool{"192.0.2.1": true, "198.51.100.1": true, "203.0.113.1": false, "127.0.0.1": false} {
		if _, ok := u.resolve(uotAddr{ip: netip.MustParseAddr(a), port: 53}); ok != want {
			t.Errorf("a datagram to %s: %v", a, ok)
		}
	}
	for name, want := range map[string]string{"both.test": "192.0.2.7", "bank.test": "198.51.100.1", "far.test": ""} {
		to, ok := u.resolve(uotAddr{name: name, port: 53})
		if ok != (want != "") || ok && to.Addr() != netip.MustParseAddr(want) {
			t.Errorf("a datagram to %s: %v %v", name, to, ok)
		}
	}
}

// The administrator's switch (relay-entry-v1 §9.2): a listed name goes to
// its record's addresses outside the country, only by a chain of the
// record's own CNAMEs, only to those addresses, and only when the first
// bytes name a listed name. Another name gets nothing by it.
func TestNarrowedListed(t *testing.T) {
	path := filepath.Join(t.TempDir(), "dest")
	file := &relaydest.File{Version: 1, Country: "zz", Suffixes: []string{"bank.test"},
		Nation:  []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")},
		Records: []relaydest.Record{{Suffixes: []string{"bank.test"}, CNAMEs: []string{"bank.edge.test"}, CDN: []string{"edge"}}},
		CDN:     map[string][]netip.Prefix{"edge": {netip.MustParsePrefix("203.0.113.0/24")}}}
	if err := relaydest.Write(path, file); err != nil {
		t.Fatal(err)
	}
	f, err := relaydest.Read(path)
	if err != nil {
		t.Fatal(err)
	}
	d := f.Destinations()
	type answer struct{ addrs, targets []string }
	names := map[string]answer{
		"bank.test":         {[]string{"203.0.113.1", "198.18.0.1"}, nil},
		"www.bank.test":     {[]string{"203.0.113.2"}, []string{"a.bank.test.", "bank.edge.test."}},
		"home.bank.test":    {[]string{"192.0.2.1", "203.0.113.3"}, []string{"somebody.edge.test."}},
		"promo.bank.test":   {[]string{"203.0.113.4"}, []string{"gone.edge.test."}},
		"via.bank.test":     {[]string{"203.0.113.4"}, []string{"gone.edge.test.", "bank.edge.test."}},
		"unread.bank.test":  {[]string{"203.0.113.4"}, []string{"."}},
		"foreign.bank.test": {[]string{"198.18.0.1"}, nil},
		"local.bank.test":   {[]string{"127.0.0.1"}, nil},
		"private.bank.test": {[]string{"203.0.113.66"}, nil}, // the record's, and not public
		"far.test":          {[]string{"203.0.113.5"}, nil},
	}
	overProtos(t, func(t *testing.T) {
		listed := func(s *Server) {
			s.Allow = func(a netip.Addr) bool { return !a.IsLoopback() && a != netip.MustParseAddr("203.0.113.66") }
			s.Gate = func(*http.Request, string, bool) (string, *relaydest.Destinations) { return "", d }
			s.ResolveChain = func(_ context.Context, name string) ([]netip.Addr, []string, error) {
				a, ok := names[strings.TrimSuffix(name, ".")]
				if !ok {
					return nil, nil, &net.DNSError{Err: "no such host", Name: name, IsNotFound: true}
				}
				var out []netip.Addr
				for _, s := range a.addrs {
					out = append(out, netip.MustParseAddr(s))
				}
				return out, a.targets, nil
			}
		}
		n := newNarrowEnv(t, "", 0, listed)
		for _, target := range []string{"promo.bank.test", "via.bank.test", "unread.bank.test", "foreign.bank.test", "local.bank.test", "private.bank.test", "far.test", "203.0.113.1"} {
			resp, _, err := n.connect(n.tr, target+":443", req{ack: true})
			if err != nil {
				t.Fatal(err)
			}
			wantRefused(t, target, resp, "policy")
		}
		var want []netip.AddrPort
		for _, c := range []struct{ target, to string }{
			{"bank.test", "203.0.113.1:443"}, {"www.bank.test", "203.0.113.2:443"},
			{"home.bank.test", "192.0.2.1:443"},  // the country's address first, and alone
			{"www.bank.test", "203.0.113.2:443"}, // from the cache
		} {
			resp, _, err := n.connect(n.tr, c.target+":443", req{ack: true})
			wantPass(t, c.target, resp, err)
			want = append(want, netip.MustParseAddrPort(c.to))
			if got, _, _ := n.state(); !slices.Equal(got, want) {
				t.Fatalf("%s: dialed %v, want %v", c.target, got, want)
			}
		}
		// Not even a protocol without names: the address says nothing here.
		for first, pass := range map[string]bool{"SSH-2.0-x\r\n": false, "GET / HTTP/1.1\r\nHost: far.test\r\n\r\n": false,
			"GET / HTTP/1.1\r\n\r\n": false, "GET / HTTP/1.1\r\nHost: www.bank.test\r\n\r\n": true} {
			n := newNarrowEnv(t, "", 0, listed)
			resp, s, err := n.connect(n.tr, "bank.test:443", req{ack: true})
			wantPass(t, first, resp, err)
			if _, err := s.Write([]byte(first)); err != nil && pass {
				t.Fatal(err)
			}
			if pass {
				eventually(t, "the destination's bytes", func() bool { _, got, _ := n.state(); return got == first })
				continue
			}
			select {
			case <-n.closed:
			case <-time.After(5 * time.Second):
				t.Fatalf("%q: the destination still open", first)
			}
			if _, got, _ := n.state(); got != "" {
				t.Fatalf("the destination got %q", got)
			}
		}
	})
}
