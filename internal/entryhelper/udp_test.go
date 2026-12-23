package entryhelper

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/arngory/raycontrol/internal/entryattest"
	"github.com/arngory/raycontrol/internal/naive"
)

// upperUDP answers each datagram in capitals, from its own address; it
// gives that address, and the sources it hears from.
func upperUDP(t *testing.T, addr string) (netip.AddrPort, <-chan netip.AddrPort) {
	t.Helper()
	pc, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(netip.MustParseAddrPort(addr)))
	if err != nil {
		t.Skipf("no %s here: %v", addr, err)
	}
	t.Cleanup(func() { _ = pc.Close() })
	from := make(chan netip.AddrPort, 64)
	go func() {
		buf := make([]byte, 1<<16)
		for {
			n, src, err := pc.ReadFromUDPAddrPort(buf)
			if err != nil {
				return
			}
			select {
			case from <- src:
			default:
			}
			_, _ = pc.WriteToUDPAddrPort(bytes.ToUpper(buf[:n]), src)
		}
	}()
	return netip.MustParseAddrPort(pc.LocalAddr().String()), from
}

func (d *dataEnv) listenUDP() naive.UDPSocket {
	d.t.Helper()
	s, err := (&Client{Path: d.ctl}).ListenUDP(d.t.Context(), naive.Confirmation{Handle: d.handle})
	if err != nil {
		d.t.Fatal(err)
	}
	d.t.Cleanup(func() { _ = s.Close() })
	return s
}

// answerOf is the next datagram of s, within 5 s.
func answerOf(t *testing.T, s naive.UDPSocket) (string, netip.AddrPort, error) {
	t.Helper()
	stop := time.AfterFunc(5*time.Second, func() { _ = s.Close() })
	defer stop.Stop()
	buf := make([]byte, naive.MaxUDPAnswer+1)
	n, from, err := s.ReadFromUDPAddrPort(buf)
	return string(buf[:n]), from, err
}

func (d *dataEnv) waitLive(n int) {
	d.t.Helper()
	for deadline := time.Now().Add(5 * time.Second); d.h.live(d.handle, true) != n; time.Sleep(5 * time.Millisecond) {
		if time.Now().After(deadline) {
			d.t.Fatalf("%d UDP sockets live, want %d", d.h.live(d.handle, true), n)
		}
	}
}

// One socket of the helper's for an app's: every destination hears it from
// one port, each answer names its source, empty datagrams and the longest
// pass whole, IPv4 and IPv6; one to an address the policy does not let
// out is dropped and ends nothing; closed, its place is given back.
func TestUDPSocket(t *testing.T) {
	d := newDataEnv(t)
	d.h.Public = func(a netip.Addr) bool { return a == netip.MustParseAddr("127.0.0.1") || a == netip.IPv6Loopback() }
	a, fromA := upperUDP(t, "127.0.0.1:0")
	b, fromB := upperUDP(t, "127.0.0.1:0")
	s := d.listenUDP()
	d.waitLive(1)
	send := func(m string, to netip.AddrPort) {
		t.Helper()
		if n, err := s.WriteToUDPAddrPort([]byte(m), to); err != nil || n != len(m) {
			t.Fatalf("%d bytes to %v: %d %v", len(m), to, n, err)
		}
	}
	for _, to := range []netip.AddrPort{a, b, a} {
		for _, m := range []string{"one", ""} {
			send(m, to)
			if got, from, err := answerOf(t, s); err != nil || got != string(bytes.ToUpper([]byte(m))) || from != to {
				t.Fatalf("%q to %v: %q from %v, %v", m, to, got, from, err)
			}
		}
	}
	if pa, pb := <-fromA, <-fromB; pa.Port() != pb.Port() {
		t.Fatalf("the app's port differs by destination: %v, %v", pa, pb)
	}
	trap, heard := upperUDP(t, "127.0.0.2:0") // not public here
	send("x", trap)
	send("after", a)
	if got, from, err := answerOf(t, s); err != nil || got != "AFTER" || from != a {
		t.Fatalf("after a datagram the policy drops: %q from %v, %v", got, from, err)
	}
	select {
	case <-heard:
		t.Fatal("a datagram past the exit's policy")
	case <-time.After(50 * time.Millisecond):
	}
	if six, from := upperUDP6(t); six.IsValid() {
		send("six", six)
		if got, src, err := answerOf(t, s); err != nil || got != "SIX" || src != six {
			t.Fatalf("IPv6: %q from %v, %v", got, src, err)
		}
		<-from
	}
	// The longest answer passed on; one byte more is dropped.
	for _, n := range []int{naive.MaxUDPAnswer + 1, naive.MaxUDPAnswer} {
		send(string(bytes.Repeat([]byte("a"), n)), a)
	}
	if got, _, err := answerOf(t, s); err != nil || len(got) != naive.MaxUDPAnswer {
		t.Fatalf("the longest answer: %d bytes, %v", len(got), err)
	}
	// The longest datagram of a client goes whole; a longer one does not.
	sink, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer sink.Close()
	send(string(make([]byte, maxPayload)), netip.MustParseAddrPort(sink.LocalAddr().String()))
	_ = sink.SetReadDeadline(time.Now().Add(5 * time.Second))
	if n, _, err := sink.ReadFrom(make([]byte, 1<<16)); err != nil || n != maxPayload {
		t.Fatalf("the longest datagram: %d bytes, %v", n, err)
	}
	if _, err := s.WriteToUDPAddrPort(make([]byte, maxPayload+1), a); err == nil {
		t.Fatal("a datagram longer than UDP's written")
	}
	_ = s.Close()
	d.waitLive(0)
}

func upperUDP6(t *testing.T) (netip.AddrPort, <-chan netip.AddrPort) {
	pc, err := net.ListenPacket("udp", "[::1]:0")
	if err != nil {
		return netip.AddrPort{}, nil
	}
	_ = pc.Close()
	return upperUDP(t, "[::1]:0")
}

// A datagram that cannot go ends nothing: one the kernel refuses (a
// broadcast, without SO_BROADCAST), and one to an IPv6 address on a host
// without IPv6, which Go refuses itself.
func TestUDPSocketErrors(t *testing.T) {
	d := newDataEnv(t)
	d.h.Public = func(netip.Addr) bool { return true }
	a, _ := upperUDP(t, "127.0.0.1:0")
	for name, c := range map[string]struct {
		listen func(context.Context) (*net.UDPConn, error)
		to     string
	}{
		"broadcast": {nil, "255.255.255.255:9"},
		"no IPv6": {func(context.Context) (*net.UDPConn, error) {
			return net.ListenUDP("udp4", nil)
		}, "[2001:db8::1]:9"},
	} {
		d.h.ListenUDP = c.listen
		s := d.listenUDP()
		_, _ = s.WriteToUDPAddrPort([]byte("x"), netip.MustParseAddrPort(c.to))
		_, _ = s.WriteToUDPAddrPort([]byte("still"), a)
		if got, _, err := answerOf(t, s); err != nil || got != "STILL" {
			t.Fatalf("%s: after the error: %q %v", name, got, err)
		}
	}
}

// What is not passed on to the entry: too long, or from port 0, which a
// frame has no form for (the entry would end the socket at it).
func TestUDPPasses(t *testing.T) {
	ap := netip.MustParseAddrPort("192.0.2.1:53")
	if !passes(0, ap) || !passes(naive.MaxUDPAnswer, ap) || passes(naive.MaxUDPAnswer+1, ap) || passes(1, netip.AddrPortFrom(ap.Addr(), 0)) {
		t.Fatal("the wrong datagrams pass")
	}
}

// The session's end closes its UDP sockets, and the entry reads it as
// that; a session gone or at its limit is told apart at the opening.
func TestUDPSocketSession(t *testing.T) {
	d := newDataEnv(t)
	c := &Client{Path: d.ctl}
	conf := naive.Confirmation{Handle: d.handle}
	s := d.listenUDP()
	d.waitLive(1)
	live := func(n int) {
		d.h.mu.Lock()
		d.h.sessions[d.handle].udp = n
		d.h.mu.Unlock()
	}
	// At naive's 256 of a user the quietest one's place is the new one's at
	// once, its socket still closing here.
	live(256)
	over, err := c.ListenUDP(t.Context(), conf)
	if err != nil {
		t.Fatalf("a new request at the user's limit: %v", err)
	}
	_ = over.Close()
	d.waitLive(256)
	live(maxUDP)
	if _, err := c.ListenUDP(t.Context(), conf); !errors.Is(err, naive.ErrSessionLimit) {
		t.Fatalf("at the limit: %v", err)
	}
	d.v.Update(nil, d.revs, entryattest.Narrow{})
	d.h.Prune()
	if _, _, err := answerOf(t, s); !errors.Is(err, naive.ErrSessionEnded) {
		t.Fatalf("the session ended: %v", err)
	}
	if _, err := c.ListenUDP(t.Context(), conf); !errors.Is(err, naive.ErrSessionEnded) {
		t.Fatalf("no session: %v", err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := c.ListenUDP(ctx, conf); err == nil {
		t.Fatal("opened for a request that is gone")
	}
}

// A message that does not read ends the socket; so does TCP's request on
// the control socket, without an answer.
func TestUDPSocketBadMessage(t *testing.T) {
	d := newDataEnv(t)
	to := netip.MustParseAddrPort("127.0.0.1:9")
	good := append(appendDest(nil, to), 'x')
	edit := func(i int, v byte) []byte { b := bytes.Clone(good); b[i] = v; return b }
	port0 := bytes.Clone(good)
	port0[5], port0[6] = 0, 0
	mapped := append(append([]byte{6}, netip.MustParseAddr("::ffff:127.0.0.1").AsSlice()...), 0, 9)
	for name, m := range map[string][]byte{"type 5": edit(0, 5), "short": good[:6], "port 0": port0, "v4 as 6": mapped, "too long": make([]byte, maxMessage)} {
		c := d.dial("unixpacket", d.ctl)
		_, _ = c.Write(AppendConnect(nil, &Connect{Handle: d.handle, UDP: true}))
		if a := answer(t, c); a != OK {
			t.Fatalf("%s: %#x", name, a)
		}
		if _, err := c.Write(m); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if _, err := c.Read(make([]byte, 64)); !errors.Is(err, io.EOF) {
			t.Fatalf("%s: %v", name, err)
		}
	}
	d.waitLive(0)
	c := d.dial("unixpacket", d.ctl)
	_, _ = c.Write(AppendConnect(nil, &Connect{Handle: d.handle, Dest: to}))
	if _, err := c.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
		t.Fatalf("TCP's request on the control socket: %v", err)
	}
}

func FuzzParseDest(f *testing.F) {
	f.Add(append(appendDest(nil, netip.MustParseAddrPort("192.0.2.1:53")), "data"...))
	f.Add(appendDest(nil, netip.MustParseAddrPort("[2001:db8::1]:443")))
	f.Fuzz(func(t *testing.T, b []byte) {
		ap, rest, ok := parseDest(b)
		if ok && !bytes.Equal(append(appendDest(nil, ap), rest...), b) {
			t.Fatal("an address that does not write back as read")
		}
	})
}

// BenchmarkUDPSocket is a datagram of a QUIC packet's size through the
// helper to a loopback echo and back.
func BenchmarkUDPSocket(b *testing.B) {
	c, peer := udpPair(b)
	defer c.Close()
	defer peer.Close()
	msg, buf := make([]byte, 1252), make([]byte, 2048)
	to := netip.MustParseAddrPort("192.0.2.1:443")
	s := &clientSocket{c: c}
	b.SetBytes(int64(len(msg)))
	b.ReportAllocs()
	for b.Loop() {
		if _, err := s.WriteToUDPAddrPort(msg, to); err != nil {
			b.Fatal(err)
		}
		n, err := peer.Read(buf)
		if err != nil {
			b.Fatal(err)
		}
		if _, err := peer.Write(buf[:n]); err != nil {
			b.Fatal(err)
		}
		if _, _, err := s.ReadFromUDPAddrPort(buf); err != nil {
			b.Fatal(err)
		}
	}
}

func udpPair(b *testing.B) (net.Conn, net.Conn) {
	b.Helper()
	ln, err := net.Listen("unixpacket", b.TempDir()+"/s")
	if err != nil {
		b.Fatal(err)
	}
	defer ln.Close()
	c, err := net.Dial("unixpacket", ln.Addr().String())
	if err != nil {
		b.Fatal(err)
	}
	peer, err := ln.Accept()
	if err != nil {
		b.Fatal(err)
	}
	return c, peer
}
