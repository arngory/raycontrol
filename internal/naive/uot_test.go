package naive

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/arngory/raycontrol/internal/site"
)

// uotServer is a naive server whose UDP may reach loopback (and 127.0.0.1
// only: 127.0.0.2 stands for what is not allowed), with the name echo.test
// for 127.0.0.1; over HTTP/2, or the test's transport (overProtos).
func uotServer(t *testing.T, idle time.Duration, o ...clientOpts) (*Server, connectFunc) {
	t.Helper()
	return tunnelServer(t, func(h *Server) {
		h.Allow = func(a netip.Addr) bool { return a == netip.MustParseAddr("127.0.0.1") || a == netip.IPv6Loopback() }
		h.Resolve = func(_ context.Context, name string) ([]netip.Addr, error) {
			switch name {
			case "echo.test":
				return []netip.Addr{netip.MustParseAddr("127.0.0.2"), netip.MustParseAddr("127.0.0.1")}, nil
			case "trap.test":
				return []netip.Addr{netip.MustParseAddr("127.0.0.2")}, nil
			}
			return nil, errors.New("no such name")
		}
		h.uotIdle = idle
	}, o...)
}

// mayReset tells connect that the server may reset the stream right after
// its 200, which over HTTP/3 may overtake it (resetBeforeAnswer).
type mayReset bool

// connectFunc opens a tunnel to host: its answer, its padded stream, and
// what ends it.
type connectFunc func(host string, r ...mayReset) (*http.Response, *paddedStream, func())

// tunnelServer is a naive server for the user secret-one, set up before it
// serves, over HTTP/2 or the test's transport (overProtos); connect opens a
// stream to host, and fails the test on any error of the request unless
// it is given mayReset(true).
func tunnelServer(t *testing.T, setup func(*Server), o ...clientOpts) (*Server, connectFunc) {
	t.Helper()
	users := filepath.Join(t.TempDir(), "users.json")
	writeUsers(t, users, "secret-one")
	answer, _ := site.Responder(site.Answer404, "")
	var d net.Dialer
	h := &Server{Users: &Users{Path: users}, Answer: answer, Dial: d.DialContext, Log: slog.New(slog.DiscardHandler)}
	setup(h)
	url, tr := serveOver(t, h, o...)
	connect := func(host string, r ...mayReset) (*http.Response, *paddedStream, func()) {
		t.Helper()
		pr, pw := io.Pipe()
		req, _ := http.NewRequest(http.MethodConnect, url, pr)
		req.Host = host
		req.Header.Set("Padding", paddingHeader())
		req.Header.Set("Proxy-Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte("niko:secret-one")))
		resp, err := tr.RoundTrip(req)
		if err != nil {
			if len(r) == 0 || !r[0] {
				t.Fatalf("CONNECT %s: %v", host, err)
			}
			resp = resetBeforeAnswer(t, err)
		}
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("CONNECT %s: %s", host, resp.Status)
		}
		return resp, &paddedStream{r: resp.Body, w: pw}, func() { pw.Close(); resp.Body.Close() }
	}
	return h, connect
}

// udpEcho answers each packet from its own port, and first from another
// one, which the client never sent to.
func udpEcho(t *testing.T) netip.AddrPort {
	t.Helper()
	ap := udpEchoAt(t, netip.MustParseAddr("127.0.0.1"))
	if !ap.IsValid() {
		t.Fatal("no UDP on 127.0.0.1")
	}
	return ap
}

// udpEchoAt is udpEcho on another address; invalid when the host has none
// such (IPv6).
func udpEchoAt(t *testing.T, at netip.Addr) netip.AddrPort {
	t.Helper()
	pc, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(netip.AddrPortFrom(at, 0)))
	if err != nil {
		t.Log(err)
		return netip.AddrPort{}
	}
	other, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(netip.AddrPortFrom(at, 0)))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close(); other.Close() })
	go func() {
		buf := make([]byte, 70000)
		for {
			n, from, err := pc.ReadFromUDPAddrPort(buf)
			if err != nil {
				return
			}
			_, _ = other.WriteToUDPAddrPort(append([]byte("stranger:"), buf[:n]...), from)
			_, _ = pc.WriteToUDPAddrPort(buf[:n], from)
		}
	}()
	return pc.LocalAddr().(*net.UDPAddr).AddrPort()
}

// udpTrap counts what reaches an address the server must not send to.
func udpTrap(t *testing.T, at string) (netip.AddrPort, func() int) {
	t.Helper()
	pc, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(netip.MustParseAddrPort(at)))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	var got atomic.Int32
	go func() {
		buf := make([]byte, 70000)
		for {
			if _, _, err := pc.ReadFromUDPAddrPort(buf); err != nil {
				return
			}
			got.Add(1)
		}
	}()
	return pc.LocalAddr().(*net.UDPAddr).AddrPort(), func() int { return int(got.Load()) }
}

func v6(ap netip.AddrPort) []byte {
	a := ap.Addr().As16()
	b := append([]byte{0x01}, a[:]...)
	return binary.BigEndian.AppendUint16(b, ap.Port())
}

func socksName(name string, port uint16) []byte {
	b := append([]byte{0x03, byte(len(name))}, name...)
	return binary.BigEndian.AppendUint16(b, port)
}

// eventually waits up to 5 s for cond.
func eventually(t *testing.T, what string, cond func() bool) {
	t.Helper()
	for end := time.Now().Add(5 * time.Second); !cond(); {
		if time.Now().After(end) {
			t.Fatal(what)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func (l *limits) count() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.total
}

func socksAddr(ap netip.AddrPort) []byte {
	b := []byte{0x01}
	b = append(b, ap.Addr().AsSlice()...)
	return binary.BigEndian.AppendUint16(b, ap.Port())
}

func packet(addr []byte, data []byte) []byte {
	b := append([]byte(nil), addr...)
	b = binary.BigEndian.AppendUint16(b, uint16(len(data)))
	return append(b, data...)
}

func uotName(name string, port uint16) []byte {
	b := append([]byte{0x02, byte(len(name))}, name...)
	return binary.BigEndian.AppendUint16(b, port)
}

// readPacket reads one packet back, within 5 s: its source (when not
// connected) and data.
func readPacket(t *testing.T, r io.Reader, connected bool) (netip.AddrPort, []byte) {
	t.Helper()
	type packet struct {
		from netip.AddrPort
		data []byte
		err  error
	}
	got := make(chan packet, 1)
	go func() {
		var p packet
		if !connected {
			var kind [1]byte
			if _, p.err = io.ReadFull(r, kind[:]); p.err != nil {
				got <- p
				return
			}
			n := map[byte]int{0x00: 4, 0x01: 16}[kind[0]]
			if n == 0 {
				p.err = fmt.Errorf("source type %#x", kind[0])
				got <- p
				return
			}
			b := make([]byte, n+2)
			if _, p.err = io.ReadFull(r, b); p.err != nil {
				got <- p
				return
			}
			a, _ := netip.AddrFromSlice(b[:n])
			p.from = netip.AddrPortFrom(a, binary.BigEndian.Uint16(b[n:]))
		}
		var l [2]byte
		if _, p.err = io.ReadFull(r, l[:]); p.err == nil {
			p.data = make([]byte, binary.BigEndian.Uint16(l[:]))
			_, p.err = io.ReadFull(r, p.data)
		}
		got <- p
	}()
	select {
	case p := <-got:
		if p.err != nil {
			t.Fatal(p.err)
		}
		return p.from, p.data
	case <-time.After(5 * time.Second):
		t.Fatal("no packet came back")
		return netip.AddrPort{}, nil
	}
}

// reset reports whether the stream ended with an error (a reset), not a
// clean end.
func reset(t *testing.T, r io.Reader) bool {
	t.Helper()
	done := make(chan error, 1)
	go func() { _, err := io.Copy(io.Discard, r); done <- err }()
	select {
	case err := <-done:
		return serverReset(t, err)
	case <-time.After(5 * time.Second):
		t.Fatal("the stream did not end")
		return false
	}
}

// UDP over TCP v2 (spec/naive-uot-v1.md): both modes, names, what is not
// allowed, answers from strangers, resets, idle time, limits.
func TestUoT(t *testing.T) {
	overProtos(t, func(t *testing.T) {
		echo := udpEcho(t)
		// 127.0.0.2 is not allowed: nothing may reach it, whatever the form.
		trap, trapped := udpTrap(t, "127.0.0.2:0")
		h, connect := uotServer(t, 300*time.Millisecond)
		v4 := func(ap netip.AddrPort) []byte {
			b := append([]byte{0x00}, ap.Addr().AsSlice()...)
			return binary.BigEndian.AppendUint16(b, ap.Port())
		}

		// isConnect = 0: each packet its own address.
		_, s, done := connect(UoTName + ":0")
		if _, err := s.Write(append([]byte{0}, socksAddr(netip.MustParseAddrPort("0.0.0.0:0"))...)); err != nil {
			t.Fatal(err)
		}
		for i, data := range [][]byte{[]byte("one"), bytes.Repeat([]byte("x"), uotMaxAnswer), {}} {
			if _, err := s.Write(packet(v4(echo), data)); err != nil {
				t.Fatal(err)
			}
			// The stranger's packet first, never passed on: the echo is the
			// first that comes.
			from, got := readPacket(t, s, false)
			if from != echo || !bytes.Equal(got, data) {
				t.Fatalf("packet %d: from %s, %d bytes", i, from, len(got))
			}
		}
		// The longest a client may send goes out; its answer, longer than a
		// client takes, does not come back; the stream lives on.
		if _, err := s.Write(packet(v4(echo), bytes.Repeat([]byte("y"), uotMaxPayload))); err != nil {
			t.Fatal(err)
		}
		// By name: the first allowed address (127.0.0.2 is not).
		if _, err := s.Write(packet(uotName("echo.test", echo.Port()), []byte("named"))); err != nil {
			t.Fatal(err)
		}
		if from, got := readPacket(t, s, false); from != echo || string(got) != "named" {
			t.Fatalf("by name: %s %q", from, got)
		}
		// IPv4 in IPv6 is IPv4.
		mapped := netip.AddrPortFrom(netip.AddrFrom16(echo.Addr().As16()), echo.Port())
		if _, err := s.Write(packet(v6(mapped), []byte("mapped"))); err != nil {
			t.Fatal(err)
		}
		if from, got := readPacket(t, s, false); from != echo || string(got) != "mapped" {
			t.Fatalf("mapped: %s %q", from, got)
		}
		// Not allowed (as such, mapped, by name), no such name, port 0:
		// dropped, the stream lives on.
		for _, addr := range [][]byte{v4(trap), v6(netip.AddrPortFrom(netip.AddrFrom16(trap.Addr().As16()), trap.Port())),
			uotName("trap.test", trap.Port()), uotName("nowhere.test", 53), v4(netip.AddrPortFrom(echo.Addr(), 0))} {
			if _, err := s.Write(packet(addr, []byte("dropped"))); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := s.Write(packet(v4(echo), []byte("still"))); err != nil {
			t.Fatal(err)
		}
		if _, got := readPacket(t, s, false); string(got) != "still" {
			t.Fatalf("after the dropped: %q", got)
		}
		// Idle: the stream ends by itself, cleanly.
		if reset(t, s) {
			t.Fatal("an idle stream was reset")
		}
		done()

		// An IPv6 destination, its answer's source as 0x01.
		if echo6 := udpEchoAt(t, netip.IPv6Loopback()); echo6.IsValid() {
			_, s, done = connect(UoTName + ":0")
			_, _ = s.Write(append([]byte{0}, socksAddr(netip.MustParseAddrPort("0.0.0.0:0"))...))
			if _, err := s.Write(packet(v6(echo6), []byte("six"))); err != nil {
				t.Fatal(err)
			}
			if from, got := readPacket(t, s, false); from != echo6 || string(got) != "six" {
				t.Fatalf("IPv6: %s %q", from, got)
			}
			done()
		}

		// isConnect = 1: one destination, no addresses in the packets; by
		// address and by name.
		for _, dest := range [][]byte{socksAddr(echo), socksName("echo.test", echo.Port())} {
			_, s, done = connect(UoTName + ":443")
			if _, err := s.Write(append([]byte{1}, dest...)); err != nil {
				t.Fatal(err)
			}
			for _, data := range []string{"a", "bb", "ccc"} {
				if _, err := s.Write(packet(nil, []byte(data))); err != nil {
					t.Fatal(err)
				}
				if _, got := readPacket(t, s, true); string(got) != data {
					t.Fatalf("connected: %q", got)
				}
			}
			done()
		}

		// Resets: a destination not allowed, a packet too long, a bad request,
		// v1, a TCP destination that does not answer.
		for name, c := range map[string]struct {
			host string
			send []byte
		}{
			"connected, not allowed":          {UoTName + ":0", append([]byte{1}, socksAddr(trap)...)},
			"connected, by name, not allowed": {UoTName + ":0", append([]byte{1}, socksName("trap.test", trap.Port())...)},
			"too long": {UoTName + ":0", append(append([]byte{0}, socksAddr(netip.MustParseAddrPort("0.0.0.0:0"))...),
				binary.BigEndian.AppendUint16(v4(echo), uotMaxPayload+1)...)},
			"isConnect 2":      {UoTName + ":0", []byte{2, 0x01, 0, 0, 0, 0, 0, 0}},
			"address type":     {UoTName + ":0", []byte{0, 0x09}},
			"v1":               {uotLegacyName + ":0", []byte("x")},
			"tcp, no listener": {"127.0.0.1:1", []byte("x")},
		} {
			_, s, done := connect(c.host, mayReset(true))
			_, _ = s.Write(c.send)
			if !reset(t, s) {
				t.Errorf("%s: not reset", name)
			}
			done()
		}
		if n := trapped(); n != 0 {
			t.Errorf("%d packets reached an address not allowed", n)
		}
		eventually(t, "streams still counted", func() bool { return h.lim.count() == 0 })
	})
}

// A user's streams: uotPerUser at most, the next one reset; their slots
// come back.
func TestUoTStreamLimit(t *testing.T) {
	overProtos(t, func(t *testing.T) {
		h, connect := uotServer(t, time.Minute)
		var dones []func()
		for range uotPerUser {
			_, _, done := connect(UoTName + ":0")
			dones = append(dones, done)
		}
		eventually(t, "streams not counted", func() bool { return h.lim.count() == uotPerUser })
		_, s, done := connect(UoTName+":0", mayReset(true))
		if !reset(t, s) {
			t.Error("over the user's limit: not reset")
		}
		done()
		for _, done := range dones {
			done()
		}
		eventually(t, "slots not given back", func() bool { return h.lim.count() == 0 })
	})
}

// A client that never says where to does not hold its slot past the idle
// time either.
func TestUoTSilentClient(t *testing.T) {
	overProtos(t, func(t *testing.T) {
		h, connect := uotServer(t, 300*time.Millisecond)
		_, _, done := connect(UoTName + ":0")
		defer done()
		eventually(t, "stream not counted", func() bool { return h.lim.count() == 1 })
		eventually(t, "a silent stream held its slot", func() bool { return h.lim.count() == 0 })
	})
}

// A client that stops reading does not hold its stream past the idle time:
// the write that waits on it fails.
func TestUoTStuckClient(t *testing.T) {
	overProtos(t, func(t *testing.T) {
		echo := udpEcho(t)
		h, connect := uotServer(t, 300*time.Millisecond, clientOpts{window: 64 << 10})
		_, s, done := connect(UoTName + ":0")
		defer done()
		go func() {
			_, _ = s.Write(append([]byte{0}, socksAddr(netip.MustParseAddrPort("0.0.0.0:0"))...))
			p := packet(append([]byte{0x00}, binary.BigEndian.AppendUint16(echo.Addr().AsSlice(), echo.Port())...), bytes.Repeat([]byte("z"), uotMaxAnswer))
			for range 1000 { // far more than the client's window
				if _, err := s.Write(p); err != nil {
					return
				}
			}
		}()
		eventually(t, "answers not sent", func() bool { return h.lim.count() == 1 })
		eventually(t, "a stuck stream held its slot", func() bool { return h.lim.count() == 0 })
	})
}

func TestUoTLimits(t *testing.T) {
	var l limits
	a, b := "u1", "u2"
	var slots []*uotSlot
	for range uotPerUser {
		s, _ := l.uotTake(a, func(error) {})
		if s == nil {
			t.Fatal("under the user's limit")
		}
		slots = append(slots, s)
	}
	// None quiet: the next one is refused.
	if s, kind := l.uotTake(a, func(error) {}); s != nil || kind != refusedUDP {
		t.Fatal("over the user's limit")
	}
	sb, _ := l.uotTake(b, func(error) {})
	if sb == nil {
		t.Fatal("another user")
	}
	l.uotPut(slots[0])
	if s, _ := l.uotTake(a, func(error) {}); s == nil {
		t.Fatal("after one ended")
	} else {
		slots[0] = s
	}
	for _, s := range slots {
		l.uotPut(s)
	}
	l.uotPut(sb)
	if l.total != 0 {
		t.Fatalf("left: %d", l.total)
	}
	// A user's tokens stay until they refill: closing streams gives none
	// back.
	s, _ := l.uotTake(a, func(error) {})
	if s == nil || !l.newPair(s) {
		t.Fatal("a user back")
	}
	l.uotPut(s)
	l.sweepLocked(time.Now())
	if l.users[a] == nil || l.users[b] != nil {
		t.Fatalf("swept: a kept %v (spent a token), b kept %v (spent none)", l.users[a] != nil, l.users[b] != nil)
	}
	l.sweepLocked(time.Now().Add(time.Minute))
	if len(l.users) != 0 {
		t.Fatalf("not forgotten: %d", len(l.users))
	}
	for i := range uotPerService {
		if s, _ := l.uotTake(fmt.Sprintf("u%d", 1000+i), func(error) {}); s == nil {
			t.Fatal("under the service's limit")
		}
	}
	if s, _ := l.uotTake("u9", func(error) {}); s != nil {
		t.Fatal("over the service's limit")
	}
}

// A user's new destinations and lookups are paced, across streams and
// after they end; a stream keeps 4096 destinations, the unused go first.
func TestUoTPacing(t *testing.T) {
	looked := 0
	s := &Server{Allow: func(netip.Addr) bool { return true }, Resolve: func(context.Context, string) ([]netip.Addr, error) {
		looked++
		return []netip.Addr{netip.MustParseAddr("192.0.2.1")}, nil
	}}
	s.lim.off.Store(true) // the destinations' pacing alone, as before the pairs
	user := "u1"
	var slot *uotSlot
	stream := func() *uotStream {
		if slot, _ = s.lim.uotTake(user, func(error) {}); slot == nil {
			t.Fatal("no slot")
		}
		u := &uotStream{s: s, ctx: context.Background(), slot: slot, names: map[string]uotResolved{}, peers: map[netip.AddrPort]*pairTimes{}}
		s.lim.uotRun(slot, u)
		return u
	}
	dest := func(i int) netip.AddrPort {
		return netip.AddrPortFrom(netip.AddrFrom4([4]byte{192, 0, 2, byte(i)}), uint16(1000+i/256)) //nolint:gosec // test
	}
	u := stream()
	sent := 0
	for i := range 3 * uotPeerBurst {
		if u.mayReach(dest(i)) {
			sent++
		}
	}
	if sent != uotPeerBurst {
		t.Fatalf("new destinations: %d, want the burst %d", sent, uotPeerBurst)
	}
	if !u.mayReach(dest(0)) {
		t.Fatal("a destination it sent to")
	}
	// Another stream of the same user, after this one ended: no new tokens.
	s.lim.uotPut(slot)
	if v := stream(); v.mayReach(dest(5000)) {
		t.Fatal("a new stream got new tokens")
	}
	// The cap per stream, with tokens to spare.
	w := stream()
	for i := range uotPeers + 100 {
		s.lim.users[user].peers = bucket{uotPeerBurst, time.Now()}
		w.mayReach(netip.AddrPortFrom(netip.AddrFrom4([4]byte{198, 51, byte(i >> 8), byte(i)}), 9)) //nolint:gosec // test
	}
	if len(w.peers) != uotPeers {
		t.Fatalf("destinations kept: %d", len(w.peers))
	}
	// Those whose time ran out go when a new one comes.
	for p := range w.peers {
		*w.peers[p] = pairTimes{sent: mono() - int64(2*pairAnswered)}
	}
	w.pruned = time.Time{} // at most once a second
	s.lim.users[user].peers = bucket{uotPeerBurst, time.Now()}
	if !w.mayReach(dest(77)) || len(w.peers) != 1 {
		t.Fatalf("stale destinations kept: %d", len(w.peers))
	}
	// Lookups: the burst, then none; a name looked up is kept.
	n := 0
	for i := range 2 * lookupBurstOff {
		if _, ok := w.resolve(uotAddr{name: fmt.Sprintf("n%d.test", i), port: 53}); ok {
			n++
		}
	}
	if n != lookupBurstOff || looked != lookupBurstOff {
		t.Fatalf("lookups: %d resolved, %d asked, want %d", n, looked, lookupBurstOff)
	}
	if _, ok := w.resolve(uotAddr{name: "n0.test", port: 53}); !ok || looked != lookupBurstOff {
		t.Fatal("a kept name looked up again")
	}
}

// isConnect = 1 spends a new destination too: with none left, a reset.
func TestUoTConnectedPaced(t *testing.T) {
	overProtos(t, func(t *testing.T) {
		echo := udpEcho(t)
		h, connect := uotServer(t, time.Minute)
		_, s, done := connect(UoTName + ":0")
		_, _ = s.Write(append([]byte{1}, socksAddr(echo)...))
		if _, err := s.Write(packet(nil, []byte("a"))); err != nil {
			t.Fatal(err)
		}
		if _, got := readPacket(t, s, true); string(got) != "a" {
			t.Fatalf("connected: %q", got)
		}
		h.lim.mu.Lock()
		for _, u := range h.lim.users {
			u.peers = bucket{0, time.Now()}
		}
		h.lim.mu.Unlock()
		_, s2, done2 := connect(UoTName + ":0")
		_, _ = s2.Write(append([]byte{1}, socksAddr(echo)...))
		if !reset(t, s2) {
			t.Error("connected without a token: not reset")
		}
		done2()
		done()
	})
}

// A connected socket hears "port unreachable" and goes on: the destination
// may open the port later.
func TestUoTICMPError(t *testing.T) {
	overProtos(t, func(t *testing.T) {
		pc, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(netip.MustParseAddrPort("127.0.0.1:0")))
		if err != nil {
			t.Fatal(err)
		}
		dest := pc.LocalAddr().(*net.UDPAddr).AddrPort()
		pc.Close()
		_, connect := uotServer(t, time.Minute)
		_, s, done := connect(UoTName + ":0")
		defer done()
		_, _ = s.Write(append([]byte{1}, socksAddr(dest)...))
		if _, err := s.Write(packet(nil, []byte("nobody"))); err != nil {
			t.Fatal(err)
		}
		time.Sleep(100 * time.Millisecond) // the ICMP error comes back
		pc, err = net.ListenUDP("udp", net.UDPAddrFromAddrPort(dest))
		if err != nil {
			t.Fatal(err)
		}
		defer pc.Close()
		go func() {
			buf := make([]byte, 100)
			n, from, err := pc.ReadFromUDPAddrPort(buf)
			if err == nil {
				_, _ = pc.WriteToUDPAddrPort(buf[:n], from)
			}
		}()
		if _, err := s.Write(packet(nil, []byte("now"))); err != nil {
			t.Fatal(err)
		}
		if _, got := readPacket(t, s, true); string(got) != "now" {
			t.Fatalf("after port unreachable: %q", got)
		}
	})
}

// The sockets serveUoT makes, connected or not, do not broadcast.
func TestUoTSocket(t *testing.T) {
	for _, to := range []netip.AddrPort{{}, netip.MustParseAddrPort("127.0.0.1:9")} {
		c, err := uotSocket(context.Background(), to)
		if err != nil {
			t.Fatal(err)
		}
		raw, _ := c.SyscallConn()
		v := -1
		_ = raw.Control(func(fd uintptr) { v, _ = syscall.GetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_BROADCAST) })
		c.Close()
		if v != 0 {
			t.Errorf("socket to %v: SO_BROADCAST %d", to, v)
		}
	}
}

// UoT's sockets do not broadcast, which Go would let them.
func TestUoTNoBroadcast(t *testing.T) {
	send := func(lc net.ListenConfig) error {
		c, err := lc.ListenPacket(context.Background(), "udp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		_, err = c.WriteTo([]byte("x"), &net.UDPAddr{IP: net.IPv4bcast, Port: 9})
		return err
	}
	if err := send(net.ListenConfig{}); errors.Is(err, syscall.EACCES) {
		t.Fatal("Go's own socket refuses broadcast: the test proves nothing")
	}
	if err := send(net.ListenConfig{Control: noBroadcast}); !errors.Is(err, syscall.EACCES) {
		t.Fatalf("broadcast with noBroadcast: %v", err)
	}
}

// chunked gives at most n bytes a read, as a stream gives what came.
type chunked struct {
	r io.Reader
	n int
}

func (c chunked) Read(b []byte) (int, error) { return c.r.Read(b[:min(len(b), c.n)]) }

// A packet is sent whole and as it came, whether it fits the stream's
// reader's buffer and goes from it (sent before the reader reads again)
// or is longer and read into a buffer of its own; with the stream's data
// coming in pieces that cut heads and packets anywhere.
func TestUoTUpstreamWhole(t *testing.T) {
	sink, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer sink.Close()
	_ = sink.SetReadBuffer(4 << 20)
	to := sink.LocalAddr().(*net.UDPAddr).AddrPort()
	s := &Server{Allow: func(a netip.Addr) bool { return a == to.Addr() }}
	slot, _ := s.lim.uotTake("whole", func(error) {})
	defer s.lim.uotPut(slot)
	u := &uotStream{s: s, ctx: t.Context(), slot: slot, names: map[string]uotResolved{}, peers: map[netip.AddrPort]*pairTimes{}}
	conn, err := uotSocket(t.Context(), to)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	const size = 4 << 10 // the reader's
	sizes := []int{1, 1400, size - 2, size - 1, size, size + 1, 9000, uotMaxPayload, 3, size}
	var stream []byte
	var want [][]byte
	for i, n := range sizes {
		p := make([]byte, n)
		for j := range p {
			p[j] = byte(i*7 + j)
		}
		want = append(want, p)
		stream = append(binary.BigEndian.AppendUint16(stream, uint16(n)), p...) //nolint:gosec // G115: ≤ uotMaxPayload
	}
	for _, piece := range []int{1000, 4097, 1 << 20} {
		r := bufio.NewReaderSize(chunked{bytes.NewReader(stream), piece}, size)
		if err := u.upstream(r, conn, to); !errors.Is(err, io.EOF) {
			t.Fatalf("pieces of %d: %v", piece, err)
		}
		buf := make([]byte, 70000)
		for i, w := range want {
			_ = sink.SetReadDeadline(time.Now().Add(5 * time.Second))
			n, err := sink.Read(buf)
			if err != nil {
				t.Fatalf("pieces of %d, packet %d: %v", piece, i, err)
			}
			if !bytes.Equal(buf[:n], w) {
				t.Fatalf("pieces of %d, packet %d of %d bytes: %d bytes came, not as sent", piece, i, len(w), n)
			}
		}
	}
}

// Reading a packet's address and length allocates nothing (names aside).
func TestUoTReadAllocs(t *testing.T) {
	one := packet([]byte{0x00, 192, 0, 2, 1, 0, 53}, []byte("x"))
	r := bufio.NewReaderSize(bytes.NewReader(bytes.Repeat(one, 1000)), 4<<10)
	allocs := testing.AllocsPerRun(500, func() {
		if _, err := readAddr(r, false, ""); err != nil {
			t.Fatal(err)
		}
		l, err := next(r, 2)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = r.Discard(int(binary.BigEndian.Uint16(l)))
	})
	if allocs != 0 {
		t.Fatalf("allocations per packet: %v", allocs)
	}
}

// A packet to the name the last one went to takes that name's string:
// reading it allocates nothing, in UoT's packets and in connect-udp's
// datagrams. Another name is read as it is.
func TestKnownName(t *testing.T) {
	const known = "example.com"
	one := packet(uotName(known, 53), []byte("x"))
	r := bufio.NewReaderSize(bytes.NewReader(bytes.Repeat(one, 1000)), 4<<10)
	allocs := testing.AllocsPerRun(500, func() {
		a, err := readAddr(r, false, known)
		if err != nil || a.name != known || a.port != 53 {
			t.Fatalf("%v %v", a, err)
		}
		l, _ := next(r, 2)
		_, _ = r.Discard(int(binary.BigEndian.Uint16(l)))
	})
	if allocs != 0 {
		t.Errorf("allocations per packet to a known name: %v", allocs)
	}
	r = bufio.NewReader(bytes.NewReader(packet(uotName("example.org", 53), []byte("x"))))
	if a, err := readAddr(r, false, known); err != nil || a.name != "example.org" {
		t.Errorf("another name: %v %v", a, err)
	}

	dg := udpDatagram(udpDestName(known, 3478), []byte("stun"))
	allocs = testing.AllocsPerRun(500, func() {
		if dest, data, why := parseUDP(dg, known); why >= 0 || dest.name != known || dest.port != 3478 || string(data) != "stun" {
			t.Fatalf("%v %q %d", dest, data, why)
		}
	})
	if allocs != 0 {
		t.Errorf("allocations per datagram to a known name: %v", allocs)
	}
	if dest, _, why := parseUDP(udpDatagram(udpDestName("example.org", 3478), nil), known); why >= 0 || dest.name != "example.org" {
		t.Errorf("another name: %v %d", dest, why)
	}
}

// stuckStream is a client that sends and never reads: its writes wait for
// the write deadline.
type stuckStream struct {
	io.Reader
	deadline chan struct{}
	once     sync.Once
}

func (s *stuckStream) Write([]byte) (int, error) {
	<-s.deadline
	return 0, os.ErrDeadlineExceeded
}
func (s *stuckStream) SetReadDeadline(time.Time) error { return nil }
func (s *stuckStream) SetWriteDeadline(time.Time) error {
	s.once.Do(func() { close(s.deadline) })
	return nil
}

// A stream whose client stopped reading is reset, not ended: HTTP/3 would
// otherwise close it cleanly after the forced deadline.
func TestUoTStuckReset(t *testing.T) {
	echo := udpEcho(t)
	s := &Server{Allow: func(a netip.Addr) bool { return a == echo.Addr() }, uotIdle: 200 * time.Millisecond}
	slot, _ := s.lim.uotTake("u3", func(error) {})
	pr, pw := io.Pipe()
	defer pw.Close()
	go func() {
		_, _ = pw.Write(append([]byte{0}, socksAddr(netip.MustParseAddrPort("0.0.0.0:0"))...))
		_, _ = pw.Write(packet(append([]byte{0x00}, binary.BigEndian.AppendUint16(echo.Addr().AsSlice(), echo.Port())...), []byte("x")))
	}()
	st := &stuckStream{Reader: pr, deadline: make(chan struct{})}
	if err := s.serveUoT(context.Background(), slot, nil, st, st); !errors.Is(err, errRefused) {
		t.Fatalf("a stuck stream ended with %v, not a reset", err)
	}
}

// TestUoTIdlePastClientNAT: the node ends a silent stream only after the
// client's own NAT would have (sing-box C.UDPTimeout, 5 min), so a flow
// the client still holds keeps the node's socket and its port; a client
// that never says where to still holds its slot 2 min at most.
func TestUoTIdlePastClientNAT(t *testing.T) {
	const clientNAT = 5 * time.Minute
	if uotIdle <= clientNAT {
		t.Fatalf("uotIdle %v: not past the client's NAT (%v)", uotIdle, clientNAT)
	}
	if w := min(uotIdle, uotRequestWait); w != 2*time.Minute {
		t.Fatalf("the request's wait %v, want 2m", w)
	}
}

// TestUoTServiceEvicts: at the service's limit a new stream takes the
// place of the quietest stream silent quietAfter of the user who holds
// the most, any user's; with none that quiet, or limits off, it is
// refused.
func TestUoTServiceEvicts(t *testing.T) {
	var l limits
	quiet := func(s *uotSlot, by time.Duration) { s.last.Store(mono() - int64(quietAfter) - int64(by)) }
	var gone []string
	take := func(user string) *uotSlot {
		t.Helper()
		s, why := l.uotTake(user, func(error) { gone = append(gone, user) })
		if s == nil {
			t.Fatalf("%s: refused, %s", user, why)
		}
		return s
	}
	// big holds two streams, small one; the rest of the service one each.
	big1, big2, small := take("big"), take("big"), take("small")
	for i := range uotPerService - 3 {
		take(fmt.Sprintf("u%d", i))
	}
	if s, _ := l.uotTake("new", func(error) {}); s != nil {
		t.Fatal("at the service's limit, nothing quiet: a place")
	}
	quiet(small, 10*time.Second) // the quietest, but its user holds one
	quiet(big1, time.Second)
	quiet(big2, 2*time.Second)
	l.off.Store(true)
	if s, _ := l.uotTake("new", func(error) {}); s != nil {
		t.Fatal("limits off: an eviction")
	}
	l.off.Store(false)
	if s := take("new"); s == nil || !big2.evicted || big1.evicted || small.evicted || !slices.Equal(gone, []string{"big"}) {
		t.Fatalf("evicted big1 %v big2 %v small %v, cancelled %v", big1.evicted, big2.evicted, small.evicted, gone)
	}
	if l.total != uotPerService || l.users["big"].streams != 1 || l.refused["big"][refusedEvicted] != 1 || l.refused["new"][refusedEvicted] != 0 {
		t.Fatalf("total %d, big's streams %d, refused %v", l.total, l.users["big"].streams, l.refused)
	}
	// big and small hold one each now: the quieter goes.
	take("new2")
	if !small.evicted || big1.evicted {
		t.Fatalf("second: small %v big1 %v", small.evicted, big1.evicted)
	}
}

// A pair whose time ran out is gone for every way to it, the stream's
// last pair (found without the map) too: the next packet to it is a new
// destination, which takes a token, and an answer from it a stranger's.
func TestLastPairEnds(t *testing.T) {
	s := &Server{}
	c := &fakeClock{t: time.Unix(1_700_000_000, 0)}
	s.lim.now, s.lim.sleep = c.now, c.sleep
	s.lim.ctMax = func() (uint64, error) { return 1 << 20, nil }
	_, u := slotWith(t, s, "u5")
	if !u.mayReach(dest(1)) || !u.heard(dest(1)) {
		t.Fatal("a new pair, then its answer")
	}
	for _, age := range []func(){
		func() { u.age(s.lim.clock()) },
		func() { s.lim.mu.Lock(); s.lim.ageLocked(s.lim.users["u5"], s.lim.clock(), true); s.lim.mu.Unlock() },
	} {
		if !u.mayReach(dest(1)) {
			t.Fatal("the pair, again")
		}
		c.t = c.t.Add(pairUnanswered + time.Second)
		age()
		if ok, _ := u.pair(dest(1)); ok || u.heard(dest(1)) {
			t.Fatal("a pair whose time ran out still answers")
		}
		s.lim.mu.Lock()
		s.lim.users["u5"].peers = bucket{0, s.lim.clock()}
		s.lim.mu.Unlock()
		if u.mayReach(dest(1)) {
			t.Fatal("a pair whose time ran out reached without a token")
		}
		refillDest(s, "u5")
	}
}
