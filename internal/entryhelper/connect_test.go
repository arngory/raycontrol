package entryhelper

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/arngory/raycontrol/internal/entryattest"
)

// Request 3 reads strictly and writes back as read.
func TestParseConnect(t *testing.T) {
	ok := []*Connect{
		{Handle: [16]byte{1}, Dest: netip.MustParseAddrPort("192.0.2.1:443")},
		{Handle: [16]byte{2}, Ack: true, Dest: netip.MustParseAddrPort("[2001:db8::1]:80")},
		{Handle: [16]byte{3}, UDP: true, Dest: netip.MustParseAddrPort("192.0.2.1:53")},
	}
	for _, c := range ok {
		b := AppendConnect(nil, c)
		got, err := ParseConnect(b)
		if err != nil || *got != *c {
			t.Fatalf("%+v: %+v %v", c, got, err)
		}
		if r, err := readConnect(bytes.NewReader(append(b, 9, 9))); err != nil || *r != *c {
			t.Fatalf("from a stream %+v: %+v %v", c, r, err)
		}
	}
	good := AppendConnect(nil, ok[0])
	bad := map[string][]byte{
		"short":       good[:len(good)-1],
		"long":        append(append([]byte{}, good...), 0),
		"ack 2":       func() []byte { b := bytes.Clone(good); b[17] = 2; return b }(),
		"proto 1":     func() []byte { b := bytes.Clone(good); b[18] = 1; return b }(),
		"addr type 5": func() []byte { b := bytes.Clone(good); b[19] = 5; return b }(),
		"port 0":      func() []byte { b := bytes.Clone(good); b[len(b)-1], b[len(b)-2] = 0, 0; return b }(),
		"udp ack":     AppendConnect(nil, &Connect{UDP: true, Ack: true, Dest: netip.MustParseAddrPort("192.0.2.1:53")}),
		"type 1":      func() []byte { b := bytes.Clone(good); b[0] = TypeNonce; return b }(),
		"v4 as 6":     AppendConnect(nil, &Connect{Dest: netip.MustParseAddrPort("[2001:db8::1]:53")})[:0],
	}
	mapped := AppendConnect(nil, &Connect{Dest: netip.MustParseAddrPort("[2001:db8::1]:443")})
	copy(mapped[connectHead:], netip.MustParseAddr("::ffff:192.0.2.1").AsSlice())
	bad["v4 as 6"] = mapped
	for name, b := range bad {
		if _, err := ParseConnect(b); err == nil {
			t.Errorf("%s: read", name)
		}
	}
}

func FuzzParseConnect(f *testing.F) {
	f.Add(AppendConnect(nil, &Connect{Dest: netip.MustParseAddrPort("192.0.2.1:443")}))
	f.Add(AppendConnect(nil, &Connect{UDP: true, Dest: netip.MustParseAddrPort("[2001:db8::1]:53")}))
	f.Fuzz(func(t *testing.T, b []byte) {
		c, err := ParseConnect(b)
		if err != nil {
			return
		}
		if !bytes.Equal(AppendConnect(nil, c), b) {
			t.Fatal("a request that does not write back as read")
		}
	})
}

// dataEnv is env with the helper's sockets served: control (seqpacket)
// and TCP (stream), loopback the only public destination.
type dataEnv struct {
	*env
	ctl, tcp string
	handle   [HandleSize]byte
	silent   atomic.Bool // every dial times out
	hang     atomic.Bool // every dial waits for its context
	hung     chan error  // a hanging dial's end: its context's error
}

func newDataEnv(t *testing.T) *dataEnv {
	e := newEnv(t)
	e.h.Public = func(a netip.Addr) bool { return a.IsLoopback() }
	dir := t.TempDir()
	d := &dataEnv{env: e, ctl: filepath.Join(dir, "ctl"), tcp: filepath.Join(dir, "tcp"), hung: make(chan error, 4)}
	e.h.Dial = func(ctx context.Context, network, address string) (net.Conn, error) {
		if d.hang.Load() {
			<-ctx.Done()
			d.hung <- ctx.Err()
			return nil, ctx.Err()
		}
		if d.silent.Load() {
			return nil, &net.OpError{Op: "dial", Err: timeoutErr{}}
		}
		var nd net.Dialer
		return nd.DialContext(ctx, network, address)
	}
	ctl, err := net.ListenUnix("unixpacket", &net.UnixAddr{Name: d.ctl, Net: "unixpacket"})
	if err != nil {
		t.Fatal(err)
	}
	tcp, err := net.ListenUnix("unix", &net.UnixAddr{Name: d.tcp, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	uid := uint32(os.Getuid()) //nolint:gosec // G115: a UID
	ended := make(chan struct{}, 2)
	go func() { _ = e.h.Serve(ctx, ctl, uid, nil); ended <- struct{}{} }()
	go func() { _ = e.h.ServeTCP(ctx, tcp, uid, nil); ended <- struct{}{} }()
	t.Cleanup(func() { cancel(); <-ended; <-ended })
	var none [HandleSize]byte
	h, code := e.prove(e.proof(e.dev, 5, none, e.node, e.binding))
	if code != OK {
		t.Fatal(code)
	}
	d.handle = h
	return d
}

func (d *dataEnv) dial(network, path string) net.Conn {
	d.t.Helper()
	c, err := net.Dial(network, path)
	if err != nil {
		d.t.Fatal(err)
	}
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	d.t.Cleanup(func() { _ = c.Close() })
	return c
}

func answer(t *testing.T, c net.Conn) byte {
	t.Helper()
	var b [1]byte
	if _, err := io.ReadFull(c, b[:]); err != nil {
		t.Fatalf("no answer: %v", err)
	}
	return b[0]
}

// echoTCP is a loopback TCP echo; its address.
func echoTCP(t *testing.T) netip.AddrPort {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { _, _ = io.Copy(c, c); _ = c.Close() }()
		}
	}()
	return netip.MustParseAddrPort(ln.Addr().String())
}

// A TCP connection of a session: answered before the dial (ack 0) or
// after it with its outcome (ack 1); bytes both ways; refused without a
// session, outside the policy, at a closed port, past a silent dial; and
// closed with its session.
func TestConnectTCP(t *testing.T) {
	d := newDataEnv(t)
	echo := echoTCP(t)
	c := d.dial("unix", d.tcp)
	if _, err := c.Write(AppendConnect(nil, &Connect{Handle: d.handle, Dest: echo})); err != nil {
		t.Fatal(err)
	}
	if a := answer(t, c); a != OK {
		t.Fatalf("ack 0: %#x", a)
	}
	if _, err := c.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, 4)
	if _, err := io.ReadFull(c, got); err != nil || string(got) != "ping" {
		t.Fatalf("echo %q %v", got, err)
	}

	// Live TCP counted, and given back when the entry closes.
	c5 := d.dial("unix", d.tcp)
	_, _ = c5.Write(AppendConnect(nil, &Connect{Handle: d.handle, Dest: echo}))
	if a := answer(t, c5); a != OK || d.h.live(d.handle, false) != 2 {
		t.Fatalf("a second: %#x, %d live", a, d.h.live(d.handle, false))
	}
	_ = c5.Close()
	for deadline := time.Now().Add(5 * time.Second); d.h.live(d.handle, false) != 1; time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("a TCP connection closed and still counted")
		}
	}

	closed := netip.AddrPortFrom(echo.Addr(), 1)
	for name, cs := range map[string]struct {
		req  Connect
		want byte
	}{
		"ack 1":           {Connect{Handle: d.handle, Ack: true, Dest: echo}, OK},
		"no session":      {Connect{Handle: [16]byte{9}, Dest: echo}, RefNoSession},
		"not public":      {Connect{Handle: d.handle, Dest: netip.MustParseAddrPort("192.0.2.1:443")}, RefPolicy},
		"closed port":     {Connect{Handle: d.handle, Ack: true, Dest: closed}, RefRefused},
		"closed, ack 0":   {Connect{Handle: d.handle, Dest: closed}, OK},
		"udp on a stream": {Connect{Handle: d.handle, UDP: true, Dest: echo}, 0xff},
	} {
		c := d.dial("unix", d.tcp)
		if _, err := c.Write(AppendConnect(nil, &cs.req)); err != nil {
			t.Fatal(err)
		}
		var b [1]byte
		_, err := io.ReadFull(c, b[:])
		if cs.want == 0xff {
			if err == nil {
				t.Errorf("%s: answered %#x", name, b[0])
			}
			continue
		}
		if err != nil || b[0] != cs.want {
			t.Errorf("%s: %#x %v, want %#x", name, b[0], err, cs.want)
		}
	}

	// A destination that stays silent: 0x0a (the dialer's timeout).
	d.silent.Store(true)
	c2 := d.dial("unix", d.tcp)
	_, _ = c2.Write(AppendConnect(nil, &Connect{Handle: d.handle, Ack: true, Dest: echo}))
	if a := answer(t, c2); a != RefDialTimeout {
		t.Fatalf("silent: %#x", a)
	}
	d.silent.Store(false)

	// The key leaves: the session ends and its connection with it.
	d.v.Update(nil, d.revs, entryattest.Narrow{})
	d.h.Prune()
	_ = c.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := io.ReadFull(c, got); !errors.Is(err, io.EOF) {
		t.Fatalf("the connection outlived its session: %v", err)
	}
}

type timeoutErr struct{}

func (timeoutErr) Error() string   { return "i/o timeout" }
func (timeoutErr) Timeout() bool   { return true }
func (timeoutErr) Temporary() bool { return true }

// A UDP socket of a session over the control socket: request 3 first,
// then a datagram a message both ways; refused outside the policy; never
// with ack.
func TestConnectUDP(t *testing.T) {
	d := newDataEnv(t)
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pc.Close() })
	go func() {
		buf := make([]byte, maxDatagram)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			_, _ = pc.WriteTo(bytes.ToUpper(buf[:n]), from)
		}
	}()
	echo := netip.MustParseAddrPort(pc.LocalAddr().String())
	c := d.dial("unixpacket", d.ctl)
	if _, err := c.Write(AppendConnect(nil, &Connect{Handle: d.handle, UDP: true, Dest: echo})); err != nil {
		t.Fatal(err)
	}
	if a := answer(t, c); a != OK {
		t.Fatalf("udp: %#x", a)
	}
	for _, m := range []string{"one", "two"} {
		if _, err := c.Write([]byte(m)); err != nil {
			t.Fatal(err)
		}
		buf := make([]byte, 64)
		n, err := c.Read(buf)
		if err != nil || string(buf[:n]) != string(bytes.ToUpper([]byte(m))) {
			t.Fatalf("datagram %q: %q %v", m, buf[:n], err)
		}
	}
	// Datagrams past the small buffer, both ways, whole.
	for _, n := range []int{smallDatagram, smallDatagram + 1, 5000, 65000} {
		m := bytes.Repeat([]byte("a"), n)
		if _, err := c.Write(m); err != nil {
			t.Fatal(err)
		}
		buf := make([]byte, maxDatagram+1)
		k, err := c.Read(buf)
		if err != nil || k != n || !bytes.Equal(buf[:k], bytes.ToUpper(m)) {
			t.Fatalf("a datagram of %d: %d back, %v", n, k, err)
		}
	}
	c2 := d.dial("unixpacket", d.ctl)
	_, _ = c2.Write(AppendConnect(nil, &Connect{Handle: d.handle, UDP: true, Dest: netip.MustParseAddrPort("192.0.2.1:53")}))
	if a := answer(t, c2); a != RefPolicy {
		t.Fatalf("not public: %#x", a)
	}
	c3 := d.dial("unixpacket", d.ctl)
	_, _ = c3.Write(AppendConnect(nil, &Connect{Handle: d.handle, Dest: echo})) // TCP on seqpacket
	var b [1]byte
	if _, err := c3.Read(b[:]); err == nil {
		t.Fatal("TCP's request on the control socket answered")
	}
	// Live UDP counted, and given back when the entry closes.
	_ = c.Close()
	deadline := time.Now().Add(5 * time.Second)
	for d.h.live(d.handle, true) != 0 {
		if time.Now().After(deadline) {
			t.Fatal("a UDP socket closed and still counted")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// A UDP socket outlives the ICMP errors of its datagrams (a port closed:
// ECONNREFUSED on the next call), and an empty datagram from the
// destination is not passed on as the end of the entry's connection.
func TestConnectUDPErrors(t *testing.T) {
	d := newDataEnv(t)
	closed, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	dest := netip.MustParseAddrPort(closed.LocalAddr().String())
	_ = closed.Close() // nobody there: each datagram draws port unreachable
	c := d.dial("unixpacket", d.ctl)
	_, _ = c.Write(AppendConnect(nil, &Connect{Handle: d.handle, UDP: true, Dest: dest}))
	if a := answer(t, c); a != OK {
		t.Fatalf("udp: %#x", a)
	}
	for range 5 {
		if _, err := c.Write([]byte("x")); err != nil {
			t.Fatal(err)
		}
		time.Sleep(20 * time.Millisecond)
	}
	if d.h.live(d.handle, true) != 1 {
		t.Fatal("the socket ended on port unreachable")
	}
	_ = c.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
	var b [16]byte
	if _, err := c.Read(b[:]); errors.Is(err, io.EOF) {
		t.Fatal("the entry's connection closed on port unreachable")
	}
	for _, err := range []error{syscall.EMSGSIZE, syscall.EHOSTUNREACH, syscall.ENETUNREACH, syscall.ECONNREFUSED} {
		if !isTransientUDP(&net.OpError{Op: "read", Err: os.NewSyscallError("recvfrom", err)}) {
			t.Errorf("%v ends the socket", err)
		}
	}
	if isTransientUDP(syscall.EPERM) || isTransientUDP(io.EOF) {
		t.Error("the end taken for a passing error")
	}

	// An empty datagram from the destination: dropped, the next one comes.
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pc.Close() })
	c2 := d.dial("unixpacket", d.ctl)
	_, _ = c2.Write(AppendConnect(nil, &Connect{Handle: d.handle, UDP: true, Dest: netip.MustParseAddrPort(pc.LocalAddr().String())}))
	if a := answer(t, c2); a != OK {
		t.Fatalf("udp: %#x", a)
	}
	if _, err := c2.Write([]byte("hi")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 64)
	_ = pc.SetReadDeadline(time.Now().Add(5 * time.Second))
	_, from, err := pc.ReadFrom(buf)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = pc.WriteTo(nil, from)
	_, _ = pc.WriteTo([]byte("after"), from)
	n, err := c2.Read(buf)
	if err != nil || string(buf[:n]) != "after" {
		t.Fatalf("after an empty datagram: %q %v", buf[:n], err)
	}
}

// A dial with ack 1 lasts no longer than the entry waits for it: the
// entry gone (naive tried the next address, or its client left), the
// dial ends and its place in the session is given back. The session's
// end under a dial is 0x05, not the destination's unreachable.
func TestConnectTCPDialEnds(t *testing.T) {
	d := newDataEnv(t)
	echo := echoTCP(t)
	d.hang.Store(true)
	c := d.dial("unix", d.tcp)
	if _, err := c.Write(AppendConnect(nil, &Connect{Handle: d.handle, Ack: true, Dest: echo})); err != nil {
		t.Fatal(err)
	}
	for deadline := time.Now().Add(5 * time.Second); d.h.live(d.handle, false) != 1; time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("the dial never began")
		}
	}
	_ = c.Close()
	select {
	case err := <-d.hung:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("the dial ended by %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("the dial outlived the entry's wait")
	}
	for deadline := time.Now().Add(5 * time.Second); d.h.live(d.handle, false) != 0; time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("the dial's place not given back")
		}
	}

	// The session ends while a dial waits: 0x05.
	c2 := d.dial("unix", d.tcp)
	if _, err := c2.Write(AppendConnect(nil, &Connect{Handle: d.handle, Ack: true, Dest: echo})); err != nil {
		t.Fatal(err)
	}
	for deadline := time.Now().Add(5 * time.Second); d.h.live(d.handle, false) != 1; time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("the dial never began")
		}
	}
	d.v.Update(nil, d.revs, entryattest.Narrow{})
	d.h.Prune()
	if a := answer(t, c2); a != RefNoSession {
		t.Fatalf("the session ended under a dial: %#x", a)
	}
}
