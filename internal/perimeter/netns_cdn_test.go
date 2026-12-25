//go:build linux

package perimeter

import (
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	perimeterv1 "github.com/arngory/raycontrol/internal/gen/raycontrol/perimeter/v1"
)

// The peers' addresses in TestNetnsCDN: two CDNs' and somebody else's, of
// each family; the node has the .1 of each network.
var (
	cdnA4, cdnA6   = netip.MustParseAddr("198.51.100.2"), netip.MustParseAddr("2001:db8:a::2")
	cdnB4, cdnB6   = netip.MustParseAddr("203.0.113.2"), netip.MustParseAddr("2001:db8:b::2")
	other4, other6 = netip.MustParseAddr("192.0.2.2"), netip.MustParseAddr("2001:db8:c::2")
)

// cdnNet is the node with a server on each port, which says its name and
// then gives back what it is sent, and a peer with the addresses above.
type cdnNet struct {
	p  *peerNS
	v6 bool
}

func newCDNNet(t *testing.T, servers map[string]string) *cdnNet {
	t.Helper()
	n := &cdnNet{p: newPeer(t), v6: hasIPv6()}
	node, peer := []string{"192.0.2.1/24", "198.51.100.1/24", "203.0.113.1/24"}, []string{"192.0.2.2/24", "198.51.100.2/24", "203.0.113.2/24"}
	if n.v6 {
		node = append(node, "2001:db8:c::1/64", "2001:db8:a::1/64", "2001:db8:b::1/64")
		peer = append(peer, "2001:db8:c::2/64", "2001:db8:a::2/64", "2001:db8:b::2/64")
	}
	link(t, n.p, "rc-cdn", node, peer)
	for port, name := range servers {
		serveName(t, ":"+port, name)
	}
	return n
}

func serveName(t *testing.T, addr, name string) {
	t.Helper()
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		t.Error(err)
		return
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				_, _ = fmt.Fprintf(c, "%-8s", name)
				_, _ = io.Copy(c, c)
			}()
		}
	}()
}

// dial connects from src to the node's address in src's network, and gives
// the connection and who answers; "closed" when nobody does.
func (n *cdnNet) dial(t *testing.T, src netip.Addr, port uint16) (net.Conn, string) {
	t.Helper()
	b := src.AsSlice()
	b[len(b)-1] = 1
	dst, _ := netip.AddrFromSlice(b)
	return n.dialTo(t, src, netip.AddrPortFrom(dst, port))
}

func (n *cdnNet) dialTo(t *testing.T, src netip.Addr, dst netip.AddrPort) (c net.Conn, who string) {
	t.Helper()
	var err error
	n.p.do(t, func() {
		d := net.Dialer{LocalAddr: net.TCPAddrFromAddrPort(netip.AddrPortFrom(src, 0)), Timeout: 300 * time.Millisecond}
		c, err = d.Dial("tcp", dst.String())
	})
	if err != nil {
		return nil, "closed"
	}
	_ = c.SetDeadline(time.Now().Add(2 * time.Second))
	name := make([]byte, 8)
	if _, err := io.ReadFull(c, name); err != nil {
		c.Close()
		return nil, "cut"
	}
	return c, strings.TrimSpace(string(name))
}

func (n *cdnNet) who(t *testing.T, src netip.Addr, port uint16) string {
	t.Helper()
	c, who := n.dial(t, src, port)
	if c != nil {
		c.Close()
	}
	return who
}

// want checks who answers each source on each port, of both families, all
// at once: what is shut takes its time to say so.
func (n *cdnNet) want(t *testing.T, when string, want map[uint16][3]string) {
	t.Helper()
	var wg sync.WaitGroup
	for port, names := range want {
		for i, srcs := range [3][2]netip.Addr{{cdnA4, cdnA6}, {cdnB4, cdnB6}, {other4, other6}} {
			for _, src := range srcs {
				if src.Is6() && !n.v6 {
					continue
				}
				wg.Go(func() {
					if got := n.who(t, src, port); got != names[i] {
						t.Errorf("%s: %v to port %d reaches %s, want %s", when, src, port, got, names[i])
					}
				})
			}
		}
	}
	wg.Wait()
	if t.Failed() {
		out, _ := exec.Command("nft", "list", "table", "inet", Table).CombinedOutput()
		t.Fatalf("%s:\n%s", when, out)
	}
}

func cdnSnapshot() *perimeterv1.Snapshot {
	snap := testSnapshot(&perimeterv1.Device{Id: "alice", Key: key(0x11), Allowed: []uint32{1}})
	snap.CdnEntries = []*perimeterv1.CdnEntry{
		cdnEntry(443, 8443, "198.51.100.0/24", "2001:db8:a::/48"),
		cdnEntry(443, 2053, "203.0.113.0/24", "203.0.113.2/32", "2001:db8:b::/48"),
		cdnEntry(2083, 0, "198.51.100.0/24", "2001:db8:a::/48"),
		cdnEntry(2087, 0, "203.0.113.0/24", "2001:db8:b::/48"),
	}
	return snap
}

// TestNetnsCDN: the CDNs' ways in (xhttp-b-v1 §14.1, §14.2) by the gate,
// in the kernel, as TestNetns; the traffic comes over a veth pair, as a
// network's does. Each port is its own CDN's alone; 443 from a CDN is its
// service's, and as it was for everyone else.
func TestNetnsCDN(t *testing.T) {
	netnsOnly(t)
	n := newCDNNet(t, map[string]string{"443": "front", "8443": "cdnA", "2053": "cdnB", "2083": "cdnA2", "2087": "cdnB2", "9180": "acme", "22": "ssh"})
	fw := &NFT{NflogGroup: 7, inDiv: 10}
	defer fw.Teardown()
	gate := NewGate(fw, quiet)
	gate.SetupAtFirstSnapshot()
	snap := cdnSnapshot()
	entries := snap.CdnEntries
	update := func() {
		t.Helper()
		if err := gate.Update(snap); err != nil {
			t.Fatal(err)
		}
	}
	const no = "closed"
	ways := map[uint16][3]string{ // from A, from B, from another
		443: {"cdnA", "cdnB", no}, 8443: {"cdnA", no, no}, 2053: {no, "cdnB", no},
		2083: {"cdnA2", no, no}, 2087: {no, "cdnB2", no}, 22: {no, no, no}, 9180: {no, no, no},
	}
	with443 := func(names [3]string) map[uint16][3]string {
		m := map[uint16][3]string{}
		for p, w := range ways {
			m[p] = w
		}
		m[443] = names
		return m
	}
	update()
	n.want(t, "443 behind SPA", ways)

	// 443 open to everyone (REALITY's "open"): the CDNs still do not meet
	// what serves it.
	snap.PublicPorts = append(snap.PublicPorts, &perimeterv1.Port{Proto: "tcp", Port: 443})
	update()
	n.want(t, "443 open", with443([3]string{"cdnA", "cdnB", "front"}))
	snap.PublicPorts = snap.PublicPorts[:1]
	update()

	// A grant for 443, from another address and from a CDN's.
	if err := fw.SetGrants([]Grant{{other4, Port{"tcp", 443}, time.Minute}, {cdnA4, Port{"tcp", 443}, time.Minute}}, nil); err != nil {
		t.Fatal(err)
	}
	if a, b := n.who(t, other4, 443), n.who(t, cdnA4, 443); a != "front" || b != "cdnA" {
		t.Fatalf("443 with a grant: from another %s, from the CDN %s", a, b)
	}
	if err := fw.SetGrants(nil, []Elem{{other4, Port{"tcp", 443}}, {cdnA4, Port{"tcp", 443}}}); err != nil {
		t.Fatal(err)
	}

	// The ACME window's TCP 80 is anyone's, a CDN's address too.
	snap.Acme = &perimeterv1.AcmeWindow{Port: 9180, Until: time.Now().Add(time.Minute).Unix()}
	update()
	if a, b := n.who(t, other4, 80), n.who(t, cdnA4, 80); a != "acme" || b != "acme" {
		t.Fatalf("the ACME window: from another %s, from the CDN %s", a, b)
	}
	snap.Acme = nil
	update()

	// A relay whose address lies in a CDN's network still forwards to 443,
	// and its clients reach what serves it.
	snap.RelayPrefixes, snap.RelayPorts = []string{cdnA4.String() + "/32"}, []*perimeterv1.Port{{Proto: "tcp", Port: 443}}
	if n.v6 {
		snap.RelayPrefixes = append(snap.RelayPrefixes, cdnA6.String()+"/128")
	}
	update()
	n.want(t, "a relay in the CDN's network", with443([3]string{"front", "cdnB", no}))
	snap.RelayPrefixes, snap.RelayPorts = nil, nil
	update()

	// Past the per-address limit (100 at once here): one address of a CDN's
	// is many clients.
	for _, port := range []uint16{443, 2083} {
		synsFrom(t, n.p, cdnA4, netip.AddrPortFrom(netip.MustParseAddr("198.51.100.1"), port), 150, 200*time.Millisecond)
	}
	if d := inDrops(t, fw, "in_rate", "in-rate"); d != 0 {
		t.Fatalf("%d of the CDN's connections over the per-address limit", d)
	}

	// An entry goes: its ports shut to new connections, the others as they
	// were. One that is open goes on: the unit that serves it ends it.
	open := map[string]net.Conn{}
	for _, src := range []netip.Addr{cdnA4, cdnB4} {
		c, who := n.dial(t, src, 443)
		if c == nil {
			t.Fatal(who)
		}
		defer c.Close()
		open[who] = c
	}
	snap.CdnEntries = entries[1:]
	update()
	n.want(t, "A's 443 gone", map[uint16][3]string{443: {no, "cdnB", no}, 8443: {no, no, no}, 2083: {"cdnA2", no, no}})
	snap.CdnEntries = nil
	update()
	n.want(t, "all gone", map[uint16][3]string{443: {no, no, no}, 8443: {no, no, no}, 2053: {no, no, no}, 2083: {no, no, no}, 2087: {no, no, no}})
	for who, c := range open {
		_ = c.SetDeadline(time.Now().Add(2 * time.Second))
		b := make([]byte, 4)
		if _, err := c.Write([]byte("ping")); err != nil {
			t.Fatal(who, err)
		}
		if _, err := io.ReadFull(c, b); err != nil || string(b) != "ping" {
			t.Fatalf("a connection open before its entry went: %s %q %v", who, b, err)
		}
	}

	// A rayd before v0.39.0: one port, no redirect, by the old fields.
	snap.CdnPrefixes, snap.CdnPorts = []string{"198.51.100.0/24", "2001:db8:a::/48"}, []*perimeterv1.Port{{Proto: "tcp", Port: 8443}}
	update()
	n.want(t, "the old fields", map[uint16][3]string{443: {no, no, no}, 8443: {"cdnA", no, no}, 2053: {no, no, no}})
	// With the new ones they open nothing more.
	snap.CdnEntries = entries[3:]
	update()
	n.want(t, "both", map[uint16][3]string{443: {no, no, no}, 8443: {no, no, no}, 2087: {no, "cdnB2", no}})

	// The table removed and made again: as it was, in one transaction.
	snap.CdnEntries = entries
	update()
	if err := fw.Teardown(); err != nil {
		t.Fatal(err)
	}
	if _, err := gate.Tick(); err != nil || !gate.Up() {
		t.Fatalf("after the table went: %v, up %v", err, gate.Up())
	}
	n.want(t, "restored", ways)
}

// Only what is for the node itself is redirected: a connection it passes on,
// to a container or a network behind it, goes where it was going.
func TestNetnsCDNPassedOn(t *testing.T) {
	netnsOnly(t)
	n := newCDNNet(t, map[string]string{"8443": "cdnA"})
	behind := newPeer(t)
	link(t, behind, "rc-beh", []string{"10.9.0.1/24"}, []string{"10.9.0.2/24"})
	behind.run(t, "ip", "route", "add", "default", "via", "10.9.0.1")
	n.p.run(t, "ip", "route", "add", "10.9.0.0/24", "via", "198.51.100.1")
	if err := os.WriteFile("/proc/sys/net/ipv4/ip_forward", []byte("1"), 0o600); err != nil {
		t.Fatal(err)
	}
	behind.do(t, func() { serveName(t, ":443", "behind") })
	fw := &NFT{NflogGroup: 7}
	defer fw.Teardown()
	gate := NewGate(fw, quiet)
	gate.SetupAtFirstSnapshot()
	if err := gate.Update(cdnSnapshot()); err != nil {
		t.Fatal(err)
	}
	c, who := n.dialTo(t, cdnA4, netip.MustParseAddrPort("10.9.0.2:443"))
	if c != nil {
		c.Close()
	}
	if own := n.who(t, cdnA4, 443); who != "behind" || own != "cdnA" {
		t.Fatalf("a passed-on connection reaches %s, the node's own %s", who, own)
	}
}

// While entries change, a CDN's address reaches its own service or nothing:
// never another CDN's, nor, on a 443 open to everyone, what serves that.
func TestNetnsCDNUpdates(t *testing.T) {
	netnsOnly(t)
	n := newCDNNet(t, map[string]string{"443": "front", "8443": "cdnA", "2053": "cdnB", "2083": "cdnA2", "2087": "cdnB2"})
	fw := &NFT{NflogGroup: 7}
	defer fw.Teardown()
	gate := NewGate(fw, quiet)
	gate.SetupAtFirstSnapshot()
	snap := cdnSnapshot()
	entries := snap.CdnEntries
	snap.PublicPorts = []*perimeterv1.Port{{Proto: "tcp", Port: 443}}
	if err := gate.Update(snap); err != nil {
		t.Fatal(err)
	}
	var stop atomic.Bool
	watch := func(src netip.Addr, port uint16) <-chan map[string]int {
		res := make(chan map[string]int, 1)
		go func() {
			got := map[string]int{}
			for !stop.Load() {
				got[n.who(t, src, port)]++
			}
			res <- got
		}()
		return res
	}
	always := watch(cdnA4, 443) // its entry stays all the time
	never := watch(cdnA4, 2053) // B's port
	some := watch(cdnB4, 2087)  // B's own, there and not
	for i := range 60 {
		// A's entry stays; the others go, come back, change places and
		// targets.
		switch i % 4 {
		case 0:
			snap.CdnEntries = entries[:1]
		case 1:
			snap.CdnEntries = []*perimeterv1.CdnEntry{entries[1], entries[0], entries[3]}
		case 2:
			snap.CdnEntries = []*perimeterv1.CdnEntry{cdnEntry(443, 2087, "203.0.113.0/24"), entries[0], entries[2]}
		case 3:
			snap.CdnEntries = entries
		}
		if err := gate.Update(snap); err != nil {
			t.Error(err)
		}
		time.Sleep(20 * time.Millisecond)
	}
	stop.Store(true)
	a, b, c := <-always, <-never, <-some
	t.Log(a, b, c)
	if a["cdnA"] == 0 || len(a) != 1 {
		t.Errorf("A to 443, its entry there throughout: %v", a)
	}
	if b["closed"] == 0 || len(b) != 1 {
		t.Errorf("A to B's port: %v", b)
	}
	if c["cdnB2"] == 0 || c["closed"] == 0 || len(c) != 2 {
		t.Errorf("B to its own port: %v", c)
	}
}

// The largest set of entries goes in with the table, and alone.
func TestNetnsCDNLargest(t *testing.T) {
	netnsOnly(t)
	snap := testSnapshot()
	for i := range maxCDNEntries {
		e := cdnEntry(443, uint32(2000+i)) //nolint:gosec // G115: a test's
		for k := range maxCDNPrefixes / maxCDNEntries {
			e.Prefixes = append(e.Prefixes, fmt.Sprintf("2001:db8:%x:%x::/64", i, 2*k)) // none next to another
		}
		snap.CdnEntries = append(snap.CdnEntries, e)
	}
	fw := &NFT{NflogGroup: 7}
	defer fw.Teardown()
	gate := NewGate(fw, quiet)
	gate.SetupAtFirstSnapshot()
	begun := time.Now()
	if err := gate.Update(snap); err != nil {
		// nft before 1.0.9 in a container (maxCDNPrefixes): the table is in
		// all the same, and as many as fit follow.
		if in, _ := fw.InForce(); !in || !strings.Contains(err.Error(), "Message too long") || gate.State() != GateBehind {
			t.Fatalf("%v, in force %v, %v", err, in, gate.State())
		}
		for _, e := range snap.CdnEntries {
			e.Prefixes = e.Prefixes[:12]
		}
		if err := gate.Update(snap); err != nil || !gate.Up() {
			t.Fatalf("fewer: %v, up %v", err, gate.Up())
		}
		t.Skip("this nft does not send them all from a container")
	}
	t.Log("with the table:", time.Since(begun))
	snap.CdnEntries[0].To = 1999
	begun = time.Now()
	if err := gate.Update(snap); err != nil {
		t.Fatal(err)
	}
	t.Log("alone:", time.Since(begun))
	out, err := exec.Command("nft", "list", "chain", "inet", Table, "cdn_nat").CombinedOutput()
	if err != nil || strings.Count(string(out), "redirect to :") != maxCDNEntries || strings.Count(string(out), "/64") != maxCDNPrefixes {
		t.Fatalf("%v, %d redirects, %d prefixes", err, strings.Count(string(out), "redirect to :"), strings.Count(string(out), "/64"))
	}
}
