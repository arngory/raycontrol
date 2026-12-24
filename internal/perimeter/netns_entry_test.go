//go:build linux

package perimeter

import (
	"errors"
	"net/netip"
	"syscall"
	"testing"
	"time"
)

// TestNetnsRelayEntry: a relay's table with its entry (relay-entry-v1
// §9.1) in the kernel, the internet a peer behind veth. As TestNetns:
// root, under unshare -n, RAYCONTROL_NETNS_TEST=1.
//   - the helper (AttestedUID) reaches the internet, not the exit (the
//     bundle's address nor the snapshot's), the relay itself, loopback or
//     a local network; SMTP is reset;
//   - the entry (EntryUID) reaches only the host's resolvers, on 53, a
//     private one too, and nothing else; without them, not those either;
//   - root and other UIDs are not touched: rayd relay reaches the exit.
func TestNetnsRelayEntry(t *testing.T) {
	netnsOnly(t)
	p := newPeer(t)
	link(t, p, "rc-en", []string{"192.0.2.1/24", "10.9.0.1/24"},
		[]string{"192.0.2.2/24", "192.0.2.9/24", "192.0.2.10/24", "192.0.2.53/24", "10.9.0.53/24"})
	fw := &NFT{NflogGroup: 12, RelayTo: netip.MustParseAddr("192.0.2.9")}
	if err := fw.Setup(); err != nil {
		t.Fatal(err)
	}
	defer fw.Teardown()
	gate := NewGate(fw, quiet)
	snap := testSnapshot()
	snap.ExitAddrs = []string{"192.0.2.10"}
	if err := gate.Update(snap); err != nil {
		t.Fatal(err)
	}
	if !gate.egressOn {
		t.Fatal("the relay's policy is not in force")
	}
	if err := gate.SetEntryDNS(addrs("192.0.2.53", "10.9.0.53")); err != nil {
		t.Fatal(err)
	}

	ap := func(a string, port uint16) netip.AddrPort { return netip.AddrPortFrom(netip.MustParseAddr(a), port) }
	web, smtp, exit, exit2 := ap("192.0.2.2", 18080), ap("192.0.2.2", 25), ap("192.0.2.9", 18080), ap("192.0.2.10", 18080)
	dns, dns54, private := ap("192.0.2.53", 53), ap("192.0.2.53", 54), ap("10.9.0.53", 53)
	udpWeb, udpDNS := ap("192.0.2.2", 18081), ap("192.0.2.53", 53)
	udpGot := map[netip.AddrPort]<-chan []byte{}
	p.do(t, func() {
		for _, a := range []netip.AddrPort{web, smtp, exit, exit2, dns, dns54, private} {
			drain(listenTCP(t, a))
		}
		for _, a := range []netip.AddrPort{udpWeb, udpDNS} {
			udpGot[a] = listenUDP(t, a)
		}
	})
	self, loop := ap("192.0.2.1", 17011), ap("127.0.0.1", 17010)
	drain(listenTCP(t, self))
	drain(listenTCP(t, loop))

	reach := func(uid int, a netip.AddrPort) error {
		t.Helper()
		start := time.Now()
		c, err := connAs(uid, a)
		if err == nil {
			c.Close()
		} else if d := time.Since(start); d > time.Second {
			t.Errorf("uid %d to %v refused after %v, not at once", uid, a, d)
		}
		return err
	}
	ok := func(uid int, a netip.AddrPort) {
		t.Helper()
		if err := reach(uid, a); err != nil {
			t.Errorf("uid %d to %v: %v", uid, a, err)
		}
	}
	refused := func(uid int, a netip.AddrPort) {
		t.Helper()
		if err := reach(uid, a); !errors.Is(err, syscall.ECONNREFUSED) {
			t.Errorf("uid %d to %v: %v, want ECONNREFUSED", uid, a, err)
		}
	}
	sent := func(uid int, a netip.AddrPort) {
		t.Helper()
		if err := sendAs(uid, a, []byte("x")); err != nil {
			t.Errorf("uid %d's UDP to %v: %v", uid, a, err)
			return
		}
		select {
		case <-udpGot[a]:
		case <-time.After(2 * time.Second):
			t.Errorf("uid %d's UDP to %v did not come", uid, a)
		}
	}
	notSent := func(uid int, a netip.AddrPort) {
		t.Helper()
		if err := sendAs(uid, a, []byte("x")); !errors.Is(err, syscall.EPERM) {
			t.Errorf("uid %d's UDP to %v: %v, want EPERM", uid, a, err)
		}
	}

	const helper, entry, other = AttestedUID, EntryUID, 4242
	ok(helper, web)
	sent(helper, udpWeb)
	refused(helper, smtp)
	refused(helper, exit)
	refused(helper, exit2)
	notSent(helper, ap("192.0.2.9", 18081))
	refused(helper, self)
	refused(helper, loop)
	refused(helper, private)

	ok(entry, dns)
	sent(entry, udpDNS)
	ok(entry, private)
	refused(entry, dns54)
	refused(entry, web)
	notSent(entry, udpWeb)
	refused(entry, exit)
	refused(entry, self)

	// The unattested class's subnets (SetEntryAllow): reached, and the
	// policy still over them: the exit, the relay, the local networks and
	// SMTP stay shut though the subnets hold them.
	if err := gate.SetEntryAllow(ranges("192.0.2.0/28", "10.9.0.0/24", "127.0.0.0/8")); err != nil {
		t.Fatal(err)
	}
	ok(entry, web)
	sent(entry, udpWeb)
	refused(entry, smtp)
	refused(entry, exit)
	refused(entry, exit2)
	refused(entry, self)
	refused(entry, loop)
	refused(entry, ap("10.9.0.53", 54))
	refused(entry, dns54)
	if err := gate.SetEntryAllow(nil); err != nil {
		t.Fatal(err)
	}
	refused(entry, web)
	notSent(entry, udpWeb)

	for _, uid := range []int{0, other} {
		ok(uid, exit)
		ok(uid, smtp)
	}

	if err := gate.SetEntryDNS(nil); err != nil {
		t.Fatal(err)
	}
	refused(entry, dns)
	refused(entry, private)

	if bl, err := fw.EgressBlocks(); err != nil || bl["smtp"].Packets == 0 || bl["local"].Packets == 0 {
		t.Errorf("the policy's counters: %v %v", bl, err)
	}
}

// drain takes what a listener's connections bring, so that none waits.
func drain(got <-chan []byte) {
	go func() {
		for range got {
		}
	}()
}
