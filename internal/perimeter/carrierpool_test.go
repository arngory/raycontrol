package perimeter

import (
	"fmt"
	"log/slog"
	"net/netip"
	"testing"
	"time"
)

// counts are a's pools and the sizes of its maps (the reserved pool's of
// prefixes and devices together).
func (a *admission) counts() (shared, reserved, sources, prefixes, reservedMaps int) {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.shared, a.reserved, len(a.sources), len(a.prefixes), len(a.reservedPrefixes) + len(a.reservedDevices)
}

// empty fails unless a holds nothing.
func (a *admission) empty(t *testing.T) {
	t.Helper()
	if s, r, n, p, rp := a.counts(); s != 0 || r != 0 || n != 0 || p != 0 || rp != 0 {
		t.Fatalf("left: shared %d, reserved %d, maps %d, %d, %d", s, r, n, p, rp)
	}
}

// knownAt are known sources and their devices.
type knownAt map[netip.Prefix]uint64

func (k knownAt) add(device uint64, addrs ...netip.Addr) knownAt {
	for _, a := range addrs {
		k[knockSource(a)] = device
	}
	return k
}

func (k knownAt) known(a netip.Addr) (uint64, bool) {
	d, ok := k[knockSource(a)]
	return d, ok
}

// knownOf knows addrs, each of a device of its own.
func knownOf(addrs ...netip.Addr) func(netip.Addr) (uint64, bool) {
	k := knownAt{}
	for i, a := range addrs {
		k.add(uint64(i+1), a)
	}
	return k.known
}

func never(netip.Addr) (uint64, bool) { return 0, false }

// fillShared fills the shared pool with strangers: 32 of 192.0.2.0/24,
// the rest of 2001:db8:1000::/36, 8 sources of 4 each a prefix.
func fillShared(t testing.TB, a *admission) []slot {
	t.Helper()
	var out []slot
	for i := range sharedInFlight / sourceInFlight {
		src := netip.AddrFrom4([4]byte{192, 0, 2, byte(i + 1)})
		if i >= prefixInFlight/sourceInFlight {
			src = netip.MustParseAddr(fmt.Sprintf("2001:db8:%x:%x::1", 0x1000+i/8, i%8))
		}
		for range sourceInFlight {
			s, why := a.admit(src, never)
			if why != admitted {
				t.Fatalf("filling, %v: refused %d", src, why)
			}
			out = append(out, s)
		}
	}
	if s, _, _, _, _ := a.counts(); s != sharedInFlight {
		t.Fatalf("shared %d", s)
	}
	return out
}

// A source has 4 connections in flight, known or not, IPv4 mapped or not:
// a dual-stack listener gives IPv4 peers as ::ffff:a.b.c.d. An IPv6
// source is its /64.
func TestCarrierAdmitSourceCap(t *testing.T) {
	for _, tc := range []struct {
		name  string
		addrs []string
		other string
	}{
		{"v4", []string{"192.0.2.1"}, "192.0.2.2"},
		{"mapped v4", []string{"::ffff:192.0.2.1", "192.0.2.1"}, "::ffff:192.0.2.2"},
		{"v6", []string{"2001:db8:1:1::1", "2001:db8:1:1::2", "2001:db8:1:1:ffff::"}, "2001:db8:1:2::1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, known := range []func(netip.Addr) (uint64, bool){never, knownOf(netip.MustParseAddr(tc.addrs[0]))} {
				var a admission
				var held []slot
				for i := range sourceInFlight {
					s, why := a.admit(netip.MustParseAddr(tc.addrs[i%len(tc.addrs)]), known)
					if why != admitted {
						t.Fatalf("%d: refused %d", i, why)
					}
					held = append(held, s)
				}
				for _, addr := range tc.addrs {
					if _, why := a.admit(netip.MustParseAddr(addr), known); why != refusedSource {
						t.Fatalf("%s over the cap: %d", addr, why)
					}
				}
				s, why := a.admit(netip.MustParseAddr(tc.other), known)
				if why != admitted {
					t.Fatalf("another source: %d", why)
				}
				held = append(held, s)
				for _, s := range held {
					a.release(s)
				}
				a.empty(t)
			}
		})
	}
}

// Strangers of one IPv4 /24 or IPv6 /48 have 32 of the shared pool; a
// known source there is not held by it, nor another prefix.
func TestCarrierAdmitPrefixCap(t *testing.T) {
	for _, tc := range []struct {
		name         string
		src          func(i int) string // the i-th source of the prefix
		known, other string
	}{
		{"v4", func(i int) string { return fmt.Sprintf("192.0.2.%d", i+1) }, "192.0.2.200", "198.51.100.1"},
		{"mapped v4", func(i int) string { return fmt.Sprintf("::ffff:192.0.2.%d", i+1) }, "::ffff:192.0.2.200", "::ffff:198.51.100.1"},
		{"v6", func(i int) string { return fmt.Sprintf("2001:db8:1:%x::1", i) }, "2001:db8:1:ff::1", "2001:db8:2::1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			known := knownOf(netip.MustParseAddr(tc.known))
			var a admission
			var held []slot
			for i := range prefixInFlight / sourceInFlight {
				for range sourceInFlight {
					s, why := a.admit(netip.MustParseAddr(tc.src(i)), known)
					if why != admitted {
						t.Fatalf("source %d: refused %d", i, why)
					}
					held = append(held, s)
				}
			}
			if _, why := a.admit(netip.MustParseAddr(tc.src(prefixInFlight)), known); why != refusedPrefix {
				t.Fatalf("a stranger over the prefix's share: %d", why)
			}
			for range sourceInFlight {
				s, why := a.admit(netip.MustParseAddr(tc.known), known)
				if why != admitted || s.pool != poolShared || s.inPrefix {
					t.Fatalf("known in the prefix: %d, %+v", why, s)
				}
				held = append(held, s)
			}
			if _, why := a.admit(netip.MustParseAddr(tc.known), known); why != refusedSource {
				t.Fatalf("known over its source cap: %d", why)
			}
			s, why := a.admit(netip.MustParseAddr(tc.other), known)
			if why != admitted {
				t.Fatalf("another prefix: %d", why)
			}
			held = append(held, s)
			for _, s := range held {
				a.release(s)
			}
			a.empty(t)
		})
	}
}

// With the shared pool full of strangers, a known source takes the
// reserved pool, in a /24 full of strangers too; a stranger does not.
func TestCarrierAdmitReserved(t *testing.T) {
	dev4, dev6 := netip.MustParseAddr("192.0.2.200"), netip.MustParseAddr("2001:db8:1000:ff::1")
	known := knownOf(dev4, dev6)
	var a admission
	held := fillShared(t, &a)
	for _, stranger := range []string{"192.0.2.201", "198.51.100.1", "::ffff:198.51.100.2", "2001:db8:1000:fe::1", "2001:db8:4::1"} {
		if _, why := a.admit(netip.MustParseAddr(stranger), known); why != refusedShared {
			t.Fatalf("stranger %s: %d", stranger, why)
		}
	}
	for _, dev := range []netip.Addr{dev4, dev6} {
		s, why := a.admit(dev, known)
		if why != admitted || s.pool != poolReserved || !s.short {
			t.Fatalf("known %v: %d, %+v", dev, why, s)
		}
		held = append(held, s)
	}
	if _, r, _, _, _ := a.counts(); r != 2 {
		t.Fatalf("reserved %d", r)
	}
	for _, s := range held {
		a.release(s)
	}
	a.empty(t)
}

// 32 addresses of four devices in one /48 or /24 take no more than 16
// reserved slots; the reserved pool fills from other prefixes, and then
// refuses.
func TestCarrierAdmitReservedPrefix(t *testing.T) {
	for _, tc := range []struct {
		name string
		addr func(i int) netip.Addr
	}{
		{"v4", func(i int) netip.Addr { return netip.AddrFrom4([4]byte{198, 51, 100, byte(i + 1)}) }},
		{"v6", func(i int) netip.Addr { return netip.MustParseAddr(fmt.Sprintf("2001:db8:5:%x::1", i)) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			k := knownAt{}
			var addrs []netip.Addr
			for i := range DeviceAddrs {
				addrs = append(addrs, tc.addr(i))
				k.add(uint64(i%4+1), addrs[i])
			}
			var a admission
			held := fillShared(t, &a)
			if got := takeReserved(t, &a, k.known, addrs, &held); got != reservedPrefixInFlight {
				t.Fatalf("one prefix took %d reserved slots", got)
			}
			// Others fill the rest; then it is full.
			var others []netip.Addr
			for i := 0; len(others) < reservedInFlight; i++ {
				others = append(others, netip.MustParseAddr(fmt.Sprintf("2001:db8:%x:%x::1", 0x2000+i/16, i%16)))
				k.add(uint64(100+i), others[i])
			}
			for _, addr := range others {
				s, why := a.admit(addr, k.known)
				if why == refusedReserved {
					break
				}
				if why != admitted {
					t.Fatalf("%v: %d", addr, why)
				}
				held = append(held, s)
			}
			if _, r, _, _, _ := a.counts(); r != reservedInFlight {
				t.Fatalf("reserved %d", r)
			}
			if _, why := a.admit(others[len(others)-1], k.known); why != refusedReserved {
				t.Fatalf("reserved full: %d", why)
			}
			for _, s := range held {
				a.release(s)
			}
			a.empty(t)
		})
	}
}

// takeReserved tries 4 connections from each of addrs, with the shared
// pool full, and says how many took the reserve.
func takeReserved(t *testing.T, a *admission, known func(netip.Addr) (uint64, bool), addrs []netip.Addr, held *[]slot) int {
	t.Helper()
	got := 0
	for _, addr := range addrs {
		for range sourceInFlight {
			s, why := a.admit(addr, known)
			switch why {
			case admitted:
				if s.pool != poolReserved {
					t.Fatalf("%v: %+v", addr, s)
				}
				got++
				*held = append(*held, s)
			case refusedReserved:
			default:
				t.Fatalf("%v: %d", addr, why)
			}
		}
	}
	return got
}

// A leaked device's 32 addresses in 32 prefixes take no more than 8
// reserved slots; two devices' no more than 16.
func TestCarrierAdmitReservedDevice(t *testing.T) {
	k := knownAt{}
	var one, two []netip.Addr
	for i := range DeviceAddrs {
		one = append(one, netip.MustParseAddr(fmt.Sprintf("2001:db8:%x::1", 0x3000+i)))
		two = append(two, netip.MustParseAddr(fmt.Sprintf("2001:db8:%x::1", 0x4000+i)))
	}
	k.add(1, one...)
	k.add(2, two...)
	var a admission
	held := fillShared(t, &a)
	if got := takeReserved(t, &a, k.known, one, &held); got != reservedDeviceInFlight {
		t.Fatalf("one device took %d reserved slots", got)
	}
	if got := takeReserved(t, &a, k.known, two, &held); got != reservedDeviceInFlight {
		t.Fatalf("the second device took %d reserved slots", got)
	}
	if _, r, _, _, _ := a.counts(); r != 2*reservedDeviceInFlight {
		t.Fatalf("two devices: reserved %d", r)
	}
	// Another device's source in the first one's prefix: room for it.
	other := netip.MustParseAddr("2001:db8:3000:1::1")
	k.add(3, other)
	s, why := a.admit(other, k.known)
	if why != admitted || s.pool != poolReserved {
		t.Fatalf("another device: %d, %+v", why, s)
	}
	held = append(held, s)
	for _, s := range held {
		a.release(s)
	}
	a.empty(t)
}

// A connection gives back what it took, whatever its source has become
// since: known after it came as a stranger, or no longer known.
func TestCarrierAdmitReleaseAsTaken(t *testing.T) {
	src := netip.MustParseAddr("203.0.113.9")
	var a admission
	s, why := a.admit(src, never)
	if why != admitted || !s.inPrefix {
		t.Fatalf("stranger: %d, %+v", why, s)
	}
	a.release(s) // known by now: it does not matter
	a.empty(t)
	held := fillShared(t, &a)
	// The shared pool is full, so this one is on the reserve; it stops
	// being known, then ends.
	s, why = a.admit(src, knownOf(src))
	if why != admitted || s.pool != poolReserved {
		t.Fatalf("known: %d, %+v", why, s)
	}
	for _, h := range held {
		a.release(h)
	}
	a.release(s)
	a.empty(t)
}

// The deadline is chosen at accept: short once the shared pool is more
// than half full; the connection that brings it past half is not.
func TestCarrierAdmitShort(t *testing.T) {
	var a admission
	var held []slot
	for i := range sharedInFlight/2 + 2 {
		src := netip.MustParseAddr(fmt.Sprintf("2001:db8:%x:%x::1", 0x1000+i/32, i%32/4))
		s, why := a.admit(src, never)
		if why != admitted {
			t.Fatalf("%d: %d", i, why)
		}
		if want := i > sharedInFlight/2; s.short != want {
			t.Fatalf("connection %d (%d in flight before it): short %v", i+1, i, s.short)
		}
		held = append(held, s)
	}
	for _, s := range held {
		a.release(s)
	}
	a.empty(t)
}

// Warn says the counts once, and then only new ones.
func TestTCPCarrierWarn(t *testing.T) {
	log := &logged{}
	c := &TCPCarrier{Log: slog.New(log)}
	always := func(string) bool { return true }
	c.Warn(always)
	const warned = "spa tcp carrier: connections refused at accept, or on the reserve for sources with grants: a flood?"
	if got := log.levels(warned); len(got) != 0 {
		t.Fatalf("nothing to say: %v", got)
	}
	c.bySource.Add(3)
	c.reservedUsed.Add(1)
	if c.Warn(func(string) bool { return false }); c.bySource.Load() != 3 {
		t.Fatal("counts gone while not said")
	}
	c.Warn(always)
	log.mu.Lock()
	if len(log.recs) != 1 {
		log.mu.Unlock()
		t.Fatalf("said %d times", len(log.recs))
	}
	got := map[string]uint64{}
	log.recs[0].Attrs(func(a slog.Attr) bool {
		got[a.Key] = a.Value.Uint64()
		return true
	})
	log.recs = nil
	log.mu.Unlock()
	if want := map[string]uint64{"source_cap": 3, "prefix_cap": 0, "shared_full": 0, "reserved_used": 1, "reserved_full": 0}; fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("said %v, want %v", got, want)
	}
	c.Warn(always)
	if got := log.levels(warned); len(got) != 0 {
		t.Fatalf("said again: %v", got)
	}
}

// The known set follows the gate's known sources, IPv4 mapped or not; of
// two devices at a source, the one known there first.
func TestGateKnown(t *testing.T) {
	g := NewGate(nil, quiet)
	addr := netip.MustParseAddr("192.0.2.7")
	if _, ok := g.Known(addr); ok {
		t.Fatal("known before a grant")
	}
	hold := func(dev string, addrs ...netip.Addr) {
		g.mu.Lock()
		defer g.mu.Unlock()
		for _, a := range addrs {
			if g.addrs[dev] == nil {
				g.addrs[dev] = map[netip.Addr]time.Time{}
			}
			g.addrs[dev][a] = time.Now().Add(time.Minute)
			g.knowLocked(dev, a)
		}
	}
	drop := func(dev string, a netip.Addr) {
		g.mu.Lock()
		defer g.mu.Unlock()
		g.dropAddrLocked(dev, a)
	}
	hold("alice", addr, netip.MustParseAddr("198.51.100.7"))
	alice, ok := g.Known(addr)
	if !ok {
		t.Fatal("not known")
	}
	if d, ok := g.Known(netip.MustParseAddr("::ffff:192.0.2.7")); !ok || d != alice {
		t.Fatal("mapped: not the same")
	}
	if d, _ := g.Known(netip.MustParseAddr("198.51.100.7")); d != alice {
		t.Fatal("alice's other source: another device")
	}
	if _, ok := g.Known(netip.MustParseAddr("192.0.2.8")); ok {
		t.Fatal("another address known")
	}
	hold("bob", addr)
	if d, _ := g.Known(addr); d != alice {
		t.Fatal("bob came later, but is the one")
	}
	drop("alice", addr)
	bob, ok := g.Known(addr)
	if !ok || bob == alice {
		t.Fatalf("alice gone: %v, %v", bob, ok)
	}
	drop("bob", addr)
	if _, ok := g.Known(addr); ok {
		t.Fatal("known after its addresses went")
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if len(g.knownSrc.m) != 1 {
		t.Fatalf("known set: %d sources, want alice's other", len(g.knownSrc.m))
	}
}

// Accept with the carrier full: a stranger and a known source refused.
func BenchmarkTCPCarrierAdmitFull(b *testing.B) {
	var a admission
	for i := range maxInFlight / sourceInFlight {
		src := netip.MustParseAddr(fmt.Sprintf("2001:db8:%x:%x::1", 0x1000+i/4, i%4))
		for range sourceInFlight {
			a.admit(src, func(netip.Addr) (uint64, bool) { return uint64(i), true })
		}
	}
	dev, stranger := netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("198.51.100.1")
	known := knownOf(dev)
	for i := 0; b.Loop(); i++ {
		src := stranger
		if i%2 == 0 {
			src = dev
		}
		if _, why := a.admit(src, known); why == admitted {
			b.Fatal("admitted")
		}
	}
}
