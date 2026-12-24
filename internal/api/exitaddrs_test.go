package api

import (
	"net/netip"
	"slices"
	"testing"
)

// exitAddrs: -host's addresses first, then the interfaces' public ones;
// loopback, link-local, private and the like left out, at most 16.
func TestExitAddrs(t *testing.T) {
	ifaces := map[netip.Addr]bool{}
	for _, s := range []string{"127.0.0.1", "::1", "10.0.0.5", "fe80::1", "100.64.0.1", "fd00::1", "198.51.100.9", "2001:db8::9", "::ffff:198.51.100.10"} {
		ifaces[netip.MustParseAddr(s)] = true
	}
	got := exitAddrs([]string{"203.0.113.7", "x", "::ffff:203.0.113.7"}, ifaces)
	if want := []string{"198.51.100.9", "198.51.100.10", "203.0.113.7", "2001:db8::9"}; !slices.Equal(got, want) {
		t.Errorf("exitAddrs = %v, want %v", got, want)
	}
	// Too many: -host's kept.
	many := map[netip.Addr]bool{}
	for i := range 40 {
		many[netip.AddrFrom4([4]byte{198, 51, 100, byte(i)})] = true
	}
	got = exitAddrs([]string{"203.0.113.7"}, many)
	if len(got) != maxExitAddrs || !slices.Contains(got, "203.0.113.7") || !slices.Contains(got, "198.51.100.0") || slices.Contains(got, "198.51.100.39") {
		t.Errorf("40 addresses: %v", got)
	}
	if got := exitAddrs(nil, nil); len(got) != 0 {
		t.Errorf("none: %v", got)
	}
}
