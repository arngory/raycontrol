package render

import (
	"net/netip"
	"syscall"
	"testing"
	"time"
)

// TestIPv6Egress: the node reaches IPv6 only with a route and a global
// source for the probe; a loss counts at once, a return after the hold.
func TestIPv6Egress(t *testing.T) {
	var (
		src netip.Addr
		err error
		now = time.Unix(1_800_000_000, 0)
		got netip.AddrPort
	)
	e := &ipv6Egress{
		route: func(dst netip.AddrPort) (netip.Addr, error) { got = dst; return src, err },
		now:   func() time.Time { return now },
	}
	at := func(s string, rerr error) bool {
		t.Helper()
		src, err = netip.Addr{}, rerr
		if s != "" {
			src = netip.MustParseAddr(s)
		}
		return e.usable()
	}

	// No route (an IPv4-only VPS with IPv6 on), at the first look too.
	if at("", syscall.ENETUNREACH) {
		t.Fatal("usable without a route")
	}
	if !got.Addr().Is6() || !got.Addr().IsGlobalUnicast() || got.Port() == 0 {
		t.Fatalf("probe %v: not a global IPv6 address", got)
	}
	// A route, but only a link-local or loopback source: no.
	for _, s := range []string{"fe80::1", "::1", "::ffff:192.0.2.1"} {
		now = now.Add(time.Hour)
		if at(s, nil) {
			t.Fatalf("usable from %s", s)
		}
	}
	// A global source: after the hold since the last loss, not before.
	now = now.Add(time.Minute)
	if at("2001:db8::7", nil) {
		t.Fatal("usable a minute after a loss")
	}
	now = now.Add(ipv6EgressHold - time.Minute)
	if !at("2001:db8::7", nil) {
		t.Fatal("not usable after the hold")
	}
	// A loss at once; a ULA source (NAT66) counts.
	if at("", syscall.ENETUNREACH) {
		t.Fatal("usable right after a loss")
	}
	now = now.Add(ipv6EgressHold)
	if !at("fd00::7", nil) {
		t.Fatal("not usable from a ULA source")
	}

	// A fresh process takes the first answer as it is: rayd started on a
	// node with IPv6.
	e = &ipv6Egress{route: e.route, now: e.now}
	if !at("2001:db8::7", nil) {
		t.Fatal("not usable at the first look")
	}
}
