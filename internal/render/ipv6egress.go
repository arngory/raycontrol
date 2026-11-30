package render

import (
	"net"
	"net/netip"
	"sync"
	"time"
)

// ipv6Probe is the global unicast address the kernel is asked for a route
// to. Nothing is sent to it: a UDP connect only picks the route and the
// source address.
var ipv6Probe = netip.MustParseAddrPort("[2001:4860:4860::8888]:53")

// ipv6EgressHold is how long the route must stay before the node takes
// IPv6 again after losing it: a route that comes and goes would otherwise
// restart the Xray processes, and their users' connections, at each turn.
// A loss counts at once.
const ipv6EgressHold = 5 * time.Minute

// HostIPv6Egress reports whether this host reaches the IPv6 internet: the
// kernel has a route to a global unicast address and a global source
// address for it. A host with IPv6 sockets (HostIPv6) but only link-local
// addresses and no default route, common on IPv4-only VPS, has none, and
// a dial there fails at once with ENETUNREACH. Each call asks the kernel
// again (rayd renders every minute, live.Applier.Run).
func HostIPv6Egress() bool { return hostEgress.usable() }

var hostEgress = &ipv6Egress{route: routeIPv6, now: time.Now}

// routeIPv6 is the source address the kernel would send to dst from; an
// error when it has no route (ENETUNREACH) or no IPv6 at all.
func routeIPv6(dst netip.AddrPort) (netip.Addr, error) {
	c, err := net.DialUDP("udp6", nil, net.UDPAddrFromAddrPort(dst))
	if err != nil {
		return netip.Addr{}, err
	}
	defer func() { _ = c.Close() }()
	return c.LocalAddr().(*net.UDPAddr).AddrPort().Addr(), nil
}

// ipv6Egress is HostIPv6Egress with its route lookup and clock: the first
// answer is taken as it is, later a loss at once and a return after
// ipv6EgressHold without a loss.
type ipv6Egress struct {
	route func(netip.AddrPort) (netip.Addr, error)
	now   func() time.Time

	mu     sync.Mutex
	probed bool
	ok     bool
	lost   time.Time // the last answer without a route
}

func (e *ipv6Egress) usable() bool {
	src, err := e.route(ipv6Probe)
	// A ULA source counts: behind NAT66 it reaches the internet, and the
	// link-local and loopback ones do not.
	have := err == nil && src.IsGlobalUnicast() && !src.Is4In6()
	now := e.now()
	e.mu.Lock()
	defer e.mu.Unlock()
	switch {
	case !have:
		e.ok, e.lost = false, now
	case !e.probed:
		e.ok = true
	case !e.ok && now.Sub(e.lost) >= ipv6EgressHold:
		e.ok = true
	}
	e.probed = true
	return e.ok
}
