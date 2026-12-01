package render

import (
	"log/slog"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"
)

// ipv6Probe is the global unicast address the kernel is asked for a route
// to. Nothing is sent to it: a UDP connect only picks the route and the
// source address. Cloudflare's resolver, as naive's (internal/naive), not
// Google's (R4-53).
var ipv6Probe = netip.MustParseAddrPort("[2606:4700:4700::1111]:53")

// ipv6Global is the global unicast space a source must be in. Not a ULA
// (fc00::/7): a container's fd00::/8 behind an IPv4-only host, or a cloud
// VM's internal-only ULA, has a default route and still no way out. Real
// NAT66 then loses the names with an AAAA alone, the cheaper mistake.
var ipv6Global = netip.MustParsePrefix("2000::/3")

// The hold after a loss of the route: how long the route must stay before
// the node takes IPv6 again. It starts at ipv6EgressHold, doubles at each
// loss that follows a return within ipv6EgressCalm, up to ipv6EgressMaxHold:
// a route that comes and goes would otherwise restart the Xray processes,
// and their users' connections, twice a turn. A loss counts at once.
const (
	ipv6EgressHold    = 5 * time.Minute
	ipv6EgressMaxHold = time.Hour
	ipv6EgressCalm    = 24 * time.Hour
)

// HostIPv6Egress reports whether this host reaches the IPv6 internet: the
// kernel has a route to a global unicast address and a global source
// address (2000::/3) for it. A host with IPv6 sockets (HostIPv6) but only
// link-local addresses and no default route, common on IPv4-only VPS, has
// none, and a dial there fails at once with ENETUNREACH. Each call asks
// the kernel again (rayd renders every minute, live.Applier.Run).
func HostIPv6Egress() bool { return hostEgress.usable() }

// SetIPv6EgressLog is where HostIPv6Egress tells its changes, at Info: each
// one rewrites the Xray configs and restarts them.
func SetIPv6EgressLog(log *slog.Logger) { hostEgress.log.Store(log) }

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

// ipv6Egress is HostIPv6Egress with its route lookup and clock. Until the
// process first sees the route, its answers are taken as they are: a node
// whose rayd starts before router advertisements or DAD takes IPv6 as soon
// as it comes. After that a loss counts at once and a return after the
// hold without a loss.
type ipv6Egress struct {
	route func(netip.AddrPort) (netip.Addr, error)
	now   func() time.Time
	log   atomic.Pointer[slog.Logger]

	mu      sync.Mutex
	probed  bool          // an answer was taken
	seen    bool          // the route was there once
	ok      bool          // what the node takes now
	lost    time.Time     // the last answer without the route, once seen
	up      time.Time     // since when ok
	hold    time.Duration // the hold of the last loss; zero before one
	waiting bool          // the route is back, under its hold
}

func (e *ipv6Egress) usable() bool {
	src, err := e.route(ipv6Probe)
	have := err == nil && ipv6Global.Contains(src)
	now := e.now()
	e.mu.Lock()
	msg, args := e.take(have, now)
	ok := e.ok
	e.mu.Unlock()
	if log := e.log.Load(); log != nil && msg != "" {
		log.Info(msg, args...)
	}
	return ok
}

// take is one answer: the change it makes to tell, if any.
func (e *ipv6Egress) take(have bool, now time.Time) (string, []any) {
	first := !e.probed
	e.probed = true
	switch {
	case !have && !e.seen:
		// Not yet seen in this process: no loss, and no hold after it.
		e.ok = false
		if first {
			return "IPv6 route: none; Xray resolves names to IPv4 alone", nil
		}
	case !have:
		e.lost = now
		e.waiting = false
		if e.ok {
			e.ok = false
			if e.hold == 0 || now.Sub(e.up) >= ipv6EgressCalm {
				e.hold = ipv6EgressHold
			} else {
				e.hold = min(2*e.hold, ipv6EgressMaxHold)
			}
			return "IPv6 route lost; Xray resolves names to IPv4 alone", []any{"back_after", e.hold}
		}
	case !e.seen:
		e.seen, e.ok, e.up = true, true, now
		if first {
			return "IPv6 route: there; Xray resolves names to both families", nil
		}
		return "IPv6 route found; Xray resolves names to both families", nil
	case !e.ok && now.Sub(e.lost) >= e.hold:
		e.ok, e.up, e.waiting = true, now, false
		return "IPv6 route back; Xray resolves names to both families", []any{"held", e.hold}
	case !e.ok && !e.waiting:
		e.waiting = true
		return "IPv6 route back, held", []any{"until", e.lost.Add(e.hold).Format(time.RFC3339)}
	}
	return "", nil
}
