package render

import (
	"bytes"
	"log/slog"
	"net/netip"
	"strings"
	"syscall"
	"testing"
	"time"
)

// egressProbe is an ipv6Egress on a fake route and clock, its log in a
// buffer.
type egressProbe struct {
	t   *testing.T
	e   *ipv6Egress
	now time.Time
	src netip.Addr
	err error
	dst netip.AddrPort
	log bytes.Buffer
}

func newEgressProbe(t *testing.T) *egressProbe {
	p := &egressProbe{t: t, now: time.Unix(1_800_000_000, 0)}
	p.e = &ipv6Egress{
		route: func(dst netip.AddrPort) (netip.Addr, error) { p.dst = dst; return p.src, p.err },
		now:   func() time.Time { return p.now },
	}
	p.e.log.Store(slog.New(slog.NewTextHandler(&p.log, nil)))
	return p
}

const (
	global = "2001:db8::7"
	none   = ""
)

// at answers with source s ("" for no route) after d, and reports what
// the node takes.
func (p *egressProbe) at(d time.Duration, s string) bool {
	p.t.Helper()
	p.now = p.now.Add(d)
	p.src, p.err = netip.Addr{}, syscall.ENETUNREACH
	if s != none {
		p.src, p.err = netip.MustParseAddr(s), nil
	}
	return p.e.usable()
}

// logged takes the log so far: its lines with msg in them.
func (p *egressProbe) logged(msg string) int {
	p.t.Helper()
	out := p.log.String()
	p.log.Reset()
	if strings.Contains(out, "2001:") || strings.Contains(out, "fe80") {
		p.t.Errorf("an address in the log:\n%s", out)
	}
	return strings.Count(out, msg)
}

// TestIPv6Egress: the node reaches IPv6 only with a route and a source in
// 2000::/3 for the probe; a loss counts at once, a return after the hold.
func TestIPv6Egress(t *testing.T) {
	p := newEgressProbe(t)
	if p.at(0, none) {
		t.Fatal("usable without a route")
	}
	if !p.dst.Addr().Is6() || !ipv6Global.Contains(p.dst.Addr()) || p.dst.Port() == 0 {
		t.Fatalf("probe %v: not a global IPv6 address", p.dst)
	}
	if p.logged("IPv6 route: none") != 1 {
		t.Error("the first answer not logged")
	}
	// A route, but a link-local, loopback, 4in6 or ULA source: no. A ULA
	// is a container's behind an IPv4-only host or a cloud VM's internal
	// network as often as NAT66.
	for _, s := range []string{"fe80::1", "::1", "::ffff:192.0.2.1", "fd00::7", "fd20::7"} {
		if p.at(time.Minute, s) {
			t.Fatalf("usable from %s", s)
		}
	}
	// Seen for the first time: at once, with no hold.
	if !p.at(time.Minute, global) || p.logged("IPv6 route found") != 1 {
		t.Fatal("not usable at once when the route first comes")
	}
	// Lost: at once; back: after the hold since the last loss, not before.
	if p.at(time.Minute, none) || p.logged("IPv6 route lost") != 1 {
		t.Fatal("usable right after a loss")
	}
	if p.at(time.Minute, global) || p.logged("IPv6 route back, held") != 1 {
		t.Fatal("usable a minute after a loss")
	}
	if p.at(ipv6EgressHold-2*time.Minute, global) {
		t.Fatal("usable before the hold")
	}
	if !p.at(time.Minute, global) || p.logged("IPv6 route back;") != 1 {
		t.Fatal("not usable after the hold")
	}
	if p.at(time.Minute, global); p.logged("IPv6") != 0 {
		t.Error("logged without a change")
	}

	// A fresh process takes the first answer as it is: rayd started on a
	// node with IPv6.
	p = newEgressProbe(t)
	if !p.at(0, global) || p.logged("IPv6 route: there") != 1 {
		t.Fatal("not usable at the first look")
	}
}

// TestIPv6EgressFlap: a route that comes and goes every 10 minutes (an RA
// lifetime shorter than the RA interval) is held longer at each loss, up
// to an hour; a day without a loss brings the hold back down.
func TestIPv6EgressFlap(t *testing.T) {
	p := newEgressProbe(t)
	p.at(0, global)
	var holds []time.Duration
	for range 6 {
		p.at(10*time.Minute, none) // lost
		p.logged("")
		down := 0
		for !p.at(time.Minute, global) {
			down++
		}
		holds = append(holds, time.Duration(down+1)*time.Minute)
		if p.logged("IPv6 route back;") != 1 {
			t.Fatal("the return not logged")
		}
	}
	want := []time.Duration{5 * time.Minute, 10 * time.Minute, 20 * time.Minute, 40 * time.Minute, time.Hour, time.Hour}
	for i := range want {
		if holds[i] != want[i] {
			t.Fatalf("holds %v, want %v", holds, want)
		}
	}
	// Up a day, then lost: the hold is the first one again.
	p.at(ipv6EgressCalm, global)
	if p.at(time.Minute, none) || p.at(ipv6EgressHold-time.Minute, global) || !p.at(time.Minute, global) {
		t.Fatal("hold not back to 5 minutes after a calm day")
	}
}

// TestIPv6EgressBoot: answers without a route before the process first
// sees one (rayd before RA or DAD) are no loss: IPv4 alone at once, both
// families as soon as the route comes, no hold, and later losses start
// from the first hold.
func TestIPv6EgressBoot(t *testing.T) {
	p := newEgressProbe(t)
	for range 3 {
		if p.at(time.Minute, none) {
			t.Fatal("usable without a route at boot")
		}
	}
	if !p.at(time.Minute, global) {
		t.Fatal("held at boot")
	}
	if p.at(time.Minute, none) || p.at(ipv6EgressHold-time.Minute, global) || !p.at(time.Minute, global) {
		t.Fatal("the first loss after boot not held 5 minutes")
	}
}
