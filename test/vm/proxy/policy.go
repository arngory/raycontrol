package main

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
)

// policy is what the proxy lets through: clients from the bench network
// only, to the listed hosts only, on 443 by CONNECT and on 80 by plain
// HTTP, and only to public addresses.
type policy struct {
	sources []netip.Prefix
	hosts   map[string]bool
}

func newPolicy(sources, hosts string) (*policy, error) {
	p := &policy{hosts: map[string]bool{}}
	for _, s := range strings.Split(sources, ",") {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		pfx, err := netip.ParsePrefix(s)
		if err != nil {
			return nil, fmt.Errorf("source network %q: %w", s, err)
		}
		p.sources = append(p.sources, pfx.Masked())
	}
	if len(p.sources) == 0 {
		return nil, errors.New("no source network")
	}
	for _, h := range strings.Split(hosts, ",") {
		h = normHost(h)
		if h == "" {
			continue
		}
		if _, err := netip.ParseAddr(h); err == nil {
			return nil, fmt.Errorf("allowed host %q: names only, not addresses", h)
		}
		p.hosts[h] = true
	}
	if len(p.hosts) == 0 {
		return nil, errors.New("no allowed host")
	}
	return p, nil
}

func normHost(h string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(h)), ".")
}

// sourceOK tells whether a client's address (host:port) is on a source
// network.
func (p *policy) sourceOK(remote string) bool {
	ap, err := netip.ParseAddrPort(remote)
	if err != nil {
		return false
	}
	a := ap.Addr().Unmap()
	for _, pfx := range p.sources {
		if pfx.Contains(a) {
			return true
		}
	}
	return false
}

// target checks host:port (port defaulting to defPort) against the allowed
// hosts and the one port of the method, and returns it normalized.
func (p *policy) target(hostport, defPort string) (string, error) {
	host, port, err := net.SplitHostPort(hostport)
	if err != nil {
		host, port = hostport, defPort
	}
	host = normHost(host)
	if host == "" {
		return "", errors.New("no host")
	}
	if !p.hosts[host] {
		return "", errors.New("host not allowed")
	}
	if port != defPort {
		return "", errors.New("port not allowed")
	}
	return net.JoinHostPort(host, port), nil
}

// blocked are the ranges a proxied connection never goes to, besides
// loopback, private, link-local, multicast and unspecified addresses: the
// proxy is for public mirrors, not a way into the host's other networks.
var blocked = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("64:ff9b::/96"),
	netip.MustParsePrefix("2001:db8::/32"),
}

// publicAddr tells whether a resolved address may be dialed.
func publicAddr(a netip.Addr) bool {
	a = a.Unmap()
	if !a.IsGlobalUnicast() || a.IsPrivate() || a.IsLoopback() || a.IsLinkLocalUnicast() {
		return false
	}
	for _, pfx := range blocked {
		if pfx.Contains(a) {
			return false
		}
	}
	return true
}
