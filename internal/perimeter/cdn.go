package perimeter

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"

	perimeterv1 "github.com/arngory/raycontrol/internal/gen/raycontrol/perimeter/v1"
)

// The CDNs' ways in to XHTTP form B (spec/xhttp-b-v1.md §14.1, §14.2).

// CDNEntry is one CDN's: TCP to Port from its addresses comes in without
// SPA, at Port itself or, with To, only redirected to To.
type CDNEntry struct {
	Port, To uint16         // To 0: no redirect
	Prefixes []netip.Prefix // merged
}

func (e CDNEntry) equal(o CDNEntry) bool {
	return e.Port == o.Port && e.To == o.To && slices.Equal(e.Prefixes, o.Prefixes)
}

// The bounds of a snapshot's cdn_entries. A prefix wider than a CDN could
// need is refused here too, not by rayd alone: it would take 443 from
// everyone else in it.
//
// All of them are some 600 KB for the kernel in one transaction. In a
// container without the host's CAP_NET_ADMIN nft before 1.0.9 (Debian 12,
// Ubuntu 22.04) sends 208 KiB at most, some 1000 prefixes with a redirect
// ("Message too long"): more stay shut there, and the rest of the table is
// in without them (restoreLocked).
const (
	maxCDNEntries  = 64
	maxCDNPrefixes = 4096
	minCDNBits4    = 8
	minCDNBits6    = 24
)

// CheckCDN says whether the gate takes these entries: rayd leaves out what
// it would refuse, as a snapshot refused holds back revocations too.
func CheckCDN(entries []*perimeterv1.CdnEntry) error {
	_, err := parseCDN(entries)
	return err
}

// cdnOf are a snapshot's ways in: its cdn_entries, and only without any the
// one of an older rayd (cdn_prefixes, cdn_ports), never both.
func cdnOf(snap *perimeterv1.Snapshot) ([]CDNEntry, error) {
	if es := snap.GetCdnEntries(); len(es) > 0 {
		return parseCDN(es)
	}
	if err := checkPortList(snap.GetCdnPorts()); err != nil {
		return nil, err
	}
	var es []*perimeterv1.CdnEntry
	for _, p := range snap.GetCdnPorts() {
		// rayd has never sent another protocol, nor a port twice: such a
		// one stays shut.
		if p.GetProto() == "tcp" && p.GetPort() != 0 &&
			!slices.ContainsFunc(es, func(e *perimeterv1.CdnEntry) bool { return e.GetPort() == p.GetPort() }) {
			es = append(es, &perimeterv1.CdnEntry{Port: p.GetPort(), Prefixes: snap.GetCdnPrefixes()})
		}
	}
	return parseCDN(es)
}

func parseCDN(entries []*perimeterv1.CdnEntry) ([]CDNEntry, error) {
	if len(entries) > maxCDNEntries {
		return nil, fmt.Errorf("perimeter: %d CDN entries, at most %d", len(entries), maxCDNEntries)
	}
	total := 0
	for _, e := range entries {
		total += len(e.GetPrefixes())
	}
	if total > maxCDNPrefixes {
		return nil, fmt.Errorf("perimeter: %d CDN prefixes, at most %d", total, maxCDNPrefixes)
	}
	var out []CDNEntry
	byPort := map[uint16][]netip.Prefix{}
	for _, e := range entries {
		if e.GetPort() == 0 || e.GetPort() > 65535 || e.GetTo() > 65535 {
			return nil, fmt.Errorf("perimeter: CDN port %d to %d out of range", e.GetPort(), e.GetTo())
		}
		c := CDNEntry{Port: uint16(e.GetPort()), To: uint16(e.GetTo())} //nolint:gosec // G115: checked above
		if c.To == c.Port {
			c.To = 0
		}
		for _, s := range e.GetPrefixes() {
			p, err := cdnPrefix(s)
			if err != nil {
				return nil, fmt.Errorf("perimeter: CDN prefix %q: %w", s, err)
			}
			c.Prefixes = append(c.Prefixes, p)
		}
		if len(c.Prefixes) == 0 {
			continue // to nobody: shut
		}
		c.Prefixes = mergePrefixes(c.Prefixes)
		byPort[c.Port] = append(byPort[c.Port], c.Prefixes...)
		out = append(out, c)
	}
	// Whose would the address be? Only the first rule's, by their order:
	// one CDN's requests would go to the other's service.
	for port, ps := range byPort {
		if a, b, ok := overlap(ps); ok {
			return nil, fmt.Errorf("perimeter: CDN port %d: %v and %v overlap in two entries", port, a, b)
		}
	}
	return out, nil
}

func cdnPrefix(s string) (netip.Prefix, error) {
	p, err := netip.ParsePrefix(s)
	if err != nil {
		return p, err
	}
	if a := p.Addr(); a.Is4In6() && p.Bits() >= 96 {
		p = netip.PrefixFrom(a.Unmap(), p.Bits()-96) // or IPv4 packets never match it
	}
	if p.Bits() < minCDNBits4 || p.Addr().Is6() && p.Bits() < minCDNBits6 {
		return p, errors.New("too wide for a CDN's")
	}
	return p.Masked(), nil
}

// overlap finds two prefixes with an address in common. In order of address
// one that holds another holds all between them, its neighbour first.
func overlap(ps []netip.Prefix) (a, b netip.Prefix, ok bool) {
	ps = slices.Clone(ps)
	slices.SortFunc(ps, func(a, b netip.Prefix) int {
		if c := a.Addr().Compare(b.Addr()); c != 0 {
			return c
		}
		return a.Bits() - b.Bits()
	})
	for i := 1; i < len(ps); i++ {
		if ps[i-1].Overlaps(ps[i]) {
			return ps[i-1], ps[i], true
		}
	}
	return a, b, false
}

// cdnLocked brings the CDNs' ways in in line with the last snapshot.
func (g *Gate) cdnLocked() error {
	if g.cdnInLocked() {
		return nil
	}
	if err := g.fw.SetCDN(g.cdn); err != nil {
		return fmt.Errorf("the CDNs' ways in: %w", err)
	}
	g.cdnTable = g.cdn
	return nil
}

// cdnInLocked reports whether the table has the last snapshot's.
func (g *Gate) cdnInLocked() bool { return slices.EqualFunc(g.cdn, g.cdnTable, CDNEntry.equal) }

// SetCDN replaces the CDNs' ways in, in one transaction.
func (n *NFT) SetCDN(entries []CDNEntry) error { return n.run(cdnScript(entries)) }

// cdnScript writes cdn_in and cdn_nat whole: a rule per entry and family,
// its prefixes a set of the rule's own. Plain intervals of one field, as the
// table's other sets, and no concatenation of address and port ("ipv4_addr .
// inet_service" with intervals): that is another set type of the kernel's
// (pipapo), whose lookups matched wrongly in some releases (CVE-2024-57947,
// CVE-2025-38120), and here a wrong match opens a port. And "redirect to",
// not "dnat to :port": kernels before 5.19 took the latter in an inet table
// and did nothing.
//
// With a redirect only its target is let in, never Port: were the redirect
// not to happen, the CDN would meet whatever serves Port for others. The
// target is in the packet by then, the redirect being before input.
//
// A relay's address is the relay's, though it lies in a CDN's network: its
// clients come to 443 for the node's services.
func cdnScript(entries []CDNEntry) string {
	var b strings.Builder
	fmt.Fprintf(&b, "flush chain inet %[1]s cdn_nat\nflush chain inet %[1]s cdn_in\n", Table)
	if slices.ContainsFunc(entries, func(e CDNEntry) bool { return e.To != 0 }) {
		fmt.Fprintf(&b, "add rule inet %[1]s cdn_nat ip saddr @relay4 return\nadd rule inet %[1]s cdn_nat ip6 saddr @relay6 return\n", Table)
	}
	for _, e := range entries {
		var v4, v6 []string
		for _, p := range e.Prefixes {
			if p.Addr().Is4() {
				v4 = append(v4, p.String())
			} else {
				v6 = append(v6, p.String())
			}
		}
		for _, f := range []struct {
			saddr string
			elems []string
		}{{"ip saddr", v4}, {"ip6 saddr", v6}} {
			if len(f.elems) == 0 {
				continue
			}
			from, in := fmt.Sprintf("%s { %s }", f.saddr, strings.Join(f.elems, ", ")), e.Port
			if e.To != 0 {
				in = e.To
				fmt.Fprintf(&b, "add rule inet %s cdn_nat tcp dport %d %s fib daddr type local redirect to :%d\n", Table, e.Port, from, e.To)
			}
			fmt.Fprintf(&b, "add rule inet %s cdn_in tcp dport %d %s accept\n", Table, in, from)
		}
	}
	return b.String()
}
