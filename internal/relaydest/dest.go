// Package relaydest is what the relay's entry lets its unattested class
// out to (spec/relay-entry-v1.md §7.1, item 2; §7.4): the destinations by
// the relay's own lists, the check of a stream's first bytes, and the file
// they come in. Small on purpose: rayspa, which is privileged, reads the
// file too.
package relaydest

import (
	"net/netip"
	"slices"
	"sort"
	"strings"
)

// Destinations are what the entry lets its unattested class out to
// (relay-entry-v1 §7.1, item 2), by the lists the relay took itself: the
// names and subnets of the inside-only sets of the relay's country, and
// the country's own subnets. The zero value holds nothing.
type Destinations struct {
	suffixes map[string]bool
	inside   spans
	country  spans
	listed   map[string]*Listed // by suffix; nil with the switch off (§9.2)
}

// NewDestinations makes them of the sets' names (suffix:, as the lists
// write them: lower case, no dot at the end) and subnets.
func NewDestinations(suffixes []string, inside, country []netip.Prefix) *Destinations {
	d := &Destinations{suffixes: make(map[string]bool, len(suffixes)), inside: spansOf(inside), country: spansOf(country)}
	for _, s := range suffixes {
		d.suffixes[s] = true
	}
	return d
}

// Name reports whether a name is under an inside-only suffix, by whole
// labels (rules-v1 §2.3): bank.ru holds bank.ru and a.bank.ru, not
// evilbank.ru. A name that is none (canonName) is under no suffix.
func (d *Destinations) Name(name string) bool {
	n, ok := canonName(name)
	if !ok {
		return false
	}
	_, ok = suffixOf(n, func(s string) bool { return d.suffixes[s] })
	return ok
}

// Addr reports whether an address is one the class may reach: the
// country's, or an inside-only set's.
func (d *Destinations) Addr(a netip.Addr) bool { return d.Country(a) || d.inside.has(a) }

// Country reports whether it is the country's.
func (d *Destinations) Country(a netip.Addr) bool { return d.country.has(a) }

// canonName is a name as the lists compare it: lower case, one dot at the
// end taken off. False for one that is no name of a list: another
// character than a host name's (letters, digits, - and _: a server may end
// "evil.test/.bank.ru" at the slash), an empty label, longer than 253, or
// empty.
func canonName(name string) (string, bool) {
	n := strings.TrimSuffix(name, ".")
	if n == "" || len(n) > 253 {
		return "", false
	}
	label := 0
	for i := range len(n) {
		switch c := n[i]; {
		case c == '.':
			if label == 0 {
				return "", false
			}
			label = 0
			continue
		case (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') && (c < '0' || c > '9') && c != '-' && c != '_':
			return "", false
		}
		label++
	}
	if label == 0 {
		return "", false
	}
	return strings.ToLower(n), true
}

// span is a run of addresses of one family, both ends in it.
type span struct{ from, to netip.Addr }

// Range is a run of addresses, both ends in it.
type Range struct{ From, To netip.Addr }

// Ranges are the prefixes as runs in order that do not meet: what an
// interval set of nftables takes without auto-merge.
func Ranges(ps []netip.Prefix) []Range {
	s := spansOf(ps)
	out := make([]Range, len(s))
	for i, x := range s {
		out[i] = Range{x.from, x.to}
	}
	return out
}

// spans are runs in order that do not meet, IPv4 before IPv6: a look is
// a binary search, whatever the tens of thousands of prefixes.
type spans []span

func spansOf(ps []netip.Prefix) spans {
	all := make(spans, 0, len(ps))
	for _, p := range ps {
		if !p.IsValid() {
			continue
		}
		p = p.Masked()
		all = append(all, span{p.Addr(), lastOf(p)})
	}
	slices.SortFunc(all, func(a, b span) int { return a.from.Compare(b.from) })
	out := all[:0]
	for _, s := range all {
		if n := len(out); n > 0 && out[n-1].to.BitLen() == s.from.BitLen() && s.from.Compare(out[n-1].to) <= 0 {
			if s.to.Compare(out[n-1].to) > 0 {
				out[n-1].to = s.to
			}
			continue
		}
		out = append(out, s)
	}
	return out
}

// lastOf is the last address of a masked prefix.
func lastOf(p netip.Prefix) netip.Addr {
	b := p.Addr().AsSlice()
	for i := p.Bits(); i < len(b)*8; i++ {
		b[i/8] |= 0x80 >> (i % 8)
	}
	a, _ := netip.AddrFromSlice(b)
	return a
}

// has looks a up; an IPv4 address written as an IPv6 one is IPv4, one with
// a zone is in none.
func (s spans) has(a netip.Addr) bool {
	a = a.Unmap()
	if !a.IsValid() || a.Zone() != "" {
		return false
	}
	i := sort.Search(len(s), func(i int) bool { return s[i].from.Compare(a) > 0 })
	return i > 0 && s[i-1].to.BitLen() == a.BitLen() && a.Compare(s[i-1].to) <= 0
}
