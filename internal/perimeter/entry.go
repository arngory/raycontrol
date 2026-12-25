package perimeter

import (
	"bufio"
	"bytes"
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"github.com/arngory/raycontrol/internal/relaydest"
)

// The relay's entry (spec/relay-entry-v1.md §4.1, §9.1): two processes of
// the data plane's range, each with a UID of its own, so that the kernel
// tells their sockets apart by "meta skuid". On a node these UIDs are
// free (render.FrontUID is 9100, the services' from 9110).
const (
	// EntryUID is rayd relay-entry's: every socket it makes itself (DNS
	// and the unattested class).
	EntryUID = 9101
	// AttestedUID is rayd relay-entry-sock's, the helper's: the attested
	// connections it dials itself (§9.3).
	AttestedUID = 9102
)

// RelayEgress is the egress policy of a relay's data plane, the entry:
// always the whole of it, not the exit's switches (§9.1). Complaints about
// SMTP and BitTorrent come to the relay's address; the relay host and its
// local networks are refused as a node's.
var RelayEgress = Egress{SMTP: true, BitTorrent: true, Local: true}

// entryOutput are the output chain's first rules on a relay. The exit's
// addresses are refused to both UIDs, whatever the state: the exit lets
// the relay's address in to its services without SPA (relay-v1 §3), so an
// entry that reached it would take any of its users past the exit's SPA.
// The entry's DNS to the host's resolvers (SetEntryDNS: resolv.conf's,
// port 53 only) is let through before the local networks' refusal: a
// hosting provider's resolver is often on a private address. Every other
// new flow of the entry itself is refused (entry_limit) unless it goes to
// the unattested class's subnets (SetEntryAllow: the relay's country's and
// its inside-only sets'); the attested class is the helper's to dial. The
// rules for the data plane's UIDs that follow (to_node, egress_local,
// egress) hold for both.
var entryOutput = fmt.Sprintf(`
		meta skuid { %[1]d, %[2]d } jump entry_egress
		meta skuid %[1]d meta l4proto { tcp, udp } ip daddr @entry_dns4 th dport 53 accept
		meta skuid %[1]d meta l4proto { tcp, udp } ip6 daddr @entry_dns6 th dport 53 accept
		meta skuid %[1]d jump entry_limit`, EntryUID, AttestedUID)

// entryChains are a relay's sets and chains of the entry.
const entryChains = `
	# The relay's entry (relay-entry-v1 §9.1): the exit's addresses
	# (SetExits), the host's resolvers (SetEntryDNS), the unattested
	# class's subnets (SetEntryAllow).
	set exit4 { type ipv4_addr; }
	set exit6 { type ipv6_addr; }
	set entry_dns4 { type ipv4_addr; }
	set entry_dns6 { type ipv6_addr; }
	set entry_allow4 { type ipv4_addr; flags interval; }
	set entry_allow6 { type ipv6_addr; flags interval; }
	chain entry_egress {
		ip daddr @exit4 meta l4proto tcp counter reject with tcp reset comment "entry-exit"
		ip daddr @exit4 counter reject with icmpx admin-prohibited comment "entry-exit"
		ip6 daddr @exit6 meta l4proto tcp counter reject with tcp reset comment "entry-exit"
		ip6 daddr @exit6 counter reject with icmpx admin-prohibited comment "entry-exit"
	}
	chain entry_limit {
		ip daddr @entry_allow4 return
		ip6 daddr @entry_allow6 return
		ct state new,untracked meta l4proto tcp counter reject with tcp reset comment "entry"
		ct state new,untracked counter reject with icmpx admin-prohibited comment "entry"
	}`

// maxExits bounds the exit's addresses, as own_addrs.
const maxExits = 16

// ExitAddrsOf parses a relay snapshot's exit addresses: the first
// maxExits that are addresses, without a zone. One that is not is left
// out, not the snapshot refused (a refused snapshot would hold back
// revocations); the bundle's exit address is refused all the same.
func ExitAddrsOf(addrs []string) []netip.Addr {
	var out []netip.Addr
	for _, s := range addrs {
		a, err := netip.ParseAddr(s)
		if err != nil || a.Zone() != "" || len(out) == maxExits {
			continue
		}
		if a = a.Unmap(); !slices.Contains(out, a) {
			out = append(out, a)
		}
	}
	slices.SortFunc(out, netip.Addr.Compare)
	return out
}

// addrsScript replaces an IPv4 and an IPv6 set with addrs.
func addrsScript(b *strings.Builder, set4, set6 string, addrs []netip.Addr) {
	var v4, v6 []string
	for _, a := range addrs {
		if a = a.Unmap(); a.Is4() {
			v4 = append(v4, a.String())
		} else if a.IsValid() {
			v6 = append(v6, a.String())
		}
	}
	for _, set := range []struct {
		name  string
		elems []string
	}{{set4, v4}, {set6, v6}} {
		fmt.Fprintf(b, "flush set inet %s %s\n", Table, set.name)
		if len(set.elems) > 0 {
			fmt.Fprintf(b, "add element inet %s %s { %s }\n", Table, set.name, strings.Join(set.elems, ", "))
		}
	}
}

// exitsScript fills exit4 and exit6: addrs and the bundle's exit.
func (n *NFT) exitsScript(addrs []netip.Addr) string {
	all := append([]netip.Addr{n.RelayTo.Unmap()}, addrs...)
	slices.SortFunc(all, netip.Addr.Compare)
	var b strings.Builder
	addrsScript(&b, "exit4", "exit6", slices.Compact(all))
	return b.String()
}

// SetExits replaces the exit's addresses the relay's entry does not reach
// (relay-entry-v1 §9.1): addrs, and the bundle's exit (RelayTo) always.
// No-op when the host is not a relay.
func (n *NFT) SetExits(addrs []netip.Addr) error {
	if !n.RelayTo.IsValid() {
		return nil
	}
	return n.run(n.exitsScript(addrs))
}

// SetEntryDNS replaces the resolvers the relay's entry reaches on port 53
// (HostResolvers). No-op when the host is not a relay.
func (n *NFT) SetEntryDNS(addrs []netip.Addr) error {
	if !n.RelayTo.IsValid() {
		return nil
	}
	var b strings.Builder
	addrsScript(&b, "entry_dns4", "entry_dns6", addrs)
	return n.run(b.String())
}

// SetEntryAllow replaces the subnets the relay's entry itself reaches, the
// unattested class's (relay-entry-v1 §7.1, item 2), in one transaction:
// refused, the ones before stay. No-op when the host is not a relay.
func (n *NFT) SetEntryAllow(allow []relaydest.Range) error {
	if !n.RelayTo.IsValid() {
		return nil
	}
	return n.run(entryAllowScript(allow))
}

// entryAllowScript fills entry_allow4 and entry_allow6 with runs that do
// not meet (relaydest.Ranges): an interval set refuses ones that do.
func entryAllowScript(allow []relaydest.Range) string {
	var v4, v6 []string
	for _, r := range allow {
		s := r.From.String()
		if r.From != r.To {
			s += "-" + r.To.String()
		}
		if r.From.Is4() {
			v4 = append(v4, s)
		} else {
			v6 = append(v6, s)
		}
	}
	var b strings.Builder
	for _, set := range []struct {
		name  string
		elems []string
	}{{"entry_allow4", v4}, {"entry_allow6", v6}} {
		fmt.Fprintf(&b, "flush set inet %s %s\n", Table, set.name)
		if len(set.elems) > 0 {
			fmt.Fprintf(&b, "add element inet %s %s { %s }\n", Table, set.name, strings.Join(set.elems, ", "))
		}
	}
	return b.String()
}

// maxResolvers is how many nameservers a resolver of the host asks:
// glibc's MAXNS, and Go's: the first three lines that parse, repeats and
// zones counted.
const maxResolvers = 3

// HostResolvers are the nameservers of a resolv.conf, the first
// maxResolvers as glibc and Go take them: what the entry, resolving with
// the host's resolver (relay-entry-v1 §10), sends its queries to. One with
// a zone (a link-local address) counts but is left out: a set holds no
// zone, and the local networks' refusal would stop it anyway.
func HostResolvers(conf []byte) []netip.Addr {
	var out []netip.Addr
	sc := bufio.NewScanner(bytes.NewReader(conf))
	for n := 0; n < maxResolvers && sc.Scan(); {
		f := strings.Fields(sc.Text())
		if len(f) < 2 || f[0] != "nameserver" {
			continue
		}
		a, err := netip.ParseAddr(f[1])
		if err != nil {
			continue
		}
		n++
		if a = a.Unmap(); a.Zone() == "" && !slices.Contains(out, a) {
			out = append(out, a)
		}
	}
	slices.SortFunc(out, netip.Addr.Compare)
	return out
}
