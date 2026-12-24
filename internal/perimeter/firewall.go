// Package perimeter runs the node perimeter: an nftables table that drops
// everything except the SPA slot ports and public ports, and grants that
// open service ports to an address after a valid SPA v2 packet.
package perimeter

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os/exec"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/arngory/raycontrol/internal/redact"
	"github.com/arngory/raycontrol/internal/relaydest"
)

// Port is a transport port on the node.
type Port struct {
	Proto string // tcp | udp
	Num   uint16
}

func (p Port) String() string { return p.Proto + "/" + strconv.Itoa(int(p.Num)) }

// Firewall is what the gate needs from the packet filter.
type Firewall interface {
	// Setup (re)creates the table. Existing grants are lost; established
	// connections survive through conntrack.
	Setup() error
	// Present reports whether the table is still there: "flush ruleset"
	// (an nftables.service restart on Debian) removes it with everything else.
	Present() (bool, error)
	SetSPAPorts(udp, tcp []uint16) error
	SetPublic(ports []Port) error
	// SetAdmin opens ports (SSH) to the given prefixes without SPA:
	// emergency access when SPA itself fails.
	SetAdmin(prefixes []netip.Prefix, ports []Port) error
	// SetInteg opens ports (the API's) to integrations' servers without
	// SPA, under the per-address limit (integrations-v1 §3.2): rayd checks
	// every call's address against the device's list.
	SetInteg(prefixes []netip.Prefix, ports []Port) error
	// SetCDN opens ports to a CDN's addresses without SPA and past the
	// per-address limit (spec/xhttp-b-v1.md §3).
	SetCDN(prefixes []netip.Prefix, ports []Port) error
	// SetForward replaces the ports a relay forwards to its exit (no-op
	// when the host is not a relay).
	SetForward(ports []Port) error
	// SetRelays opens the service ports to relays' addresses without SPA
	// (relay-v1): devices knock at the relay, which forwards to this node.
	SetRelays(addrs []netip.Prefix, ports []Port) error
	// SetRotation replaces the UDP slot ports redirected to service ports
	// (spa-v2.md §11): slot port -> service port.
	SetRotation(udp map[uint16]uint16) error
	// SetACME opens the ACME window: TCP 80 from anyone to port, for ttl.
	// The elements expire by themselves; ttl 0 closes the window now.
	SetACME(port uint16, ttl time.Duration) error
	// SetACMEForward lets TCP 80 from anyone through a relay to its exit's
	// port 80 for ttl, without a grant (relay-names-v1 §6): the exit's
	// ACME window of an order with the relay's names. The element expires
	// by itself; ttl 0 closes it now. No-op when the host is not a relay.
	SetACMEForward(ttl time.Duration) error
	// SetExits replaces the exit's addresses a relay's entry does not
	// reach, and SetEntryDNS the resolvers it does on port 53
	// (relay-entry-v1 §9.1). No-op when the host is not a relay.
	SetExits(addrs []netip.Addr) error
	SetEntryDNS(addrs []netip.Addr) error
	// SetEntryAllow replaces the subnets a relay's entry itself reaches
	// (relay-entry-v1 §9.1).
	SetEntryAllow(allow []relaydest.Range) error
	// SetEgress replaces the node's egress policy (spec/egress-policy-v1.md)
	// in one transaction (no-op when the host is a relay).
	SetEgress(e Egress) error
	// SetInLimit turns the per-address limit on new inbound connections on
	// or off (spec/conn-limit-v1.md §6.2, §8); Setup makes it on.
	SetInLimit(on bool) error
	// SetGuard turns the conntrack guard's refusal on or off (§6.3); Setup
	// makes it off.
	SetGuard(on bool) error
	// SetGrants changes SPA grants in one transaction: each of deny
	// closes, each of allow opens its port to its address for its TTL, in
	// place of what was there. A TTL under a second is refused: nft would
	// take 0 for no timeout at all.
	SetGrants(allow []Grant, deny []Elem) error
	Teardown() error
}

// Table is the nftables table raycontrol owns. Nothing else in the ruleset
// is touched: other tables (Docker, distribution defaults) keep working,
// and a packet must be accepted by every base chain to pass.
const Table = "raycontrol"

// NFT drives nftables through the nft binary.
type NFT struct {
	NflogGroup uint16
	// RateLimit is how many SPA packets (UDP) or SYNs (TCP) per second one
	// source address may send to the slot ports.
	RateLimit int
	Bin       string // nft binary, "nft" when empty
	// FilterLoopback drops the "accept everything on lo" rule. Only for tests
	// in a network namespace, where all traffic is loopback.
	FilterLoopback bool
	// GuardUIDs are the data-plane processes (DataPlaneUIDs when empty):
	// they carry users' traffic, which must not reach the node itself.
	GuardUIDs string
	// RelayTo makes this host a relay (relay-v1 §3.1): the forwarded ports
	// (SetForward) go to this exit by DNAT, only from addresses with an SPA
	// grant, masqueraded. Invalid: not a relay.
	RelayTo netip.Addr

	// inDiv divides the per-address limit's numbers: tests in a network
	// namespace send tens of packets, not thousands. 0 is 1.
	inDiv int

	destroy    bool // nft and kernel support "destroy element"
	egressDoff bool // the kernel has no @ih: the egress policy's TCP rule by tcp doff
}

func (n *NFT) run(script string) error {
	bin := n.Bin
	if bin == "" {
		bin = "nft"
	}
	cmd := exec.Command(bin, "-f", "-") //nolint:gosec // G204: the binary is the operator's nft; the script goes through stdin.
	cmd.Stdin = strings.NewReader(script)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("nft: %w: %s", err, noAddrs(strings.TrimSpace(stderr.String())))
	}
	return nil
}

// noAddrs takes the addresses out of nft's words: it echoes the command it
// refused, a client's address in its elements, and the error goes to the
// journal (R4-3: logs hold no user's address).
func noAddrs(s string) string {
	return redact.New().String(s)
}

// DataPlaneUIDs are the UIDs of the front and the data-plane services
// (render.FrontUID to store.LastServiceUID, docs/decisions.md, R1-6).
const DataPlaneUIDs = "9100-9179"

// Ruleset returns the table definition. It replaces any previous version of
// the table atomically.
func (n *NFT) Ruleset() string {
	rate := n.RateLimit
	if rate <= 0 {
		rate = 20
	}
	limit := fmt.Sprintf("limit rate over %d/second burst %d packets", rate, 2*rate)
	// SPA packets: per IPv4 address and IPv6 /64 (an attacker has a whole
	// /64, S-8), and the carrier's SYNs in sets of their own: a UDP flood
	// that fills rate4 or rate6 leaves the SYNs' limit as it was. What
	// passes when a set is full (some 1100 new sources a second keep one
	// full: its elements last a minute; a /48 holds 65536 /64s), an update with no room not matching, the
	// gate bounds with its budgets of checks (Gate.Handle). No limit for
	// all here, nor per /48: spoofed packets would fill one at no cost, and
	// refuse the clients of the network, or of every network, with them.
	lo := `iif "lo" accept`
	// Local traffic skips prerouting; tests in a namespace need the same
	// redirect on output.
	loNAT := ""
	if n.FilterLoopback {
		lo = "# loopback filtered (test)"
		loNAT = "chain output_nat {\n\t\ttype nat hook output priority -100; policy accept;\n\t\t" + natRedirects + "\n\t}"
	}
	guard := n.GuardUIDs
	if guard == "" {
		guard = DataPlaneUIDs
	}
	local4, local6 := localSets()
	// The guard of the conntrack table (spec/conn-limit-v1.md §6.3): every
	// new data-plane flow gets the mark, and leaving the node it passes
	// conn_guard, empty until the guard is on (SetGuard). Never UID 0, nor
	// lo. On a relay its data plane is the entry (relay-entry-v1 §9.1):
	// the forwarded flows are no process's, and neither pass here nor are
	// swept (NATed).
	guardRules := fmt.Sprintf(`
		meta skuid %[1]s ct state new ct mark set ct mark | %[2]s
		meta skuid @egress_uid meta skuid != 0 ct state new ct mark set ct mark | %[2]s
		oif != "lo" meta skuid %[1]s ct state new jump conn_guard
		oif != "lo" meta skuid @egress_uid meta skuid != 0 ct state new jump conn_guard
	}
	chain conn_guard {`, guard, dataPlaneMark)
	relay, entryOut := "", ""
	if to := n.RelayTo.Unmap(); to.IsValid() {
		family, nfproto, saddr, set := "ip", "ipv4", "ip saddr", "@allow4"
		if to.Is6() {
			family, nfproto, saddr, set = "ip6", "ipv6", "ip6 saddr", "@allow6"
		}
		relay = fmt.Sprintf(`
	# A relay (relay-v1 §3.1): the forwarded ports go to the exit, in the
	# kernel; only from an address with an SPA grant for the port.
	set relay_fwd { type inet_proto . inet_service; }
	# The exit's ACME window for the relay's names (relay-names-v1 §6):
	# while its one element (80) lasts, TCP 80 from any address goes to
	# the exit's port 80, the CA's HTTP-01 challenges with it, no grant
	# needed. It expires by itself, if rayspa is gone too.
	set relay_acme { type inet_service; flags timeout; }
	chain relay_dnat {
		type nat hook prerouting priority dstnat - 1; policy accept;
		meta nfproto %[5]s fib daddr type local meta l4proto . th dport @relay_fwd dnat %[1]s to %[2]s
		meta nfproto %[5]s fib daddr type local tcp dport @relay_acme dnat %[1]s to %[2]s
	}
	chain relay_forward {
		type filter hook forward priority 0; policy drop;
		ct state established,related accept
		ct status dnat %[1]s daddr %[2]s %[3]s . meta l4proto . th dport %[4]s jump in_limit_fwd
		ct status dnat %[1]s daddr %[2]s tcp dport @relay_acme jump in_limit_fwd
		ct status dnat %[1]s daddr %[2]s counter drop comment "relay-no-grant"
		counter comment "relay-not-forwarded"
	}
	# The per-address limit, after the grant (spec/conn-limit-v1.md §6.2):
	# no admin or untracked exemption here, neither reaches the forward
	# hook. SetInLimit fills in_rate_fwd.
	chain in_limit_fwd {
		jump in_rate_fwd
		accept
	}
	chain in_rate_fwd {
%[6]s	}
	chain relay_snat {
		type nat hook postrouting priority srcnat; policy accept;
		ct status dnat %[1]s daddr %[2]s masquerade
	}`, family, to, saddr, set, nfproto, inRateRules(true, "\t\t", "relay-", n.inDiv)) + entryChains
		entryOut = entryOutput
	}
	return fmt.Sprintf(`table inet %[1]s {}
delete table inet %[1]s
table inet %[1]s {
	set spa_udp { type inet_service; }
	set spa_tcp { type inet_service; }
	set public { type inet_proto . inet_service; }
	set allow4 { type ipv4_addr . inet_proto . inet_service; flags timeout; size 65536; }
	set allow6 { type ipv6_addr . inet_proto . inet_service; flags timeout; size 65536; }
	set admin4 { type ipv4_addr; flags interval; }
	set admin6 { type ipv6_addr; flags interval; }
	set admin_ports { type inet_proto . inet_service; }
	set integ4 { type ipv4_addr; flags interval; }
	set integ6 { type ipv6_addr; flags interval; }
	set integ_ports { type inet_proto . inet_service; }
	set cdn4 { type ipv4_addr; flags interval; }
	set cdn6 { type ipv6_addr; flags interval; }
	set cdn_ports { type inet_proto . inet_service; }
	set relay4 { type ipv4_addr; }
	set relay6 { type ipv6_addr; }
	set relay_ports { type inet_proto . inet_service; }
	map rot_udp { type inet_service : inet_service; }
	map acme_redirect { type inet_service : inet_service; flags timeout; }
	set acme_in { type inet_service; flags timeout; }
	set rate4 { type ipv4_addr; flags dynamic, timeout; timeout 1m; size 65536; }
	set rate6 { type ipv6_addr; flags dynamic, timeout; timeout 1m; size 65536; }
	set syn4 { type ipv4_addr; flags dynamic, timeout; timeout 1m; size 65536; }
	set syn6 { type ipv6_addr; flags dynamic, timeout; timeout 1m; size 65536; }
	set egress_uid { type uid; }
	# The node's own and local networks (R4-38, LocalNets).
	set local4 { type ipv4_addr; flags interval; elements = { %[13]s }; }
	set local6 { type ipv6_addr; flags interval; elements = { %[14]s }; }
	# The DNS tunnels' UDP ports (the public UDP ports), past conntrack.
	set dns_ports { type inet_service; }
	# New inbound flows by source: IPv4 address, /64 and /48 (§6.2).
	set in4 { type ipv4_addr; flags dynamic, timeout; timeout 1m; size 65536; }
	set in64 { type ipv6_addr; flags dynamic, timeout; timeout 1m; size 65536; }
	set in48 { type ipv6_addr; flags dynamic, timeout; timeout 1m; size 65536; }
	set inu4 { type ipv4_addr; flags dynamic, timeout; timeout 1m; size 65536; }
	set inu64 { type ipv6_addr; flags dynamic, timeout; timeout 1m; size 65536; }
	set inu48 { type ipv6_addr; flags dynamic, timeout; timeout 1m; size 65536; }
	counter conn_guard { }

	# The DNS tunnels' queries and answers skip conntrack (spec/conn-limit-v1.md
	# §6.2): a public resolver sends each query from a new port, and each
	# would hold a table entry for 30 s. Only to the node's own addresses,
	# only the front's (uid %[11]d) answers; the stub on lo is not touched.
	chain notrack_in {
		type filter hook prerouting priority -300; policy accept;
		iif != "lo" udp dport @dns_ports fib daddr type local notrack
	}
	chain notrack_out {
		type filter hook output priority -300; policy accept;
		oif != "lo" udp sport @dns_ports meta skuid %[11]d notrack
	}

	# Before defragmentation and conntrack (priority -400 and -200): what the
	# kernel never has to parse for anyone, packets to the node itself only
	# (docs/decisions.md, R4-9). Fragments, IPv4 options and IPv6
	# extension headers are where remote bugs of IP stacks keep turning up;
	# clients need none of them (SPA packets are small, QUIC sets DF, TCP
	# does path MTU discovery). ICMP errors, packet-too-big included, pass.
	chain early {
		type filter hook prerouting priority -450; policy accept;
		%[6]s
		fib daddr type != local accept
		ip frag-off & 0x3fff != 0 counter drop comment "ipv4-fragment"
		ip hdrlength != 5 counter drop comment "ipv4-options"
		meta nfproto ipv6 exthdr frag exists counter drop comment "ipv6-fragment"
		meta nfproto ipv6 exthdr rt exists counter drop comment "ipv6-routing"
		meta nfproto ipv6 exthdr dst exists counter drop comment "ipv6-dstopts"
		meta nfproto ipv6 exthdr hbh exists ip6 saddr != fe80::/10 counter drop comment "ipv6-hopopts"
		tcp flags & (fin | syn) == fin | syn counter drop comment "tcp-syn-fin"
		tcp flags & (syn | rst) == syn | rst counter drop comment "tcp-syn-rst"
		tcp flags & (fin | syn | rst | psh | ack | urg) == 0x0 counter drop comment "tcp-null"
		tcp flags & (fin | syn | rst | psh | ack | urg) == fin | psh | urg counter drop comment "tcp-xmas"
	}

	# Rotated UDP slot ports land on the service port; the input chain then
	# applies the SPA grants of that port as usual.
	chain prerouting {
		type nat hook prerouting priority dstnat; policy accept;
		%[16]s
	}
	%[5]s

	chain input {
		type filter hook input priority -10; policy drop;
		%[4]s
		ct mark & %[9]s == %[9]s ct state established ct direction original jump relay_check
		ct state established,related accept
		ct state invalid drop
		icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert, nd-router-solicit, nd-router-advert } accept

		udp dport @spa_udp update @rate4 { ip saddr %[2]s } counter drop comment "spa-rate"
		udp dport @spa_udp update @rate6 { ip6 saddr & ffff:ffff:ffff:ffff:: %[2]s } counter drop comment "spa-rate"
		udp dport @spa_udp log group %[3]d drop

		tcp dport @spa_tcp tcp flags syn update @syn4 { ip saddr %[2]s } counter drop comment "spa-syn-rate"
		tcp dport @spa_tcp tcp flags syn update @syn6 { ip6 saddr & ffff:ffff:ffff:ffff:: %[2]s } counter drop comment "spa-syn-rate"
		jump admit
	}

	# What lets a flow in. A relay's flows (most of an exit's traffic when
	# it has relays: first) are marked in conntrack, so that relay_check
	# can tell them later.
	chain admit {
		ip saddr @relay4 meta l4proto . th dport @relay_ports ct mark set ct mark | %[9]s accept
		ip6 saddr @relay6 meta l4proto . th dport @relay_ports ct mark set ct mark | %[9]s accept
		tcp dport @spa_tcp accept
		tcp dport @acme_in accept
		meta l4proto . th dport @public jump in_limit
		ip saddr @admin4 meta l4proto . th dport @admin_ports accept
		ip6 saddr @admin6 meta l4proto . th dport @admin_ports accept
		ip saddr @integ4 meta l4proto . th dport @integ_ports jump in_limit
		ip6 saddr @integ6 meta l4proto . th dport @integ_ports jump in_limit
		ip saddr @cdn4 meta l4proto . th dport @cdn_ports accept
		ip6 saddr @cdn6 meta l4proto . th dport @cdn_ports accept
		ip saddr . meta l4proto . th dport @allow4 jump in_limit
		ip6 saddr . meta l4proto . th dport @allow6 jump in_limit
	}

	# The per-address limit on new inbound flows (spec/conn-limit-v1.md
	# §6.2): only what admit lets in comes here, so SYNs to closed ports
	# are not counted. The admin addresses and the DNS tunnels (untracked)
	# pass; in_rate holds the limits while they are on (SetInLimit). A
	# packet dropped here leaves no entry: it is confirmed only past input.
	chain in_limit {
		ip saddr @admin4 accept
		ip6 saddr @admin6 accept
		ct state untracked accept
		jump in_rate
		accept
	}
	chain in_rate {
%[10]s	}

	# A flow a relay opened goes on only while something still lets it in
	# (admit): a relay removed, or a service no longer forwarded, loses
	# the flows it had open too, not only new ones, unless its port is
	# public or the address has a grant. TCP gets a reset. Related packets
	# (ICMP errors from routers on the way) and the node's replies are not
	# looked at. SetRelays fills it: until then, after Setup, open flows
	# go on as before.
	chain relay_check {
	}

	# Users' traffic does not reach the node itself (S-2): a proxy exit
	# connecting to one of the node's own addresses would come in on lo,
	# past SPA and the admin addresses, to SSH, the API and the
	# subscription. 127.0.0.0/8 and ::1 are not looked at here: the
	# channel probe goes there (egress_local below lets its port only).
	# A local destination always leaves through lo, so every other packet
	# stops at the first, cheapest match; the FIB lookup comes last.
	# A subnet's broadcast address looks public to the processes and
	# reaches the node and its neighbours: refused too, looked up only for
	# UDP the conntrack has not seen answered (broadcast never is).
	# systemd-resolved's stub, which units that resolve may reach
	# (IPAddressAllow), answers on 53 only: whatever else listens on any
	# address does not take the data plane there. What passes, the data
	# plane's way to the internet, goes through the egress policy.
	# Loopback and the local networks (R4-38) are the policy's part
	# egress_local, apart from these guards: a new flow only (ct state
	# before the set lookup, so an established packet pays a compare),
	# which passes egress next, with return. Replies to clients on a local
	# network are established, never new: they pass. Untracked packets too
	# (the front's DNS answers, notrack_out): never "new", they would pass
	# by it to any local address; so the DNS tunnels do not answer a query
	# from a local network either. new,untracked is a mask, one compare.
	chain output {
		type filter hook output priority 0; policy accept;%[17]s
		oif "lo" meta skuid %[7]s ip daddr != 127.0.0.0/8 fib daddr type local jump to_node
		oif "lo" meta skuid %[7]s ip6 daddr != ::1 fib daddr type local jump to_node
		meta nfproto ipv4 meta l4proto udp ct state != established meta skuid %[7]s fib daddr type broadcast jump to_node
		oif "lo" meta skuid %[7]s ip daddr { %[15]s } meta l4proto { tcp, udp } th dport != 53 jump to_node
		meta skuid %[7]s ct state new,untracked jump egress_local
		meta skuid %[7]s jump egress
		meta skuid @egress_uid jump egress%[12]s
	}
	chain to_node {
		counter comment "data-plane-to-node"
		meta l4proto tcp reject with tcp reset
		reject with icmpx admin-prohibited
	}

	# The node's egress policy (spec/egress-policy-v1.md): what the data
	# plane may not send to the internet, whoever the user. Empty here:
	# SetEgress writes these chains whole, egress_uid with them (rayd's UID
	# where it runs the data plane itself). A kernel that refuses the policy
	# holds back nothing of the table.
	chain egress {
	}
	chain bt_tracker {
	}
	chain bt_utp {
	}
	chain bt_dht {
	}
	# The data plane's new flows to the node's own and local networks
	# (R4-38): empty until SetEgress, as the policy's other chains.
	chain egress_local {
	}%[8]s
}
`, Table, limit, n.NflogGroup, lo, loNAT, lo, guard, relay, relayMark, inRateRules(true, "\t\t", "", n.inDiv), frontUID, guardRules, local4, local6,
		resolverElems(false, true), natRedirects, entryOut)
}

// natRedirects are the redirects of the rotated UDP slot ports
// (rot_udp) and of the ACME window's TCP 80 (acme_redirect). The map's
// lookup is the whole match: a port that is not a key ends the rule (the
// kernel's lookup breaks on a miss), and nothing tests a map's keys as a
// set's ("udp dport @rot_udp"), which kernels before 6.5 refuse with
// EINVAL (Debian 12's 6.1; a named map takes it since a4878eeae390).
// "meta l4proto" is the protocol match that "udp dport @rot_udp" implied,
// and a redirect to a port needs one: the rule is the one before, less
// its first lookup.
const natRedirects = "meta l4proto udp redirect to : udp dport map @rot_udp\n\t\t" +
	"meta l4proto tcp redirect to : tcp dport map @acme_redirect"

// Setup installs the table and detects whether "destroy element" works.
func (n *NFT) Setup() error { return n.SetupWith(TableContents{}) }

// SetupWith installs the table with its contents in one transaction
// (docs/decisions.md R4-40): the admin addresses, the public ports, the
// slots and the grants are in from the table's first packet, or, refused,
// nothing changes and an earlier table stays. Then it detects whether
// "destroy element" works.
func (n *NFT) SetupWith(c TableContents) error {
	if err := n.run(n.SetupScript(c)); err != nil {
		return err
	}
	probe := fmt.Sprintf("destroy element inet %s allow4 { 192.0.2.1 . tcp . 1 }\n", Table)
	n.destroy = n.run(probe) == nil
	return nil
}

// SetupScript is the transaction of SetupWith: the table (Ruleset) and
// what goes into it, each part as its setter writes it.
func (n *NFT) SetupScript(c TableContents) string {
	var b strings.Builder
	b.WriteString(n.Ruleset())
	if c.InLimitOff {
		b.WriteString(inLimitScript(false, n.RelayTo.IsValid(), n.inDiv))
	}
	b.WriteString(publicScript(c.Public))
	b.WriteString(adminScript(c.Admin, c.AdminPorts))
	b.WriteString(integScript(c.Integ, c.IntegPorts))
	b.WriteString(cdnScript(c.CDN, c.CDNPorts))
	if n.RelayTo.IsValid() {
		b.WriteString(forwardScript(c.Forward))
		// The entry's part (relay-entry-v1 §9.1) from the table's first
		// packet: the exit's addresses, the resolvers, and the policy's
		// local part; SMTP and BitTorrent follow (SetEgress), apart, so
		// that a kernel refusing them holds back no forwarding.
		b.WriteString(n.exitsScript(c.Exits))
		var dns strings.Builder
		addrsScript(&dns, "entry_dns4", "entry_dns6", c.EntryDNS)
		b.WriteString(dns.String())
		b.WriteString(entryAllowScript(c.EntryAllow))
		b.WriteString(EgressLocalScript(RelayEgress))
	}
	if c.ACMEPort != 0 {
		b.WriteString(acmeScript(c.ACMEPort, c.ACMETTL))
	}
	if n.RelayTo.IsValid() && c.ACMEForwardTTL > 0 {
		b.WriteString(acmeForwardScript(c.ACMEForwardTTL))
	}
	addGrants(&b, c.Grants)
	if c.Relayed {
		b.WriteString(relaysScript(c.Relays, c.RelayPorts))
	}
	b.WriteString(rotationScript(c.Rotation))
	b.WriteString(spaPortsScript(c.SPAUDP, c.SPATCP))
	return b.String()
}

// HoldForwardScript is the table a relay host has until its first snapshot
// (docs/decisions.md R4-40): forwarding on (sysctl.d, at boot) and
// nothing forwarded, as relay_forward drops by default. It has no input
// chain: it never shuts the administrator out. Setup replaces it, in one
// transaction, as any table of the name.
func HoldForwardScript() string {
	return fmt.Sprintf(`table inet %s {
	chain relay_forward {
		type filter hook forward priority 0; policy drop;
		ct state established,related accept
	}
}
`, Table)
}

// HoldForward puts HoldForwardScript in force where the host has no
// perimeter table yet; a table there (an earlier rayspa's) is left alone.
func (n *NFT) HoldForward() error {
	if ok, err := n.Present(); err != nil || ok {
		return err
	}
	return n.run(HoldForwardScript())
}

// Present looks the table up in "nft list tables".
func (n *NFT) Present() (bool, error) {
	bin := n.Bin
	if bin == "" {
		bin = "nft"
	}
	out, err := exec.Command(bin, "list", "tables").Output() //nolint:gosec // G204: see run
	if err != nil {
		return false, fmt.Errorf("nft list tables: %w", err)
	}
	for _, line := range strings.Split(string(out), "\n") {
		if strings.TrimSpace(line) == "table inet "+Table {
			return true, nil
		}
	}
	return false, nil
}

// InForce reports whether a perimeter table that filters input is in the
// kernel: the input chain, not the table, since a relay's hold
// (HoldForwardScript) is a table without one that leaves the host open.
func (n *NFT) InForce() (bool, error) {
	ok, err := n.hasChain("input")
	var exit *exec.ExitError
	if errors.As(err, &exit) {
		return false, nil // no such table or chain
	}
	return ok, err
}

// Teardown removes the table.
func (n *NFT) Teardown() error {
	return n.run(fmt.Sprintf("table inet %[1]s {}\ndelete table inet %[1]s\n", Table))
}

func joinPorts(ports []uint16) string {
	s := make([]string, len(ports))
	for i, p := range ports {
		s[i] = strconv.Itoa(int(p))
	}
	return strings.Join(s, ", ")
}

// SetSPAPorts replaces the slot ports in one transaction.
func (n *NFT) SetSPAPorts(udp, tcp []uint16) error { return n.run(spaPortsScript(udp, tcp)) }

func spaPortsScript(udp, tcp []uint16) string {
	var b strings.Builder
	for _, set := range []struct {
		name  string
		ports []uint16
	}{{"spa_udp", udp}, {"spa_tcp", tcp}} {
		fmt.Fprintf(&b, "flush set inet %s %s\n", Table, set.name)
		if len(set.ports) > 0 {
			fmt.Fprintf(&b, "add element inet %s %s { %s }\n", Table, set.name, joinPorts(set.ports))
		}
	}
	return b.String()
}

// SetPublic replaces the ports open to everyone, and with them the DNS
// tunnels' ports that skip conntrack: the public UDP ports are theirs
// (store's public kinds), in the same transaction.
func (n *NFT) SetPublic(ports []Port) error { return n.run(publicScript(ports)) }

func publicScript(ports []Port) string {
	var b strings.Builder
	fmt.Fprintf(&b, "flush set inet %s public\nflush set inet %s dns_ports\n", Table, Table)
	if len(ports) > 0 {
		fmt.Fprintf(&b, "add element inet %s public { %s }\n", Table, strings.Join(portElems(ports), ", "))
	}
	if dns := DNSPorts(ports); len(dns) > 0 {
		fmt.Fprintf(&b, "add element inet %s dns_ports { %s }\n", Table, joinPorts(dns))
	}
	return b.String()
}

// DNSPorts are the DNS tunnels' ports among the public ones: the UDP ports
// (spec/conn-limit-v1.md §6.2). Only DNS tunnels are public over UDP;
// REALITY's "open" makes TCP 443 public, never UDP.
func DNSPorts(public []Port) []uint16 {
	var out []uint16
	for _, p := range public {
		if p.Proto == "udp" && !slices.Contains(out, p.Num) {
			out = append(out, p.Num)
		}
	}
	return out
}

// frontUID is the front's UID (render.FrontUID): the DNS tunnels' answers
// come from its socket.
const frontUID = 9100

// dataPlaneMark is the conntrack mark bit of the data plane's new flows
// (spec/conn-limit-v1.md §6.3), beside relayMark: the guard's sweep finds
// their entries by it.
const (
	dataPlaneMark    = "0x00800000"
	dataPlaneMarkBit = 0x00800000
)

// The per-address limit on new inbound flows (spec/conn-limit-v1.md §5,
// §6.2): per IPv4 address or IPv6 /64, and per /48 with 16 times the room.
const (
	inTCPRate, inTCPBurst     = 50, 1000
	inTCP48Rate, inTCP48Burst = 800, 16000
	inUDPRate, inUDPBurst     = 20, 200
	inUDP48Rate, inUDP48Burst = 320, 3200
)

// InboundRules are the comments of the per-address limit's rules (the
// relay's with "relay-" before): TCP and UDP.
var InboundRules = map[string]string{"in-rate": "tcp", "in-rate-udp": "udp", "relay-in-rate": "tcp", "relay-in-rate-udp": "udp"}

// inRateRules are the rules of in_rate (in_rate_fwd on a relay, comments
// with prefix), each on its own line after indent; none when off. div
// divides the numbers (tests; 0 is 1).
func inRateRules(on bool, indent, prefix string, div int) string {
	if !on {
		return ""
	}
	div = max(div, 1)
	limit := func(rate, burst int) string {
		return fmt.Sprintf("limit rate over %d/second burst %d packets", max(1, rate/div), max(1, burst/div))
	}
	tcp, udp := fmt.Sprintf(`counter drop comment "%sin-rate"`, prefix), fmt.Sprintf(`counter drop comment "%sin-rate-udp"`, prefix)
	rules := []string{
		fmt.Sprintf("tcp flags syn update @in4 { ip saddr %s } %s", limit(inTCPRate, inTCPBurst), tcp),
		fmt.Sprintf("tcp flags syn update @in64 { ip6 saddr & ffff:ffff:ffff:ffff:: %s } %s", limit(inTCPRate, inTCPBurst), tcp),
		fmt.Sprintf("tcp flags syn update @in48 { ip6 saddr & ffff:ffff:ffff:: %s } %s", limit(inTCP48Rate, inTCP48Burst), tcp),
		fmt.Sprintf("meta l4proto udp update @inu4 { ip saddr %s } %s", limit(inUDPRate, inUDPBurst), udp),
		fmt.Sprintf("meta l4proto udp update @inu64 { ip6 saddr & ffff:ffff:ffff:ffff:: %s } %s", limit(inUDPRate, inUDPBurst), udp),
		fmt.Sprintf("meta l4proto udp update @inu48 { ip6 saddr & ffff:ffff:ffff:: %s } %s", limit(inUDP48Rate, inUDP48Burst), udp),
	}
	var b strings.Builder
	for _, r := range rules {
		b.WriteString(indent + r + "\n")
	}
	return b.String()
}

// InLimitScript is the transaction that turns the per-address limit on or
// off: in_rate (and a relay's in_rate_fwd) flushed and, when on, filled.
func InLimitScript(on, relay bool) string { return inLimitScript(on, relay, 1) }

func inLimitScript(on, relay bool, div int) string {
	var b strings.Builder
	chains := []struct{ name, prefix string }{{"in_rate", ""}}
	if relay {
		chains = append(chains, struct{ name, prefix string }{"in_rate_fwd", "relay-"})
	}
	for _, c := range chains {
		fmt.Fprintf(&b, "flush chain inet %s %s\n", Table, c.name)
		for _, r := range strings.Split(strings.TrimSpace(inRateRules(on, "", c.prefix, div)), "\n") {
			if r != "" {
				fmt.Fprintf(&b, "add rule inet %s %s %s\n", Table, c.name, r)
			}
		}
	}
	return b.String()
}

// SetInLimit turns the per-address limit on or off in one transaction.
func (n *NFT) SetInLimit(on bool) error {
	return n.run(inLimitScript(on, n.RelayTo.IsValid(), n.inDiv))
}

// GuardScript is the transaction that turns the guard's refusal on or off:
// conn_guard flushed and, when on, its one rule. No route: TCP gets
// ENETUNREACH at once and UDP EPERM, which no limit counts as a failed
// dial (a reset would read as the destination's ECONNREFUSED); the refused
// packet leaves no entry. The named counter outlives the switches.
func GuardScript(on bool) string {
	s := fmt.Sprintf("flush chain inet %s conn_guard\n", Table)
	if on {
		s += fmt.Sprintf("add rule inet %s conn_guard counter name \"conn_guard\" reject with icmpx no-route\n", Table)
	}
	return s
}

// SetGuard turns the guard's refusal on or off.
func (n *NFT) SetGuard(on bool) error {
	return n.run(GuardScript(on))
}

// GuardRefused reads the guard's named counter: the packets it refused
// since the table was made.
func (n *NFT) GuardRefused() (uint64, error) {
	bin := n.Bin
	if bin == "" {
		bin = "nft"
	}
	out, err := exec.Command(bin, "-j", "list", "counter", "inet", Table, "conn_guard").Output() //nolint:gosec // G204: see run
	if err != nil {
		return 0, fmt.Errorf("nft list counter conn_guard: %w", err)
	}
	var doc struct {
		Nftables []struct {
			Counter *struct {
				Packets uint64 `json:"packets"`
			} `json:"counter"`
		} `json:"nftables"`
	}
	if err := json.Unmarshal(out, &doc); err != nil {
		return 0, fmt.Errorf("nft list counter conn_guard: %w", err)
	}
	for _, o := range doc.Nftables {
		if o.Counter != nil {
			return o.Counter.Packets, nil
		}
	}
	return 0, errors.New("nft list counter conn_guard: no counter")
}

// InboundDrops reads the per-address limit's counters by protocol ("tcp",
// "udp") for local metrics: packets dropped, never from where. On a relay
// its forwarded flows' too.
func (n *NFT) InboundDrops() (map[string]Drops, error) {
	out := map[string]Drops{}
	chains := []string{"in_rate"}
	if ok, _ := n.hasChain("in_rate_fwd"); ok {
		chains = append(chains, "in_rate_fwd")
	}
	for _, c := range chains {
		counts, err := n.counters(c)
		if err != nil {
			return nil, err
		}
		for rule, d := range counts {
			proto, ok := InboundRules[rule]
			if !ok {
				continue
			}
			sum := out[proto]
			sum.Packets += d.Packets
			sum.Bytes += d.Bytes
			out[proto] = sum
		}
	}
	return out, nil
}

// hasChain reports whether the table has the chain.
func (n *NFT) hasChain(chain string) (bool, error) {
	bin := n.Bin
	if bin == "" {
		bin = "nft"
	}
	err := exec.Command(bin, "list", "chain", "inet", Table, chain).Run() //nolint:gosec // G204: see run
	return err == nil, err
}

// SetAdmin replaces the admin prefixes and ports in one transaction.
func (n *NFT) SetAdmin(prefixes []netip.Prefix, ports []Port) error {
	return n.run(adminScript(prefixes, ports))
}

func adminScript(prefixes []netip.Prefix, ports []Port) string {
	return prefixSetsScript("admin", prefixes, ports)
}

// SetInteg replaces the integrations' prefixes and ports in one
// transaction (integrations-v1 §3.2).
func (n *NFT) SetInteg(prefixes []netip.Prefix, ports []Port) error {
	return n.run(integScript(prefixes, ports))
}

// SetCDN replaces the CDN's prefixes and ports in one transaction
// (spec/xhttp-b-v1.md §3).
func (n *NFT) SetCDN(prefixes []netip.Prefix, ports []Port) error {
	return n.run(cdnScript(prefixes, ports))
}

func cdnScript(prefixes []netip.Prefix, ports []Port) string {
	return prefixSetsScript("cdn", prefixes, ports)
}

func integScript(prefixes []netip.Prefix, ports []Port) string {
	return prefixSetsScript("integ", prefixes, ports)
}

// prefixSetsScript fills the sets <name>4, <name>6 and <name>_ports.
func prefixSetsScript(name string, prefixes []netip.Prefix, ports []Port) string {
	var v4, v6 []string
	for _, p := range prefixes {
		if p.Addr().Is4() {
			v4 = append(v4, p.String())
		} else {
			v6 = append(v6, p.String())
		}
	}
	var b strings.Builder
	for _, set := range []struct {
		name  string
		elems []string
	}{{name + "4", v4}, {name + "6", v6}, {name + "_ports", portElems(ports)}} {
		fmt.Fprintf(&b, "flush set inet %s %s\n", Table, set.name)
		if len(set.elems) > 0 {
			fmt.Fprintf(&b, "add element inet %s %s { %s }\n", Table, set.name, strings.Join(set.elems, ", "))
		}
	}
	return b.String()
}

// SetForward replaces the ports a relay forwards (relay-v1 §3.1).
func (n *NFT) SetForward(ports []Port) error {
	if !n.RelayTo.IsValid() {
		return nil
	}
	return n.run(forwardScript(ports))
}

func forwardScript(ports []Port) string {
	var b strings.Builder
	fmt.Fprintf(&b, "flush set inet %s relay_fwd\n", Table)
	if elems := portElems(ports); len(elems) > 0 {
		fmt.Fprintf(&b, "add element inet %s relay_fwd { %s }\n", Table, strings.Join(elems, ", "))
	}
	return b.String()
}

// relayMark is the conntrack mark bit of flows a relay opened (admit,
// relay_check); other bits stay as they are. Rules elsewhere that set the
// whole mark, or match it without a mask, see this bit too
// (docs/decisions.md, R4-32).
const relayMark = "0x00400000"

// SetRelays replaces the relays' addresses (single ones) and the ports they
// reach, and turns relay_check on: the flows a relay opened end when
// nothing lets them in any more.
func (n *NFT) SetRelays(addrs []netip.Prefix, ports []Port) error {
	return n.run(relaysScript(addrs, ports))
}

func relaysScript(addrs []netip.Prefix, ports []Port) string {
	var v4, v6 []string
	for _, p := range addrs {
		if p.Addr().Is4() {
			v4 = append(v4, p.Addr().String())
		} else {
			v6 = append(v6, p.Addr().String())
		}
	}
	var b strings.Builder
	for _, set := range []struct {
		name  string
		elems []string
	}{{"relay4", v4}, {"relay6", v6}, {"relay_ports", portElems(ports)}} {
		fmt.Fprintf(&b, "flush set inet %s %s\n", Table, set.name)
		if len(set.elems) > 0 {
			fmt.Fprintf(&b, "add element inet %s %s { %s }\n", Table, set.name, strings.Join(set.elems, ", "))
		}
	}
	// With the sets, in the same transaction.
	fmt.Fprintf(&b, "flush chain inet %[1]s relay_check\n"+
		"add rule inet %[1]s relay_check jump admit\n"+
		"add rule inet %[1]s relay_check counter comment \"relay-removed\"\n"+
		"add rule inet %[1]s relay_check meta l4proto tcp reject with tcp reset\n"+
		"add rule inet %[1]s relay_check drop\n", Table)
	return b.String()
}

// SetRotation replaces the rotation map in one transaction.
func (n *NFT) SetRotation(udp map[uint16]uint16) error { return n.run(rotationScript(udp)) }

func rotationScript(udp map[uint16]uint16) string {
	var b strings.Builder
	fmt.Fprintf(&b, "flush map inet %s rot_udp\n", Table)
	if len(udp) > 0 {
		keys := make([]int, 0, len(udp))
		for k := range udp {
			keys = append(keys, int(k))
		}
		sort.Ints(keys)
		elems := make([]string, len(keys))
		for i, k := range keys {
			elems[i] = fmt.Sprintf("%d : %d", k, udp[uint16(k)])
		}
		fmt.Fprintf(&b, "add element inet %s rot_udp { %s }\n", Table, strings.Join(elems, ", "))
	}
	return b.String()
}

// SetACME replaces the ACME window in one transaction.
func (n *NFT) SetACME(port uint16, ttl time.Duration) error { return n.run(acmeScript(port, ttl)) }

func acmeScript(port uint16, ttl time.Duration) string {
	var b strings.Builder
	fmt.Fprintf(&b, "flush map inet %s acme_redirect\nflush set inet %s acme_in\n", Table, Table)
	if port != 0 && ttl > 0 {
		secs := int((ttl + time.Second - 1) / time.Second)
		fmt.Fprintf(&b, "add element inet %s acme_redirect { 80 timeout %ds : %d }\n", Table, secs, port)
		fmt.Fprintf(&b, "add element inet %s acme_in { %d timeout %ds }\n", Table, port, secs)
	}
	return b.String()
}

// SetACMEForward replaces the relay's ACME forward in one transaction.
func (n *NFT) SetACMEForward(ttl time.Duration) error {
	if !n.RelayTo.IsValid() {
		return nil
	}
	return n.run(acmeForwardScript(ttl))
}

func acmeForwardScript(ttl time.Duration) string {
	var b strings.Builder
	fmt.Fprintf(&b, "flush set inet %s relay_acme\n", Table)
	if ttl > 0 {
		secs := int((ttl + time.Second - 1) / time.Second)
		fmt.Fprintf(&b, "add element inet %s relay_acme { 80 timeout %ds }\n", Table, secs)
	}
	return b.String()
}

func portElems(ports []Port) []string {
	out := make([]string, len(ports))
	for i, p := range ports {
		out[i] = fmt.Sprintf("%s . %d", p.Proto, p.Num)
	}
	return out
}

// Elem is an address and port of the allow sets.
type Elem struct {
	Addr netip.Addr
	Port Port
}

// Grant is a port open to an address for the time left.
type Grant struct {
	Addr netip.Addr
	Port Port
	TTL  time.Duration
}

func allowSet(addr netip.Addr) string {
	if addr.Is6() && !addr.Is4In6() {
		return "allow6"
	}
	return "allow4"
}

// elemsScript is one command of verb for elems, a set at a time; ttl
// gives each its timeout (nil: none).
func elemsScript(b *strings.Builder, verb string, elems []Elem, ttl func(int) time.Duration) {
	bySet := map[string][]string{}
	var sets []string
	for i, e := range elems {
		set := allowSet(e.Addr)
		if bySet[set] == nil {
			sets = append(sets, set)
		}
		el := fmt.Sprintf("%s . %s . %d", e.Addr.Unmap(), e.Port.Proto, e.Port.Num)
		if ttl != nil {
			// Whole seconds, rounded up, one at least: "timeout 0s" would
			// never expire.
			el += fmt.Sprintf(" timeout %ds", max(1, int((ttl(i)+time.Second-1)/time.Second)))
		}
		bySet[set] = append(bySet[set], el)
	}
	for _, set := range sets {
		fmt.Fprintf(b, "%s element inet %s %s { %s }\n", verb, Table, set, strings.Join(bySet[set], ", "))
	}
}

// SetGrants changes grants in one transaction: a removal waits for the
// kernel (some 20 ms, fourth review of the protocol review's change), and
// one transaction waits once, however many elements it removes.
func (n *NFT) SetGrants(allow []Grant, deny []Elem) error {
	s, err := n.grantsScript(allow, deny)
	if err != nil || s == "" {
		return err
	}
	return n.run(s)
}

func (n *NFT) grantsScript(allow []Grant, deny []Elem) (string, error) {
	if err := checkTTLs(allow); err != nil {
		return "", err
	}
	// Each element once: without "destroy element", a second delete of
	// one would fail the transaction. One opened twice gets the longer.
	opened := map[Elem]int{}
	var grants []Grant
	for _, gr := range allow {
		e := Elem{gr.Addr.Unmap(), gr.Port}
		if i, ok := opened[e]; ok {
			grants[i].TTL = max(grants[i].TTL, gr.TTL)
			continue
		}
		opened[e] = len(grants)
		grants = append(grants, Grant{e.Addr, e.Port, gr.TTL})
	}
	var gone []Elem
	seen := map[Elem]bool{}
	for _, e := range deny {
		e.Addr = e.Addr.Unmap()
		if _, ok := opened[e]; !ok && !seen[e] {
			seen[e] = true
			gone = append(gone, e)
		}
	}
	for _, gr := range grants {
		gone = append(gone, Elem{gr.Addr, gr.Port})
	}
	allow = grants
	var b strings.Builder
	n.forget(&b, gone)
	addGrants(&b, allow)
	return b.String(), nil
}

// checkTTLs refuses a TTL under a second: nft would take "timeout 0s",
// or none, for no timeout at all, and the element would stay for ever.
func checkTTLs(grants []Grant) error {
	for _, gr := range grants {
		if gr.TTL < time.Second {
			return fmt.Errorf("perimeter: a grant of %v for %v: under a second", gr.Port, gr.TTL)
		}
	}
	return nil
}

// addGrants is the command that opens grants for their TTLs.
func addGrants(b *strings.Builder, grants []Grant) {
	elems := make([]Elem, len(grants))
	for i, gr := range grants {
		elems[i] = Elem{gr.Addr, gr.Port}
	}
	elemsScript(b, "add", elems, func(i int) time.Duration { return grants[i].TTL })
}

// forget is the part of a transaction that removes elements, there or not.
// Without "destroy element" (nft before 1.0.7, kernels before 6.3), adding
// first makes the delete unable to fail for an absent element, so that the
// transaction fails only for real.
func (n *NFT) forget(b *strings.Builder, elems []Elem) {
	if len(elems) == 0 {
		return
	}
	if n.destroy {
		elemsScript(b, "destroy", elems, nil)
		return
	}
	elemsScript(b, "add", elems, func(int) time.Duration { return time.Second })
	elemsScript(b, "delete", elems, nil)
}

// Drops counts what one rule of the early chain dropped.
type Drops struct {
	Packets uint64 `json:"packets"`
	Bytes   uint64 `json:"bytes"`
}

// EarlyDrops reads the counters of the early chain by reason (the rule's
// comment) for local metrics.
func (n *NFT) EarlyDrops() (map[string]Drops, error) {
	return n.counters("early")
}

// counters reads the counters of a chain's rules by their comment; rules
// with one comment add up.
func (n *NFT) counters(chain string) (map[string]Drops, error) {
	bin := n.Bin
	if bin == "" {
		bin = "nft"
	}
	out, err := exec.Command(bin, "-j", "list", "chain", "inet", Table, chain).Output() //nolint:gosec // G204: see run
	if err != nil {
		return nil, fmt.Errorf("nft list chain %s: %w", chain, err)
	}
	var doc struct {
		Nftables []struct {
			Rule *struct {
				Comment string            `json:"comment"`
				Expr    []json.RawMessage `json:"expr"`
			} `json:"rule"`
		} `json:"nftables"`
	}
	if err := json.Unmarshal(out, &doc); err != nil {
		return nil, fmt.Errorf("nft list chain %s: %w", chain, err)
	}
	drops := map[string]Drops{}
	for _, o := range doc.Nftables {
		if o.Rule == nil || o.Rule.Comment == "" {
			continue
		}
		for _, e := range o.Rule.Expr {
			var c struct {
				Counter *Drops `json:"counter"`
			}
			if json.Unmarshal(e, &c) == nil && c.Counter != nil {
				d := drops[o.Rule.Comment]
				d.Packets += c.Counter.Packets
				d.Bytes += c.Counter.Bytes
				drops[o.Rule.Comment] = d
			}
		}
	}
	return drops, nil
}
