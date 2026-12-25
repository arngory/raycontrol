package perimeter

import (
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/arngory/raycontrol/internal/relaydest"
)

func addrs(ss ...string) []netip.Addr {
	out := make([]netip.Addr, len(ss))
	for i, s := range ss {
		out[i] = netip.MustParseAddr(s)
	}
	return out
}

// A relay's table has the entry's rules (relay-entry-v1 §9.1) first in
// output, before the data plane's; a node's has none of them.
func TestRelayEntryRuleset(t *testing.T) {
	relay := (&NFT{NflogGroup: 7, RelayTo: netip.MustParseAddr("192.0.2.9")}).Ruleset()
	out := relay[strings.Index(relay, "\tchain output {"):]
	out = out[:strings.Index(out, "\n\t}")]
	lines := strings.Split(out, "\n")
	want := []string{
		"meta skuid { 9101, 9102 } jump entry_egress",
		"meta skuid 9101 meta l4proto { tcp, udp } ip daddr @entry_dns4 th dport 53 accept",
		"meta skuid 9101 meta l4proto { tcp, udp } ip6 daddr @entry_dns6 th dport 53 accept",
		"meta skuid 9101 jump entry_limit",
	}
	for i, w := range want {
		if got := strings.TrimSpace(lines[2+i]); got != w {
			t.Errorf("output rule %d: %q, want %q", i+1, got, w)
		}
	}
	if !strings.Contains(strings.Join(lines[2+len(want):], "\n"), "jump egress_local") {
		t.Error("the data plane's rules do not follow the entry's")
	}
	for _, s := range []string{"set exit4 ", "set exit6 ", "set entry_dns4 ", "set entry_dns6 ", "chain entry_egress {", "chain entry_limit {",
		`ip daddr @exit4 counter reject with icmpx admin-prohibited comment "entry-exit"`,
		`ct state new,untracked counter reject with icmpx admin-prohibited comment "entry"`} {
		if !strings.Contains(relay, s) {
			t.Errorf("a relay's table has no %q", s)
		}
	}
	node := (&NFT{NflogGroup: 7}).Ruleset()
	for _, s := range []string{"entry_", "exit4", "9101", "9102"} {
		if strings.Contains(node, s) {
			t.Errorf("a node's table has %q", s)
		}
	}
}

// A relay's table goes in with the exit's addresses (the bundle's always),
// the resolvers and the policy's local part, in one transaction; a node's
// with none of them.
func TestRelayEntrySetup(t *testing.T) {
	relay := &NFT{NflogGroup: 7, RelayTo: netip.MustParseAddr("::ffff:192.0.2.9")}
	s := relay.SetupScript(TableContents{Exits: addrs("2001:db8::9", "192.0.2.10"), EntryDNS: addrs("192.0.2.53", "2001:db8::53")})
	for _, w := range []string{
		"add element inet raycontrol exit4 { 192.0.2.9, 192.0.2.10 }\n",
		"add element inet raycontrol exit6 { 2001:db8::9 }\n",
		"add element inet raycontrol entry_dns4 { 192.0.2.53 }\n",
		"add element inet raycontrol entry_dns6 { 2001:db8::53 }\n",
		EgressLocalScript(RelayEgress),
	} {
		if !strings.Contains(s, w) {
			t.Errorf("a relay's setup has no %q", w)
		}
	}
	// No exits in the snapshot (an older exit): the bundle's alone.
	s = relay.SetupScript(TableContents{})
	if !strings.Contains(s, "add element inet raycontrol exit4 { 192.0.2.9 }\n") || strings.Contains(s, "add element inet raycontrol exit6") ||
		strings.Contains(s, "add element inet raycontrol entry_dns") {
		t.Errorf("an older exit's relay:\n%s", s)
	}
	if strings.Contains(relay.exitsScript(addrs("192.0.2.9")), "192.0.2.9, 192.0.2.9") {
		t.Error("the bundle's exit twice")
	}
	node := (&NFT{NflogGroup: 7}).SetupScript(TableContents{Exits: addrs("192.0.2.10"), EntryDNS: addrs("192.0.2.53")})
	if strings.Contains(node, "exit4") || strings.Contains(node, "entry_dns") || strings.Contains(node, "flush chain inet raycontrol egress_local") {
		t.Error("a node's setup has the entry's sets or the policy")
	}
	// A node's setters do nothing (no nft run: the binary is missing).
	n := &NFT{Bin: "/nonexistent/nft"}
	if err := n.SetExits(addrs("192.0.2.10")); err != nil {
		t.Error(err)
	}
	if err := n.SetEntryDNS(addrs("192.0.2.53")); err != nil {
		t.Error(err)
	}
}

func ranges(ps ...string) []relaydest.Range {
	var out []netip.Prefix
	for _, p := range ps {
		out = append(out, netip.MustParsePrefix(p))
	}
	return relaydest.Ranges(out)
}

// The unattested class's subnets: runs that do not meet, whatever the
// lists' prefixes; back with the table; the old ones after a refusal.
func TestEntryAllow(t *testing.T) {
	allow := ranges("192.0.2.0/24", "192.0.2.128/25", "198.51.100.7/32", "2001:db8::/32")
	want := "flush set inet raycontrol entry_allow4\nadd element inet raycontrol entry_allow4 { 192.0.2.0-192.0.2.255, 198.51.100.7 }\n" +
		"flush set inet raycontrol entry_allow6\nadd element inet raycontrol entry_allow6 { 2001:db8::-2001:db8:ffff:ffff:ffff:ffff:ffff:ffff }\n"
	if got := entryAllowScript(allow); got != want {
		t.Errorf("the script:\n%s", got)
	}
	if s := (&NFT{RelayTo: netip.MustParseAddr("192.0.2.9")}).SetupScript(TableContents{EntryAllow: allow}); !strings.Contains(s, want) {
		t.Error("a relay's table is set up without the subnets")
	}
	if s := (&NFT{}).SetupScript(TableContents{EntryAllow: allow}); strings.Contains(s, "entry_allow") {
		t.Error("a node's table has the entry's subnets")
	}
	if err := (&NFT{Bin: "/nonexistent/nft"}).SetEntryAllow(allow); err != nil {
		t.Error(err)
	}
	fw := &fakeFW{}
	g := NewGate(fw, quiet)
	g.SetupAtFirstSnapshot()
	if err := g.SetEntryAllow(allow); err != nil {
		t.Fatal(err)
	}
	if err := g.Update(testSnapshot()); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(fw.entryAllow, allow) {
		t.Fatalf("after the first snapshot: %v", fw.entryAllow)
	}
	fw.failing = map[string]int{"SetEntryAllow": 1}
	if err := g.SetEntryAllow(nil); err == nil || !slices.Equal(fw.entryAllow, allow) {
		t.Fatalf("a refusal: %v, %v", err, fw.entryAllow)
	}
	if err := g.SetEntryAllow(nil); err != nil || len(fw.entryAllow) != 0 {
		t.Fatalf("again: %v, %v", err, fw.entryAllow)
	}
}

func TestExitAddrsOf(t *testing.T) {
	in := []string{"192.0.2.10", "x", "fe80::1%eth0", "::ffff:192.0.2.10", "2001:db8::9", "192.0.2.1"}
	if got, want := ExitAddrsOf(in), addrs("192.0.2.1", "192.0.2.10", "2001:db8::9"); !slices.Equal(got, want) {
		t.Errorf("ExitAddrsOf = %v, want %v", got, want)
	}
	var many []string
	for i := range 40 {
		many = append(many, netip.AddrFrom4([4]byte{198, 51, 100, byte(i)}).String())
	}
	if got := ExitAddrsOf(many); len(got) != maxExits || got[0] != netip.MustParseAddr("198.51.100.0") {
		t.Errorf("40 addresses: %v", got)
	}
	if ExitAddrsOf(nil) != nil {
		t.Error("none: not nil")
	}
}

func TestHostResolvers(t *testing.T) {
	for _, c := range []struct {
		conf string
		want []netip.Addr
	}{
		{"# a comment\nsearch example.org\nnameserver 127.0.0.53\noptions edns0 trust-ad\n", addrs("127.0.0.53")},
		// Three lines that parse, as glibc and Go: the fourth is not asked.
		{"nameserver 192.0.2.3\nnameserver 192.0.2.1\nnameserver 2001:db8::53\nnameserver 192.0.2.4\n", addrs("192.0.2.1", "192.0.2.3", "2001:db8::53")},
		// A zone and a repeat count, a line that does not parse does not.
		{"nameserver fe80::1%eth0\nnameserver x\nnameserver 192.0.2.1\nnameserver 192.0.2.1\nnameserver 192.0.2.2\n", addrs("192.0.2.1")},
		{"nameserver ::ffff:192.0.2.1\nnameserver\n  nameserver   192.0.2.2  \n", addrs("192.0.2.1", "192.0.2.2")},
		{"", nil},
	} {
		if got := HostResolvers([]byte(c.conf)); !slices.Equal(got, c.want) {
			t.Errorf("%q: %v, want %v", c.conf, got, c.want)
		}
	}
}

// The gate puts a relay snapshot's exit addresses into the table when they
// change, and both they and the resolvers back after the table is gone.
func TestGateRelayEntry(t *testing.T) {
	fw := &fakeFW{}
	g := NewGate(fw, quiet)
	g.SetupAtFirstSnapshot()
	// Before the first snapshot: kept for the table.
	if err := g.SetEntryDNS(addrs("192.0.2.53")); err != nil {
		t.Fatal(err)
	}
	snap := testSnapshot()
	snap.ExitAddrs = []string{"192.0.2.10", "2001:db8::9"}
	if err := g.Update(snap); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(fw.exits, addrs("192.0.2.10", "2001:db8::9")) || !slices.Equal(fw.entryDNS, addrs("192.0.2.53")) {
		t.Fatalf("after the first snapshot: exits %v, dns %v", fw.exits, fw.entryDNS)
	}
	fw.failing = map[string]int{"SetEntryDNS": 1}
	if err := g.SetEntryDNS(addrs("192.0.2.54")); err == nil {
		t.Fatal("a refusal not said")
	}
	if !slices.Equal(fw.entryDNS, addrs("192.0.2.53")) {
		t.Fatalf("refused: %v", fw.entryDNS)
	}
	if err := g.SetEntryDNS(addrs("192.0.2.54")); err != nil || !slices.Equal(fw.entryDNS, addrs("192.0.2.54")) {
		t.Fatalf("again: %v %v", err, fw.entryDNS)
	}
	// The same again: no call (a refusal would show).
	fw.failing = map[string]int{"SetEntryDNS": 1, "SetExits": 1}
	if err := g.SetEntryDNS(addrs("192.0.2.54")); err != nil {
		t.Fatal(err)
	}
	if err := g.Update(snap); err != nil {
		t.Fatal(err)
	}
	fw.failing = nil
	snap.ExitAddrs = nil
	if err := g.Update(snap); err != nil || len(fw.exits) != 0 {
		t.Fatalf("an older exit: %v %v", err, fw.exits)
	}
	snap.ExitAddrs = []string{"192.0.2.11"}
	if err := g.Update(snap); err != nil {
		t.Fatal(err)
	}
	fw.flush()
	if _, err := g.Tick(); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(fw.exits, addrs("192.0.2.11")) || !slices.Equal(fw.entryDNS, addrs("192.0.2.54")) {
		t.Fatalf("after a restore: exits %v, dns %v", fw.exits, fw.entryDNS)
	}
}
