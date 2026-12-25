package perimeter

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	perimeterv1 "github.com/arngory/raycontrol/internal/gen/raycontrol/perimeter/v1"
)

func cdnEntry(port, to uint32, prefixes ...string) *perimeterv1.CdnEntry {
	return &perimeterv1.CdnEntry{Port: port, To: to, Prefixes: prefixes}
}

// The entries as the gate takes them (xhttp-b-v1 §14.1, §14.2), and those
// it refuses.
func TestCDNEntries(t *testing.T) {
	many := func(n int) (out []string) {
		for i := range n {
			out = append(out, fmt.Sprintf("2001:db8:%x::/48", i))
		}
		return out
	}
	entries := func(n int) (out []*perimeterv1.CdnEntry) {
		for i := range n {
			out = append(out, cdnEntry(uint32(2000+i), 0, "192.0.2.0/24")) //nolint:gosec // G115: a test's
		}
		return out
	}
	for name, c := range map[string]struct {
		in   []*perimeterv1.CdnEntry
		want string // of the entries taken; "-": refused
	}{
		"none":                               {nil, "[]"},
		"two CDNs":                           {[]*perimeterv1.CdnEntry{cdnEntry(8443, 0, "192.0.2.0/24"), cdnEntry(2053, 0, "192.0.2.0/24", "2001:db8::/32")}, "[{8443 0 [192.0.2.0/24]} {2053 0 [192.0.2.0/24 2001:db8::/32]}]"},
		"443 of two CDNs":                    {[]*perimeterv1.CdnEntry{cdnEntry(443, 8443, "192.0.2.0/25"), cdnEntry(443, 2053, "192.0.2.128/25")}, "[{443 8443 [192.0.2.0/25]} {443 2053 [192.0.2.128/25]}]"},
		"to itself":                          {[]*perimeterv1.CdnEntry{cdnEntry(8443, 8443, "192.0.2.0/24")}, "[{8443 0 [192.0.2.0/24]}]"},
		"merged, unmapped, masked":           {[]*perimeterv1.CdnEntry{cdnEntry(443, 8443, "192.0.2.7/32", "::ffff:192.0.2.0/120", "192.0.2.9/24")}, "[{443 8443 [192.0.2.0/24]}]"},
		"to nobody":                          {[]*perimeterv1.CdnEntry{cdnEntry(443, 8443)}, "[]"},
		"as many as there may be":            {[]*perimeterv1.CdnEntry{cdnEntry(443, 8443, many(maxCDNPrefixes)...)}, ""},
		"entries as many as there may be":    {entries(maxCDNEntries), ""},
		"one entry more":                     {entries(maxCDNEntries + 1), "-"},
		"one prefix more":                    {[]*perimeterv1.CdnEntry{cdnEntry(443, 8443, many(maxCDNPrefixes-96)...), cdnEntry(8444, 0, many(97)...)}, "-"},
		"port 0":                             {[]*perimeterv1.CdnEntry{cdnEntry(0, 8443, "192.0.2.0/24")}, "-"},
		"a port past 16 bits":                {[]*perimeterv1.CdnEntry{cdnEntry(65536+443, 8443, "192.0.2.0/24")}, "-"},
		"a target past 16 bits":              {[]*perimeterv1.CdnEntry{cdnEntry(443, 65536, "192.0.2.0/24")}, "-"},
		"no prefix":                          {[]*perimeterv1.CdnEntry{cdnEntry(443, 8443, "192.0.2.1")}, "-"},
		"nft syntax":                         {[]*perimeterv1.CdnEntry{cdnEntry(443, 8443, "192.0.2.0/24 } accept")}, "-"},
		"everyone":                           {[]*perimeterv1.CdnEntry{cdnEntry(443, 8443, "0.0.0.0/0")}, "-"},
		"wider than /8":                      {[]*perimeterv1.CdnEntry{cdnEntry(443, 8443, "192.0.0.0/7")}, "-"},
		"wider than /8, written as IPv6":     {[]*perimeterv1.CdnEntry{cdnEntry(443, 8443, "::ffff:0.0.0.0/96")}, "-"},
		"IPv4 in a wide IPv6 one":            {[]*perimeterv1.CdnEntry{cdnEntry(443, 8443, "::/0")}, "-"},
		"wider than /24 of IPv6":             {[]*perimeterv1.CdnEntry{cdnEntry(443, 8443, "2001:d00::/23")}, "-"},
		"443 of two CDNs, one in the other":  {[]*perimeterv1.CdnEntry{cdnEntry(443, 8443, "198.51.100.0/24", "192.0.2.0/24"), cdnEntry(443, 2053, "192.0.2.64/26")}, "-"},
		"the same, far apart in their order": {[]*perimeterv1.CdnEntry{cdnEntry(443, 8443, "192.0.0.0/8"), cdnEntry(443, 2053, "192.0.2.0/24", "198.51.100.0/24", "10.0.0.0/8")}, "-"},
		"one port, one target, twice":        {[]*perimeterv1.CdnEntry{cdnEntry(8443, 0, "192.0.2.0/24"), cdnEntry(8443, 0, "192.0.2.0/24")}, "-"},
	} {
		got, err := parseCDN(c.in)
		if (err != nil) != (c.want == "-") || (CheckCDN(c.in) != nil) != (err != nil) {
			t.Errorf("%s: %v", name, err)
		} else if err == nil && c.want != "" && fmt.Sprint(got) != c.want {
			t.Errorf("%s: %v, want %s", name, got, c.want)
		}
		if err == nil {
			continue
		}
		// Refused whole, as with a bad prefix of another field: nothing of
		// the snapshot is applied.
		fw := &fakeFW{}
		snap := testSnapshot()
		snap.CdnEntries = c.in
		if err := NewGate(fw, quiet).Update(snap); err == nil || fw.cdn != nil || fw.public != nil {
			t.Errorf("%s: the snapshot taken: %v, %v", name, err, fw.cdn)
		}
	}
}

// A rayd before v0.39.0 sends the old fields alone: they open what they
// did. With cdn_entries nothing of them is read, not even checked.
func TestCDNOldFields(t *testing.T) {
	prefixes := []string{"192.0.2.0/24", "192.0.2.7/32", "2001:db8::/32"}
	port := []*perimeterv1.Port{{Proto: "tcp", Port: 8443}}
	for name, c := range map[string]struct {
		snap *perimeterv1.Snapshot
		want string
	}{
		"old":                     {&perimeterv1.Snapshot{CdnPrefixes: prefixes, CdnPorts: port}, "[{8443 0 [192.0.2.0/24 2001:db8::/32]}]"},
		"prefixes alone":          {&perimeterv1.Snapshot{CdnPrefixes: prefixes}, "[]"},
		"ports alone":             {&perimeterv1.Snapshot{CdnPorts: port}, "[]"},
		"both":                    {&perimeterv1.Snapshot{CdnPrefixes: prefixes, CdnPorts: port, CdnEntries: []*perimeterv1.CdnEntry{cdnEntry(2053, 0, "198.51.100.0/24")}}, "[{2053 0 [198.51.100.0/24]}]"},
		"both, the new to nobody": {&perimeterv1.Snapshot{CdnPrefixes: prefixes, CdnPorts: port, CdnEntries: []*perimeterv1.CdnEntry{cdnEntry(2053, 0)}}, "[]"},
		"both, the old ones broken": {&perimeterv1.Snapshot{CdnPrefixes: []string{"x"}, CdnPorts: []*perimeterv1.Port{{Proto: "x"}},
			CdnEntries: []*perimeterv1.CdnEntry{cdnEntry(2053, 0, "198.51.100.0/24")}}, "[{2053 0 [198.51.100.0/24]}]"},
		"old, broken":       {&perimeterv1.Snapshot{CdnPrefixes: []string{"x"}, CdnPorts: port}, "-"},
		"old, a bad port":   {&perimeterv1.Snapshot{CdnPrefixes: prefixes, CdnPorts: []*perimeterv1.Port{{Proto: "tcp } accept", Port: 1}}}, "-"},
		"old, another kind": {&perimeterv1.Snapshot{CdnPrefixes: prefixes, CdnPorts: []*perimeterv1.Port{{Proto: "udp", Port: 443}}}, "[]"},
	} {
		// As rayspa reads it from its state file.
		b, err := proto.Marshal(c.snap)
		if err != nil {
			t.Fatal(err)
		}
		saved := &perimeterv1.Snapshot{}
		if err := proto.Unmarshal(b, saved); err != nil {
			t.Fatal(err)
		}
		got, err := cdnOf(saved)
		if (err != nil) != (c.want == "-") || err == nil && fmt.Sprint(got) != c.want {
			t.Errorf("%s: %v %v, want %s", name, got, err, c.want)
		}
	}
}

// The gate puts the ways in with the table, changes them before the ports
// open to others, only when they change, and again after a refusal.
func TestGateCDN(t *testing.T) {
	fw := &fakeFW{failing: map[string]int{}}
	g := NewGate(fw, quiet)
	g.SetupAtFirstSnapshot()
	snap := testSnapshot()
	snap.CdnEntries = []*perimeterv1.CdnEntry{cdnEntry(443, 8443, "192.0.2.0/24")}
	if err := g.Update(snap); err != nil || fmt.Sprint(fw.cdn) != "[{443 8443 [192.0.2.0/24]}]" {
		t.Fatalf("the first snapshot: %v %v", fw.cdn, err)
	}
	calls := func() int { return strings.Count(strings.Join(fw.calls, " "), "SetCDN") }
	n := calls()
	if err := g.Update(proto.Clone(snap).(*perimeterv1.Snapshot)); err != nil || calls() != n {
		t.Fatalf("the same again: %d calls, %v", calls()-n, err)
	}
	// Its target alone changes.
	snap.CdnEntries[0].To = 2053
	if err := g.Update(snap); err != nil || fw.cdn[0].To != 2053 {
		t.Fatalf("another target: %v %v", fw.cdn, err)
	}
	fw.flush()
	fw.cdn = nil
	if _, err := g.Tick(); err != nil || len(fw.cdn) != 1 || fw.cdn[0].To != 2053 {
		t.Fatalf("after a flush ruleset: %v %v", fw.cdn, err)
	}
	// Refused: the gate is behind, and does not think it done.
	fw.failing["SetCDN"] = 1
	snap.CdnEntries = nil
	if err := g.Update(snap); err == nil || g.Up() || len(fw.cdn) != 1 {
		t.Fatalf("refused: %v, up %v", err, g.Up())
	}
	if err := g.Update(snap); err != nil || !g.Up() || len(fw.cdn) != 0 {
		t.Fatalf("again: %v, up %v, %v", err, g.Up(), fw.cdn)
	}

	// Refused with the table: the table goes in without them, for none is
	// an open host, and they follow, the last snapshot's.
	rf := &refusingFW{refuse: true}
	g = NewGate(rf, quiet)
	now := time.Unix(1767225600, 0)
	g.now = func() time.Time { return now }
	g.SetupAtFirstSnapshot()
	snap.CdnEntries = []*perimeterv1.CdnEntry{cdnEntry(443, 8443, "192.0.2.0/24")}
	snap.AdminPrefixes, snap.AdminPorts = []string{"198.51.100.0/24"}, []*perimeterv1.Port{{Proto: "tcp", Port: 22}}
	for range 2 { // at the start, and after a flush ruleset
		if err := g.Update(snap); err != nil && !errors.Is(err, ErrPending) {
			t.Fatal(err)
		}
		now = now.Add(time.Minute)
		if _, err := g.Tick(); err == nil || len(rf.admin) != 1 || len(rf.udp) == 0 || rf.cdn != nil || g.State() != GateBehind {
			t.Fatalf("the CDNs' refused: %v, admin %v, CDNs %v, %v", err, rf.admin, rf.cdn, g.State())
		}
		rf.refuse = false
		now = now.Add(time.Minute)
		if _, err := g.Tick(); err != nil || len(rf.cdn) != 1 || g.State() != GateUp {
			t.Fatalf("then taken: %v, %v, %v", err, rf.cdn, g.State())
		}
		rf.refuse = true
		rf.flush()
		rf.cdn = nil
	}

	// SetCDN comes before SetPublic.
	var order []string
	of := &orderFW{fakeFW: &fakeFW{}, order: &order}
	g = NewGate(of, quiet)
	snap.CdnEntries = []*perimeterv1.CdnEntry{cdnEntry(443, 8443, "192.0.2.0/24")}
	snap.PublicPorts = []*perimeterv1.Port{{Proto: "tcp", Port: 443}}
	if err := g.Update(snap); err != nil || !slices.Equal(order, []string{"cdn", "public"}) {
		t.Fatalf("order %v, %v", order, err)
	}
}

// refusingFW refuses the CDNs' ways in, in a table or alone.
type refusingFW struct {
	fakeFW
	refuse bool
}

func (f *refusingFW) SetCDN(e []CDNEntry) error {
	if f.refuse && len(e) > 0 {
		return errors.New("nft: Message too long")
	}
	return f.fakeFW.SetCDN(e)
}

type orderFW struct {
	*fakeFW
	order *[]string
}

func (f *orderFW) SetCDN(e []CDNEntry) error {
	*f.order = append(*f.order, "cdn")
	return f.fakeFW.SetCDN(e)
}

func (f *orderFW) SetPublic(p []Port) error {
	*f.order = append(*f.order, "public")
	return f.fakeFW.SetPublic(p)
}

// The transaction: both chains emptied first, a redirected port never let
// in itself, each rule with its own entry's prefixes.
func TestCDNScript(t *testing.T) {
	p := netip.MustParsePrefix
	got := cdnScript([]CDNEntry{
		{Port: 443, To: 8443, Prefixes: []netip.Prefix{p("192.0.2.0/24"), p("2001:db8::/32"), p("198.51.100.0/25")}},
		{Port: 2053, Prefixes: []netip.Prefix{p("203.0.113.0/24")}},
	})
	want := `flush chain inet raycontrol cdn_nat
flush chain inet raycontrol cdn_in
add rule inet raycontrol cdn_nat ip saddr @relay4 return
add rule inet raycontrol cdn_nat ip6 saddr @relay6 return
add rule inet raycontrol cdn_nat tcp dport 443 ip saddr { 192.0.2.0/24, 198.51.100.0/25 } fib daddr type local redirect to :8443
add rule inet raycontrol cdn_in tcp dport 8443 ip saddr { 192.0.2.0/24, 198.51.100.0/25 } accept
add rule inet raycontrol cdn_nat tcp dport 443 ip6 saddr { 2001:db8::/32 } fib daddr type local redirect to :8443
add rule inet raycontrol cdn_in tcp dport 8443 ip6 saddr { 2001:db8::/32 } accept
add rule inet raycontrol cdn_in tcp dport 2053 ip saddr { 203.0.113.0/24 } accept
`
	if got != want {
		t.Errorf("got:\n%s\nwant:\n%s", got, want)
	}
	if got := cdnScript(nil); got != "flush chain inet raycontrol cdn_nat\nflush chain inet raycontrol cdn_in\n" {
		t.Errorf("none: %q", got)
	}
}
