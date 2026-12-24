package relaydest

import (
	"math/rand/v2"
	"net/netip"
	"strings"
	"testing"
)

func testDest() *Destinations {
	p := netip.MustParsePrefix
	return NewDestinations([]string{"bank.example", "xn--80aswg.example"},
		[]netip.Prefix{p("198.51.100.0/25"), p("2001:db8:b::/48")},
		[]netip.Prefix{p("192.0.2.0/24"), p("192.0.2.128/25"), p("2001:db8:c::/48")})
}

func TestDestinationsName(t *testing.T) {
	d := testDest()
	for name, want := range map[string]bool{
		"bank.example": true, "a.b.bank.example": true, "BANK.Example": true, "bank.example.": true,
		"xn--80aswg.example": true,
		"evilbank.example":   false, "example": false, "bank.example..": false, ".bank.example": false,
		"a..bank.example": false, "": false, ".": false, "bank.example.evil.test": false,
		"сайт.example": false, "a b.bank.example": false, "a\x00.bank.example": false,
		"evil.test/.bank.example": false, "evil.test\\.bank.example": false, "evil.test@.bank.example": false,
		"evil.test,.bank.example": false, "evil.test%2f.bank.example": false, "_a.bank.example": true,
		strings.Repeat("a.", 121) + "bank.example": false, // 254 bytes
	} {
		if got := d.Name(name); got != want {
			t.Errorf("Name(%q) = %v", name, got)
		}
	}
	if (&Destinations{}).Name("bank.example") {
		t.Error("the zero value holds a name")
	}
}

func TestDestinationsAddr(t *testing.T) {
	d := testDest()
	for addr, want := range map[string][2]bool{ // reached, the country's
		"192.0.2.0": {true, true}, "192.0.2.255": {true, true}, "192.0.3.0": {}, "192.0.1.255": {},
		"198.51.100.127": {true, false}, "198.51.100.128": {},
		"::ffff:192.0.2.1": {true, true},
		"2001:db8:c::1":    {true, true}, "2001:db8:b:ffff:ffff:ffff:ffff:ffff": {true, false}, "2001:db8:d::": {},
		"::192.0.2.1": {}, "0.0.0.0": {}, "::": {}, "2001:db8:c::1%eth0": {},
	} {
		a := netip.MustParseAddr(addr)
		if got := [2]bool{d.Addr(a), d.Country(a)}; got != want {
			t.Errorf("%s: reached, country = %v, want %v", addr, got, want)
		}
	}
	if d.Addr(netip.Addr{}) || (&Destinations{}).Addr(netip.MustParseAddr("192.0.2.1")) {
		t.Error("no address, or no sets, reached")
	}
}

// The runs answer as the prefixes themselves do, however they overlap.
func TestSpansAsPrefixes(t *testing.T) {
	r := rand.New(rand.NewPCG(1, 2))
	addr := func(v6 bool) netip.Addr {
		if v6 {
			return netip.AddrFrom16([16]byte{0x20, 1, 14: byte(r.IntN(4)), 15: byte(r.IntN(256))})
		}
		return netip.AddrFrom4([4]byte{255, 255, byte(252 + r.IntN(4)), byte(r.IntN(256))})
	}
	for range 200 {
		var ps []netip.Prefix
		for range r.IntN(12) {
			v6 := r.IntN(2) == 0
			a := addr(v6)
			ps = append(ps, netip.PrefixFrom(a, a.BitLen()-r.IntN(10)))
		}
		s := spansOf(ps)
		for range 200 {
			a := addr(r.IntN(2) == 0)
			want := false
			for _, p := range ps {
				want = want || p.Contains(a)
			}
			if s.has(a) != want {
				t.Fatalf("%v in %v: %v, want %v", a, ps, !want, want)
			}
		}
	}
}
