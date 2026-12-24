package provision

import (
	"errors"
	"path/filepath"
	"reflect"
	"strconv"
	"testing"

	"github.com/arngory/raycontrol/internal/cloudflare"
	"github.com/arngory/raycontrol/internal/node"
	"github.com/arngory/raycontrol/internal/store"
)

func TestCDNSettings(t *testing.T) {
	for _, tc := range []struct {
		name, settings string
		ok             bool
		prefixes       int
	}{
		{"cloudflare", `{"site":"site","cdn":"cloudflare","host":"a.example.com","port":8443}`, true, len(cloudflare.Ranges)},
		{"a port Cloudflare does not take", `{"site":"site","cdn":"cloudflare","host":"a.example.com","port":9443}`, false, 0},
		{"Cloudflare's 443 is the front's", `{"site":"site","cdn":"cloudflare","host":"a.example.com","port":443}`, false, 0},
		{"ranges of one's own with Cloudflare", `{"site":"site","cdn":"cloudflare","host":"a.example.com","port":8443,"ranges":["198.51.100.0/24"]}`, false, 0},
		{"custom", `{"site":"site","cdn":"custom","host":"a.example.com","port":9443,"ranges":["198.51.100.0/24","2001:db8::/32"]}`, true, 2},
		{"custom without ranges", `{"site":"site","cdn":"custom","host":"a.example.com","port":9443}`, false, 0},
		{"everyone", `{"site":"site","cdn":"custom","host":"a.example.com","port":9443,"ranges":["0.0.0.0/0"]}`, false, 0},
		{"everyone in halves", `{"site":"site","cdn":"custom","host":"a.example.com","port":9443,"ranges":["0.0.0.0/1","128.0.0.0/1"]}`, false, 0},
		{"everyone of IPv6", `{"site":"site","cdn":"custom","host":"a.example.com","port":9443,"ranges":["2000::/3"]}`, false, 0},
		{"IPv4 written as IPv6", `{"site":"site","cdn":"custom","host":"a.example.com","port":9443,"ranges":["::ffff:0.0.0.0/96"]}`, false, 0},
		{"bits past the prefix", `{"site":"site","cdn":"custom","host":"a.example.com","port":9443,"ranges":["198.51.100.7/24"]}`, false, 0},
		{"SSH's port", `{"site":"site","cdn":"custom","host":"a.example.com","port":22,"ranges":["198.51.100.0/24"]}`, false, 0},
		{"no host", `{"site":"site","cdn":"cloudflare","port":8443}`, false, 0},
		{"a host that is more", `{"site":"site","cdn":"cloudflare","host":"a.example.com/x","port":8443}`, false, 0},
		{"no site", `{"cdn":"cloudflare","host":"a.example.com","port":8443}`, false, 0},
		{"another CDN's name", `{"site":"site","cdn":"other","host":"a.example.com","port":8443}`, false, 0},
	} {
		c, err := ParseCDN(store.Service{Kind: XHTTPCDN, Name: "cdn", Settings: tc.settings})
		if (err == nil) != tc.ok || err != nil && !errors.Is(err, store.ErrInvalid) {
			t.Errorf("%s: %v", tc.name, err)
			continue
		}
		if p, err := c.Prefixes(); tc.ok && (err != nil || len(p) != tc.prefixes) {
			t.Errorf("%s: %d prefixes, %v", tc.name, len(p), err)
		}
	}
}

// The name and the port of a form B service are nobody else's on the node,
// when it is made and when it is changed; its record is proxied, the
// others' are not, and two readings of the records are the same.
func TestCDNPlace(t *testing.T) {
	ctx := t.Context()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "rayd.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if _, err := Init(ctx, st, Options{Host: "192.0.2.1", Domain: "example.com"}); err != nil {
		t.Fatal(err)
	}
	for _, s := range []store.Service{{Kind: "reality", Name: "r"}, {Kind: "naive", Name: "nv"}, {Kind: "dnstt", Name: "dns"},
		{Kind: XHTTPCDN, Name: "cdn", Settings: `{"host":"cdn1.example.com"}`}} {
		s.Enabled = true
		if _, err := CreateService(ctx, st, s); err != nil {
			t.Fatal(s.Name, err)
		}
	}
	if _, err := CreateService(ctx, st, store.Service{Kind: XHTTPCDN, Name: "cdn2", Settings: `{"host":"cdn2.example.com"}`}); err == nil {
		t.Fatal("a second one made")
	}
	sni := func(name string) string {
		s, err := st.ServiceByName(ctx, name)
		if err != nil {
			t.Fatal(err)
		}
		return serverNames(s).all[0]
	}
	tunnel, _ := st.ServiceByName(ctx, "dns")
	params, err := node.LoadParams(ctx, st)
	if err != nil {
		t.Fatal(err)
	}
	acme, err := ACMEPort(ctx, st)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := SetServiceOption(ctx, st, "cdn", "cdn", "custom:198.51.100.0/24"); err != nil {
		t.Fatal(err)
	}
	for _, o := range [][2]string{
		{"host", "example.com"}, {"host", sni("nv")}, {"host", sni("r")}, {"host", Zone(tunnel)}, {"host", "x." + Zone(tunnel)},
		{"port", strconv.Itoa(int(params.PortBase))}, {"port", strconv.Itoa(int(params.PortBase + params.PortRange - 1))},
		{"port", strconv.Itoa(int(acme))}, {"port", "443"},
	} {
		if _, err := SetServiceOption(ctx, st, "cdn", o[0], o[1]); !errors.Is(err, store.ErrInvalid) {
			t.Errorf("%s=%s: %v", o[0], o[1], err)
		}
	}
	for _, o := range [][2]string{{"host", "other.example.net"}, {"host", "cdn3.example.com"}, {"port", "8443"}, {"cdn", "cloudflare"}} {
		if _, err := SetServiceOption(ctx, st, "cdn", o[0], o[1]); err != nil {
			t.Errorf("%s=%s: %v", o[0], o[1], err)
		}
	}
	first, _, err := DNSRecords(ctx, st)
	if err != nil {
		t.Fatal(err)
	}
	again, _, _ := DNSRecords(ctx, st)
	if !reflect.DeepEqual(first, again) {
		t.Fatal("the records differ with nothing changed")
	}
	n := 0
	for _, r := range first {
		if r.Proxied != nil && *r.Proxied {
			if n++; r.Name != "cdn3.example.com" || r.Content != "192.0.2.1" {
				t.Errorf("proxied: %+v", r)
			}
		}
	}
	if n != 1 {
		t.Errorf("%d proxied records", n)
	}
}
