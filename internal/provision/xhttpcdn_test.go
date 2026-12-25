package provision

import (
	"errors"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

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
		{"Cloudflare on 443, led to any port", `{"site":"site","cdn":"cloudflare","host":"a.example.com","port":9443,"origin_port":443}`, true, len(cloudflare.Ranges)},
		{"Cloudflare on 443 by an Origin Rule", `{"site":"site","cdn":"cloudflare","host":"a.example.com","port":9443,"client_port":443}`, true, len(cloudflare.Ranges)},
		{"a client port Cloudflare does not take", `{"site":"site","cdn":"cloudflare","host":"a.example.com","port":8443,"client_port":9443}`, false, 0},
		{"SSH's port for the CDN", `{"site":"site","cdn":"custom","host":"a.example.com","port":9443,"origin_port":22,"ranges":["198.51.100.0/24"]}`, false, 0},
		{"443 led to itself", `{"site":"site","cdn":"custom","host":"a.example.com","port":443,"origin_port":443,"ranges":["198.51.100.0/24"]}`, false, 0},
		{"a timeout", `{"site":"site","cdn":"custom","host":"a.example.com","port":9443,"timeout":10,"ranges":["198.51.100.0/24"]}`, true, 1},
		{"a timeout too short", `{"site":"site","cdn":"custom","host":"a.example.com","port":9443,"timeout":4,"ranges":["198.51.100.0/24"]}`, false, 0},
		{"a timeout below none", `{"site":"site","cdn":"custom","host":"a.example.com","port":9443,"timeout":-10,"ranges":["198.51.100.0/24"]}`, false, 0},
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

// As many form B services as there are CDNs (docs/spec/xhttp-b-v1.md
// §14.1, §14.2): a new one of Cloudflare's has 443 if no other of its
// addresses' does, and none shares a name or a port with another.
func TestCDNMany(t *testing.T) {
	ctx := t.Context()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "rayd.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if _, err := Init(ctx, st, Options{Host: "192.0.2.1", Domain: "example.com"}); err != nil {
		t.Fatal(err)
	}
	add := func(name, settings string) (CDNSettings, error) {
		s, err := CreateService(ctx, st, store.Service{Kind: XHTTPCDN, Name: name, Enabled: true, Settings: settings})
		if err != nil {
			return CDNSettings{}, err
		}
		c, err := ParseCDN(s)
		if err != nil {
			t.Fatal(err)
		}
		return c, nil
	}
	if _, err := CreateService(ctx, st, store.Service{Kind: "reality", Name: "r", Enabled: true}); err != nil {
		t.Fatal(err)
	}
	for i, want := range []struct{ port, origin, client uint16 }{{8443, 443, 443}, {2053, 2053, 2053}, {2083, 2083, 2083}} {
		n := strconv.Itoa(i + 1)
		c, err := add("cf"+n, `{"host":"cf`+n+`.example.com"}`)
		if err != nil || c.Port != want.port || c.Origin() != want.origin || c.Client() != want.client {
			t.Errorf("the %s. of Cloudflare's: %+v, %v", n, c, err)
		}
	}
	if c, err := add("other", `{"cdn":"custom","host":"other.example.net","port":9443,"origin_port":443,"ranges":["198.51.100.0/24"]}`); err != nil || c.Client() != 443 {
		t.Errorf("another CDN on 443 beside Cloudflare: %+v, %v", c, err)
	}
	for why, settings := range map[string]string{
		"its addresses are the other's on 443": `{"cdn":"custom","host":"a.example.net","port":9444,"origin_port":443,"ranges":["198.51.100.128/25"]}`,
		"Cloudflare's addresses on 443":        `{"cdn":"custom","host":"a.example.net","port":9444,"origin_port":443,"ranges":["` + cloudflare.Ranges[0].String() + `"]}`,
		"the other's name":                     `{"cdn":"custom","host":"other.example.net","port":9444,"ranges":["203.0.113.0/24"]}`,
		"the other's port":                     `{"cdn":"custom","host":"a.example.net","port":9443,"ranges":["203.0.113.0/24"]}`,
	} {
		if _, err := add("bad", settings); !errors.Is(err, store.ErrInvalid) {
			t.Errorf("%s: %v", why, err)
		}
	}
	// What the perimeter would not take, all of them counted: 4096 prefixes.
	var full error
	for i := range 17 {
		var ranges []string
		for j := range 256 {
			ranges = append(ranges, `"10.`+strconv.Itoa(i)+"."+strconv.Itoa(j)+`.0/24"`)
		}
		n := strconv.Itoa(i)
		if _, full = add("big"+n, `{"cdn":"custom","host":"big`+n+`.example.net","port":`+strconv.Itoa(9500+i)+`,"ranges":[`+strings.Join(ranges, ",")+`]}`); full != nil {
			break
		}
	}
	if !errors.Is(full, store.ErrInvalid) || !strings.Contains(full.Error(), "at most 4096") {
		t.Errorf("more prefixes than the perimeter takes: %v", full)
	}
	if _, err := SetServiceOption(ctx, st, "cf2", "origin_port", "443"); !errors.Is(err, store.ErrInvalid) {
		t.Errorf("443 taken from the first: %v", err)
	}
	for _, o := range [][3]string{{"cf1", "origin_port", "default"}, {"cf2", "origin_port", "443"}, {"cf2", "origin_port", "443"}, {"cf3", "client_port", "443"},
		{"other", "timeout", "30"}, {"other", "timeout", "default"}} {
		if _, err := SetServiceOption(ctx, st, o[0], o[1], o[2]); err != nil {
			t.Errorf("%v: %v", o, err)
		}
	}
	for _, o := range [][3]string{{"cf2", "timeout", "0"}, {"cf2", "timeout", "x"}, {"cf2", "origin_port", "80"}, {"cf2", "cdn", "custom:198.51.100.0/28"}} {
		if _, err := SetServiceOption(ctx, st, o[0], o[1], o[2]); !errors.Is(err, store.ErrInvalid) {
			t.Errorf("%v: %v", o, err)
		}
	}
}

// A CDN's key goes from one to the next with no gap, and is required only
// once asked (§14.4).
func TestCDNKeys(t *testing.T) {
	ctx := t.Context()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "rayd.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if _, err := Init(ctx, st, Options{Host: "192.0.2.1", Domain: "example.com"}); err != nil {
		t.Fatal(err)
	}
	for _, s := range []store.Service{{Kind: "reality", Name: "r", Enabled: true}, {Kind: XHTTPCDN, Name: "cdn", Enabled: true, Settings: `{"host":"cdn1.example.com"}`}} {
		if _, err := CreateService(ctx, st, s); err != nil {
			t.Fatal(err)
		}
	}
	do := func(action, newest string) CDNKeys {
		t.Helper()
		k, err := ChangeCDNKey(ctx, st, "cdn", action, newest)
		if err != nil {
			t.Fatal(action, err)
		}
		if kept, err := CDNKeysOf(ctx, st, "cdn"); err != nil || !reflect.DeepEqual(k, kept) {
			t.Fatalf("%s: %v kept, %v", action, kept, err)
		}
		return k
	}
	if _, err := ChangeCDNKey(ctx, st, "cdn", "require", ""); !errors.Is(err, store.ErrPrecondition) {
		t.Errorf("required with none: %v", err)
	}
	if _, err := ChangeCDNKey(ctx, st, "r", "new", ""); !errors.Is(err, store.ErrInvalid) {
		t.Errorf("a key of REALITY's: %v", err)
	}
	one := do("new", "")
	if len(one.Keys) != 1 || len(one.Keys[0]) != 43 || one.Required {
		t.Fatalf("the first: %+v", one)
	}
	one = do("require", one.Keys[0])
	if len(one.Keys) != 1 || !one.Required {
		t.Fatalf("required: %+v", one)
	}
	two := do("new", "")
	if len(two.Keys) != 2 || two.Keys[1] != one.Keys[0] || !two.Required {
		t.Fatalf("the next: the one in force is not kept")
	}
	three := do("new", "")
	if len(three.Keys) != 3 || three.Keys[1] != two.Keys[0] || three.Keys[2] != one.Keys[0] {
		t.Fatalf("the next again: what the CDN may send by now is not kept")
	}
	for len(three.Keys) < maxCDNKeys {
		three = do("new", "")
	}
	if _, err := ChangeCDNKey(ctx, st, "cdn", "new", ""); !errors.Is(err, store.ErrPrecondition) {
		t.Errorf("a key past the most: %v", err)
	}
	if _, err := ChangeCDNKey(ctx, st, "cdn", "require", two.Keys[0]); !errors.Is(err, store.ErrPrecondition) {
		t.Errorf("another key than the one checked made the only one: %v", err)
	}
	if k := do("require", three.Keys[0]); len(k.Keys) != 1 || k.Keys[0] != three.Keys[0] {
		t.Fatal("the old key is still taken")
	}
	if k := do("off", ""); len(k.Keys) != 0 || k.Required {
		t.Fatalf("off: %d keys, required %v", len(k.Keys), k.Required)
	}
	token, end, err := StartCDNCheck(ctx, st, "cdn", time.Unix(1000, 0))
	if err != nil {
		t.Fatal(err)
	}
	svc, _ := st.ServiceByName(ctx, "cdn")
	secrets, err := st.ServiceSecrets(ctx, svc.ID)
	if err != nil || strings.Contains(string(secrets[SecretCDNCheck]), token) || !strings.Contains(string(secrets[SecretCDNCheck]), `"until":1900`) {
		t.Fatalf("the check's token: %v", err)
	}
	if err := end(ctx); err != nil {
		t.Fatal(err)
	}
	if secrets, _ = st.ServiceSecrets(ctx, svc.ID); secrets[SecretCDNCheck] != nil {
		t.Fatal("the check's token stays")
	}
}
