package provision

import (
	"errors"
	"testing"

	"github.com/arngory/raycontrol/internal/cloudflare"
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
