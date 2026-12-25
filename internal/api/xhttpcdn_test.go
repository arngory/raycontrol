package api

import (
	"context"
	"slices"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"

	"github.com/arngory/raycontrol/internal/cloudflare"
	nodev1 "github.com/arngory/raycontrol/internal/gen/raycontrol/node/v1"
	perimeterv1 "github.com/arngory/raycontrol/internal/gen/raycontrol/perimeter/v1"
	"github.com/arngory/raycontrol/internal/provision"
	"github.com/arngory/raycontrol/internal/store"
)

// XHTTP form B's port (spec/xhttp-b-v1.md §3) is its CDN's alone: in no
// SPA scope, not public, not for the relays, neither in their snapshot; and
// it closes with the service.
func TestCDNPerimeter(t *testing.T) {
	srv, sock, _ := startServer(t)
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	c := NewUnixClient(sock)
	for _, s := range []*nodev1.CreateServiceRequest{
		{Kind: "reality", Name: "reality"},
		{Kind: "xhttp-cdn", Name: "cdn", SettingsJson: `{"host":"cdn1.example.com","port":8443}`},
	} {
		if _, err := c.CreateService(ctx, connect.NewRequest(s)); err != nil {
			t.Fatal(s.Name, err)
		}
	}
	relay, err := c.AddRelay(ctx, connect.NewRequest(&nodev1.AddRelayRequest{Name: "r1", Address: "198.51.100.20"}))
	if err != nil {
		t.Fatal(err)
	}
	svc, err := srv.Store.ServiceByName(ctx, "cdn")
	if err != nil {
		t.Fatal(err)
	}
	p := &PerimeterServer{Server: srv}
	const port = 8443
	has := func(ps []*perimeterv1.Port) bool {
		return slices.ContainsFunc(ps, func(p *perimeterv1.Port) bool { return p.Port == port })
	}
	snap, err := p.snapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(snap.CdnPrefixes) != len(cloudflare.Ranges) || len(snap.CdnPorts) != 1 || !has(snap.CdnPorts) || snap.CdnPorts[0].Proto != "tcp" {
		t.Fatalf("to the CDN: %d prefixes, ports %v", len(snap.CdnPrefixes), snap.CdnPorts)
	}
	if e := snap.CdnEntries; len(e) != 1 || e[0].Port != port || e[0].To != 0 || !slices.Equal(e[0].Prefixes, snap.CdnPrefixes) {
		t.Fatalf("the CDN's entry: %v", e)
	}
	if has(snap.PublicPorts) || has(snap.RelayPorts) || has(snap.AdminPorts) || has(snap.IntegPorts) {
		t.Fatalf("the port open to others: %v %v", snap.PublicPorts, snap.RelayPorts)
	}
	for _, s := range snap.Services {
		if s.Id == uint32(svc.ID) || has(s.Ports) {
			t.Fatalf("a knock opens it: %v", s)
		}
	}
	for _, rp := range relay.Msg.Relay.GetPorts() {
		if rp.From <= port && port <= rp.To {
			t.Fatalf("a relay forwards it: %v", rp)
		}
	}
	// On 443 the CDN is redirected, and an older rayspa opens nothing.
	set := func(key, value string) {
		t.Helper()
		if _, err := c.SetServiceOption(ctx, connect.NewRequest(&nodev1.SetServiceOptionRequest{Name: "cdn", Key: key, Value: value})); err != nil {
			t.Fatal(err)
		}
	}
	set("origin_port", "443")
	if snap, err = p.snapshot(ctx); err != nil || len(snap.CdnEntries) != 1 || snap.CdnEntries[0].Port != 443 || snap.CdnEntries[0].To != port || len(snap.CdnPorts)+len(snap.CdnPrefixes) != 0 {
		t.Fatalf("on 443: %v %v", snap.GetCdnEntries(), err)
	}
	set("origin_port", "default")
	if _, err := c.SetServiceOption(ctx, connect.NewRequest(&nodev1.SetServiceOptionRequest{Name: "cdn", Key: "cdn", Value: "custom:198.51.100.128/25"})); err != nil {
		t.Fatal(err)
	}
	if snap, err = p.snapshot(ctx); err != nil || !slices.Equal(snap.CdnPrefixes, []string{"198.51.100.128/25"}) {
		t.Fatalf("another CDN: %v %v", snap.GetCdnPrefixes(), err)
	}
	if e := snap.CdnEntries; len(e) != 1 || !slices.Equal(e[0].Prefixes, snap.CdnPrefixes) {
		t.Fatalf("another CDN's entry: %v", e)
	}
	if err := srv.Store.SetServiceEnabled(ctx, "cdn", false); err != nil {
		t.Fatal(err)
	}
	if snap, err = p.snapshot(ctx); err != nil || len(snap.CdnPrefixes)+len(snap.CdnPorts)+len(snap.CdnEntries) != 0 {
		t.Fatalf("disabled: %v %v %v", snap.GetCdnPrefixes(), snap.GetCdnPorts(), err)
	}
	if !provision.NeedsInner(provision.XHTTPCDN) {
		t.Fatal("not through the inner stage")
	}
}

// The entries of several CDNs, and what a rayspa before v0.39.0 is told of
// them (§14.2): all, or nothing, never one CDN's port with another's
// addresses. One the gate would refuse is left out, the rest stay.
func TestCDNFields(t *testing.T) {
	entry := func(port, to uint32, prefixes ...string) *perimeterv1.CdnEntry {
		return &perimeterv1.CdnEntry{Port: port, To: to, Prefixes: prefixes}
	}
	for name, c := range map[string]struct {
		add     []*perimeterv1.CdnEntry
		entries int
		old     bool
	}{
		"none":                         {nil, 0, false},
		"one":                          {[]*perimeterv1.CdnEntry{entry(8443, 0, "192.0.2.0/24")}, 1, true},
		"one, to itself":               {[]*perimeterv1.CdnEntry{entry(8443, 8443, "192.0.2.0/24")}, 1, true},
		"one with a redirect":          {[]*perimeterv1.CdnEntry{entry(443, 8443, "192.0.2.0/24")}, 1, false},
		"two":                          {[]*perimeterv1.CdnEntry{entry(8443, 0, "192.0.2.0/24"), entry(2053, 0, "198.51.100.0/24")}, 2, false},
		"two, 443 of one address":      {[]*perimeterv1.CdnEntry{entry(443, 8443, "192.0.2.0/24"), entry(443, 2053, "192.0.2.7/32")}, 1, false},
		"the second not as it must be": {[]*perimeterv1.CdnEntry{entry(8443, 0, "192.0.2.0/24"), entry(2053, 0, "0.0.0.0/0")}, 1, true},
	} {
		snap := &perimeterv1.Snapshot{}
		for _, e := range c.add {
			_ = addCDN(snap, e)
		}
		oldCDN(snap)
		if len(snap.CdnEntries) != c.entries || (len(snap.CdnPorts) == 1 && len(snap.CdnPrefixes) == 1) != c.old || !c.old && len(snap.CdnPorts)+len(snap.CdnPrefixes) != 0 {
			t.Errorf("%s: %v", name, snap)
		}
		if c.old && (snap.CdnPorts[0].Port != c.add[0].Port || snap.CdnPorts[0].Proto != "tcp" || snap.CdnPrefixes[0] != c.add[0].Prefixes[0]) {
			t.Errorf("%s: the old fields: %v", name, snap)
		}
	}
}

// An update with a longer list of Cloudflare's may have it meet a custom
// CDN's on 443: the later service is shut, and the status says which.
func TestCDNShutWarnings(t *testing.T) {
	svc := func(name, settings string) store.Service {
		return store.Service{Kind: provision.XHTTPCDN, Name: name, Enabled: true, Settings: settings}
	}
	custom := svc("custom", `{"site":"site","cdn":"custom","host":"a.example.net","port":9443,"origin_port":443,"ranges":["`+cloudflare.Ranges[0].String()+`"]}`)
	cf := svc("cf", `{"site":"site","cdn":"cloudflare","host":"b.example.com","port":8443,"origin_port":443}`)
	if w := cdnShutWarnings([]store.Service{custom}); len(w) != 0 {
		t.Errorf("one alone: %q", w)
	}
	if w := cdnShutWarnings([]store.Service{custom, cf}); len(w) != 1 || !strings.Contains(w[0], "service cf ") {
		t.Errorf("two that meet: %q", w)
	}
	custom.Enabled = false
	if w := cdnShutWarnings([]store.Service{custom, cf}); len(w) != 0 {
		t.Errorf("the other disabled: %q", w)
	}
}
