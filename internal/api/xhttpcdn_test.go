package api

import (
	"context"
	"slices"
	"testing"
	"time"

	"connectrpc.com/connect"

	"github.com/arngory/raycontrol/internal/cloudflare"
	nodev1 "github.com/arngory/raycontrol/internal/gen/raycontrol/node/v1"
	perimeterv1 "github.com/arngory/raycontrol/internal/gen/raycontrol/perimeter/v1"
	"github.com/arngory/raycontrol/internal/provision"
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
		{Kind: "xhttp-cdn", Name: "cdn", SettingsJson: `{"host":"cdn1.example.com"}`},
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
	if _, err := c.SetServiceOption(ctx, connect.NewRequest(&nodev1.SetServiceOptionRequest{Name: "cdn", Key: "cdn", Value: "custom:198.51.100.128/25"})); err != nil {
		t.Fatal(err)
	}
	if snap, err = p.snapshot(ctx); err != nil || !slices.Equal(snap.CdnPrefixes, []string{"198.51.100.128/25"}) {
		t.Fatalf("another CDN: %v %v", snap.GetCdnPrefixes(), err)
	}
	if err := srv.Store.SetServiceEnabled(ctx, "cdn", false); err != nil {
		t.Fatal(err)
	}
	if snap, err = p.snapshot(ctx); err != nil || len(snap.CdnPrefixes)+len(snap.CdnPorts) != 0 {
		t.Fatalf("disabled: %v %v %v", snap.GetCdnPrefixes(), snap.GetCdnPorts(), err)
	}
	if !provision.NeedsInner(provision.XHTTPCDN) {
		t.Fatal("not through the inner stage")
	}
}
