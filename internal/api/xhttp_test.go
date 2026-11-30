package api

import (
	"context"
	"slices"
	"strings"
	"testing"

	"connectrpc.com/connect"

	nodev1 "github.com/arngory/raycontrol/internal/gen/raycontrol/node/v1"
	perimeterv1 "github.com/arngory/raycontrol/internal/gen/raycontrol/perimeter/v1"
)

// XHTTP form A through the API (spec/xhttp-a-v1.md §3, §12.3, §18 item
// 6): created beside REALITY, refused without it; the last REALITY can
// neither be disabled nor deleted while form A is on; rayctl user export
// has no line of it; billing may give it.
func TestXHTTPRealityAPI(t *testing.T) {
	srv, sock, _ := startServer(t)
	ctx := context.Background()
	c := NewUnixClient(sock)
	if _, err := c.CreateService(ctx, connect.NewRequest(&nodev1.CreateServiceRequest{Kind: "xhttp-reality", Name: "x"})); connect.CodeOf(err) != connect.CodeInvalidArgument {
		t.Fatalf("form A without REALITY: %v", err)
	}
	for _, k := range []string{"reality", "xhttp-reality"} {
		if _, err := c.CreateService(ctx, connect.NewRequest(&nodev1.CreateServiceRequest{Kind: k, Name: k})); err != nil {
			t.Fatal(err)
		}
	}
	l, err := c.ListServices(ctx, connect.NewRequest(&nodev1.ListServicesRequest{}))
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, s := range l.Msg.Services {
		if s.Kind == "xhttp-reality" {
			found = s.Sni != "" && s.Uid != 0
		}
	}
	if !found || !strings.Contains(strings.Join(l.Msg.Kinds, " "), "xhttp-reality") {
		t.Fatalf("services %v, kinds %v", l.Msg.Services, l.Msg.Kinds)
	}
	if !dataKinds["xhttp-reality"] {
		t.Fatal("billing cannot give form A")
	}
	if _, err := c.SetServiceEnabled(ctx, connect.NewRequest(&nodev1.SetServiceEnabledRequest{Name: "reality"})); connect.CodeOf(err) != connect.CodeInvalidArgument ||
		!strings.Contains(err.Error(), "xhttp-reality works through reality") {
		t.Fatalf("disabling the last REALITY: %v", err)
	}
	if _, err := c.DeleteService(ctx, connect.NewRequest(&nodev1.DeleteServiceRequest{Name: "reality"})); connect.CodeOf(err) != connect.CodeInvalidArgument {
		t.Fatalf("deleting the last REALITY: %v", err)
	}
	if _, err := c.CreateUser(ctx, connect.NewRequest(&nodev1.CreateUserRequest{Name: "alice", Services: []string{"reality", "xhttp-reality"}})); err != nil {
		t.Fatal(err)
	}
	r, err := c.ExportUser(ctx, connect.NewRequest(&nodev1.ExportUserRequest{Name: "alice"}))
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Msg.Profiles) != 1 || r.Msg.Profiles[0].Service != "reality" {
		t.Fatalf("export %v", r.Msg.Profiles)
	}
	// The perimeter (§3, §18 item 2): form A's TCP 443 in the SPA scopes
	// as any service's; open is REALITY's alone, and opens the port the
	// front shares with form A.
	if _, err := c.SetServiceOption(ctx, connect.NewRequest(&nodev1.SetServiceOptionRequest{Name: "xhttp-reality", Key: "open", Value: "true"})); connect.CodeOf(err) != connect.CodeInvalidArgument {
		t.Fatalf("open on form A: %v", err)
	}
	per := &PerimeterServer{Server: srv}
	x, _ := srv.Store.ServiceByName(ctx, "xhttp-reality")
	scoped := func(snap *perimeterv1.Snapshot) bool {
		return slices.ContainsFunc(snap.Services, func(s *perimeterv1.Service) bool {
			return s.Id == uint32(x.ID) && len(s.Ports) == 1 && s.Ports[0].Proto == "tcp" && s.Ports[0].Port == 443
		})
	}
	snap, err := per.snapshot(ctx)
	if err != nil || !scoped(snap) || slices.ContainsFunc(snap.PublicPorts, func(p *perimeterv1.Port) bool { return p.Port == 443 }) {
		t.Fatalf("snapshot %v %v", snap, err)
	}
	if _, err := c.SetServiceOption(ctx, connect.NewRequest(&nodev1.SetServiceOptionRequest{Name: "reality", Key: "open", Value: "true"})); err != nil {
		t.Fatal(err)
	}
	if snap, err = per.snapshot(ctx); err != nil || !scoped(snap) ||
		!slices.ContainsFunc(snap.PublicPorts, func(p *perimeterv1.Port) bool { return p.Proto == "tcp" && p.Port == 443 }) {
		t.Fatalf("snapshot with REALITY open %v %v", snap, err)
	}

	// Form A off: REALITY may go.
	if _, err := c.SetServiceEnabled(ctx, connect.NewRequest(&nodev1.SetServiceEnabledRequest{Name: "xhttp-reality"})); err != nil {
		t.Fatal(err)
	}
	if _, err := c.SetServiceEnabled(ctx, connect.NewRequest(&nodev1.SetServiceEnabledRequest{Name: "reality"})); err != nil {
		t.Fatal(err)
	}
	if _, err := c.SetServiceEnabled(ctx, connect.NewRequest(&nodev1.SetServiceEnabledRequest{Name: "xhttp-reality", Enabled: true})); connect.CodeOf(err) != connect.CodeInvalidArgument {
		t.Fatalf("form A on without REALITY: %v", err)
	}
}
