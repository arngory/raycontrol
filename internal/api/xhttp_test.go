package api

import (
	"context"
	"strings"
	"testing"

	"connectrpc.com/connect"

	nodev1 "github.com/arngory/raycontrol/internal/gen/raycontrol/node/v1"
)

// XHTTP form A through the API (spec/xhttp-a-v1.md §3, §12.3, §18 item
// 6): created beside REALITY, refused without it; the last REALITY can
// neither be disabled nor deleted while form A is on; rayctl user export
// has no line of it; billing may give it.
func TestXHTTPRealityAPI(t *testing.T) {
	_, sock, _ := startServer(t)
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
