package api

import (
	"context"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"

	"connectrpc.com/connect"

	nodev1 "github.com/arngory/raycontrol/internal/gen/raycontrol/node/v1"
)

// A service added or enabled through the API, whose unit rayctl apply on
// the node has not installed, is said to wait for it: in CreateService's
// and SetServiceEnabled's warnings, ListServices' awaits_apply and
// GetStatus' warnings; rayctl user export leaves it out as subscriptions
// do. The app that added it cannot run apply, and without a word it
// learnt of it from its clients' EOFs (XHTTP form A, 2026-12-01). A
// service without a unit of its own never waits; a deployed one stops
// waiting.
func TestAwaitsApply(t *testing.T) {
	var mu sync.Mutex
	installed := map[string]bool{"r": true, "site": true} // REALITY brings its site
	_, sock, _ := startServerWith(t, func(s *Server) []func() (string, http.Handler) {
		s.Deployed = func(name string) bool {
			mu.Lock()
			defer mu.Unlock()
			return installed[name]
		}
		return nil
	})
	set := func(name string, on bool) {
		mu.Lock()
		defer mu.Unlock()
		installed[name] = on
	}
	ctx := context.Background()
	c := NewUnixClient(sock)
	r, err := c.CreateService(ctx, connect.NewRequest(&nodev1.CreateServiceRequest{Kind: "reality", Name: "r"}))
	if err != nil {
		t.Fatal(err)
	}
	if r.Msg.Service.AwaitsApply || len(r.Msg.Warnings) != 0 {
		t.Fatalf("a service whose unit is there waits: %v %v", r.Msg.Service.AwaitsApply, r.Msg.Warnings)
	}
	h, err := c.CreateService(ctx, connect.NewRequest(&nodev1.CreateServiceRequest{Kind: "hy2-masq", Name: "h"}))
	if err != nil {
		t.Fatal(err)
	}
	if !h.Msg.Service.AwaitsApply || len(h.Msg.Warnings) != 1 || !strings.Contains(h.Msg.Warnings[0], "service h (hy2-masq) waits for rayctl apply") {
		t.Fatalf("created without its unit: awaits %v, warnings %q", h.Msg.Service.AwaitsApply, h.Msg.Warnings)
	}
	if _, err := c.CreateUser(ctx, connect.NewRequest(&nodev1.CreateUserRequest{Name: "u", Services: []string{"r", "h"}})); err != nil {
		t.Fatal(err)
	}

	check := func(what string, wantWaits bool) {
		t.Helper()
		ls, err := c.ListServices(ctx, connect.NewRequest(&nodev1.ListServicesRequest{}))
		if err != nil {
			t.Fatal(err)
		}
		for _, s := range ls.Msg.Services {
			if want := wantWaits && s.Name == "h"; s.AwaitsApply != want {
				t.Errorf("%s: %s awaits_apply %v", what, s.Name, s.AwaitsApply)
			}
		}
		st, err := c.GetStatus(ctx, connect.NewRequest(&nodev1.GetStatusRequest{}))
		if err != nil {
			t.Fatal(err)
		}
		var lines []string
		for _, w := range st.Msg.Warnings {
			if strings.Contains(w, "waits for rayctl apply") {
				lines = append(lines, w)
			}
		}
		if wantWaits != (len(lines) == 1 && strings.HasPrefix(lines[0], "service h (hy2-masq)")) || !wantWaits && len(lines) != 0 {
			t.Errorf("%s: status %q", what, lines)
		}
		ex, err := c.ExportUser(ctx, connect.NewRequest(&nodev1.ExportUserRequest{Name: "u"}))
		if err != nil {
			t.Fatal(err)
		}
		var names []string
		for _, p := range ex.Msg.Profiles {
			names = append(names, p.Service)
		}
		if slices.Contains(names, "h") == wantWaits {
			t.Errorf("%s: export %v", what, names)
		}
	}
	check("before rayctl apply", true)

	// rayctl apply installs its unit.
	set("h", true)
	check("after rayctl apply", false)

	// Disabled, then apply removes its unit; enabled again through the
	// API: it waits again, and the caller is told.
	if _, err := c.SetServiceEnabled(ctx, connect.NewRequest(&nodev1.SetServiceEnabledRequest{Name: "h"})); err != nil {
		t.Fatal(err)
	}
	set("h", false)
	// Disabled, it waits for nothing.
	if ls, err := c.ListServices(ctx, connect.NewRequest(&nodev1.ListServicesRequest{})); err != nil {
		t.Fatal(err)
	} else {
		for _, s := range ls.Msg.Services {
			if s.AwaitsApply {
				t.Errorf("disabled: %s awaits_apply", s.Name)
			}
		}
	}
	en, err := c.SetServiceEnabled(ctx, connect.NewRequest(&nodev1.SetServiceEnabledRequest{Name: "h", Enabled: true}))
	if err != nil {
		t.Fatal(err)
	}
	if len(en.Msg.Warnings) != 1 || !strings.Contains(en.Msg.Warnings[0], "service h (hy2-masq) waits for rayctl apply") {
		t.Fatalf("enabled without its unit: %q", en.Msg.Warnings)
	}
	check("enabled again", true)
	// Disabling says nothing; enabling a deployed one neither.
	off, err := c.SetServiceEnabled(ctx, connect.NewRequest(&nodev1.SetServiceEnabledRequest{Name: "r"}))
	if err != nil || len(off.Msg.Warnings) != 0 {
		t.Fatalf("disable: %v %q", err, off.Msg.Warnings)
	}
	on, err := c.SetServiceEnabled(ctx, connect.NewRequest(&nodev1.SetServiceEnabledRequest{Name: "r", Enabled: true}))
	if err != nil || len(on.Msg.Warnings) != 0 {
		t.Fatalf("enable deployed: %v %q", err, on.Msg.Warnings)
	}
}
