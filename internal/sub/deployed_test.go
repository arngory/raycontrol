package sub_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
	"time"

	"github.com/arngory/raycontrol/internal/clientver"
	"github.com/arngory/raycontrol/internal/provision"
	"github.com/arngory/raycontrol/internal/render"
	"github.com/arngory/raycontrol/internal/store"
	"github.com/arngory/raycontrol/internal/sub"
)

// A service with a unit of its own that rayctl apply has not installed
// (added or enabled through the API) has no profile until it has: the
// front has no route to it, and its line failed every client with an
// EOF (XHTTP form A on a node updated to v0.37.1, added from the app,
// 2026-12-01). Once deployed it is there; the others never change.
func TestSubscriptionHoldsUndeployed(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	var ids []int64
	for _, s := range [][2]string{{"reality", "r"}, {provision.XHTTPReality, "x"}, {"doh", "d"}} {
		svc, err := provision.CreateService(ctx, f.st, store.Service{Kind: s[0], Name: s[1], Enabled: true})
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, svc.ID)
	}
	dns, _ := f.st.ServiceByName(ctx, "dns")
	if err := f.st.SetUserServices(ctx, "alice", append([]int64{dns.ID}, ids...)); err != nil {
		t.Fatal(err)
	}
	render.Collect(ctx, f.st)
	profiles := func(deployed func(string) bool) []string {
		t.Helper()
		srv := &sub.Server{Store: f.st, Keys: f.keys, Log: quiet(), Requests: &sub.Requests{}, Deployed: deployed}
		req := httptest.NewRequest(http.MethodGet, sub.Path, nil)
		req.Header.Set(sub.DeviceHeader, f.device.ID)
		req.Header.Set("Authorization", sub.AuthToken(f.key, time.Now().Unix()/60))
		req.Header.Set(clientver.FeaturesHeader, "xhttp")
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("%d", rec.Code)
		}
		var env sub.Envelope
		if err := json.NewDecoder(rec.Body).Decode(&env); err != nil {
			t.Fatal(err)
		}
		p, err := sub.Verify(env, f.keys.PublicJSON())
		if err != nil {
			t.Fatal(err)
		}
		var names []string
		for _, pr := range p.Profiles {
			names = append(names, pr.Name)
		}
		return names
	}
	all := []string{"dns", "r", "x", "d"}
	for _, c := range []struct {
		what     string
		deployed func(string) bool
		want     []string
	}{
		{"no check (rayd without -live, a node not deployed yet)", nil, all},
		{"every unit installed", func(string) bool { return true }, all},
		// The owner's case: form A from the app, no rayctl apply.
		{"form A waiting", func(s string) bool { return s != "x" }, []string{"dns", "r", "d"}},
		// Form A goes with its REALITY: no REALITY of its site to answer.
		{"REALITY waiting", func(s string) bool { return s != "r" }, []string{"dns", "d"}},
		{"a DNS tunnel waiting", func(s string) bool { return s != "dns" }, []string{"r", "x", "d"}},
		// DoH has a unit of its own since v0.38.0.
		{"DoH waiting", func(s string) bool { return s != "d" }, []string{"dns", "r", "x"}},
		{"no unit installed", func(string) bool { return false }, nil},
	} {
		if got := profiles(c.deployed); !slices.Equal(got, c.want) {
			t.Errorf("%s: profiles %v, want %v", c.what, got, c.want)
		}
	}
}
