package render_test

import (
	"bytes"
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/arngory/raycontrol/internal/deploy"
	"github.com/arngory/raycontrol/internal/provision"
	"github.com/arngory/raycontrol/internal/render"
	"github.com/arngory/raycontrol/internal/store"
)

// frontOf is the parts of the front's config these tests read.
type frontOf struct {
	Backends map[string]json.RawMessage `json:"backends"`
	TCP      *struct {
		Default string `json:"default"`
		Routes  []struct {
			SNI     []string `json:"sni"`
			Backend string   `json:"backend"`
		} `json:"routes"`
	} `json:"tcp"`
	DNS *struct {
		Zones []struct {
			Backend string `json:"backend"`
		} `json:"zones"`
	} `json:"dns"`
}

func (f frontOf) routed(name string) bool {
	if _, ok := f.Backends[name]; ok {
		return true
	}
	if f.TCP != nil {
		for _, r := range f.TCP.Routes {
			if r.Backend == name {
				return true
			}
		}
		if f.TCP.Default == name {
			return true
		}
	}
	if f.DNS != nil {
		for _, z := range f.DNS.Zones {
			if z.Backend == name {
				return true
			}
		}
	}
	return false
}

// A service with a unit of its own that rayctl apply has not installed
// (added or enabled through the API) keeps its files, for the unit apply
// installs and starts, but stays off the front: nothing listens on its
// socket, and the front's route to it ended every connection with an EOF
// (XHTTP form A on a node updated to v0.37.1, 2026-12-01). Every other
// service's front is as it was; a deployed node's front is byte for byte
// the same as without the check.
func TestAwaitsApplyOffFront(t *testing.T) {
	ctx, st, _ := xhttpNode(t)
	m, err := render.CollectForRender(ctx, st)
	if err != nil {
		t.Fatal(err)
	}
	all, skippedAll := renderModel(t, m)
	frontPath := render.DefaultPaths.FrontConfig()
	var base frontOf
	if err := json.Unmarshal(all[frontPath], &base); err != nil {
		t.Fatal(err)
	}
	for _, n := range []string{"r", "x", "dns", "mdns"} {
		if !base.routed(n) {
			t.Fatalf("%s not on the front without the check: %s", n, all[frontPath])
		}
	}

	// Every unit installed: the same files, the same skipped.
	m.Deployed = func(string) bool { return true }
	same, skippedSame := renderModel(t, m)
	if len(same) != len(all) || !slices.Equal(skippedSame, skippedAll) {
		t.Fatalf("deployed: %d files, skipped %v; without the check %d, %v", len(same), skippedSame, len(all), skippedAll)
	}
	for p, b := range all {
		if !bytes.Equal(same[p], b) {
			t.Fatalf("deployed: %s differs", p)
		}
	}

	held := func(names ...string) (frontOf, map[string][]byte, []string) {
		t.Helper()
		m.Deployed = func(s string) bool { return !slices.Contains(names, s) }
		files, skipped := renderModel(t, m)
		var f frontOf
		if err := json.Unmarshal(files[frontPath], &f); err != nil {
			t.Fatal(err)
		}
		return f, files, skipped
	}

	// Form A added through the API: its Xray's config is written, the
	// front has neither its backend nor its name; REALITY keeps the
	// default and its route, the DNS tunnels their zones.
	f, files, skipped := held("x")
	if files[render.DefaultPaths.Rendered+"/x/xray.json"] == nil {
		t.Fatal("form A's config not written while it waits: rayctl apply would start its unit without it")
	}
	if f.routed("x") || !slices.Contains(skipped, "x (waits for rayctl apply: its unit is not installed)") {
		t.Fatalf("form A on the front before its unit: skipped %v, front %s", skipped, files[frontPath])
	}
	x, _ := st.ServiceByName(ctx, "x")
	if strings.Contains(string(files[frontPath]), provision.SiteName(x)) {
		t.Fatalf("form A's name still routed: %s", files[frontPath])
	}
	if f.TCP == nil || f.TCP.Default != "r" || !f.routed("r") || !f.routed("dns") || !f.routed("mdns") {
		t.Fatalf("the others changed: %s", files[frontPath])
	}

	// A REALITY waiting: off the front, and form A of its site with it
	// (no REALITY of the site there to answer its unknown names).
	f, files, skipped = held("r")
	if f.routed("r") || f.routed("x") || !slices.Contains(skipped, "r (waits for rayctl apply: its unit is not installed)") ||
		!slices.Contains(skipped, "x (needs a REALITY of its site site in the front, and none could be rendered)") {
		t.Fatalf("REALITY waiting: skipped %v, front %s", skipped, files[frontPath])
	}
	if !f.routed("dns") || !f.routed("mdns") {
		t.Fatalf("the DNS tunnels went with REALITY: %s", files[frontPath])
	}

	// A DNS tunnel waiting: its zone is not the front's; the other's is.
	f, files, _ = held("dns")
	if f.routed("dns") || !f.routed("mdns") || !f.routed("r") || !f.routed("x") {
		t.Fatalf("dnstt waiting: %s", files[frontPath])
	}
	if files[render.DefaultPaths.Rendered+"/dns/server.key"] == nil && !hasPrefix(files, render.DefaultPaths.Rendered+"/dns/") {
		t.Fatal("dnstt's files not written while it waits")
	}

	// Kinds without a unit of their own never wait.
	m.Deployed = func(string) bool { return false }
	for _, s := range m.Services {
		if got := m.AwaitsApply(s); got != render.OwnUnit(s.Kind) {
			t.Errorf("%s (%s): awaits apply %v", s.Name, s.Kind, got)
		}
	}
	m.Deployed = nil
	for _, s := range m.Services {
		if m.AwaitsApply(s) {
			t.Errorf("%s waits without the check", s.Name)
		}
	}
}

func hasPrefix(files map[string][]byte, prefix string) bool {
	for p := range files {
		if strings.HasPrefix(p, prefix) {
			return true
		}
	}
	return false
}

// HoldUndeployed takes the waiting services out of the model, and only
// them.
func TestHoldUndeployed(t *testing.T) {
	ctx, st, _ := xhttpNode(t)
	m, err := render.Collect(ctx, st)
	if err != nil {
		t.Fatal(err)
	}
	names := func(m render.Model) []string {
		var out []string
		for _, s := range m.Services {
			out = append(out, s.Name)
		}
		return out
	}
	before := names(m)
	if held := m.HoldUndeployed(); held != nil || !slices.Equal(names(m), before) {
		t.Fatalf("without the check: held %v, left %v", held, names(m))
	}
	m.Deployed = func(s string) bool { return s != "x" && s != "subscription" }
	held := m.HoldUndeployed()
	if !slices.Equal(held, []string{"x"}) {
		t.Fatalf("held %v, want [x] (the subscription has no unit)", held)
	}
	if want := slices.DeleteFunc(slices.Clone(before), func(n string) bool { return n == "x" }); !slices.Equal(names(m), want) {
		t.Fatalf("left %v, want %v", names(m), want)
	}
}

// OwnUnit is deploy.Build's: each enabled service it gives a unit
// (niko-NAME.service) of its own, and no other. A kind missing from it
// would never wait (a route to nothing, as before); one too many would
// keep a deployed service off the front and out of subscriptions for
// good.
func TestOwnUnitIsBuilds(t *testing.T) {
	ctx, st, _ := xhttpNode(t)
	for _, s := range []store.Service{
		{Kind: "naive", Name: "nv"}, {Kind: "hy2-masq", Name: "hm"}, {Kind: "hy2-obfs", Name: "ho"},
		{Kind: "yggdrasil", Name: "yg"}, {Kind: "doh", Name: "dh"}, {Kind: "slipstream", Name: "sl"},
		{Kind: "xhttp-cdn", Name: "cdn", Settings: `{"host":"cdn1.example.com"}`},
	} {
		s.Enabled = true
		if _, err := provision.CreateService(ctx, st, s); err != nil {
			t.Fatalf("%s: %v", s.Kind, err)
		}
	}
	m, err := render.CollectForRender(ctx, st)
	if err != nil {
		t.Fatal(err)
	}
	files, _, err := render.Render(m, render.DefaultPaths)
	if err != nil {
		t.Fatal(err)
	}
	plan := deploy.Build(deploy.InputsOf(m, files, render.DefaultPaths), render.DefaultPaths, deploy.DefaultBinaries)
	units := map[string]bool{}
	for _, f := range plan.Files {
		units[f.Path] = true
	}
	kinds := map[string]bool{}
	for _, s := range m.Services {
		kinds[s.Kind] = true
		if got := units[deploy.UnitPath(render.UnitName(s.Name))]; got != render.OwnUnit(s.Kind) {
			t.Errorf("%s (%s): unit in the plan %v, OwnUnit %v (warnings %v)", s.Name, s.Kind, got, render.OwnUnit(s.Kind), plan.Warnings)
		}
	}
	// The kinds this node does not have: no unit by this version.
	for _, k := range store.ServiceKinds {
		if !kinds[k] && render.OwnUnit(k) {
			t.Errorf("kind %s has a unit by OwnUnit and none here to check it", k)
		}
	}
}
