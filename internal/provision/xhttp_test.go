package provision

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/arngory/raycontrol/internal/store"
)

// XHTTP form A (spec/xhttp-a-v1.md §3): only beside an enabled REALITY of
// its site, under a name of its own, with REALITY's keys and a path of its
// own; the last such REALITY cannot go while it is there.
func TestXHTTPRealityCreate(t *testing.T) {
	ctx, st := rotationNode(t)
	if _, err := CreateService(ctx, st, store.Service{Kind: XHTTPReality, Name: "x", Enabled: true}); !errors.Is(err, store.ErrInvalid) ||
		!strings.Contains(err.Error(), "add reality first") {
		t.Fatalf("without REALITY: %v", err)
	}
	r, err := CreateService(ctx, st, store.Service{Kind: "reality", Name: "r", Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	for _, settings := range []string{`{"target":"www.example.org:443"}`, `{"sni":"a.example.com"}`, `{"ports":["tcp/8443"]}`, `{"open":true}`} {
		if _, err := CreateService(ctx, st, store.Service{Kind: XHTTPReality, Name: "x", Enabled: true, Settings: settings}); !errors.Is(err, store.ErrInvalid) {
			t.Fatalf("form A with %s: %v", settings, err)
		}
	}
	if _, err := CreateService(ctx, st, store.Service{Kind: XHTTPReality, Name: "x", Enabled: true, Settings: `{"site":"other"}`}); !errors.Is(err, store.ErrInvalid) {
		t.Fatalf("form A on a site without REALITY: %v", err)
	}
	x, err := CreateService(ctx, st, store.Service{Kind: XHTTPReality, Name: "x", Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	var s struct {
		Site, SNI, Fingerprint string
	}
	_ = json.Unmarshal([]byte(x.Settings), &s)
	if s.Site != "site" || s.SNI == SiteName(r) || !strings.HasSuffix(s.SNI, ".example.com") || strings.Count(s.SNI, ".") != 2 ||
		s.Fingerprint != "chrome" {
		t.Fatalf("form A settings %s (REALITY's name %s)", x.Settings, SiteName(r))
	}
	_, _, secrets := reload(t, ctx, st, "x")
	_, _, rsecrets := reload(t, ctx, st, "r")
	for _, name := range KeySecrets(XHTTPReality) {
		if len(secrets[name]) == 0 || bytes.Equal(secrets[name], rsecrets[name]) {
			t.Fatalf("form A's %s: %q (REALITY's %q)", name, secrets[name], rsecrets[name])
		}
	}
	if p := string(secrets[SecretXHTTPPath]); !ValidXHTTPPath(p) {
		t.Fatalf("path %q", p)
	}
	if ValidXHTTPPath("abc") || ValidXHTTPPath(strings.Repeat("a", 21)+"?") || ValidXHTTPPath("/"+strings.Repeat("a", 21)) {
		t.Fatal("bad paths taken")
	}
	// Its name in the site's certificate, as every service's of the site.
	site, _ := st.ServiceByName(ctx, "site")
	all, _ := st.ListServices(ctx)
	if names, _ := SiteNames(site, all); !slices.Contains(names, s.SNI) {
		t.Fatalf("site names %v", names)
	}
	if !RelayNamed(x) {
		t.Fatal("form A has no name at the relays")
	}

	// Options: rotate_sni as REALITY's; neither open nor target.
	if _, err := SetServiceOption(ctx, st, "x", "rotate_sni", "on"); err != nil {
		t.Fatal(err)
	}
	for _, kv := range [][2]string{{"open", "true"}, {"target", "www.example.org:443"}} {
		if _, err := SetServiceOption(ctx, st, "x", kv[0], kv[1]); !errors.Is(err, store.ErrInvalid) {
			t.Fatalf("form A %s: %v", kv[0], err)
		}
	}

	// The last REALITY of its site stays while form A is on.
	if err := CheckNoDependents(ctx, st, "r"); err == nil || !strings.Contains(err.Error(), "x works through r") {
		t.Fatalf("taking the last REALITY away: %v", err)
	}
	// With another, either may go.
	if _, err := CreateService(ctx, st, store.Service{Kind: "reality", Name: "r2", Enabled: true}); err != nil {
		t.Fatal(err)
	}
	if err := CheckNoDependents(ctx, st, "r"); err != nil {
		t.Fatalf("one of two REALITY: %v", err)
	}
	if err := st.SetServiceEnabled(ctx, "r", false); err != nil {
		t.Fatal(err)
	}
	if err := CheckNoDependents(ctx, st, "r2"); err == nil {
		t.Fatal("the last enabled REALITY went")
	}
	// A disabled form A holds nothing back, and is not turned on without
	// a REALITY of its site.
	if err := st.SetServiceEnabled(ctx, "x", false); err != nil {
		t.Fatal(err)
	}
	if err := CheckNoDependents(ctx, st, "r2"); err != nil {
		t.Fatalf("form A off: %v", err)
	}
	if err := st.SetServiceEnabled(ctx, "r2", false); err != nil {
		t.Fatal(err)
	}
	if err := CheckRequirements(ctx, st, "x"); err == nil || !strings.Contains(err.Error(), "beside an enabled REALITY") {
		t.Fatalf("form A on without REALITY: %v", err)
	}
	if err := st.SetServiceEnabled(ctx, "r", true); err != nil {
		t.Fatal(err)
	}
	if err := CheckRequirements(ctx, st, "x"); err != nil {
		t.Fatal(err)
	}
	// REALITY's site is its too.
	if deps, _ := Dependents(ctx, st, "site"); !slices.Contains(deps, "r") {
		t.Fatalf("site's dependents %v", deps)
	}
}

// Form A's keys and path rotate as REALITY's keys (spec/xhttp-a-v1.md §13):
// the same epochs, its name moving by R4-42, the previous set with its
// path kept for the grace (R4-19).
func TestXHTTPRealityRotation(t *testing.T) {
	ctx, st := rotationNode(t)
	r, err := CreateService(ctx, st, store.Service{Kind: "reality", Name: "r", Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := CreateService(ctx, st, store.Service{Kind: XHTTPReality, Name: "x", Enabled: true}); err != nil {
		t.Fatal(err)
	}
	SetServiceOption(ctx, st, "x", "rotate_sni", "on")
	x, _, first := reload(t, ctx, st, "x")
	oldName := SiteName(x)
	site, _ := st.ServiceByName(ctx, "site")
	storeCert(t, ctx, st, "site", SiteName(site), oldName)
	e := epoch
	e.Grace = 2 * day
	resolves := func(context.Context, string) error { return nil }
	rotate := func(at time.Time) int {
		t.Helper()
		n, err := RotateReality(ctx, st, at, e, resolves, nil)
		if err != nil {
			t.Fatal(err)
		}
		return n
	}
	// From the later of the two creations: each rotates from its own,
	// whole seconds, and on a slow runner form A was made a second after
	// REALITY, not yet due at REALITY's 86 days.
	created := r.CreatedAt
	if x.CreatedAt.After(created) {
		created = x.CreatedAt
	}
	// Both prepared: REALITY's name stays (auto, listed names), form A's
	// moves (on) and waits for its certificate.
	if n := rotate(created.Add(86 * day)); n != 2 {
		t.Fatalf("prepare: %d", n)
	}
	_, state, secrets := reload(t, ctx, st, "x")
	if state.SNINext == "" || state.SNINext == oldName || state.NextFrom != 0 {
		t.Fatalf("prepared: %+v", state)
	}
	for _, name := range KeySecrets(XHTTPReality) {
		if len(secrets[NextSecret(name)]) == 0 || bytes.Equal(secrets[NextSecret(name)], secrets[name]) {
			t.Fatalf("next %s: %q", name, secrets[NextSecret(name)])
		}
	}
	if !ValidXHTTPPath(string(secrets[NextSecret(SecretXHTTPPath)])) {
		t.Fatalf("next path %q", secrets[NextSecret(SecretXHTTPPath)])
	}
	// Not shown before its publication (ShownSettings).
	x, _, _ = reload(t, ctx, st, "x")
	if strings.Contains(ShownSettings(x), state.SNINext) {
		t.Fatalf("unpublished name shown: %s", ShownSettings(x))
	}
	newName := state.SNINext
	storeCert(t, ctx, st, "site", SiteName(site), oldName, newName)
	if n := rotate(created.Add(86*day + time.Hour)); n != 1 {
		t.Fatalf("publish: %d", n)
	}
	from := created.Add(90 * day)
	if n := rotate(from); n != 2 {
		t.Fatalf("switch: %d", n)
	}
	x, state, secrets = reload(t, ctx, st, "x")
	if SiteName(x) != newName || state.SNIPrev != oldName || state.PrevUntil != from.Add(2*day).Unix() {
		t.Fatalf("after the switch: %s, %+v", x.Settings, state)
	}
	for _, name := range KeySecrets(XHTTPReality) {
		if !bytes.Equal(secrets[PrevSecret(name)], first[name]) || bytes.Equal(secrets[name], first[name]) {
			t.Fatalf("previous %s", name)
		}
	}
	// The site keeps its own name: form A never had it.
	site, _ = st.ServiceByName(ctx, "site")
	all, _ := st.ListServices(ctx)
	if names, _ := SiteNames(site, all); !slices.Contains(names, oldName) || !slices.Contains(names, newName) || SiteName(site) == newName {
		t.Fatalf("site %s, names %v", SiteName(site), names)
	}
	if n := rotate(from.Add(2 * day)); n != 2 {
		t.Fatalf("grace's end: %d", n)
	}
	_, _, secrets = reload(t, ctx, st, "x")
	for _, name := range KeySecrets(XHTTPReality) {
		if _, ok := secrets[PrevSecret(name)]; ok {
			t.Fatalf("previous %s kept", name)
		}
	}

	// rotate -now: urgent, as REALITY's.
	if err := RequestRotation(ctx, st, "x", from.Add(3*day), e.Lead, true); err != nil {
		t.Fatal(err)
	}
	x, _ = st.ServiceByName(ctx, "x")
	if !strings.Contains(x.Settings, `"urgent":true`) {
		t.Fatalf("not urgent: %s", x.Settings)
	}
}
