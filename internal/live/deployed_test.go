package live

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/arngory/raycontrol/internal/provision"
	"github.com/arngory/raycontrol/internal/render"
	"github.com/arngory/raycontrol/internal/store"
)

// A service added through the API on a deployed node waits off the front
// until rayctl apply installs its unit: its files are written (apply
// starts the unit with them), the front is not restarted for it, and
// Deployed says no, for subscriptions and the API. Its unit installed,
// Deployed still says no until the render that routes it, so that no
// subscription gives a line the front cannot serve yet; then the front
// restarts with it. A deployed service never waits: only a unit surely
// not there holds one, never a check that failed.
func TestApplyHoldsUndeployed(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	st, err := store.Open(ctx, filepath.Join(dir, "rayd.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	provision.Init(ctx, st, provision.Options{Host: "203.0.113.7", Domain: "example.com"})
	if _, err := provision.CreateService(ctx, st, store.Service{Kind: "hy2-obfs", Name: "o1", Enabled: true}); err != nil {
		t.Fatal(err)
	}
	paths := render.Paths{Rendered: filepath.Join(dir, "rendered"), Run: "/run/niko"}
	units := filepath.Join(dir, "units")
	must(t, os.MkdirAll(units, 0o755))
	install := func(service string) {
		t.Helper()
		must(t, os.WriteFile(filepath.Join(units, render.UnitName(service)), []byte("[Unit]\n"), 0o644))
	}
	var restarted []string
	frontFails := false
	newApplier := func() *Applier {
		return &Applier{
			Store: st, Paths: paths, Log: slog.New(slog.NewTextHandler(io.Discard, nil)), FrontUnit: filepath.Join(units, render.UnitName("front")),
			Restart: func(_ context.Context, verb, unit string) error {
				restarted = append(restarted, verb+" "+unit)
				if frontFails && unit == render.UnitName("front") {
					return errors.New("front's restart failed")
				}
				return nil
			},
			Inner: func(string) InnerAPI { return &fakeInner{} },
		}
	}
	a := newApplier()
	config := filepath.Join(paths.Rendered, "front", "front.json")
	apply := func(what string, want ...string) string {
		t.Helper()
		restarted = nil
		if err := a.Apply(ctx); err != nil {
			t.Fatalf("%s: %v", what, err)
		}
		slices.Sort(restarted)
		if !slices.Equal(restarted, want) {
			t.Fatalf("%s restarted %v, want %v", what, restarted, want)
		}
		b, err := os.ReadFile(config)
		if err != nil {
			t.Fatalf("%s: %v", what, err)
		}
		return string(b)
	}
	routed := func(c, service string) bool { return strings.Contains(c, `"`+service+`"`) }

	// Not deployed yet (no front unit): everything is routed, as before;
	// rayctl apply installs the units with it.
	if c := apply("before any unit", "restart niko-front.service", "restart niko-o1.service"); !routed(c, "o1") {
		t.Fatalf("o1 not routed before the first apply: %s", c)
	}
	if !a.Deployed("o1") || !a.Deployed("o2") {
		t.Fatal("a node not deployed yet holds services")
	}
	install("front")
	install("o1")
	if c := apply("after the apply"); !routed(c, "o1") || !a.Deployed("o1") {
		t.Fatalf("o1 left the front once its unit is installed: %s", c)
	}

	// o2 through the API: files written, the front as it was.
	if _, err := provision.CreateService(ctx, st, store.Service{Kind: "hy2-obfs", Name: "o2", Enabled: true}); err != nil {
		t.Fatal(err)
	}
	if a.Deployed("o2") {
		t.Fatal("o2 deployed before any render, its unit not there")
	}
	// Its unit is not there: restart is tried and fails as "no such unit"
	// on a real node; here the fake takes it. Its list of the devices'
	// salamander passwords is a new file in the front's directory, which
	// tries a restart of the front as before (the front's config does not
	// name it yet).
	c := apply("o2 added", "restart niko-o2.service", "try-restart niko-front.service")
	if routed(c, "o2") || !routed(c, "o1") {
		t.Fatalf("o2 routed before its unit, or o1 gone: %s", c)
	}
	if _, err := os.Stat(filepath.Join(paths.Rendered, "o2")); err != nil {
		t.Fatalf("o2's files not written while it waits: %v", err)
	}
	if a.Deployed("o2") || !a.Deployed("o1") {
		t.Fatalf("Deployed o2 %v, o1 %v", a.Deployed("o2"), a.Deployed("o1"))
	}
	apply("again, before the apply")

	// rayctl apply installs its unit: held until the render that routes
	// it, then routed, the front restarted once.
	install("o2")
	if a.Deployed("o2") {
		t.Fatal("o2 given to subscriptions before the front routes it")
	}
	// rayctl apply restarted rayd (o2's group): a new applier, the holds
	// from before in its file. The render routes o2, but the front's
	// restart fails: the front runs without the route, and o2 stays held
	// until a restart goes through.
	a = newApplier()
	frontFails = true
	if err := a.Apply(ctx); err == nil {
		t.Fatal("the front's failed restart not said")
	}
	frontFails = false
	if a.Deployed("o2") {
		t.Fatal("o2 given to subscriptions while the front has no route to it")
	}
	if c := apply("o2's unit installed", "try-restart niko-front.service"); !routed(c, "o2") || !routed(c, "o1") {
		t.Fatalf("o2 not routed after the apply: %s", c)
	}
	if !a.Deployed("o2") {
		t.Fatal("o2 still held after the render that routes it")
	}
	apply("again, after the apply")

	// The units' directory unreadable for a moment: a deployed service
	// stays, the check failing is not a unit missing.
	if os.Geteuid() != 0 {
		must(t, os.Chmod(units, 0o000))
		c := apply("units unreadable")
		must(t, os.Chmod(units, 0o755))
		if !routed(c, "o1") || !routed(c, "o2") || !a.Deployed("o1") || !a.Deployed("o2") {
			t.Fatalf("a failed check took a service off: %s", c)
		}
	}

	// rayd -supervise: no units, nothing held.
	b := &Applier{Store: st, Paths: paths}
	if !b.Deployed("o3") {
		t.Fatal("held without a front unit to go by")
	}
}
