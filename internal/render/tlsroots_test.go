package render_test

import (
	"bytes"
	"path"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/arngory/raycontrol/internal/provision"
	"github.com/arngory/raycontrol/internal/render"
	"github.com/arngory/raycontrol/internal/roots"
	"github.com/arngory/raycontrol/internal/roots/rootstest"
	"github.com/arngory/raycontrol/internal/testca"
)

// TestXrayTLSRoots: every Xray process (inner, REALITY, XHTTP form A) has
// the node's roots beside its config, rayd's own pool (the extra file
// root added here among them), readable by its group alone, and a change
// restarts it; no other service has them. A model without roots gets the
// embedded list.
func TestXrayTLSRoots(t *testing.T) {
	ca, err := testca.NewCA(time.Now().Add(-time.Hour), time.Now().Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	extra, err := roots.ParsePEM(ca.RootPEM)
	if err != nil {
		t.Fatal(err)
	}
	rootstest.Use(t, roots.Settings{File: rootstest.File(t, extra...)})
	ctx, st, _ := xhttpNode(t)
	m, err := render.CollectForRender(ctx, st)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(m.TLSRoots, roots.Node.Pool().Bundle()) || !bytes.Contains(m.TLSRoots, ca.RootPEM[bytes.Index(ca.RootPEM, []byte("-----BEGIN")):]) {
		t.Fatalf("the model's roots are not rayd's pool with the extra file:\n%.300s", m.TLSRoots)
	}
	p := render.DefaultPaths
	check := func(m render.Model, want []byte) {
		t.Helper()
		files, skipped, err := render.Render(m, p)
		if err != nil || len(skipped) != 0 {
			t.Fatalf("render: %v, skipped %v", err, skipped)
		}
		var xrays, withRoots []string
		for i, f := range files {
			dir, base := path.Split(f.Path)
			switch {
			case base == "xray.json":
				xrays = append(xrays, f.Service)
				// Right after its config.
				r := files[i+1]
				if r.Path != p.TLSRoots(f.Service) || r.Path != path.Join(dir, render.TLSRootsDir, "roots.pem") {
					t.Errorf("%s: after its config comes %s", f.Service, r.Path)
				}
			case strings.Contains(f.Path, "/"+render.TLSRootsDir+"/"):
				withRoots = append(withRoots, f.Service)
				if f.Mode != 0o640 || f.Group != render.GroupName(f.Service) || f.Reload || f.AtStart || f.Refresh || !bytes.Equal(f.Content, want) {
					t.Errorf("%s: mode %o, group %s, reload %v, at start %v, refresh %v, roots as wanted %v",
						f.Path, f.Mode, f.Group, f.Reload, f.AtStart, f.Refresh, bytes.Equal(f.Content, want))
				}
			}
		}
		slices.Sort(xrays)
		slices.Sort(withRoots)
		if !slices.Equal(xrays, []string{"inner", "r", "x"}) || !slices.Equal(withRoots, xrays) {
			t.Fatalf("Xray configs of %v, roots for %v", xrays, withRoots)
		}
	}
	check(m, m.TLSRoots)
	if s := m.Services[slices.IndexFunc(m.Services, func(s render.Service) bool { return s.Name == "x" })]; s.Kind != provision.XHTTPReality {
		t.Fatalf("x is %s", s.Kind)
	}
	m.TLSRoots = nil
	check(m, roots.Build(roots.Settings{}, nil).Bundle())
}
