package deploy_test

import (
	"slices"
	"strings"
	"testing"

	"github.com/arngory/raycontrol/internal/deploy"
	"github.com/arngory/raycontrol/internal/render"
)

// TestXrayUnitRoots: each Xray unit verifies its DoH with the roots rayd
// renders beside its config (R4-41), not with the image's store: their
// file in SSL_CERT_FILE, /dev/null in SSL_CERT_DIR, so that no directory
// is read, the image's nor the file's (a temporary file an apply left
// there); under rayd serve -supervise the process gets the same. The file is the one
// Render writes, readable in the unit's sandbox: below the rendered
// directory, which ProtectSystem=strict leaves readable and no
// InaccessiblePaths of the unit hides. No other unit has an environment.
func TestXrayUnitRoots(t *testing.T) {
	p, m := plan(t)
	files, _, err := render.Render(m, render.DefaultPaths)
	if err != nil && !render.Partial(err) {
		t.Fatal(err)
	}
	var xrays []string
	for _, s := range m.Services {
		if render.IsXray(s.Kind) {
			xrays = append(xrays, s.Name)
		}
	}
	if !slices.Contains(xrays, "inner") || !slices.Contains(xrays, "reality") {
		t.Fatalf("the test node's Xray services: %v", xrays)
	}
	for _, s := range xrays {
		roots := render.DefaultPaths.TLSRoots(s)
		if !slices.ContainsFunc(files, func(f render.File) bool { return f.Path == roots && f.Service == s }) {
			t.Errorf("%s: Render writes no %s", s, roots)
		}
		if roots != "/var/lib/raycontrol/rendered/"+s+"/tls-roots/roots.pem" {
			t.Errorf("%s: roots at %s", s, roots)
		}
		unit := file(p, deploy.UnitPath(render.UnitName(s)))
		env := []string{"SSL_CERT_FILE=" + roots, "SSL_CERT_DIR=/dev/null"}
		for _, e := range env {
			if !strings.Contains(unit, "\nEnvironment="+e+"\n") {
				t.Errorf("%s: no Environment=%s in\n%s", s, e, unit)
			}
		}
		if !strings.Contains(unit, "\nProtectSystem=strict\n") {
			t.Errorf("%s: no ProtectSystem=strict", s)
		}
		for _, l := range strings.Split(unit, "\n") {
			if v, ok := strings.CutPrefix(l, "InaccessiblePaths=-"); ok && strings.HasPrefix(roots, v+"/") {
				t.Errorf("%s: %s hides its roots", s, l)
			}
		}
		i := slices.IndexFunc(p.Processes, func(pr deploy.Process) bool { return pr.Unit == render.UnitName(s) })
		if i < 0 || !slices.Equal(p.Processes[i].Env, env) {
			t.Errorf("%s: supervised with %v", s, p.Processes)
		}
	}
	for _, pr := range p.Processes {
		if !slices.Contains(xrays, strings.TrimSuffix(strings.TrimPrefix(pr.Unit, "niko-"), ".service")) && pr.Env != nil {
			t.Errorf("%s: environment %v", pr.Unit, pr.Env)
		}
	}
	for _, f := range p.Files {
		if strings.HasSuffix(f.Path, ".service") && strings.Contains(string(f.Content), "Environment") &&
			!strings.Contains(string(f.Content), "ExecStart="+deploy.DefaultBinaries.Xray+" ") {
			t.Errorf("%s has an environment", f.Path)
		}
	}
}
