package deploy_test

import (
	"context"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/arngory/raycontrol/internal/deploy"
	"github.com/arngory/raycontrol/internal/provision"
	"github.com/arngory/raycontrol/internal/render"
	"github.com/arngory/raycontrol/internal/store"
)

// XHTTP form A (spec/xhttp-a-v1.md §3): an Xray unit of its own, as
// REALITY's, in the site's group, writing its socket for the front, which
// starts after it; with the node's memory lines (memory-v1). Without the
// front on TCP 443 no unit, and a warning.
func TestBuildXHTTP(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "rayd.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	provision.Init(ctx, st, provision.Options{Host: "203.0.113.7", Domain: "example.com"})
	for _, k := range []string{"reality", provision.XHTTPReality} {
		if _, err := provision.CreateService(ctx, st, store.Service{Kind: k, Name: k, Enabled: true}); err != nil {
			t.Fatal(err)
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
	in := deploy.InputsOf(m, files, render.DefaultPaths)
	in.MemTotal = 1 << 30
	p := deploy.Build(in, render.DefaultPaths, deploy.DefaultBinaries)
	if len(p.Warnings) != 0 {
		t.Fatalf("warnings %v", p.Warnings)
	}
	unit := file(p, "/etc/systemd/system/niko-xhttp-reality.service")
	for _, want := range []string{
		"Description=raycontrol XHTTP xhttp-reality (Xray, VLESS + Vision, ML-KEM-768, over XHTTP + REALITY)\n",
		"ConditionPathExists=/var/lib/raycontrol/rendered/xhttp-reality/xray.json\n",
		"ExecStart=/usr/local/libexec/raycontrol/xray run -c /var/lib/raycontrol/rendered/xhttp-reality/xray.json\n",
		"ReadWritePaths=/run/niko/xhttp-reality-in\n",
		"Slice=" + deploy.DataSlice + "\n", "MemoryMax=", "OOMScoreAdjust=-200\n",
	} {
		if !strings.Contains(unit, want) {
			t.Errorf("form A's unit lacks %q:\n%s", want, unit)
		}
	}
	if strings.Contains(unit, "CAP_NET_BIND_SERVICE") {
		t.Error("form A binds a port itself")
	}
	if front := file(p, "/etc/systemd/system/niko-front.service"); !strings.Contains(front, "niko-xhttp-reality.service") {
		t.Errorf("the front does not start after form A:\n%s", front)
	}
	i := slices.IndexFunc(p.Users, func(u deploy.SystemUser) bool { return u.Name == "niko-xhttp-reality" })
	if i < 0 || !slices.Equal(p.Users[i].ExtraGroups, []string{"niko-site"}) {
		t.Fatalf("form A's user %v", p.Users)
	}

	in.FrontTCP = false
	p = deploy.Build(in, render.DefaultPaths, deploy.DefaultBinaries)
	if file(p, "/etc/systemd/system/niko-xhttp-reality.service") != "" ||
		!slices.Contains(p.Warnings, "service xhttp-reality (xhttp-reality) needs the front on TCP 443") {
		t.Fatalf("without the front: warnings %v", p.Warnings)
	}
}
