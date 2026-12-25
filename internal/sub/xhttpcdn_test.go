package sub_test

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"net/url"
	"path/filepath"
	"strings"
	"testing"

	"github.com/arngory/raycontrol/internal/deploy"
	"github.com/arngory/raycontrol/internal/provision"
	"github.com/arngory/raycontrol/internal/render"
	"github.com/arngory/raycontrol/internal/store"
	"github.com/arngory/raycontrol/internal/sub"
	"github.com/arngory/raycontrol/internal/xhttpb"
)

// Two CDNs side by side (docs/spec/xhttp-b-v1.md §14): a unit each on its
// own port, a line each to the port its clients go to, and in the process's
// file the CDN's timeout and the hash of its key, never the key.
func TestTwoCDNs(t *testing.T) {
	ctx := t.Context()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "rayd.db"))
	must(err)
	defer st.Close()
	_, err = provision.Init(ctx, st, provision.Options{Host: "192.0.2.1", Domain: "example.com"})
	must(err)
	ids := map[string]int64{}
	for _, s := range []store.Service{
		{Kind: "reality", Name: "r"},
		{Kind: provision.XHTTPCDN, Name: "cf", Settings: `{"host":"cf.example.com"}`},
		{Kind: provision.XHTTPCDN, Name: "local", Settings: `{"cdn":"custom","host":"cdn.example.net","port":9443,"client_port":443,"timeout":30,"ranges":["198.51.100.0/24"]}`},
	} {
		s.Enabled = true
		made, err := provision.CreateService(ctx, st, s)
		must(err)
		ids[s.Name] = made.ID
	}
	site, err := st.ServiceByName(ctx, "site")
	must(err)
	for name, v := range map[string]string{provision.SecretTLSChain: "chain", provision.SecretTLSKey: "key"} {
		must(st.SetServiceSecret(ctx, site.ID, name, []byte(v)))
	}
	_, err = st.CreateUser(ctx, store.User{Name: "alice", Enabled: true, Services: []int64{ids["cf"], ids["local"]}})
	must(err)
	_, key, err := st.CreateDevice(ctx, "alice", "phone", "user")
	must(err)
	keys, err := provision.ChangeCDNKey(ctx, st, "local", "new", "")
	must(err)

	paths := render.DefaultPaths
	m, err := render.CollectForRender(ctx, st)
	must(err)
	m.XHTTPCDN = true
	files, _, err := render.Render(m, paths)
	must(err)
	edges, tokens := map[string]string{}, map[string]string{}
	for _, f := range files {
		if filepath.Base(f.Path) == render.CDNUsers {
			tokens[f.Service] = string(f.Content)
		}
		if strings.Contains(string(f.Content), keys.Keys[0]) {
			t.Errorf("the key itself in %s", f.Path)
		}
		if filepath.Base(f.Path) == render.CDNEdge {
			edges[f.Service] = string(f.Content)
			if !f.Reload || !f.Appears || f.Mode != 0o640 || f.Group != render.GroupName(f.Service) {
				t.Errorf("%s: %+v", f.Path, f)
			}
		}
	}
	if len(edges) != 2 || strings.Contains(edges["cf"], "timeout") || strings.Contains(edges["cf"], "keys") {
		t.Errorf("Cloudflare's: %q", edges)
	}
	if e := edges["local"]; !strings.Contains(e, xhttpb.HashToken(keys.Keys[0])) || !strings.Contains(e, "30") || strings.Contains(e, "required") {
		t.Errorf("the other's: %s", e)
	}

	plan := deploy.Build(deploy.InputsOf(m, files, paths), paths, deploy.DefaultBinaries)
	for name, port := range map[string]string{"cf": "8443", "local": "9443"} {
		unit := ""
		for _, f := range plan.Files {
			if f.Path == deploy.UnitPath(render.UnitName(name)) {
				unit = string(f.Content)
			}
		}
		if !strings.Contains(unit, " -listen :"+port+" ") || !strings.Contains(unit, " -edge "+paths.Rendered+"/"+name+"/edge.json") {
			t.Errorf("%s's unit:\n%s\n%v", name, unit, plan.Warnings)
		}
	}

	// A token for each service, which the other does not take; that of
	// v0.38.0's lines, one for all, both do.
	uuid := m.Inner[m.Users[0].ID]
	old := hmac.New(sha256.New, key[:])
	old.Write([]byte("raycontrol-xhttp-cdn-device-v1\x00" + uuid))
	v1 := xhttpb.HashToken(base64.RawURLEncoding.EncodeToString(old.Sum(nil)[:16]))
	for name, other := range map[string]string{"cf": "local", "local": "cf"} {
		mine := xhttpb.HashToken(render.CDNToken(uuid, key[:], ids[name]))
		if !strings.Contains(tokens[name], mine) || strings.Contains(tokens[other], mine) || !strings.Contains(tokens[name], v1) {
			t.Errorf("the tokens %s takes: %s", name, tokens[name])
		}
	}

	lines := map[string]string{}
	for _, u := range m.Users {
		ps, err := sub.DeviceProfiles(m, u, key[:])
		must(err)
		for _, p := range ps {
			l, err := url.Parse(p.Link)
			must(err)
			lines[p.Name] = l.Host
		}
	}
	if lines["cf"] != "cf.example.com:443" || lines["local"] != "cdn.example.net:443" {
		t.Errorf("the lines go to %v", lines)
	}
}
