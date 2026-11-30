package render_test

import (
	"context"
	"encoding/json"
	"path"
	"testing"

	"github.com/arngory/raycontrol/internal/provision"
	"github.com/arngory/raycontrol/internal/render"
	"github.com/arngory/raycontrol/internal/store"
)

// TestXrayFamilies: every Xray config (inner and REALITY) resolves names to
// the families the node reaches, in freedom's dial and in its DNS. Without
// an IPv6 route an AAAA answer would be dialled half the time and, with the
// connection limits, not dialled again after ENETUNREACH; no happy eyeballs
// either way (spec/conn-limit-v1.md §3.3).
func TestXrayFamilies(t *testing.T) {
	ctx := context.Background()
	st := node(t)
	if _, err := provision.CreateService(ctx, st, store.Service{Kind: "reality", Name: "r", Enabled: true, Settings: `{"target":"www.example.org:443"}`}); err != nil {
		t.Fatal(err)
	}
	m, err := render.CollectForRender(ctx, st)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		egress bool
		want   string
	}{{false, "UseIPv4"}, {true, "UseIP"}} {
		m.IPv6Egress = tc.egress
		// IPv6 sockets either way: the front's [::] is not this.
		m.IPv6 = true
		files, _, err := render.Render(m, render.DefaultPaths)
		if err != nil {
			t.Fatal(err)
		}
		seen := map[string]bool{}
		for _, f := range files {
			if path.Base(f.Path) != "xray.json" {
				continue
			}
			seen[f.Service] = true
			var cfg struct {
				DNS struct {
					QueryStrategy string `json:"queryStrategy"`
				} `json:"dns"`
				Outbounds []struct {
					Tag            string `json:"tag"`
					StreamSettings struct {
						Sockopt map[string]any `json:"sockopt"`
					} `json:"streamSettings"`
				} `json:"outbounds"`
			}
			if err := json.Unmarshal(f.Content, &cfg); err != nil {
				t.Fatal(err)
			}
			if cfg.DNS.QueryStrategy != tc.want {
				t.Errorf("IPv6 egress %v: %s dns.queryStrategy %q, want %q", tc.egress, f.Service, cfg.DNS.QueryStrategy, tc.want)
			}
			direct := 0
			for _, o := range cfg.Outbounds {
				if o.Tag != "direct" {
					continue
				}
				direct++
				if so := o.StreamSettings.Sockopt; so["domainStrategy"] != tc.want || so["happyEyeballs"] != nil {
					t.Errorf("IPv6 egress %v: %s freedom sockopt %v, want domainStrategy %s", tc.egress, f.Service, so, tc.want)
				}
			}
			if direct != 1 {
				t.Errorf("%s: %d direct outbounds", f.Service, direct)
			}
		}
		if !seen["inner"] || !seen["r"] {
			t.Fatalf("Xray configs rendered: %v, want inner and r", seen)
		}
	}
}
