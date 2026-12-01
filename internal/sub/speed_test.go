package sub_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/arngory/raycontrol/internal/node"
	"github.com/arngory/raycontrol/internal/probe"
	"github.com/arngory/raycontrol/internal/provision"
	"github.com/arngory/raycontrol/internal/store"
	"github.com/arngory/raycontrol/internal/sub"
	"github.com/arngory/raycontrol/internal/summary"
)

// The speed field (spec/speed-v1.md §3.1) and the offer of mbps_1g
// (§3.4): none of it with speed adapt off; with it on, the node's ceilings
// by the rules, each unknown one left out, never 0.
func TestSpeedInSubscription(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	ids := map[string]uint16{}
	all := []int64{}
	dns, _ := f.st.ServiceByName(ctx, "dns")
	all = append(all, dns.ID)
	for _, s := range []struct{ name, settings string }{
		{"both", `{"up_mbps":300,"down_mbps":50}`},
		{"none", ``},
		{"upzero", `{"up_mbps":0}`}, // no ceiling by the operator's word
		{"down", `{"down_mbps":80}`},
		{"uponly", `{"up_mbps":200}`},
	} {
		svc, err := provision.CreateService(ctx, f.st, store.Service{Kind: "hy2-obfs", Name: s.name, Enabled: true, Settings: s.settings})
		if err != nil {
			t.Fatal(err)
		}
		ids[s.name] = uint16(svc.ID)
		all = append(all, svc.ID)
	}
	if err := f.st.SetUserServices(ctx, "alice", all); err != nil {
		t.Fatal(err)
	}
	link := 0
	srv := &sub.Server{Store: f.st, Keys: f.keys, Log: quiet(), HostLink: func() (int, string) { return link, "eth0" }}
	srv.Probe = &probe.Server{Auth: srv.Device, Log: quiet(),
		Report: func(context.Context, string, netip.Addr, io.Reader) error { return nil }}
	build := func() (sub.Payload, map[string]json.RawMessage) {
		t.Helper()
		// A device's: hy2-obfs passwords are the device's (salamander-device-v1).
		env, err := srv.BuildForDevice(ctx, "alice", f.key[:], netip.Addr{}, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		p, err := sub.Verify(env, f.keys.PublicJSON())
		if err != nil {
			t.Fatal(err)
		}
		b, _ := base64.RawURLEncoding.DecodeString(env.Payload)
		var raw map[string]json.RawMessage
		if err := json.Unmarshal(b, &raw); err != nil {
			t.Fatal(err)
		}
		return p, raw
	}
	oldReport := []string{"udp_mtu", "path", "dns", "dns_tcp", "dns_zone"}

	// Off (the default): no field, the report's fields as before, whatever
	// the link.
	for _, link = range []int{0, 10000} {
		p, raw := build()
		if _, ok := raw["speed"]; ok || p.Speed != nil || !slices.Equal(p.Probe.Report, oldReport) {
			t.Fatalf("off, link %d: speed %s, report %v", link, raw["speed"], p.Probe.Report)
		}
	}

	if err := node.SetSpeedAdapt(ctx, f.st, true); err != nil {
		t.Fatal(err)
	}
	hy2 := func(name string, down, up int) string {
		s := `{"svc":` + strconv.Itoa(int(ids[name]))
		if down > 0 {
			s += `,"client_down_max":` + strconv.Itoa(down)
		}
		if up > 0 {
			s += `,"client_up_max":` + strconv.Itoa(up)
		}
		return s + "}"
	}
	for _, c := range []struct {
		link int
		want string
	}{
		// The link unknown, or below LinkTrusted: no link_mbps, and only
		// the operator's ceilings; none and upzero have no entry.
		{0, `{"v":1,"probe":true,"hy2":[` + hy2("both", 300, 50) + `,` + hy2("down", 0, 80) + `,` + hy2("uponly", 200, 0) + `]}`},
		{999, `{"v":1,"probe":true,"hy2":[` + hy2("both", 300, 50) + `,` + hy2("down", 0, 80) + `,` + hy2("uponly", 200, 0) + `]}`},
		// Trusted: it stands in where the operator set none; up_mbps 0
		// stays no ceiling.
		{1000, `{"v":1,"link_mbps":1000,"probe":true,"hy2":[` + hy2("both", 300, 50) + `,` + hy2("none", 1000, 1000) + `,` +
			hy2("upzero", 0, 1000) + `,` + hy2("down", 1000, 80) + `,` + hy2("uponly", 200, 1000) + `]}`},
	} {
		link = c.link
		p, raw := build()
		var got, want any
		if err := json.Unmarshal(raw["speed"], &got); err != nil {
			t.Fatalf("link %d: speed %s: %v", c.link, raw["speed"], err)
		}
		_ = json.Unmarshal([]byte(c.want), &want)
		gotJSON, _ := json.Marshal(got)
		wantJSON, _ := json.Marshal(want)
		if string(gotJSON) != string(wantJSON) {
			t.Errorf("link %d:\n got %s\nwant %s", c.link, raw["speed"], c.want)
		}
		// Absent, not zero.
		if strings.Contains(string(raw["speed"]), ":0") {
			t.Errorf("link %d: a zero in %s", c.link, raw["speed"])
		}
		// svc: the profiles' own IDs, of Hysteria2 services only.
		for _, e := range p.Speed.Hy2 {
			if !slices.ContainsFunc(p.Profiles, func(pr sub.Profile) bool { return pr.Svc == e.Svc }) || e.Svc == uint16(dns.ID) {
				t.Errorf("link %d: hy2 svc %d is no Hysteria2 profile's", c.link, e.Svc)
			}
		}
		if want := append(slices.Clone(oldReport), "mbps_1g"); !slices.Equal(p.Probe.Report, want) {
			t.Errorf("link %d: report %v, want %v", c.link, p.Probe.Report, want)
		}
	}
	if !slices.Equal(summary.Optional, oldReport) {
		t.Fatalf("summary.Optional changed under the subscription: %v", summary.Optional)
	}

	// No probe on the endpoint: probe left out, the ceilings stay.
	srv.Probe = nil
	link = 0
	if _, raw := build(); string(raw["speed"]) != `{"v":1,"hy2":[`+hy2("both", 300, 50)+`,`+hy2("down", 0, 80)+`,`+hy2("uponly", 200, 0)+`]}` {
		t.Errorf("no probe: %s", raw["speed"])
	}
	// A user without Hysteria2: no hy2.
	if err := f.st.SetUserServices(ctx, "alice", []int64{dns.ID}); err != nil {
		t.Fatal(err)
	}
	if _, raw := build(); string(raw["speed"]) != `{"v":1}` {
		t.Errorf("no Hysteria2: %s", raw["speed"])
	}

	// Off again: as before.
	if err := node.SetSpeedAdapt(ctx, f.st, false); err != nil {
		t.Fatal(err)
	}
	if p, raw := build(); raw["speed"] != nil || p.Speed != nil {
		t.Fatalf("off again: %s", raw["speed"])
	}
}
