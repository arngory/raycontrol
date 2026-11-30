package render_test

import (
	"context"
	"encoding/json"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/arngory/raycontrol/internal/deploy"
	"github.com/arngory/raycontrol/internal/provision"
	"github.com/arngory/raycontrol/internal/render"
	"github.com/arngory/raycontrol/internal/store"
)

// The ceiling of form A's streams before their UUID (spec/xhttp-a-v1.md §9
// item 1): a quarter of the unit's Go limit over the worst a stream can
// be made to hold, 665 KiB (FORK.md §8).
func TestXHTTPCeiling(t *testing.T) {
	if render.XHTTPStreamWorst != 665<<10 {
		t.Fatalf("worst case of a stream %d KiB, want 665", render.XHTTPStreamWorst>>10)
	}
	if render.XHTTPCeiling(0) != 0 || render.XHTTPCeiling(-1) != 0 {
		t.Fatal("a ceiling without the unit's memory: the fork's default stands")
	}
	if got := render.XHTTPCeiling(1 << 20); got != 1 {
		t.Fatalf("a tiny unit: %d, want 1 (0 would turn the ceiling off)", got)
	}
	// MemoryMax 64/49 of the Go limit: a Go limit of 16 streams' worst
	// (and a little for the rounding) is 4.
	if got := render.XHTTPCeiling((16*665<<10 + 64) * 64 / 49); got != 4 {
		t.Fatalf("Go limit of 16 streams' worst: %d, want 4", got)
	}
	// The node's hosts, their Xray unit as rayd sizes it (rayd's
	// SetXrayBuffer: deploy.MemoryOf's unit within the host).
	for _, c := range []struct {
		host int64
		want int
	}{
		{512 << 20, 39},
		{1 << 30, 92},
		{2 << 30, 194},
		{4 << 30, 481},
	} {
		mem := deploy.MemoryOf(c.host)
		unit := mem.Limit(mem.Unit)
		got := render.XHTTPCeiling(unit)
		t.Logf("host %4d MiB: unit %.1f MiB, Go limit %.1f MiB, ceiling %d (a source %d, a relay %d), at worst %.1f MiB",
			c.host>>20, float64(unit)/(1<<20), float64(unit/8*7/8*7)/(1<<20), got, got/4, got/2,
			float64(int64(got)*render.XHTTPStreamWorst)/(1<<20))
		if got != c.want {
			t.Errorf("host %d MiB: ceiling %d, want %d", c.host>>20, got, c.want)
		}
		if int64(got)*render.XHTTPStreamWorst > unit/8*7/8*7/render.XHTTPCeilingShare {
			t.Errorf("host %d MiB: %d streams at worst past the share", c.host>>20, got)
		}
	}
}

// xhttpNode is node with REALITY and form A on its site, the site's
// certificate, and alice on form A.
func xhttpNode(t *testing.T) (context.Context, *store.Store, store.Service) {
	t.Helper()
	ctx := context.Background()
	st := node(t)
	if _, err := provision.CreateService(ctx, st, store.Service{Kind: "reality", Name: "r", Enabled: true}); err != nil {
		t.Fatal(err)
	}
	x, err := provision.CreateService(ctx, st, store.Service{Kind: provision.XHTTPReality, Name: "x", Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	siteCert(t, ctx, st, "*.example.com")
	dns, _ := st.ServiceByName(ctx, "dns")
	st.SetUserServices(ctx, "alice", []int64{dns.ID, x.ID})
	return ctx, st, x
}

// xhttpInbound is the part of an inbound of form A's config the tests read.
type xhttpInbound struct {
	Tag      string `json:"tag"`
	Listen   string `json:"listen"`
	Settings struct {
		Clients []struct {
			ID, Email, Flow string
		} `json:"clients"`
		Decryption string `json:"decryption"`
	} `json:"settings"`
	Stream struct {
		Network  string         `json:"network"`
		Security string         `json:"security"`
		XHTTP    map[string]any `json:"xhttpSettings"`
		Reality  struct {
			Target      string   `json:"target"`
			Xver        int      `json:"xver"`
			ServerNames []string `json:"serverNames"`
			Down        any      `json:"limitFallbackDownload"`
		} `json:"realitySettings"`
		Sockopt map[string]any `json:"sockopt"`
	} `json:"streamSettings"`
}

type xhttpConfig struct {
	Inbounds []xhttpInbound `json:"inbounds"`
	Policy   struct {
		Levels map[string]map[string]any `json:"levels"`
	} `json:"policy"`
}

func renderModel(t *testing.T, m render.Model) (map[string][]byte, []string) {
	t.Helper()
	files, skipped, err := render.Render(m, render.DefaultPaths)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string][]byte{}
	for _, f := range files {
		out[f.Path] = f.Content
	}
	return out, skipped
}

// Form A's Xray (spec/xhttp-a-v1.md §3, §4, §5, §7, §9, §11): REALITY's
// inbound over XHTTP in stream-one on the front's socket with PROXY v2,
// Vision for its users, its path, the h2 of §9, the relays' bucket and the
// ceiling from the unit's memory, a handshake of 10 s; in the front under
// its own name, never the default. Its previous keys and path get an
// inbound of their own in the grace (R4-19).
func TestXHTTPRender(t *testing.T) {
	ctx, st, x := xhttpNode(t)
	render.SetXrayBuffer(deploy.MemoryOf(512 << 20).Unit)
	t.Cleanup(func() { render.SetXrayBuffer(0) })
	if _, err := st.CreateRelay(ctx, "relay1", netip.MustParseAddr("198.51.100.9")); err != nil {
		t.Fatal(err)
	}
	// An IPv6 relay reaches nothing (relay-v1 §3.1): not exempt either.
	if _, err := st.CreateRelay(ctx, "relay6", netip.MustParseAddr("2001:db8::9")); err != nil {
		t.Fatal(err)
	}
	m, err := render.CollectForRender(ctx, st)
	if err != nil {
		t.Fatal(err)
	}
	// A relay's name for form A (relay-names-v1 §7): routed to it, and its
	// REALITY takes it.
	m.RelayNames = append(m.RelayNames, provision.RelayName{Relay: "relay1", Service: x.ID, Name: "rl1.example.com",
		Address: netip.MustParseAddr("198.51.100.9")})
	files, skipped := renderModel(t, m)
	if len(skipped) != 0 {
		t.Fatalf("skipped %v", skipped)
	}
	p := render.DefaultPaths
	var cfg xhttpConfig
	if err := json.Unmarshal(files[p.Rendered+"/x/xray.json"], &cfg); err != nil {
		t.Fatal(err)
	}
	x, _ = st.ServiceByName(ctx, "x")
	secrets, _ := st.ServiceSecrets(ctx, x.ID)
	name := provision.SiteName(x)
	if len(cfg.Inbounds) != 1 {
		t.Fatalf("inbounds %d", len(cfg.Inbounds))
	}
	in := cfg.Inbounds[0]
	if in.Tag != render.RealityTag || in.Listen != p.FrontSocket("x", render.XHTTPSocket)+",0660" ||
		in.Stream.Network != "xhttp" || in.Stream.Security != "reality" || in.Stream.Sockopt["acceptProxyProtocol"] != true ||
		in.Stream.Reality.Target != p.SiteSocket("site") || !slices.Equal(in.Stream.Reality.ServerNames, []string{name, "rl1.example.com"}) ||
		in.Stream.Reality.Down == nil || !strings.HasPrefix(in.Settings.Decryption, "mlkem768x25519plus.native.600s.") {
		t.Fatalf("inbound %+v", in)
	}
	if len(in.Settings.Clients) != 1 || in.Settings.Clients[0].Flow != render.RealityFlow || in.Settings.Clients[0].ID != m.Creds[x.ID][1] {
		t.Fatalf("clients %+v", in.Settings.Clients)
	}
	want := map[string]any{
		"mode": "stream-one", "path": "/" + string(secrets[provision.SecretXHTTPPath]), "xPaddingBytes": "100-1000",
		"scMaxBufferedPosts": 1.0, "scMaxEachPostBytes": "1", "serverIdleTimeout": 600.0,
		"serverPreAuthExempt": []any{"198.51.100.9/32"}, "serverPreAuthCeiling": 39.0,
		"h2Params": map[string]any{"MaxConcurrentStreams": 250.0, "MaxReceiveBufferPerConnection": 3145728.0,
			"MaxReceiveBufferPerStream": 524288.0, "MaxReadFrameSize": 16384.0, "SendPingTimeout": 90e9, "PingTimeout": 15e9,
			"WriteByteTimeout": 120e9},
	}
	if got, _ := json.Marshal(in.Stream.XHTTP); string(got) != mustJSON(t, want) {
		t.Fatalf("xhttpSettings\n%s\nwant\n%s", got, mustJSON(t, want))
	}
	if h := cfg.Policy.Levels["0"]["handshake"]; h != 10.0 {
		t.Fatalf("handshake %v", h)
	}
	// REALITY keeps Xray's handshake.
	var rcfg xhttpConfig
	json.Unmarshal(files[p.Rendered+"/r/xray.json"], &rcfg)
	if _, ok := rcfg.Policy.Levels["0"]["handshake"]; ok {
		t.Fatal("REALITY's handshake changed")
	}

	// The front: form A's names to its socket with PROXY v2, REALITY the
	// default.
	var front struct {
		Backends map[string]struct{ Socket, Mode string }
		TCP      struct {
			Default string
			Routes  []struct {
				SNI     []string
				Backend string
			}
		}
	}
	if err := json.Unmarshal(files[p.FrontConfig()], &front); err != nil {
		t.Fatal(err)
	}
	if b := front.Backends["x"]; b.Socket != p.FrontSocket("x", "xhttp") || b.Mode != "proxy-v2" || front.TCP.Default != "r" {
		t.Fatalf("front %+v", front)
	}
	i := slices.IndexFunc(front.TCP.Routes, func(r struct {
		SNI     []string
		Backend string
	}) bool {
		return r.Backend == "x"
	})
	if i < 0 || !slices.Equal(front.TCP.Routes[i].SNI, []string{name, "rl1.example.com"}) {
		t.Fatalf("form A's route %+v", front.TCP.Routes)
	}
	if render.IsXray(provision.XHTTPReality) != true || !render.UserCredentials(provision.XHTTPReality) {
		t.Fatal("form A is not an Xray service with credentials of its users")
	}
	if tags := render.XrayTags(render.Service{Service: x}); !slices.Equal(tags, []string{render.RealityTag}) {
		t.Fatalf("tags %v", tags)
	}

	// The grace after a switch: the previous keys and path on their own
	// socket, a quarter of the ceiling; the current inbound hands it what
	// it does not take with PROXY v2 (its streams keep their source), the
	// previous one the site without.
	oldPath := "/" + string(secrets[provision.SecretXHTTPPath])
	e := provision.RealityEpoch{Period: 90 * 24 * time.Hour, Lead: 3 * 24 * time.Hour, Prepare: 24 * time.Hour, Grace: 48 * time.Hour}
	for _, at := range []time.Duration{87, 90} {
		if n, err := provision.RotateReality(ctx, st, x.CreatedAt.Add(at*24*time.Hour), e, nil, nil); err != nil || n == 0 {
			t.Fatalf("rotate: %d %v", n, err)
		}
	}
	if m, err = render.CollectForRender(ctx, st); err != nil {
		t.Fatal(err)
	}
	files, _ = renderModel(t, m)
	cfg = xhttpConfig{}
	json.Unmarshal(files[p.Rendered+"/x/xray.json"], &cfg)
	x, _ = st.ServiceByName(ctx, "x")
	if tags := render.XrayTags(render.Service{Service: x, Secrets: mustSecrets(t, ctx, st, x.ID)}); !slices.Equal(tags, []string{render.RealityTag, render.RealityPrevTag}) {
		t.Fatalf("tags in the grace %v", tags)
	}
	if len(cfg.Inbounds) != 2 {
		t.Fatalf("inbounds in the grace: %d", len(cfg.Inbounds))
	}
	cur, prev := cfg.Inbounds[0], cfg.Inbounds[1]
	if cur.Stream.XHTTP["path"] == oldPath || prev.Stream.XHTTP["path"] != oldPath || prev.Tag != render.RealityPrevTag ||
		cur.Stream.Reality.Target != strings.TrimSuffix(prev.Listen, ",0600") || prev.Stream.Reality.Target != p.SiteSocket("site") ||
		cur.Stream.Reality.Down != nil || prev.Stream.Reality.Down == nil ||
		cur.Stream.Reality.Xver != 2 || prev.Stream.Reality.Xver != 0 || prev.Stream.Sockopt["acceptProxyProtocol"] != true ||
		cur.Stream.XHTTP["serverPreAuthCeiling"] != 30.0 || prev.Stream.XHTTP["serverPreAuthCeiling"] != 9.0 {
		t.Fatalf("grace:\n%+v\n%+v", cur, prev)
	}
}

// Form A is left out, with a line, where it cannot work: before its
// site's certificate, without the front on TCP 443, beside a REALITY of
// its site that could not be rendered, without an enabled REALITY of its
// site (no answer to names the front does not know, §3). Without the
// unit's memory its ceiling is the fork's default.
func TestXHTTPSkipped(t *testing.T) {
	// Before the certificate: REALITY and form A wait for it.
	ctx := context.Background()
	early := node(t)
	for _, k := range []string{"reality", provision.XHTTPReality} {
		if _, err := provision.CreateService(ctx, early, store.Service{Kind: k, Name: k, Enabled: true}); err != nil {
			t.Fatal(err)
		}
	}
	m, err := render.CollectForRender(ctx, early)
	if err != nil {
		t.Fatal(err)
	}
	if files, skipped := renderModel(t, m); !slices.Contains(skipped, "xhttp-reality (waits for the certificate of site)") ||
		files[render.DefaultPaths.Rendered+"/xhttp-reality/xray.json"] != nil {
		t.Fatalf("before the certificate: %v", skipped)
	}

	ctx, st, _ := xhttpNode(t)
	if m, err = render.CollectForRender(ctx, st); err != nil {
		t.Fatal(err)
	}
	files, skipped := renderModel(t, m)
	var cfg xhttpConfig
	json.Unmarshal(files[render.DefaultPaths.Rendered+"/x/xray.json"], &cfg)
	if len(skipped) != 0 || len(cfg.Inbounds) != 1 || cfg.Inbounds[0].Stream.XHTTP["serverPreAuthCeiling"] != nil ||
		cfg.Inbounds[0].Stream.XHTTP["serverPreAuthExempt"] != nil {
		t.Fatalf("skipped %v, inbounds %+v", skipped, cfg.Inbounds)
	}
	noFront := m
	noFront.FrontTCP = false
	if _, skipped := renderModel(t, noFront); !slices.Contains(skipped, "x (needs the front on TCP 443)") {
		t.Fatalf("without the front: %v", skipped)
	}
	// REALITY enabled but not rendered (settings broken behind the API's
	// back): the front has no REALITY of the site, form A stays out.
	r, _ := st.ServiceByName(ctx, "r")
	good := r.Settings
	if err := st.UpdateService(ctx, r.ID, store.ServiceUpdate{Settings: `{"site":"site"}`}); err != nil {
		t.Fatal(err)
	}
	if m, err = render.CollectForRender(ctx, st); err != nil {
		t.Fatal(err)
	}
	broken, brokenSkipped, err := render.Render(m, render.DefaultPaths)
	if !render.Partial(err) || !slices.Contains(brokenSkipped, "x (needs a REALITY of its site site in the front, and none could be rendered)") {
		t.Fatalf("REALITY not rendered: %v, skipped %v", err, brokenSkipped)
	}
	for _, f := range broken {
		if f.Path == render.DefaultPaths.Rendered+"/x/xray.json" {
			t.Fatal("form A rendered without its REALITY")
		}
	}
	if err := st.UpdateService(ctx, r.ID, store.ServiceUpdate{Settings: good}); err != nil {
		t.Fatal(err)
	}
	// REALITY disabled behind the API's back (a restored database).
	if err := st.SetServiceEnabled(ctx, "r", false); err != nil {
		t.Fatal(err)
	}
	if m, err = render.CollectForRender(ctx, st); err != nil {
		t.Fatal(err)
	}
	files, skipped = renderModel(t, m)
	if !slices.Contains(skipped, "x (needs an enabled REALITY of its site site)") || files[render.DefaultPaths.Rendered+"/x/xray.json"] != nil {
		t.Fatalf("without REALITY: %v", skipped)
	}
	var front struct{ Backends map[string]any }
	json.Unmarshal(files[render.DefaultPaths.FrontConfig()], &front)
	if _, ok := front.Backends["x"]; ok {
		t.Fatal("form A in the front without REALITY")
	}
}

func mustJSON(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func mustSecrets(t *testing.T, ctx context.Context, st *store.Store, id int64) map[string][]byte {
	t.Helper()
	s, err := st.ServiceSecrets(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// After a switch that moved form A's name (R4-42), the front routes both
// names to it until its next switch: the new one, and the one before for
// the clients on the previous keys in their grace (R4-19) and after it to
// its site. Neither goes to REALITY, the default.
func TestXHTTPFrontGrace(t *testing.T) {
	ctx, st, x := xhttpNode(t)
	if _, err := provision.SetServiceOption(ctx, st, "x", "rotate_sni", "on"); err != nil {
		t.Fatal(err)
	}
	old := provision.SiteName(x)
	day := 24 * time.Hour
	e := provision.RealityEpoch{Period: 90 * day, Lead: 3 * day, Prepare: day, Grace: 2 * day}
	resolves := func(context.Context, string) error { return nil }
	for _, at := range []time.Duration{86 * day, 86*day + time.Hour, 90 * day} {
		if _, err := provision.RotateReality(ctx, st, x.CreatedAt.Add(at), e, resolves, nil); err != nil {
			t.Fatal(err)
		}
	}
	x, _ = st.ServiceByName(ctx, "x")
	state := provision.ParseRealityState(x)
	if state.SNIPrev != old || provision.SiteName(x) == old || state.PrevUntil == 0 {
		t.Fatalf("after the switch: %s, %+v", x.Settings, state)
	}
	for _, at := range []string{"in the grace", "after it"} {
		fc := renderFront(t, ctx, st)
		if fc.err != nil || fc.tcp[provision.SiteName(x)] != "x" || fc.tcp[old] != "x" || fc.def != "r" {
			t.Fatalf("%s: routes %v, default %s, %v", at, fc.tcp, fc.def, fc.err)
		}
		if _, err := provision.RotateReality(ctx, st, x.CreatedAt.Add(92*day), e, resolves, nil); err != nil {
			t.Fatal(err)
		}
	}
}
