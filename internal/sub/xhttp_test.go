package sub_test

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/arngory/raycontrol/internal/clientver"
	"github.com/arngory/raycontrol/internal/provision"
	"github.com/arngory/raycontrol/internal/render"
	"github.com/arngory/raycontrol/internal/store"
	"github.com/arngory/raycontrol/internal/sub"
)

// xhttpPath is form A's path in its line (spec/xhttp-a-v1.md §12.2).
var xhttpPath = regexp.MustCompile(`^/[A-Za-z0-9_-]{22}$`)

// xhttpProblems lists what spec/xhttp-a-v1.md §12.2 promises a client of a
// type=xhttp line, beyond the strict rules of every vless:// line
// (strictProblems): over REALITY, a path of 22 base64url characters,
// stream-one, Vision, and extra a JSON object with the padding and all six
// fields of XMUX, nothing of host, mode, headers or downloadSettings; no
// host, alpn or packetEncoding in the line.
func xhttpProblems(link string) []string {
	u, err := url.Parse(link)
	if err != nil {
		return []string{err.Error()}
	}
	q := u.Query()
	var out []string
	for key, want := range map[string]string{"type": "xhttp", "security": "reality", "mode": "stream-one", "flow": render.RealityFlow} {
		if q.Get(key) != want || len(q[key]) != 1 {
			out = append(out, key+"="+q.Get(key)+", want "+want)
		}
	}
	if !xhttpPath.MatchString(q.Get("path")) || !strings.Contains(u.RawQuery, "path=%2F") {
		out = append(out, "path "+q.Get("path"))
	}
	for _, key := range []string{"host", "alpn", "packetEncoding", "headerType", "serviceName"} {
		if q.Has(key) {
			out = append(out, "has "+key)
		}
	}
	if len(q["extra"]) != 1 {
		return append(out, "extra not once")
	}
	var extra map[string]json.RawMessage
	if err := json.Unmarshal([]byte(q.Get("extra")), &extra); err != nil {
		return append(out, "extra is not a JSON object: "+err.Error())
	}
	var keys []string
	for k := range extra {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	if !slices.Equal(keys, []string{"xPaddingBytes", "xmux"}) {
		out = append(out, "extra's keys "+strings.Join(keys, ","))
	}
	var xmux map[string]any
	_ = json.Unmarshal(extra["xmux"], &xmux)
	want := map[string]any{"maxConnections": 2.0, "maxConcurrency": 0.0, "cMaxReuseTimes": 0.0,
		"hMaxRequestTimes": "600-900", "hMaxReusableSecs": "1800-3000", "hKeepAlivePeriod": 45.0}
	if len(xmux) != len(want) {
		out = append(out, "xmux "+string(extra["xmux"]))
	}
	for k, v := range want {
		if xmux[k] != v {
			out = append(out, "xmux "+k)
		}
	}
	if string(extra["xPaddingBytes"]) != `"100-1000"` {
		out = append(out, "xPaddingBytes "+string(extra["xPaddingBytes"]))
	}
	return out
}

// XHTTP form A's line (spec/xhttp-a-v1.md §12.1): REALITY's with its own
// keys and shortId, over XHTTP with its path, stream-one and extra; next
// with the next keys, path and name. Only for a client that takes it
// (Model.XHTTP): never in a user's export. In the order of the services,
// after the REALITY it was added beside.
func TestXHTTPLink(t *testing.T) {
	ctx, st := xhttpSub(t)
	m, err := render.Collect(ctx, st)
	if err != nil {
		t.Fatal(err)
	}
	export, err := sub.Profiles(m, m.Users[0])
	if err != nil || len(export) != 1 || export[0].Name != "r" {
		t.Fatalf("without the word: %+v %v", export, err)
	}
	m.XHTTP = true
	profiles, err := sub.DeviceProfiles(m, m.Users[0], testDevice)
	if err != nil || len(profiles) != 2 || profiles[0].Name != "r" || profiles[1].Name != "x" {
		t.Fatalf("with the word: %+v %v", profiles, err)
	}
	r, x := profiles[0], profiles[1]
	for _, link := range []string{x.Link, nextLink(x)} {
		for _, problem := range strictProblems(provision.XHTTPReality, link) {
			t.Errorf("%s\n  %s", problem, link)
		}
	}
	ru, _ := url.Parse(r.Link)
	xu, _ := url.Parse(x.Link)
	rq, xq := ru.Query(), xu.Query()
	// REALITY's parameters, over XHTTP, with keys of its own.
	var rk, xk []string
	for k := range rq {
		rk = append(rk, k)
	}
	for k := range xq {
		xk = append(xk, k)
	}
	rk = append(rk, "path", "mode", "extra")
	slices.Sort(rk)
	slices.Sort(xk)
	if !slices.Equal(rk, xk) {
		t.Fatalf("parameters %v, REALITY's and path, mode, extra %v", xk, rk)
	}
	for _, k := range []string{"pbk", "pqv", "encryption", "sni"} {
		if rq.Get(k) == xq.Get(k) {
			t.Errorf("%s as REALITY's: %s", k, xq.Get(k))
		}
	}
	xs, _ := st.ServiceByName(ctx, "x")
	if xu.Host != "203.0.113.7:443" || xu.Fragment != "x" || xq.Get("sni") != provision.SiteName(xs) || xq.Get("fp") != "chrome" ||
		xu.User.Username() != m.Creds[xs.ID][m.Users[0].ID] || !strings.HasPrefix(xq.Get("encryption"), "mlkem768x25519plus.native.0rtt.") {
		t.Fatalf("line %s", x.Link)
	}
	// The next set: its path and name, and REALITY's other keys.
	nu, _ := url.Parse(nextLink(x))
	nq := nu.Query()
	if nq.Get("path") == xq.Get("path") || nq.Get("pbk") == xq.Get("pbk") || nq.Get("sni") == xq.Get("sni") || x.Next.From == 0 {
		t.Fatalf("next %s", nextLink(x))
	}
	t.Logf("form A's line:\n%s", x.Link)

	// Through a relay by its name (relay-names-v1 §8): with the word only.
	m.XHTTP = false
	plain, _ := sub.DeviceProfiles(m, m.Users[0], testDevice)
	for i := range plain {
		plain[i].Via = []string{"r1"}
	}
	if err := sub.ViaLinks(m, m.Users[0], testDevice, plain, func(string) bool { return true }); err != nil || len(plain) != 1 {
		t.Fatal(err)
	}
	m.XHTTP = true
	for i := range profiles {
		profiles[i].Via = []string{"r1"}
	}
	if err := sub.ViaLinks(m, m.Users[0], testDevice, profiles, func(string) bool { return true }); err != nil {
		t.Fatal(err)
	}
	via, ok := profiles[1].ViaLinks["r1"]
	if !ok {
		t.Fatalf("no line through the relay: %+v", profiles[1])
	}
	vu, _ := url.Parse(via)
	if vu.Query().Get("sni") != vu.Hostname() || vu.Query().Get("niko-ip") != "198.51.100.20" || vu.Query().Get("path") != xq.Get("path") {
		t.Fatalf("through the relay %s", via)
	}
	for _, problem := range xhttpProblems(via) {
		t.Errorf("through the relay: %s\n  %s", problem, via)
	}

	// Not while the node does not serve it: no enabled REALITY of its site.
	if err := st.SetServiceEnabled(ctx, "r", false); err != nil {
		t.Fatal(err)
	}
	if m, err = render.Collect(ctx, st); err != nil {
		t.Fatal(err)
	}
	m.XHTTP = true
	if p, err := sub.DeviceProfiles(m, m.Users[0], testDevice); err != nil || len(p) != 0 {
		t.Fatalf("without REALITY: %+v %v", p, err)
	}
}

// xhttpSub is a node with REALITY and form A, a rotation of both
// published, a relay with its bundle, and alice on both.
func xhttpSub(t *testing.T) (context.Context, *store.Store) {
	t.Helper()
	f := setup(t)
	ctx := context.Background()
	st := f.st
	var ids []int64
	for _, s := range [][2]string{{"reality", "r"}, {provision.XHTTPReality, "x"}} {
		svc, err := provision.CreateService(ctx, st, store.Service{Kind: s[0], Name: s[1], Enabled: true})
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, svc.ID)
	}
	if err := st.SetUserServices(ctx, "alice", ids); err != nil {
		t.Fatal(err)
	}
	if _, err := provision.SetServiceOption(ctx, st, "x", "rotate_sni", "on"); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	day := 24 * time.Hour
	epoch := provision.RealityEpoch{Period: 90 * day, Lead: 3 * day, Prepare: day}
	for _, name := range []string{"r", "x"} {
		if err := provision.RequestRotation(ctx, st, name, now.Add(26*day), epoch.Lead, false); err != nil {
			t.Fatal(err)
		}
	}
	// A wildcard certificate: the next name is covered at once.
	site, _ := st.ServiceByName(ctx, "site")
	keyDER, certDER, _ := provision.SelfSigned("*.example.com")
	st.SetServiceSecret(ctx, site.ID, provision.SecretTLSChain, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER}))
	st.SetServiceSecret(ctx, site.ID, provision.SecretTLSKey, keyDER)
	resolves := func(context.Context, string) error { return nil }
	for range 2 {
		if _, err := provision.RotateReality(ctx, st, now.Add(26*day), epoch, resolves, nil); err != nil {
			t.Fatal(err)
		}
	}
	x, _ := st.ServiceByName(ctx, "x")
	if st := provision.ParseRealityState(x); st.NextFrom == 0 || st.SNINext == "" {
		t.Fatalf("form A's rotation %+v", st)
	}
	if _, err := st.CreateRelay(ctx, "r1", netip.MustParseAddr("198.51.100.20")); err != nil {
		t.Fatal(err)
	}
	if err := st.SetRelayCertPin(ctx, "r1", "pin"); err != nil {
		t.Fatal(err)
	}
	render.Collect(ctx, st) // the credentials
	return ctx, st
}

// The subscription's request names the words the client takes
// (X-Raycontrol-Features): form A's line only to one that says xhttp,
// whatever else it says; unknown words do not matter (§12.3).
func TestSubscriptionXHTTPWord(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	var ids []int64
	for _, s := range [][2]string{{"reality", "r"}, {provision.XHTTPReality, "x"}} {
		svc, err := provision.CreateService(ctx, f.st, store.Service{Kind: s[0], Name: s[1], Enabled: true})
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, svc.ID)
	}
	dns, _ := f.st.ServiceByName(ctx, "dns")
	if err := f.st.SetUserServices(ctx, "alice", append([]int64{dns.ID}, ids...)); err != nil {
		t.Fatal(err)
	}
	render.Collect(ctx, f.st)
	srv := &sub.Server{Store: f.st, Keys: f.keys, Log: quiet(), Requests: &sub.Requests{}}
	for features, want := range map[string]bool{
		"": false, "names": false, "xhttp": true, "names,xhttp": true, " xhttp , other": true, "xhttpx": false, "XHTTP": false,
		strings.Repeat("x", 600) + ",xhttp": false, // past 512 bytes: no word at all
	} {
		req := httptest.NewRequest(http.MethodGet, sub.Path, nil)
		req.Header.Set(sub.DeviceHeader, f.device.ID)
		req.Header.Set("Authorization", sub.AuthToken(f.key, time.Now().Unix()/60))
		if features != "" {
			req.Header.Set(clientver.FeaturesHeader, features)
		}
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("%q: %d", features, rec.Code)
		}
		var env sub.Envelope
		if err := json.NewDecoder(rec.Body).Decode(&env); err != nil {
			t.Fatal(err)
		}
		p, err := sub.Verify(env, f.keys.PublicJSON())
		if err != nil {
			t.Fatal(err)
		}
		var names []string
		for _, pr := range p.Profiles {
			names = append(names, pr.Name)
		}
		wantNames := []string{"dns", "r"}
		if want {
			wantNames = append(wantNames, "x")
		}
		if !slices.Equal(names, wantNames) {
			t.Errorf("%.20q: profiles %v, want %v", features, names, wantNames)
		}
	}
}

// Form A's profile comes after the REALITY profiles of its site whatever
// the services' IDs (R4: REALITY first): with its REALITY disabled and
// another added after it, form A still follows that one. The others keep
// their order.
func TestXHTTPProfileOrder(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	var ids []int64
	for _, s := range [][2]string{{"reality", "r1"}, {provision.XHTTPReality, "x"}, {"reality", "r2"}} {
		svc, err := provision.CreateService(ctx, f.st, store.Service{Kind: s[0], Name: s[1], Enabled: true})
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, svc.ID)
	}
	dns, _ := f.st.ServiceByName(ctx, "dns")
	if err := f.st.SetUserServices(ctx, "alice", append(ids, dns.ID)); err != nil {
		t.Fatal(err)
	}
	names := func() []string {
		t.Helper()
		m, err := render.Collect(ctx, f.st)
		if err != nil {
			t.Fatal(err)
		}
		m.XHTTP = true
		profiles, err := sub.DeviceProfiles(m, m.Users[0], testDevice)
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, p := range profiles {
			out = append(out, p.Name)
		}
		return out
	}
	if got := names(); !slices.Equal(got, []string{"dns", "r1", "r2", "x"}) {
		t.Fatalf("profiles %v", got)
	}
	if err := f.st.SetServiceEnabled(ctx, "r1", false); err != nil {
		t.Fatal(err)
	}
	if got := names(); !slices.Equal(got, []string{"dns", "r2", "x"}) {
		t.Fatalf("with r1 off: %v", got)
	}
}
