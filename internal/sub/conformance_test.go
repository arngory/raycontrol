package sub_test

import (
	"context"
	"encoding/base64"
	"encoding/pem"
	"net/netip"
	"net/url"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/arngory/raycontrol/internal/provision"
	"github.com/arngory/raycontrol/internal/render"
	"github.com/arngory/raycontrol/internal/store"
	"github.com/arngory/raycontrol/internal/sub"
)

// TestLinksForStrictClient checks every link the node hands out against the
// rules Niko 1.26 parses subscription lines by (RAYCONTROL.md §22,
// subscription-v1.md §4): a line that breaks one is dropped by the client
// without a word, so a mismatch has to fail here, before a node release.
// All kinds of services, the DNS tunnels with their modes and spare zones,
// and the next links of a rotation, which a client switches to unattended.
// The client's golden links (shared/golden/links, parsed by its Kotlin and
// its Go) take their inputs from here: a change to a link's form or to
// Niko's parameters goes to the client with its PR's number.
func TestLinksForStrictClient(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "rayd.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if _, err := provision.Init(ctx, st, provision.Options{Host: "203.0.113.7", Domain: "example.com"}); err != nil {
		t.Fatal(err)
	}
	kinds := []struct{ kind, name, settings string }{
		{"reality", "reality", ""}, // self-steal: brings the site
		// XHTTP form A beside it (spec/xhttp-a-v1.md §12), for a client
		// that says xhttp (Model.XHTTP below).
		{provision.XHTTPReality, "xhttp", ""},
		{"reality", "reality-foreign", `{"target":"www.example.org:443","sni":"www.example.org"}`},
		{"hy2-masq", "hy2", ""},
		{"hy2-obfs", "hy2o", ""},
		{"naive", "naive", ""},
		{"naive", "naive-icmp", `{"icmp":true}`},
		{"naive", "naive-udp", `{"udp":true}`},
		// udp=on without a UDP port: naive-quic cannot be reached.
		{"naive", "naive-udp-tcp", `{"udp":true,"ports":["tcp/443"]}`},
		{"doh", "doh", ""},
		{"dnstt", "dns", ""},
		{"dnstt", "dns-spare", `{"spare_zones":2}`},
		{"masterdns", "mdns", `{"auth":"optional","seal":"optional"}`},
		{"masterdns", "mdns-strict", `{"auth":"required","seal":"required","spare_zones":["s.example.net","u.example.org"]}`},
		{"yggdrasil", "ygg", ""},
		{"slipstream", "slip", ""},
	}
	var ids []int64
	for _, k := range kinds {
		svc, err := provision.CreateService(ctx, st, store.Service{Kind: k.kind, Name: k.name, Enabled: true, Settings: k.settings})
		if err != nil {
			t.Fatalf("%s: %v", k.kind, err)
		}
		ids = append(ids, svc.ID)
	}
	// The site's certificate: the services behind it are handed out then.
	site, err := st.ServiceByName(ctx, "site")
	if err != nil {
		t.Fatal(err)
	}
	// A wildcard: it covers the names naive moves to.
	keyDER, certDER, err := provision.SelfSigned("*.example.com")
	if err != nil {
		t.Fatal(err)
	}
	st.SetServiceSecret(ctx, site.ID, provision.SecretTLSChain, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER}))
	st.SetServiceSecret(ctx, site.ID, provision.SecretTLSKey, keyDER)
	// And the key after it, as the certificate manager makes it: the lines
	// under the site carry the pins of both (cert-pin-v1 §2).
	if made, err := provision.EnsureSiteNextKey(ctx, st, site.ID, time.Now()); err != nil || !made {
		t.Fatalf("next key: %v %v", made, err)
	}
	sitePin, err := provision.SPKIPin(certDER)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.CreateUser(ctx, store.User{Name: "alice", Enabled: true}); err != nil {
		t.Fatal(err)
	}
	if err := st.SetUserServices(ctx, "alice", ids); err != nil {
		t.Fatal(err)
	}

	// A rotation under way: new credentials published, new REALITY keys
	// (with a new name for the self-steal one), and a new name for one
	// naive (R4-42), with the next password in that line.
	now := time.Now()
	day := 24 * time.Hour
	render.Collect(ctx, st) // makes the credentials
	if _, err := st.RotateCredentials(ctx, now.Add(28*day), store.Rotation{Period: 30 * day, Lead: 3 * day, Grace: 2 * day}, render.NewUUID); err != nil {
		t.Fatal(err)
	}
	epoch := provision.RealityEpoch{Period: 90 * day, Lead: 3 * day, Prepare: day}
	for _, name := range []string{"reality", "xhttp", "reality-foreign", "naive"} {
		if err := provision.RequestRotation(ctx, st, name, now.Add(26*day), epoch.Lead, false); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := provision.RotateReality(ctx, st, now.Add(26*day), epoch, nil, nil); err != nil {
		t.Fatal(err)
	}
	// A relay with its bundle: names for the services whose server name is
	// the node's (relay-names-v1 §3), for the links through it below.
	if _, err := st.CreateRelay(ctx, "r1", netip.MustParseAddr("198.51.100.20")); err != nil {
		t.Fatal(err)
	}
	if err := st.SetRelayCertPin(ctx, "r1", "pin"); err != nil {
		t.Fatal(err)
	}

	m, err := render.Collect(ctx, st)
	if err != nil {
		t.Fatal(err)
	}
	m.XHTTP = true
	profiles, err := sub.DeviceProfiles(m, m.Users[0], testDevice)
	if err != nil {
		t.Fatal(err)
	}
	// Every kind is handed out: a kind that silently goes missing fails too.
	byName := map[string]sub.Profile{}
	for _, p := range profiles {
		byName[p.Name] = p
	}
	for _, k := range kinds {
		p, ok := byName[k.name]
		if !ok {
			t.Errorf("%s (%s) has no profile", k.name, k.kind)
			continue
		}
		if p.Next == nil {
			t.Errorf("%s (%s): no next link while rotating", k.name, k.kind)
		}
		for _, link := range []string{p.Link, nextLink(p)} {
			if link == "" {
				continue
			}
			for _, problem := range strictProblems(k.kind, link) {
				t.Errorf("%s (%s): %s\n  %s", k.name, k.kind, problem, link)
			}
		}
	}
	// naive's next name (subscription-v1 §3): the next line of the naive that
	// moves is the line under its new sni; the other's keeps its name.
	for name, moves := range map[string]bool{"naive": true, "naive-icmp": false} {
		svc, _ := st.ServiceByName(ctx, name)
		ns := provision.ParseNaiveState(svc)
		cur, _ := url.Parse(byName[name].Link)
		next, _ := url.Parse(nextLink(byName[name]))
		want := ns.SNI
		if moves {
			want = ns.SNINext
		}
		if cur.Query().Get("sni") != ns.SNI || next.Query().Get("sni") != want || (ns.NextFrom != 0) != moves {
			t.Errorf("%s: sni %s, next %s, want %s (%+v)", name, cur.Query().Get("sni"), next.Query().Get("sni"), want, ns)
		}
	}
	// ICMP (icmp-v1 §1): icmp=1 on the naive that carries it, and only there.
	for name, want := range map[string]bool{"naive": false, "naive-icmp": true} {
		for _, link := range []string{byName[name].Link, nextLink(byName[name])} {
			u, _ := url.Parse(link)
			if u.Query().Has("icmp") != want {
				t.Errorf("%s: icmp=1 %v, want %v: %s", name, u.Query().Has("icmp"), want, link)
			}
		}
	}
	// UDP datagrams (naive-udp-v1 §9.1): udp=1 on the naive that carries
	// them and has a UDP port, and only there; uot=2 stays on all
	// (strictProblems).
	for name, want := range map[string]bool{"naive": false, "naive-icmp": false, "naive-udp": true, "naive-udp-tcp": false} {
		for _, link := range []string{byName[name].Link, nextLink(byName[name])} {
			u, _ := url.Parse(link)
			if u.Query().Has("udp") != want {
				t.Errorf("%s: udp=1 %v, want %v: %s", name, u.Query().Has("udp"), want, link)
			}
		}
	}
	// cert-pin-v1 §2: the lines served with the site's certificate carry
	// its two pins, the leaf's first, the current link and the next one
	// alike; hy2-obfs keeps its one pin and pinSHA256; no other line has
	// niko-pin.
	pinned := map[string]int{"hy2": 2, "naive": 2, "naive-icmp": 2, "naive-udp": 2, "naive-udp-tcp": 2, "doh": 2, "hy2o": 1}
	for _, k := range kinds {
		for _, link := range []string{byName[k.name].Link, nextLink(byName[k.name])} {
			u, _ := url.Parse(link)
			pins := strings.Split(u.Query().Get("niko-pin"), ",")
			if !u.Query().Has("niko-pin") {
				pins = nil
			}
			if len(pins) != pinned[k.name] {
				t.Errorf("%s (%s): %d pins, want %d: %s", k.name, k.kind, len(pins), pinned[k.name], link)
				continue
			}
			if len(pins) == 2 && pins[0] != sitePin {
				t.Errorf("%s (%s): the first pin %s is not the leaf's %s", k.name, k.kind, pins[0], sitePin)
			}
			if u.Query().Has("pinSHA256") != (k.kind == "hy2-obfs") {
				t.Errorf("%s (%s): pinSHA256 present %v: %s", k.name, k.kind, u.Query().Has("pinSHA256"), link)
			}
		}
	}
	// The DNS tunnels' parameters are there to be checked.
	for name, keys := range map[string][]string{
		"dns-spare":   {"niko-dnsauth", "niko-dnsseal", "niko-dns-spare"},
		"mdns":        {"niko-dnsauth", "niko-mdseal"},
		"mdns-strict": {"niko-dnsauth", "niko-mdseal", "niko-dns-spare"},
		"slip":        {"niko-dnsauth", "niko-slip"},
	} {
		u, _ := url.Parse(byName[name].Link)
		for _, key := range keys {
			if !u.Query().Has(key) {
				t.Errorf("%s: no %s in %s", name, key, byName[name].Link)
			}
		}
	}
	// Links by name (names-v1 §4), for a client that says it resolves
	// names: the same lines, the next ones too, with a name in the host
	// (the line's sni when it is one of the node's, else the node's own
	// name) and the node's address in niko-ip. DNS tunnels name no host.
	m.ByName = true
	named, err := sub.DeviceProfiles(m, m.Users[0], testDevice)
	if err != nil {
		t.Fatal(err)
	}
	kindOf := map[string]string{}
	for _, k := range kinds {
		kindOf[k.name] = k.kind
	}
	for _, p := range named {
		for _, link := range []string{p.Link, nextLink(p)} {
			if link == "" {
				continue
			}
			for _, problem := range strictProblems(kindOf[p.Name], link) {
				t.Errorf("%s by name: %s\n  %s", p.Name, problem, link)
			}
			u, _ := url.Parse(link)
			q := u.Query()
			host := u.Hostname()
			switch {
			case u.Host == "inner:1":
				continue
			case kindOf[p.Name] == "yggdrasil":
				peer, _ := url.Parse(strings.SplitN(q.Get("niko-ygg"), ";", 2)[0])
				host = peer.Hostname()
				q.Set("sni", peer.Query().Get("sni"))
			case kindOf[p.Name] == "doh":
				q.Set("sni", host)
			}
			want := q.Get("sni")
			if !strings.HasSuffix(want, ".example.com") || strings.Count(want, ".") != 2 {
				want = m.DNSName
			}
			if host != want || q.Get("niko-ip") != "203.0.113.7" {
				t.Errorf("%s by name: host %q, want %q, niko-ip %q: %s", p.Name, host, want, q.Get("niko-ip"), link)
			}
		}
	}

	// Through the relay by its name (relay-names-v1 §8): for the kinds
	// whose server name is the node's, the line by name with the relay's
	// name as host and sni (DoH: the URL's host) and the relay's address
	// as niko-ip, the next line too, for the same switch; the rest as the
	// line by name. None for the others, nor for a name not ready.
	relayName := map[string]string{}
	for _, rn := range m.RelayNames {
		for _, s := range m.Services {
			if s.ID == rn.Service && rn.Relay == "r1" {
				relayName[s.Name] = rn.Name
			}
		}
	}
	withVia := map[string]bool{"reality": true, "xhttp": true, "hy2": true, "naive": true, "naive-icmp": true, "naive-udp": true, "naive-udp-tcp": true, "doh": true}
	if len(relayName) != len(withVia) {
		t.Fatalf("relay names %v", relayName)
	}
	for i := range named {
		named[i].Via = []string{"r1"} // as addRelays has it
	}
	if err := sub.ViaLinks(m, m.Users[0], testDevice, named, func(string) bool { return false }); err != nil {
		t.Fatal(err)
	}
	for _, p := range named {
		if p.ViaLinks != nil {
			t.Errorf("%s: links through a relay whose name is not ready: %v", p.Name, p.ViaLinks)
		}
	}
	if err := sub.ViaLinks(m, m.Users[0], testDevice, named, func(string) bool { return true }); err != nil {
		t.Fatal(err)
	}
	for _, p := range named {
		if !withVia[p.Name] {
			if p.ViaLinks != nil || p.Next != nil && p.Next.ViaLinks != nil {
				t.Errorf("%s: links through the relay by a name it has not: %v", p.Name, p.ViaLinks)
			}
			continue
		}
		if p.Next == nil || len(p.ViaLinks) != 1 || len(p.Next.ViaLinks) != 1 {
			t.Errorf("%s: links through the relay %v, next %+v", p.Name, p.ViaLinks, p.Next)
			continue
		}
		for own, via := range map[string]string{p.Link: p.ViaLinks["r1"], p.Next.Link: p.Next.ViaLinks["r1"]} {
			for _, problem := range strictProblems(kindOf[p.Name], via) {
				t.Errorf("%s through the relay: %s\n  %s", p.Name, problem, via)
			}
			o, _ := url.Parse(own)
			v, _ := url.Parse(via)
			oq, vq := o.Query(), v.Query()
			sni := vq.Get("sni")
			if kindOf[p.Name] == "doh" {
				sni = v.Hostname()
			}
			if v.Hostname() != relayName[p.Name] || sni != relayName[p.Name] || vq.Get("niko-ip") != "198.51.100.20" {
				t.Errorf("%s through the relay: host %s, sni %s, niko-ip %s, want %s: %s", p.Name, v.Hostname(), sni, vq.Get("niko-ip"), relayName[p.Name], via)
			}
			for _, k := range []string{"sni", "niko-ip"} {
				oq.Del(k)
				vq.Del(k)
			}
			if o.Scheme != v.Scheme || o.User.String() != v.User.String() || o.Port() != v.Port() || o.Fragment != v.Fragment ||
				o.Path != v.Path || oq.Encode() != vq.Encode() {
				t.Errorf("%s through the relay is not its line by name but for the host:\n  %s\n  %s", p.Name, own, via)
			}
		}
	}
}

// The DNS parameters' rules catch what the client would drop.
func TestDNSProblems(t *testing.T) {
	good := url.Values{"niko-dns": {"masterdns;;m.example.com;5"}, "niko-dnskey": {"k"}, "niko-mdseal": {"v1;required"},
		"niko-dnsauth": {"v1"}, "niko-dns-spare": {"a.example.net,b.example.org"}}
	if p := dnsProblems("masterdns", good); len(p) != 0 {
		t.Fatalf("good line: %v", p)
	}
	for key, bad := range map[string]string{
		"niko-mdseal":    "v1;strict",
		"niko-dnsauth":   "v2",
		"niko-dnsseal":   "v1;AAAA",
		"niko-dns-spare": "a.example.net,m.example.com",
	} {
		q := url.Values{}
		for k, v := range good {
			q[k] = v
		}
		q.Set(key, bad)
		if p := dnsProblems("masterdns", q); len(p) == 0 {
			t.Errorf("%s=%s passed", key, bad)
		}
	}
	for _, spares := range []string{"a.example.net,a.example.net", "A.example.net", "a.example.net.", "x", "a.ex.net,b.ex.net,c.ex.net,d.ex.net,e.ex.net"} {
		if p := dnsProblems("dnstt", url.Values{"niko-dns": {"dnstt;;t.example.com;" + strings.Repeat("ab", 32)}, "niko-dns-spare": {spares}}); len(p) == 0 {
			t.Errorf("niko-dns-spare=%s passed", spares)
		}
	}
	if p := dnsProblems("reality", url.Values{"niko-mdseal": {"v1"}}); len(p) == 0 {
		t.Error("niko-mdseal on a REALITY line passed")
	}
	pin := base64.RawURLEncoding.EncodeToString(make([]byte, 32))
	slip := url.Values{"niko-dns": {"slipstream;;s.example.com;7"}, "niko-svc": {"7"}, "niko-dnsauth": {"v1"},
		"niko-slip": {"v1;" + pin + ";abcdefgh2;quiet.dev"}}
	if p := dnsProblems("slipstream", slip); len(p) != 0 {
		t.Fatalf("good slipstream line: %v", p)
	}
	for _, c := range [][2]string{
		{"niko-dns", "slipstream;;s.example.com;8"}, // not the line's service
		{"niko-dns", "slipstream;;" + strings.Repeat("a", 50) + "." + strings.Repeat("b", 50) + "." + strings.Repeat("c", 21) + ".example.com;7"}, // 135 characters: past Niko 1.67's 134
		{"niko-dns", "slipstream;x;s.example.com;7"},
		{"niko-dnsauth", ""},
		{"niko-slip", "v1;" + pin + ";picoquic_sample;quiet.dev"},
		{"niko-dns-spare", "a.example.net"},
	} {
		key, bad := c[0], c[1]
		q := url.Values{}
		for k, v := range slip {
			q[k] = v
		}
		if bad == "" {
			q.Del(key)
		} else {
			q.Set(key, bad)
		}
		if p := dnsProblems("slipstream", q); len(p) == 0 {
			t.Errorf("slipstream %s=%q passed", key, bad)
		}
	}
	for _, v := range []string{"v2;" + pin + ";abcdefgh;quiet.dev", "v1;AAAA;abcdefgh;quiet.dev", "v1;" + pin + ";abcdefgh;quiet", "v1;" + pin + ";abcdefgh"} {
		q := url.Values{}
		for k, vv := range slip {
			q[k] = vv
		}
		q.Set("niko-slip", v)
		if p := dnsProblems("slipstream", q); len(p) == 0 {
			t.Errorf("niko-slip=%s passed", v)
		}
	}
}

func nextLink(p sub.Profile) string {
	if p.Next == nil {
		return ""
	}
	return p.Next.Link
}

// strictProblems lists what Niko 1.26's strict parser holds against a line.
func strictProblems(kind, link string) []string {
	var out []string
	u, err := url.Parse(link)
	if err != nil {
		return []string{"does not parse: " + err.Error()}
	}
	q := u.Query()
	allowed := []string{"vless", "hysteria2", "naive+https", "naive+quic", "https"}
	if !slices.Contains(allowed, u.Scheme) {
		out = append(out, "scheme "+u.Scheme+" is not one of "+strings.Join(allowed, ", "))
	}
	if u.Scheme == "https" && kind != "doh" {
		out = append(out, "https:// is for DoH only")
	}
	for key := range q {
		if k := strings.ToLower(key); k == "insecure" || k == "allowinsecure" {
			out = append(out, "has "+key+" (any value is refused)")
		}
	}
	switch u.Scheme {
	case "vless":
		if e := q.Get("encryption"); e == "" || e == "none" {
			out = append(out, "VLESS without encryption")
		}
		if q.Get("security") == "reality" && (q.Get("pqv") == "" || q.Get("pbk") == "") {
			out = append(out, "REALITY without pqv or pbk")
		}
	case "hysteria2":
		if q.Get("obfs") != "" && q.Get("niko-pin") == "" {
			out = append(out, "hy2 with obfs but no niko-pin")
		}
		// The pinned niko-server answers right after the dial (§4).
		if q.Get("niko-ack") != "1" {
			out = append(out, "hy2 without niko-ack=1")
		}
		// hy2-masq stays on 443, hy2-obfs goes over the slot ports (spa-v2 §11).
		if got, masq := q.Get("niko-port"), q.Get("obfs") == ""; masq && (got != "fixed" || u.Port() != "443") || !masq && q.Has("niko-port") {
			out = append(out, "hy2 on port "+u.Port()+" with niko-port="+got+", obfs="+q.Get("obfs"))
		}
	case "naive+https", "naive+quic":
		// The node's address in the host: the name goes in sni.
		if q.Get("sni") == "" {
			out = append(out, "naive without sni")
		}
		// UDP over TCP v2 (naive-uot-v1 §1): the node carries it.
		if q.Get("uot") != "2" {
			out = append(out, "naive without uot=2")
		}
		// ICMP (icmp-v1 §1): 1 or absent.
		if q.Has("icmp") && q.Get("icmp") != "1" {
			out = append(out, "naive with icmp="+q.Get("icmp")+", not 1")
		}
		// UDP datagrams (naive-udp-v1 §9.1): 1 or absent; Niko 1.45.0 and
		// every release before skip it.
		if q.Has("udp") && q.Get("udp") != "1" {
			out = append(out, "naive with udp="+q.Get("udp")+", not 1")
		}
		// The client ignores these; the node must not rely on them.
		for _, key := range []string{"cert", "extra-headers"} {
			if q.Has(key) {
				out = append(out, "naive with "+key+", which the client ignores")
			}
		}
	}
	if q.Get("niko-node") == "" || q.Get("niko-svc") == "" {
		out = append(out, "no niko-node or niko-svc")
	}
	if kind == provision.XHTTPReality || q.Get("type") == "xhttp" {
		out = append(out, xhttpProblems(link)...)
	}
	out = append(out, pinProblems(kind, q)...)
	return append(out, dnsProblems(kind, q)...)
}

// pinProblems lists what the client holds against niko-pin
// (subscription-v1 §4, cert-pin-v1 §2): only on lines whose TLS the client
// checks itself (Hysteria2, naive, DoH); a list through "," of base64url
// without padding, 32 bytes each, no pin twice; one pin for hy2-obfs, three
// at most elsewhere (the leaf's key, the next one and, for an hour after a
// switch, the one before). hy2-masq has no pinSHA256: that names one
// certificate, and the site's is renewed.
func pinProblems(kind string, q url.Values) []string {
	var out []string
	if q.Has("pinSHA256") && kind != "hy2-obfs" {
		out = append(out, "pinSHA256 on a "+kind+" line")
	}
	if !q.Has("niko-pin") {
		return out
	}
	if !slices.Contains([]string{"hy2-masq", "hy2-obfs", "naive", "doh"}, kind) {
		return append(out, "niko-pin on a "+kind+" line")
	}
	pins := strings.Split(q.Get("niko-pin"), ",")
	if most := map[bool]int{true: 1, false: 3}[kind == "hy2-obfs"]; len(pins) > most {
		out = append(out, "niko-pin with "+strconv.Itoa(len(pins))+" pins")
	}
	var seen []string
	for _, p := range pins {
		if b, err := base64.RawURLEncoding.DecodeString(p); err != nil || len(b) != 32 || slices.Contains(seen, p) {
			out = append(out, "niko-pin "+q.Get("niko-pin"))
			break
		}
		seen = append(seen, p)
	}
	return out
}

// The pin's rules catch what the client would drop.
func TestPinProblems(t *testing.T) {
	a := base64.RawURLEncoding.EncodeToString(make([]byte, 32))
	b := base64.RawURLEncoding.EncodeToString(append(make([]byte, 31), 1))
	for _, c := range []struct {
		kind, pin string
		bad       bool
	}{
		{"naive", a + "," + b, false},
		{"hy2-masq", a + "," + b, false},
		{"doh", a, false},
		{"hy2-obfs", a, false},
		{"hy2-obfs", a + "," + b, true},
		{"naive", a + "," + a, true},
		{"naive", a + "," + b + "," + base64.RawURLEncoding.EncodeToString(append(make([]byte, 31), 2)), false},
		{"naive", a + "," + b + "," + base64.RawURLEncoding.EncodeToString(append(make([]byte, 31), 2)) + "," +
			base64.RawURLEncoding.EncodeToString(append(make([]byte, 31), 3)), true},
		{"hy2-masq", a + "," + b + "," + a, true},
		{"naive", a + ",", true},
		{"naive", a + "=", true},
		{"naive", base64.StdEncoding.EncodeToString(append(make([]byte, 31), 0xfb)), true}, // padded, and not the URL alphabet
		{"naive", base64.RawURLEncoding.EncodeToString(make([]byte, 20)), true},
		{"reality", a, true},
		{"yggdrasil", a, true},
	} {
		if p := pinProblems(c.kind, url.Values{"niko-pin": {c.pin}}); (len(p) != 0) != c.bad {
			t.Errorf("%s niko-pin=%s: %v", c.kind, c.pin, p)
		}
	}
	if p := pinProblems("hy2-masq", url.Values{"niko-pin": {a}, "pinSHA256": {"00"}}); len(p) == 0 {
		t.Error("pinSHA256 on hy2-masq passed")
	}
}

// dnsProblems lists what the client holds against a DNS tunnel's
// parameters (subscription-v1 §4, mdseal-v1 §6, dnszones-v1 §2): each on
// the lines of its kinds only, in its form; the spare zones DNS names, up
// to 4, apart from the main zone and from each other.
func dnsProblems(kind string, q url.Values) []string {
	var out []string
	for key, kinds := range map[string][]string{
		"niko-dns": {"dnstt", "masterdns", "slipstream"}, "niko-dnsauth": {"dnstt", "masterdns", "slipstream"},
		"niko-dns-spare": {"dnstt", "masterdns"}, "niko-dnsseal": {"dnstt"}, "niko-dnskey": {"masterdns"}, "niko-mdseal": {"masterdns"},
		"niko-slip": {"slipstream"},
	} {
		if q.Has(key) && !slices.Contains(kinds, kind) {
			out = append(out, key+" on a "+kind+" line")
		}
	}
	if kind != "dnstt" && kind != "masterdns" && kind != "slipstream" {
		return out
	}
	f := strings.Split(q.Get("niko-dns"), ";")
	if len(f) != 4 || f[0] != kind || !dnsName.MatchString(f[2]) || f[3] == "" {
		return append(out, "niko-dns "+q.Get("niko-dns"))
	}
	if kind == "slipstream" {
		// slipstream-v1 §4: the zone (at most 134 characters, Niko 1.67) and
		// the line's service; the pin, ALPN and name; signed always.
		if len(f[2]) > provision.MaxSlipstreamZoneLong || f[3] != q.Get("niko-svc") || f[1] != "" {
			out = append(out, "niko-dns "+q.Get("niko-dns"))
		}
		if q.Get("niko-dnsauth") != "v1" {
			out = append(out, "slipstream without niko-dnsauth=v1")
		}
		s := strings.Split(q.Get("niko-slip"), ";")
		if len(s) != 4 || s[0] != "v1" {
			return append(out, "niko-slip "+q.Get("niko-slip"))
		}
		if b, err := base64.RawURLEncoding.DecodeString(s[1]); err != nil || len(b) != 32 {
			out = append(out, "niko-slip pin "+s[1])
		}
		if !regexp.MustCompile(`^[a-z0-9]{8,12}$`).MatchString(s[2]) || !regexp.MustCompile(`^[a-z][a-z0-9]{2,9}\.[a-z]{2,6}$`).MatchString(s[3]) {
			out = append(out, "niko-slip ALPN or name "+s[2]+" "+s[3])
		}
	}
	if q.Has("niko-dnsauth") && q.Get("niko-dnsauth") != "v1" {
		out = append(out, "niko-dnsauth "+q.Get("niko-dnsauth"))
	}
	if q.Has("niko-dnsseal") {
		k, ok := strings.CutPrefix(q.Get("niko-dnsseal"), "v1;")
		if b, err := base64.RawURLEncoding.DecodeString(k); !ok || err != nil || len(b) != 32 {
			out = append(out, "niko-dnsseal "+q.Get("niko-dnsseal"))
		}
	}
	if v := q.Get("niko-mdseal"); q.Has("niko-mdseal") && v != "v1" && v != "v1;required" {
		out = append(out, "niko-mdseal "+v)
	}
	if kind == "masterdns" && q.Get("niko-dnskey") == "" {
		out = append(out, "masterdns without niko-dnskey")
	}
	if q.Has("niko-dns-spare") {
		spares := strings.Split(q.Get("niko-dns-spare"), ",")
		if len(spares) > 4 {
			out = append(out, "niko-dns-spare with more than 4 zones")
		}
		seen := []string{f[2]}
		for _, z := range spares {
			if !dnsName.MatchString(z) || slices.Contains(seen, z) {
				out = append(out, "niko-dns-spare zone "+z)
			}
			seen = append(seen, z)
		}
	}
	return out
}

// dnsName is a zone as links carry it: a DNS name of two labels or more,
// lower case, without the final dot.
var dnsName = regexp.MustCompile(`^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
