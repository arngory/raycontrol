package api

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"testing"

	"connectrpc.com/connect"

	nodev1 "github.com/arngory/raycontrol/internal/gen/raycontrol/node/v1"
	perimeterv1 "github.com/arngory/raycontrol/internal/gen/raycontrol/perimeter/v1"
	"github.com/arngory/raycontrol/internal/provision"
	"github.com/arngory/raycontrol/internal/render"
	"github.com/arngory/raycontrol/internal/store"
	"github.com/arngory/raycontrol/internal/sub"
)

// Two services of every kind (user-services-v1 §5): made through the API,
// rendered, deployed, in the perimeter and in the subscription side by
// side, sharing no socket, file, unit, user, name, zone, port range or
// secret; or the second refused as it is made, with the reason of the
// spec's table. A new kind fails here until it is one or the other.
func TestTwoOfEachKind(t *testing.T) {
	srv, sock, _ := startServer(t)
	srv.Paths = render.DefaultPaths
	ctx := context.Background()
	c := NewUnixClient(sock)
	create := func(kind, name, settings string) error {
		_, err := c.CreateService(ctx, connect.NewRequest(&nodev1.CreateServiceRequest{Kind: kind, Name: name, SettingsJson: settings}))
		return err
	}
	// The kinds a node has one of, and those this version does not deploy.
	single := []string{"inner", "subscription", "api"}
	undeployed := []string{"olcrtc", "openflux"}
	kinds := store.ServiceKinds
	// The sites first: the second REALITY takes the second of them, and
	// the services beside it on TCP 443 as well.
	order := append([]string{"site"}, slices.DeleteFunc(slices.Clone(kinds), func(k string) bool { return k == "site" })...)
	settings := map[string]string{"ssh": `{"ports":["tcp/2222"]}`}
	for _, k := range []string{"reality", "xhttp-reality", "hy2-masq", "naive", "doh", "yggdrasil"} {
		settings[k] = `{"site":"site-b"}`
	}
	settings[provision.XHTTPCDN] = `{"site":"site-b","cdn":"custom","host":"cdn-b.example.net","port":9443,"origin_port":443,"ranges":["198.51.100.0/24"]}`
	name := func(kind string, i int) string { return kind + [2]string{"-a", "-b"}[i] }
	for i, second := range []bool{false, true} {
		for _, k := range order {
			s := ""
			if second {
				s = settings[k]
			} else if k == provision.XHTTPCDN {
				s = `{"host":"cdn-a.example.com"}` // the node has no Cloudflare token
			}
			// Made already: the subscription by Init, inner by the first
			// tunnel into it.
			made := second || k == "subscription" || k == "inner"
			err := create(k, name(k, i), s)
			switch {
			case slices.Contains(single, k) && made:
				if connect.CodeOf(err) != connect.CodeInvalidArgument || !strings.Contains(err.Error(), "already, one a node") {
					t.Errorf("a second %s: %v", k, err)
				}
			case err != nil:
				t.Fatalf("%s %s: %v", k, name(k, i), err)
			}
		}
	}
	for _, site := range []string{"site-a", "site-b"} {
		svc, err := srv.Store.ServiceByName(ctx, site)
		if err != nil {
			t.Fatal(err)
		}
		keyDER, certDER, err := provision.SelfSigned("*.example.com")
		if err != nil {
			t.Fatal(err)
		}
		if err := srv.Store.UpdateService(ctx, svc.ID, store.ServiceUpdate{Set: map[string][]byte{provision.SecretTLSKey: keyDER,
			provision.SecretTLSChain: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER})}}); err != nil {
			t.Fatal(err)
		}
	}
	services, err := srv.Store.ListServices(ctx)
	if err != nil {
		t.Fatal(err)
	}
	byName := map[string]store.Service{}
	var data []string
	for _, s := range services {
		byName[s.Name] = s
		if dataKinds[s.Kind] {
			data = append(data, s.Name)
		}
		if want := "site-" + s.Name[len(s.Name)-1:]; provision.SiteOf(s) != "" && provision.SiteOf(s) != want {
			t.Errorf("%s is on %s, want %s", s.Name, provision.SiteOf(s), want)
		}
	}
	if _, err := c.CreateUser(ctx, connect.NewRequest(&nodev1.CreateUserRequest{Name: "alice", Services: data})); err != nil {
		t.Fatal(err)
	}
	_, key, err := srv.Store.CreateDevice(ctx, "alice", "phone", "user")
	if err != nil {
		t.Fatal(err)
	}
	// unique says that no two services have the same of something.
	unique := func(what string) func(v, owner string) {
		seen := map[string]string{}
		return func(v, owner string) {
			t.Helper()
			if other, ok := seen[v]; ok || v == "" {
				t.Errorf("%s %q of %s is %q's too", what, v, owner, other)
			}
			seen[v] = owner
		}
	}
	// both are the kinds of which two run.
	var both []string
	for _, k := range kinds {
		if !slices.Contains(single, k) && !slices.Contains(undeployed, k) {
			both = append(both, k)
		}
	}

	// The rendered files, and the front's config above all: one name or
	// zone twice there and niko-server refuses it whole.
	m, err := render.CollectForRender(ctx, srv.Store)
	if err != nil {
		t.Fatal(err)
	}
	files, skipped, err := render.Render(m, srv.Paths)
	if err != nil {
		t.Fatal(err)
	}
	if len(skipped) != 2*len(undeployed) {
		t.Errorf("skipped %q", skipped)
	}
	var front struct {
		Backends map[string]struct {
			Socket   string `json:"socket"`
			UID      int    `json:"uid"`
			CIDLabel int    `json:"cid_label"`
		} `json:"backends"`
		DNS struct {
			Zones []struct{ Zone, Backend string } `json:"zones"`
		} `json:"dns"`
		TCP struct {
			Default string
			Routes  []frontRoute
		} `json:"tcp"`
		UDP struct{ Routes []frontRoute } `json:"udp"`
	}
	path := unique("file")
	for _, f := range files {
		path(f.Path, f.Service)
		if f.Path == srv.Paths.FrontConfig() {
			if err := json.Unmarshal(f.Content, &front); err != nil {
				t.Fatal(err)
			}
		}
	}
	socket, label := unique("socket"), unique("connection ID label")
	for n, b := range front.Backends {
		socket(b.Socket, n)
		if b.CIDLabel != 0 {
			label(fmt.Sprint(b.CIDLabel), n)
		}
		if s := byName[strings.TrimSuffix(n, "/quic")]; b.UID != s.UID || s.UID == 0 {
			t.Errorf("backend %s: UID %d, the service's %d", n, b.UID, s.UID)
		}
	}
	routed := map[string]int{}
	zone, tcp, udp, list := unique("zone"), unique("TCP name"), unique("UDP name"), unique("salamander list")
	for _, z := range front.DNS.Zones {
		zone(z.Zone, z.Backend)
		routed[z.Backend]++
	}
	for _, r := range front.TCP.Routes {
		routed[r.Backend]++
		for _, n := range r.SNI {
			tcp(n, r.Backend)
		}
	}
	for _, r := range front.UDP.Routes {
		routed[r.Backend]++
		if len(r.SNI) == 0 {
			list(r.Salamander, r.Backend)
		}
		for _, n := range r.SNI {
			udp(n, r.Backend)
		}
	}
	if front.TCP.Default != "reality-a" {
		t.Errorf("unknown names go to %q", front.TCP.Default)
	}
	for _, k := range both {
		for i := range 2 {
			n := name(k, i)
			switch k {
			case "site", "ssh", provision.XHTTPCDN: // not the front's
			case "naive", "doh":
				if routed[n] != 1 || routed[n+"/quic"] != 1 {
					t.Errorf("%s: %d TCP and %d UDP routes", n, routed[n], routed[n+"/quic"])
				}
			default:
				if routed[n] != 1 {
					t.Errorf("%s: %d routes", n, routed[n])
				}
			}
		}
	}

	// The plan as root builds it.
	resp, plan := rootPlan(t, srv)
	for _, w := range resp.Warnings {
		if !strings.Contains(w, "olcrtc") && !strings.Contains(w, "openflux") && !strings.Contains(w, "resolv") {
			t.Errorf("rayd's warning: %s", w)
		}
	}
	for _, w := range plan.Warnings {
		if !slices.Contains(resp.Warnings, w) && !strings.Contains(w, "is not deployed by this version") {
			t.Errorf("the plan's warning: %s", w)
		}
	}
	unit, user, uid, planned := unique("unit"), unique("system user"), unique("UID"), unique("planned file")
	for _, u := range plan.Units {
		unit(u, u)
	}
	for _, u := range plan.Users {
		user(u.Name, u.Name)
		uid(fmt.Sprint(u.UID), u.Name)
	}
	for _, f := range plan.Files {
		planned(f.Path, f.Path)
	}
	for _, k := range both {
		for i := range 2 {
			if n := name(k, i); k != "ssh" && !slices.Contains(plan.Units, render.UnitName(n)) {
				t.Errorf("no unit of %s", n)
			}
		}
	}

	// The perimeter: a scope each, and for UDP a range and a key each.
	snap, err := (&PerimeterServer{Server: srv}).snapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	scopes := map[uint32]*perimeterv1.Service{}
	scope, rotationKey := unique("scope"), unique("port key")
	for _, s := range snap.Services {
		scope(fmt.Sprint(s.Id), fmt.Sprint(s.Id))
		scopes[s.Id] = s
		if r := s.Rotation; r != nil {
			rotationKey(string(r.PortKey), fmt.Sprint(s.Id))
			for _, o := range snap.Services {
				if q := o.Rotation; q != nil && o.Id != s.Id && r.PortBase < q.PortBase+q.PortRange && q.PortBase < r.PortBase+r.PortRange {
					t.Errorf("port ranges of services %d and %d overlap", s.Id, o.Id)
				}
			}
		}
	}
	for _, k := range both {
		for i := range 2 {
			s := byName[name(k, i)]
			got := scopes[uint32(s.ID)]
			switch {
			case k == "site": // no port of its own
			case k == provision.XHTTPCDN:
				if got != nil {
					t.Errorf("%s, its CDN's only, has a scope", s.Name)
				}
			case s.Public():
				if got != nil {
					t.Errorf("%s, open to all, has a scope", s.Name)
				}
			case got == nil || len(got.Ports) == 0:
				t.Errorf("%s has no ports in the perimeter: %v", s.Name, got)
			case (k == "hy2-masq" || k == "hy2-obfs") && got.Rotation == nil:
				t.Errorf("%s has no rotation", s.Name)
			}
		}
	}
	if e := snap.CdnEntries; len(e) != 2 || e[0].Port != 443 || e[1].Port != 443 || e[0].To == e[1].To || slices.Contains(e[0].Prefixes, e[1].Prefixes[0]) {
		t.Errorf("the CDNs' ways in: %v", e)
	}
	if len(snap.PublicPorts) != 1 || snap.PublicPorts[0].Port != 53 || len(snap.AdminPorts) != 2 || snap.AdminPorts[0].Port != 22 || snap.AdminPorts[1].Port != 2222 {
		t.Errorf("public ports %v, SSH's %v", snap.PublicPorts, snap.AdminPorts)
	}

	// The device's subscription: a line each, no two alike in what tells
	// them apart.
	m.XHTTP, m.XHTTPCDN = true, true // the client takes both forms' lines
	profiles, err := sub.DeviceProfiles(m, m.Users[0], key[:])
	if err != nil {
		t.Fatal(err)
	}
	id, svc := unique("profile"), unique("niko-svc")
	secret := map[string]func(v, owner string){}
	lines := map[string]string{}
	for _, p := range profiles {
		id(fmt.Sprint(p.Svc), p.Name)
		lines[p.Name] = p.Link
		u, err := url.Parse(p.Link)
		if err != nil {
			t.Fatal(err)
		}
		q := u.Query()
		svc(q.Get("niko-svc"), p.Name)
		// Keys, passwords, names and zones; not niko-dnsauth and the like.
		for _, what := range []string{"sni", "pbk", "sid", "path", "obfs-password", "niko-dns", "niko-dnskey", "niko-dnsseal", "niko-slip", "niko-ygg"} {
			if q.Get(what) == "" {
				continue
			}
			if secret[what] == nil {
				secret[what] = unique(what)
			}
			secret[what](q.Get(what), p.Name)
		}
	}
	for _, k := range both {
		for i := range 2 {
			if n := name(k, i); dataKinds[k] && lines[n] == "" {
				t.Errorf("no line of %s", n)
			}
		}
	}
	if want := 2 * len(both); len(profiles) != want-4 { // without the sites and SSH
		t.Errorf("%d profiles, want %d", len(profiles), want-4)
	}
	// And every port of theirs is in the answer for a provider's firewall.
	ports, err := c.GetPorts(ctx, connect.NewRequest(&nodev1.GetPortsRequest{}))
	if err != nil {
		t.Fatal(err)
	}
	shown := map[string]bool{}
	for _, p := range ports.Msg.Ports {
		shown[p.Name] = true
	}
	for _, k := range both {
		for i := range 2 {
			if n := name(k, i); k != "site" && !shown[n] {
				t.Errorf("rayctl ports has no %s", n)
			}
		}
	}
}

type frontRoute struct {
	SNI        []string `json:"sni"`
	Salamander string   `json:"salamander_passwords_file"`
	Backend    string   `json:"backend"`
}
