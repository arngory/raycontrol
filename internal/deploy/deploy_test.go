package deploy_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"syscall"
	"testing"

	"github.com/arngory/raycontrol/internal/deploy"
	"github.com/arngory/raycontrol/internal/nodeupdate"
	"github.com/arngory/raycontrol/internal/perimeter"
	"github.com/arngory/raycontrol/internal/provision"
	"github.com/arngory/raycontrol/internal/render"
	"github.com/arngory/raycontrol/internal/store"
)

func plan(t *testing.T) (deploy.Plan, render.Model) {
	t.Helper()
	m, files := plan2(t, render.DefaultPaths)
	return build(m, files, render.DefaultPaths), m
}

// build is the plan for a rendered model, from its inputs as rayd reports
// them.
func build(m render.Model, files []render.File, p render.Paths) deploy.Plan {
	return deploy.Build(deploy.InputsOf(m, files, p), p, deploy.DefaultBinaries)
}

// plan2 renders the test node's services for the paths.
func plan2(t *testing.T, paths render.Paths) (render.Model, []render.File) {
	t.Helper()
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "rayd.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	provision.Init(ctx, st, provision.Options{Host: "203.0.113.7", Domain: "example.com"})
	for _, s := range [][3]string{{"dnstt", "dns", ""}, {"reality", "reality", `{"target":"www.example.org:443"}`}, {"olcrtc", "olc", ""}} {
		if _, err := provision.CreateService(ctx, st, store.Service{Kind: s[0], Name: s[1], Enabled: true, Settings: s[2]}); err != nil {
			t.Fatal(err)
		}
	}
	m, err := render.CollectForRender(ctx, st)
	if err != nil {
		t.Fatal(err)
	}
	files, _, err := render.Render(m, paths)
	if err != nil {
		t.Fatal(err)
	}
	return m, files
}

func file(p deploy.Plan, path string) string {
	for _, f := range p.Files {
		if f.Path == path {
			return string(f.Content)
		}
	}
	return ""
}

func TestBuild(t *testing.T) {
	p, _ := plan(t)
	users := map[string]deploy.SystemUser{}
	for _, u := range p.Users {
		users[u.Name] = u
	}
	if users["niko-front"].UID != 9100 || users["rayd"].UID != 9190 || users["rayspa"].UID != 9191 {
		t.Fatalf("fixed uids: %+v", users)
	}
	// The front reaches REALITY's socket (tcpmux, R2-15) and the DNS backends
	// through their -in directories, not their groups (S-1).
	if len(users["niko-front"].ExtraGroups) != 0 ||
		!slices.Equal(users["niko-dns"].ExtraGroups, []string{"niko-inner"}) ||
		!slices.Equal(users["rayd"].ExtraGroups, []string{"niko-dns", "niko-front", "niko-inner", "niko-reality"}) {
		t.Fatalf("groups: %+v", users)
	}
	if !slices.Equal(p.Units, []string{"rayd.service", "rayspa.service", "niko-inner.service", "niko-reality.service", "niko-dns.service", "niko-front.service",
		"raycontrol-update.path", "raycontrol-apply.path"}) {
		t.Fatalf("units %v", p.Units)
	}
	// The update by request: the path unit watches rayd's request; the
	// service, root and unsandboxed, is no unit apply starts.
	var path, svc string
	for _, f := range p.Files {
		switch f.Path {
		case "/etc/systemd/system/raycontrol-update.path":
			path = string(f.Content)
		case "/etc/systemd/system/raycontrol-update.service":
			svc = string(f.Content)
		}
	}
	if !strings.Contains(path, "PathExists=/var/lib/raycontrol/update-request") ||
		!strings.Contains(svc, "ExecStart=/usr/local/bin/rayctl update -request") || strings.Contains(svc, "User=") ||
		!strings.Contains(svc, "Type=oneshot") || strings.Contains(svc, "[Install]") ||
		!strings.Contains(svc, "ExecStopPost=-/usr/local/bin/rayctl update -request-ended") || !strings.Contains(svc, "After=network-online.target rayd.service") {
		t.Fatalf("update units:\n%s\n%s", path, svc)
	}
	// The remote apply (spec/remote-apply-v1.md) the same way, sandboxed as
	// far as apply allows: /usr read-only, no NoNewPrivileges (useradd's
	// and firewall-cmd's SELinux domains), no ProtectKernelTunables (sysctl).
	path, svc = file(p, "/etc/systemd/system/raycontrol-apply.path"), file(p, "/etc/systemd/system/raycontrol-apply.service")
	for _, want := range []string{"ExecStart=/usr/local/bin/rayctl apply-request\n", "ExecStopPost=-/usr/local/bin/rayctl apply-request-ended\n",
		"Type=oneshot\n", "ProtectSystem=true\n", "ProtectHome=yes\n", "PrivateTmp=yes\n", "StateDirectory=raycontrol-apply\n"} {
		if !strings.Contains(svc, want) {
			t.Errorf("apply service lacks %q:\n%s", want, svc)
		}
	}
	for _, not := range []string{"User=", "[Install]", "ProtectKernelTunables", "ProtectControlGroups", "NoNewPrivileges", "RestrictSUIDSGID", "ProtectSystem=strict", "ProtectSystem=full"} {
		if strings.Contains(svc, not) {
			t.Errorf("apply service has %q, which apply cannot run under", not)
		}
	}
	if !strings.Contains(path, "PathExists=/var/lib/raycontrol/apply-request\n") || !slices.Contains(p.Units, "raycontrol-apply.path") ||
		slices.Contains(p.Units, "raycontrol-apply.service") {
		t.Fatalf("apply units:\n%s\n%v", path, p.Units)
	}
	if len(p.Warnings) != 1 || !strings.Contains(p.Warnings[0], "olc") {
		t.Fatalf("warnings %v", p.Warnings)
	}
	// REALITY behind the front: a unix socket, no capability (R2-15).
	reality := file(p, "/etc/systemd/system/niko-reality.service")
	for _, want := range []string{"User=niko-reality", "CapabilityBoundingSet=\n",
		"ExecStart=/usr/local/libexec/raycontrol/xray run -c /var/lib/raycontrol/rendered/reality/xray.json", "ReadWritePaths=/run/niko/reality-api"} {
		if !strings.Contains(reality, want) {
			t.Errorf("reality unit lacks %q", want)
		}
	}
	if strings.Contains(reality, "CAP_NET_BIND_SERVICE") {
		t.Error("REALITY binds a port itself behind the front")
	}
	if !strings.Contains(file(p, "/etc/tmpfiles.d/raycontrol.conf"), "d /run/niko/reality-api 2750 niko-reality rayd") {
		t.Error("REALITY API directory not restricted to rayd")
	}

	dns := file(p, "/etc/systemd/system/niko-dns.service")
	for _, want := range []string{
		"User=niko-dns", "SupplementaryGroups=niko-inner", "PrivateNetwork=yes", "RestrictAddressFamilies=AF_UNIX\n",
		"ExecStartPre=+/usr/local/bin/rayd credential /var/lib raycontrol/rendered/dns/noise.key rayd niko-dns /run/niko/dns/noise.key\n", "RuntimeDirectory=niko/dns", "CapabilityBoundingSet=\n",
		"ExecStart=/usr/local/libexec/raycontrol/niko-server backend -c /var/lib/raycontrol/rendered/dns/backend.json",
		"InaccessiblePaths=-/var/lib/raycontrol/rendered/inner\n",
	} {
		if !strings.Contains(dns, want) {
			t.Errorf("dns unit lacks %q", want)
		}
	}
	front := file(p, "/etc/systemd/system/niko-front.service")
	if !strings.Contains(front, "AmbientCapabilities=CAP_NET_BIND_SERVICE") || strings.Contains(front, "SupplementaryGroups") ||
		!strings.Contains(front, "After=network-online.target niko-dns.service niko-reality.service") ||
		// dnsprobe-v1: the key copied in by root, for the front alone.
		!strings.Contains(front, "ExecStartPre=+/usr/local/bin/rayd credential /var/lib raycontrol/rendered/front/dnsprobe.key rayd niko-front /run/niko/front/dnsprobe.key\n") {
		t.Errorf("front unit:\n%s", front)
	}
	if !strings.Contains(file(p, "/etc/systemd/system/rayspa.service"), "AmbientCapabilities=CAP_NET_ADMIN") {
		t.Error("rayspa lacks CAP_NET_ADMIN")
	}
	if !strings.Contains(file(p, "/etc/tmpfiles.d/raycontrol.conf"), "d /run/niko/inner-api 2750 niko-inner rayd") {
		t.Error("inner API directory not restricted to rayd")
	}
	// The DNS tunnels share UDP 53 with systemd-resolved's stub: the host's
	// resolver stays as it is.
	if !p.FrontDNS || file(p, deploy.ResolvedDropIn) != "" {
		t.Error("the front does not answer DNS, or the resolver is changed")
	}

	// Without systemd (rayd serve -supervise): the data-plane units only,
	// from their own lines.
	var units []string
	for _, pr := range p.Processes {
		units = append(units, pr.Unit)
	}
	if !slices.Equal(units, p.Units[2:len(p.Units)-2]) {
		t.Fatalf("processes %v, units %v", units, p.Units)
	}
	d := p.Processes[2]
	if d.Unit != "niko-dns.service" || d.Dir != "/run/niko/dns" || d.Needs != "/var/lib/raycontrol/rendered/dns/backend.json" ||
		!slices.Equal(d.Args, []string{"/usr/local/libexec/raycontrol/niko-server", "backend", "-c", "/var/lib/raycontrol/rendered/dns/backend.json"}) ||
		// The Noise key; dnsseal-v1's keys are read in place.
		len(d.Copies) != 1 || d.Copies[0] != [2]string{"/var/lib/raycontrol/rendered/dns/noise.key", "/run/niko/dns/noise.key"} {
		t.Errorf("dns process %+v", d)
	}
	if !slices.Contains(p.Dirs, "/run/niko") || !slices.Contains(p.Dirs, "/run/niko/reality-api") {
		t.Errorf("dirs %v", p.Dirs)
	}
	// Paths outside /run stay where they are.
	other := render.Paths{Rendered: "/tmp/r", Run: "/tmp/run"}
	m, files := plan2(t, other)
	q := build(m, files, other)
	if q.Processes[0].Dir != "/tmp/run/inner" || !slices.Contains(q.Dirs, "/tmp/run/inner-api") {
		t.Errorf("inner process %+v, dirs %v", q.Processes[0], q.Dirs)
	}
}

func TestHostApply(t *testing.T) {
	p, _ := plan(t)
	root := t.TempDir()
	var cmds []string
	existing := map[string]int{"rayd": 9190}
	h := &deploy.Host{
		Root: root,
		Out:  &bytes.Buffer{},
		Run: func(name string, args ...string) ([]byte, error) {
			cmds = append(cmds, name+" "+strings.Join(args, " "))
			return nil, nil
		},
		LookupUser: func(n string) (int, error) {
			if uid, ok := existing[n]; ok {
				return uid, nil
			}
			return 0, errors.New("unknown user")
		},
		LookupGroup: func(n string) (int, error) {
			if uid, ok := existing[n]; ok {
				return uid, nil
			}
			return 0, errors.New("unknown group")
		},
	}
	// Only xray and rayd exist on this host; niko-server is not installed yet.
	for _, bin := range []string{deploy.DefaultBinaries.Xray, deploy.DefaultBinaries.Rayd} {
		os.MkdirAll(filepath.Join(root, filepath.Dir(bin)), 0o755)
		os.WriteFile(filepath.Join(root, bin), nil, 0o755)
	}
	// A unit of a deleted service and resolv.conf on the stub.
	os.MkdirAll(filepath.Join(root, "/etc/systemd/system"), 0o755)
	os.WriteFile(filepath.Join(root, "/etc/systemd/system/niko-old.service"), []byte("x"), 0o644)
	os.Symlink("../run/systemd/resolve/stub-resolv.conf", filepath.Join(root, "/etc/resolv.conf"))

	if err := h.Apply(p, "rayd.service"); err != nil {
		t.Fatal(err)
	}
	all := strings.Join(cmds, "\n")
	for _, want := range []string{
		"useradd --system --uid 9100 --gid niko-front", "groupadd --system --gid 9100 niko-front",
		"usermod --groups  niko-front", "usermod --groups niko-inner niko-dns",
		"systemctl enable --now niko-inner.service", "systemctl disable --now niko-old.service",
		"systemd-tmpfiles --create",
	} {
		if !strings.Contains(all, want) {
			t.Errorf("missing command %q in:\n%s", want, all)
		}
	}
	for _, unwanted := range []string{"useradd --system --uid 9190", "enable --now niko-dns.service", "enable --now rayd.service",
		"systemd-resolved"} {
		if strings.Contains(all, unwanted) {
			t.Errorf("unexpected %q", unwanted)
		}
	}
	if _, err := os.Stat(filepath.Join(root, "/etc/systemd/system/niko-old.service")); !os.IsNotExist(err) {
		t.Error("stale unit kept")
	}
	if target, _ := os.Readlink(filepath.Join(root, "/etc/resolv.conf")); target != "../run/systemd/resolve/stub-resolv.conf" {
		t.Errorf("resolv.conf -> %s", target)
	}

	// A second apply changes nothing and restarts nothing.
	cmds = nil
	if err := h.Apply(p, "rayd.service"); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(strings.Join(cmds, "\n"), "try-restart") {
		t.Errorf("second apply restarted: %v", cmds)
	}
}

func TestUIDConflict(t *testing.T) {
	h := &deploy.Host{
		Run:         func(string, ...string) ([]byte, error) { return nil, nil },
		LookupUser:  func(string) (int, error) { return 1234, nil },
		LookupGroup: func(string) (int, error) { return 9190, nil },
	}
	if err := h.EnsureUser(deploy.SystemUser{Name: "rayd", UID: 9190}); err == nil {
		t.Fatal("existing user with another uid accepted")
	}
}

func TestMergePorts(t *testing.T) {
	got := deploy.MergePorts([]deploy.PortRange{
		{"udp", 40000, 44095}, {"tcp", 443, 443}, {"udp", 53, 53}, {"tcp", 22, 22},
		{"udp", 443, 443}, {"tcp", 443, 443}, {"udp", 44096, 44096}, {"tcp", 40000, 44095},
	})
	var s []string
	for _, r := range got {
		s = append(s, r.String())
	}
	if want := "tcp/22 tcp/443 tcp/40000-44095 udp/53 udp/443 udp/40000-44096"; strings.Join(s, " ") != want {
		t.Fatalf("merged %v", s)
	}
}

func TestHostFirewalls(t *testing.T) {
	p, _ := plan(t)
	p.HostPorts = []deploy.PortRange{{"tcp", 22, 22}, {"tcp", 40000, 44095}, {"udp", 53, 53}}
	p.Files = append(p.Files, deploy.FirewallFiles(p.HostPorts)...)
	if xml := file(p, deploy.FirewalldService); !strings.Contains(xml, `<port protocol="tcp" port="40000-44095"/>`) {
		t.Fatalf("firewalld service:\n%s", xml)
	}
	if prof := file(p, deploy.UFWProfile); !strings.Contains(prof, "ports=22/tcp|40000:44095/tcp|53/udp\n") {
		t.Fatalf("ufw profile:\n%s", prof)
	}

	root := t.TempDir()
	os.MkdirAll(filepath.Join(root, "/etc/firewalld"), 0o755)
	os.MkdirAll(filepath.Join(root, "/proc/net"), 0o755)
	// 127.0.0.1:53 held by uid 101 (another resolver), 0.0.0.0:53 by the front.
	os.WriteFile(filepath.Join(root, "/proc/net/udp"), []byte(
		"  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops\n"+
			"  1: 0100007F:0035 00000000:0000 07 00000000:00000000 00:00000000 00000000   101        0 1 2 0 0\n"+
			"  2: 00000000:0035 00000000:0000 07 00000000:00000000 00:00000000 00000000  9100        0 1 2 0 0\n"), 0o644)
	var cmds []string
	out := &bytes.Buffer{}
	h := &deploy.Host{
		Root: root,
		Out:  out,
		Run: func(name string, args ...string) ([]byte, error) {
			c := name + " " + strings.Join(args, " ")
			cmds = append(cmds, c)
			switch {
			case c == "firewall-cmd --get-default-zone":
				return []byte("public\n"), nil
			case c == "firewall-cmd --get-active-zones":
				return []byte("public\n  interfaces: eth0\ninternal\n  sources: 10.0.0.0/8\n"), nil
			case strings.Contains(c, "--query-service"):
				return nil, errors.New("exit status 1")
			case c == "nft -j list chains":
				return []byte(`{"nftables":[{"metainfo":{}},` +
					`{"chain":{"family":"inet","table":"raycontrol","name":"input","hook":"input","policy":"drop"}},` +
					`{"chain":{"family":"inet","table":"filter","name":"input","hook":"input","policy":"drop"}},` +
					`{"chain":{"family":"inet","table":"filter","name":"output","hook":"output","policy":"drop"}}]}`), nil
			}
			return nil, nil
		},
		LookPath:    func(name string) (string, error) { return "/usr/bin/" + name, nil },
		LookupUser:  func(string) (int, error) { return 0, errors.New("unknown") },
		LookupGroup: func(string) (int, error) { return 0, errors.New("unknown") },
	}
	if err := h.Apply(p, "rayd.service"); err != nil {
		t.Fatal(err)
	}
	all := strings.Join(cmds, "\n")
	for _, want := range []string{
		"firewall-cmd --permanent --zone=internal --add-service=raycontrol",
		"firewall-cmd --permanent --zone=public --add-service=raycontrol",
		"firewall-cmd --reload",
	} {
		if !strings.Contains(all, want) {
			t.Errorf("missing %q in:\n%s", want, all)
		}
	}
	if strings.Contains(all, "ufw") {
		t.Error("ufw configured though /etc/ufw does not exist")
	}
	if _, err := os.Stat(filepath.Join(root, deploy.UFWProfile)); !os.IsNotExist(err) {
		t.Error("ufw profile written without ufw")
	}
	log := out.String()
	for _, want := range []string{
		"warning: nftables chain inet filter input drops incoming packets by default; it must accept tcp/22 tcp/40000-44095 udp/53",
		"warning: UDP port 53 (127.0.0.1) is taken by ",
	} {
		if !strings.Contains(log, want) {
			t.Errorf("missing %q in:\n%s", want, log)
		}
	}
	if strings.Contains(log, "raycontrol input drops") || strings.Contains(log, "0.0.0.0") {
		t.Errorf("own table or the front reported:\n%s", log)
	}
}

// A changed profile reaches an active ufw's loaded rules: from an SSH session
// ufw app update skips its reload ("Skipped reloading firewall"), so the
// update runs under systemd, which reloads the user chains alone. An
// inactive ufw only keeps the rule for when it is enabled.
func TestUFWProfileReload(t *testing.T) {
	for _, active := range []bool{true, false} {
		p, _ := plan(t)
		p.HostPorts = []deploy.PortRange{{"tcp", 22, 22}, {"udp", 53, 53}}
		p.Files = append(p.Files, deploy.FirewallFiles(p.HostPorts)...)
		root := t.TempDir()
		os.MkdirAll(filepath.Join(root, "/etc/ufw/applications.d"), 0o755)
		var cmds []string
		h := &deploy.Host{
			Root: root,
			Out:  &bytes.Buffer{},
			Run: func(name string, args ...string) ([]byte, error) {
				c := name + " " + strings.Join(args, " ")
				cmds = append(cmds, c)
				if c == "ufw status" && active {
					return []byte("Status: active\n"), nil
				}
				return nil, nil
			},
			LookPath:    func(name string) (string, error) { return "/usr/bin/" + name, nil },
			LookupUser:  func(string) (int, error) { return 0, errors.New("unknown") },
			LookupGroup: func(string) (int, error) { return 0, errors.New("unknown") },
		}
		if err := h.Apply(p, "rayd.service"); err != nil {
			t.Fatal(err)
		}
		all := strings.Join(cmds, "\n")
		under := strings.Contains(all, "systemd-run --wait --pipe --quiet --collect ufw app update raycontrol")
		direct := slices.Contains(cmds, "ufw app update raycontrol")
		if under != active || direct == active || !slices.Contains(cmds, "ufw allow raycontrol") {
			t.Errorf("active %v:\n%s", active, all)
		}
		if strings.Contains(all, "ufw reload") {
			t.Errorf("active %v: ufw reload takes the firewall down:\n%s", active, all)
		}
		// Unchanged, nothing to refresh.
		cmds = nil
		if err := h.Apply(p, "rayd.service"); err != nil {
			t.Fatal(err)
		}
		if all := strings.Join(cmds, "\n"); strings.Contains(all, "app update") {
			t.Errorf("active %v, unchanged: %s", active, all)
		}
	}
}

// Without systemd to run it, the rule file is still updated, with a warning.
func TestUFWProfileNoSystemd(t *testing.T) {
	p, _ := plan(t)
	p.HostPorts = []deploy.PortRange{{"tcp", 22, 22}}
	p.Files = append(p.Files, deploy.FirewallFiles(p.HostPorts)...)
	root := t.TempDir()
	os.MkdirAll(filepath.Join(root, "/etc/ufw/applications.d"), 0o755)
	var cmds []string
	out := &bytes.Buffer{}
	h := &deploy.Host{
		Root: root,
		Out:  out,
		Run: func(name string, args ...string) ([]byte, error) {
			c := name + " " + strings.Join(args, " ")
			cmds = append(cmds, c)
			switch {
			case c == "ufw status":
				return []byte("Status: active\n"), nil
			case name == "systemd-run":
				return nil, errors.New("exit status 1")
			}
			return nil, nil
		},
		LookPath:    func(name string) (string, error) { return "/usr/bin/" + name, nil },
		LookupUser:  func(string) (int, error) { return 0, errors.New("unknown") },
		LookupGroup: func(string) (int, error) { return 0, errors.New("unknown") },
	}
	if err := h.Apply(p, "rayd.service"); err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(cmds, "ufw app update raycontrol") || !strings.Contains(out.String(), "load at the next ufw reload or boot") {
		t.Errorf("%s\n%s", strings.Join(cmds, "\n"), out)
	}
}

func TestBuildSelfSteal(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "rayd.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	provision.Init(ctx, st, provision.Options{Host: "203.0.113.7", Domain: "example.com"})
	if _, err := provision.CreateService(ctx, st, store.Service{Kind: "reality", Name: "r", Enabled: true}); err != nil {
		t.Fatal(err)
	}
	// DoH, a process of its own with no file to wait for: deployed, not
	// warned about.
	if _, err := provision.CreateService(ctx, st, store.Service{Kind: "doh", Name: "doh", Enabled: true}); err != nil {
		t.Fatal(err)
	}
	m, err := render.CollectForRender(ctx, st)
	if err != nil {
		t.Fatal(err)
	}
	files, skipped, err := render.Render(m, render.DefaultPaths)
	if err != nil {
		t.Fatal(err)
	}
	// No certificate yet: site and REALITY wait; their units exist but are
	// skipped by their conditions until rayd renders the files.
	if len(skipped) != 2 {
		t.Fatalf("skipped %v", skipped)
	}
	p := build(m, files, render.DefaultPaths)
	if p.FrontDNS {
		t.Error("the front answers DNS on a node without DNS tunnels")
	}
	for _, w := range p.Warnings {
		if strings.Contains(w, "doh") {
			t.Errorf("DoH warned about: %s", w)
		}
	}
	doh := file(p, "/etc/systemd/system/niko-doh.service")
	for _, want := range []string{
		"ExecStart=/usr/local/bin/rayd doh -socket /run/niko/doh-in/doh.sock -quic-socket /run/niko/doh-in/doh3.sock -control /run/niko/doh/control.sock\n",
		"User=niko-doh\n", "RuntimeDirectory=niko/doh\n", "RuntimeDirectoryMode=0710\n", "ReadWritePaths=/run/niko/doh-in\n",
		"IPAddressDeny=localhost ",
	} {
		if !strings.Contains(doh, want) {
			t.Errorf("niko-doh.service has no %q:\n%s", want, doh)
		}
	}
	for _, not := range []string{"ConditionPathExists", "ExecStartPre", "SupplementaryGroups"} {
		if strings.Contains(doh, not) {
			t.Errorf("niko-doh.service has %s:\n%s", not, doh)
		}
	}
	site := file(p, "/etc/systemd/system/niko-site.service")
	for _, want := range []string{
		"ConditionPathExists=/var/lib/raycontrol/rendered/site/chain.pem\n",
		"ExecStartPre=+/usr/local/bin/rayd credential /var/lib raycontrol/rendered/site/key.pem rayd niko-site /run/niko/site/key.pem\n",
		// The default answer: 404 to everything, no content directory (R4-8).
		"ExecStart=/usr/local/bin/rayd site -answer 404 -chain /var/lib/raycontrol/rendered/site/chain.pem -key /run/niko/site/key.pem -socket /run/niko/site/tls.sock\n",
		"PrivateNetwork=yes\n", "RestrictAddressFamilies=AF_UNIX\n",
	} {
		if !strings.Contains(site, want) {
			t.Errorf("site unit lacks %q:\n%s", want, site)
		}
	}
	if !strings.Contains(file(p, "/etc/systemd/system/niko-r.service"), "ConditionPathExists=/var/lib/raycontrol/rendered/r/xray.json\n") {
		t.Error("REALITY unit without its condition")
	}
	for _, u := range p.Users {
		if u.Name == "niko-r" && !slices.Equal(u.ExtraGroups, []string{"niko-site"}) {
			t.Errorf("REALITY user groups %v: it must reach the site socket", u.ExtraGroups)
		}
	}
}

func TestJournalAndUninstall(t *testing.T) {
	p, _ := plan(t)
	p.HostPorts = []deploy.PortRange{{"tcp", 22, 22}}
	p.Files = append(p.Files, deploy.FirewallFiles(p.HostPorts)...)
	root := t.TempDir()
	write := func(path, content string) {
		os.MkdirAll(filepath.Join(root, filepath.Dir(path)), 0o755)
		os.WriteFile(filepath.Join(root, path), []byte(content), 0o644)
	}
	// The host before: a firewalld zone of its own, resolv.conf on the stub,
	// an existing sysctl directory and binaries.
	write("/etc/firewalld/zones/public.xml", "<zone>original</zone>\n")
	write("/etc/sysctl.d/10-local.conf", "vm.swappiness = 10\n")
	write("/usr/local/bin/xray", "")
	os.Symlink("../run/systemd/resolve/stub-resolv.conf", filepath.Join(root, "/etc/resolv.conf"))

	users := map[string]int{}
	var cmds []string
	congestion := "cubic"
	h := &deploy.Host{
		Root: root,
		Out:  &bytes.Buffer{},
		Run: func(name string, args ...string) ([]byte, error) {
			c := name + " " + strings.Join(args, " ")
			cmds = append(cmds, c)
			switch {
			case name == "useradd" || name == "groupadd":
				users[name[:1]+args[len(args)-1]] = 1
			case name == "userdel" || name == "groupdel":
				delete(users, name[:1]+args[len(args)-1])
			case c == "sysctl -n net.ipv4.tcp_congestion_control":
				return []byte(congestion + "\n"), nil
			case c == "sysctl -n net.core.rmem_max":
				return []byte("4194304\n"), nil // a global key a container cannot set
			case strings.HasPrefix(c, "sysctl -q -e -p "):
				congestion = "bbr"
			case strings.HasPrefix(c, "sysctl -q -w net.ipv4.tcp_congestion_control="):
				congestion = strings.TrimPrefix(c, "sysctl -q -w net.ipv4.tcp_congestion_control=")
			case c == "firewall-cmd --get-default-zone":
				return []byte("public\n"), nil
			case strings.Contains(c, "--query-service"):
				return nil, errors.New("exit status 1")
			}
			return nil, nil
		},
		LookPath: func(name string) (string, error) {
			if name == "firewall-cmd" {
				return "/usr/bin/firewall-cmd", nil
			}
			return "", errors.New("not found")
		},
		LookupUser: func(n string) (int, error) {
			if _, ok := users["u"+n]; ok {
				return 1, nil
			}
			return 0, errors.New("unknown")
		},
		LookupGroup: func(n string) (int, error) {
			if _, ok := users["g"+n]; ok {
				return 1, nil
			}
			return 0, errors.New("unknown")
		},
	}
	j, err := deploy.OpenJournal(root)
	if err != nil {
		t.Fatal(err)
	}
	h.Journal = j
	os.MkdirAll(filepath.Join(root, "/etc/firewalld/services"), 0o755)
	if err := h.Apply(p); err != nil {
		t.Fatal(err)
	}
	// rayd wrote its state; firewalld rewrote the zone.
	j.Record(deploy.Change{Kind: deploy.ChangeState, Path: deploy.StateDir})
	write(deploy.StateDir+"/rayd.db", "db")
	write("/etc/firewalld/zones/public.xml", "<zone>with raycontrol</zone>\n")

	j2, err := deploy.OpenJournal(root)
	if err != nil || !j2.Exists() || len(j2.Changes) == 0 {
		t.Fatalf("journal not saved: %v", err)
	}
	cmds = nil
	if err := h.Uninstall(j2, deploy.UninstallOptions{}); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(filepath.Join(root, "/etc/firewalld/zones/public.xml")); string(b) != "<zone>original</zone>\n" {
		t.Fatalf("zone file %q", b)
	}
	if target, _ := os.Readlink(filepath.Join(root, "/etc/resolv.conf")); target != "../run/systemd/resolve/stub-resolv.conf" {
		t.Fatalf("resolv.conf -> %s", target)
	}
	for _, gone := range []string{"/etc/systemd/system/rayd.service", "/etc/systemd/system/niko-dns.service",
		"/etc/sysctl.d/90-raycontrol.conf", "/etc/tmpfiles.d/raycontrol.conf", deploy.FirewalldService,
		"/etc/systemd/resolved.conf.d", deploy.StateDir, deploy.JournalDir} {
		if _, err := os.Stat(filepath.Join(root, gone)); !os.IsNotExist(err) {
			t.Errorf("%s still there", gone)
		}
	}
	for _, kept := range []string{"/etc/sysctl.d/10-local.conf", "/usr/local/bin/xray", "/etc/firewalld/services"} {
		if _, err := os.Stat(filepath.Join(root, kept)); err != nil {
			t.Errorf("%s removed: %v", kept, err)
		}
	}
	if len(users) != 0 {
		t.Errorf("users and groups left: %v", users)
	}
	all := strings.Join(cmds, "\n")
	for _, want := range []string{"systemctl disable --now niko-front.service", "nft delete table inet raycontrol",
		"sysctl -q -w net.ipv4.tcp_congestion_control=cubic", "firewall-cmd --reload", "systemctl daemon-reload"} {
		if !strings.Contains(all, want) {
			t.Errorf("missing %q in:\n%s", want, all)
		}
	}
	if strings.Index(all, "disable --now rayspa.service") > strings.Index(all, "disable --now rayd.service") {
		t.Error("rayspa must stop before rayd")
	}
	if strings.Contains(all, "-w net.core.rmem_max") {
		t.Error("set back a value that never changed")
	}
}

func TestUninstallWithoutJournal(t *testing.T) {
	root := t.TempDir()
	write := func(path, content string) {
		os.MkdirAll(filepath.Join(root, filepath.Dir(path)), 0o755)
		os.WriteFile(filepath.Join(root, path), []byte(content), 0o644)
	}
	write("/etc/systemd/system/rayd.service", "# Generated by raycontrol\n")
	write("/etc/systemd/system/niko-dns.service", "# Generated by raycontrol\n")
	write("/etc/systemd/system/other.service", "[Unit]\n")
	write("/etc/sysctl.d/90-raycontrol.conf", "# Generated by raycontrol\n")
	write("/etc/passwd", "root:x:0:0::/root:/bin/sh\nrayd:x:9190:9190::/nonexistent:/usr/sbin/nologin\nniko-dns:x:9111:9111::/x:/x\nniko-fan:x:1001:1001::/x:/x\n")
	write("/var/lib/raycontrol/rayd.db", "db")
	write("/usr/local/bin/rayd", "")
	var cmds []string
	h := &deploy.Host{Root: root, Out: &bytes.Buffer{},
		Run: func(name string, args ...string) ([]byte, error) {
			cmds = append(cmds, name+" "+strings.Join(args, " "))
			return nil, nil
		},
		LookupUser:  func(string) (int, error) { return 1, nil },
		LookupGroup: func(string) (int, error) { return 1, nil },
	}
	j, _ := deploy.OpenJournal(root)
	if err := h.Uninstall(j, deploy.UninstallOptions{}); err != nil {
		t.Fatal(err)
	}
	all := strings.Join(cmds, "\n")
	for _, want := range []string{"userdel rayd", "userdel niko-dns", "groupdel raycontrol", "systemctl disable --now niko-dns.service"} {
		if !strings.Contains(all, want) {
			t.Errorf("missing %q in:\n%s", want, all)
		}
	}
	if strings.Contains(all, "niko-fan") {
		t.Error("a user outside the raycontrol UID range removed")
	}
	if _, err := os.Stat(filepath.Join(root, "/etc/systemd/system/other.service")); err != nil {
		t.Error("a foreign unit removed")
	}
	for _, gone := range []string{"/etc/systemd/system/rayd.service", "/etc/sysctl.d/90-raycontrol.conf", "/var/lib/raycontrol", "/usr/local/bin/rayd"} {
		if _, err := os.Stat(filepath.Join(root, gone)); !os.IsNotExist(err) {
			t.Errorf("%s still there", gone)
		}
	}
}

func TestJournalTwoInstances(t *testing.T) {
	root := t.TempDir()
	a, _ := deploy.OpenJournal(root)
	if err := a.Record(deploy.Change{Kind: deploy.ChangeUnit, Name: "rayd.service"}); err != nil {
		t.Fatal(err)
	}
	// A nested run records through its own instance...
	b, _ := deploy.OpenJournal(root)
	b.Record(deploy.Change{Kind: deploy.ChangeFile, Path: "/etc/ufw/user.rules", Backup: "x"})
	// ...and the outer one must not save over it with its stale copy.
	a.Record(deploy.Change{Kind: deploy.ChangeUnit, Name: "rayspa.service"})
	// The first record of a path wins even if a stale instance has another.
	b.Record(deploy.Change{Kind: deploy.ChangeFile, Path: "/etc/ufw/user.rules", Backup: "later"})
	c, _ := deploy.OpenJournal(root)
	if len(c.Changes) != 3 || c.Changes[1].Backup != "x" {
		t.Fatalf("journal %+v", c.Changes)
	}
}

// ufw comes back the way the host loads it at boot: ufw.service restarted,
// not ufw reload, which adds rate-limit rules the boot does not.
func TestUninstallUFW(t *testing.T) {
	root := t.TempDir()
	os.MkdirAll(filepath.Join(root, "/etc/ufw"), 0o755)
	os.WriteFile(filepath.Join(root, "/etc/ufw/user.rules"), []byte("*filter\nCOMMIT\n"), 0o640)
	j, _ := deploy.OpenJournal(root)
	if err := j.RecordFile("/etc/ufw/user.rules"); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(root, "/etc/ufw/user.rules"), []byte("*filter\n-A ufw-user-input -j ACCEPT\nCOMMIT\n"), 0o644)
	var cmds []string
	active := true
	h := &deploy.Host{Root: root, Out: &bytes.Buffer{},
		Run: func(name string, args ...string) ([]byte, error) {
			c := name + " " + strings.Join(args, " ")
			cmds = append(cmds, c)
			if c == "systemctl is-active --quiet ufw.service" && !active {
				return nil, errors.New("exit status 3")
			}
			if c == "ufw status" {
				return []byte("Status: active\n"), nil
			}
			return nil, nil
		},
		LookupUser:  func(string) (int, error) { return 0, errors.New("unknown") },
		LookupGroup: func(string) (int, error) { return 0, errors.New("unknown") },
	}
	if err := h.Uninstall(j, deploy.UninstallOptions{}); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(filepath.Join(root, "/etc/ufw/user.rules"))
	st, _ := os.Stat(filepath.Join(root, "/etc/ufw/user.rules"))
	all := strings.Join(cmds, "\n")
	if string(b) != "*filter\nCOMMIT\n" || st.Mode().Perm() != 0o640 || !strings.Contains(all, "systemctl restart ufw.service") ||
		strings.Contains(all, "ufw reload") {
		t.Fatalf("file %q %v, commands:\n%s", b, st.Mode(), all)
	}

	// Without the unit (ufw run some other way): ufw reload.
	j, _ = deploy.OpenJournal(root)
	j.RecordFile("/etc/ufw/user.rules")
	cmds, active = nil, false
	if err := h.Uninstall(j, deploy.UninstallOptions{}); err != nil {
		t.Fatal(err)
	}
	if all = strings.Join(cmds, "\n"); !strings.Contains(all, "ufw reload") {
		t.Fatalf("no ufw reload:\n%s", all)
	}
}

// Hysteria2 on Xray (R3-1): the key copied in by root, the bind capability
// only for UDP 443. hy2-obfs with one password for the service, as before
// niko-server v0.19.3 (TestBuildHysteriaSalamanderDevice from it).
func TestBuildHysteria(t *testing.T) {
	defer render.UseNikoServer("v0.19.2")()
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "rayd.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	provision.Init(ctx, st, provision.Options{Host: "203.0.113.7", Domain: "example.com"})
	for _, k := range []string{"hy2-masq", "hy2-obfs"} {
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
	p := build(m, files, render.DefaultPaths)
	masq, obfs := file(p, "/etc/systemd/system/niko-hy2-masq.service"), file(p, "/etc/systemd/system/niko-hy2-obfs.service")
	// niko-server backends behind the UDP front (R3-4): no capability, the
	// key (and salamander) copied in by root, out to public addresses only.
	for name, u := range map[string]string{"masq": masq, "obfs": obfs} {
		for _, want := range []string{"ExecStart=/usr/local/libexec/raycontrol/niko-server backend -c /var/lib/raycontrol/rendered/hy2-",
			"ExecStartPre=+/usr/local/bin/rayd credential /var/lib raycontrol/rendered/hy2-", "CapabilityBoundingSet=\n", "IPAddressDeny=localhost",
			// The host's resolver, when it is systemd-resolved's stub.
			"IPAddressAllow=127.0.0.53 127.0.0.54\n"} {
			if !strings.Contains(u, want) {
				t.Errorf("%s unit lacks %q:\n%s", name, want, u)
			}
		}
		if strings.Contains(u, "CAP_NET_BIND_SERVICE") {
			t.Errorf("%s binds a port itself", name)
		}
	}
	if !strings.Contains(obfs, "/run/niko/hy2-obfs/salamander") {
		t.Error("hy2-obfs gets no salamander password")
	}
	front := file(p, "/etc/systemd/system/niko-front.service")
	if strings.Contains(front, "SupplementaryGroups") {
		t.Errorf("the front is in the backends' groups (S-1):\n%s", front)
	}
	for _, want := range []string{
		"ExecStartPre=+/usr/local/bin/rayd credential /var/lib raycontrol/rendered/front/hy2-obfs.salamander rayd niko-front /run/niko/front/hy2-obfs.salamander\n",
		"RuntimeDirectory=niko/front\n", "AmbientCapabilities=CAP_NET_BIND_SERVICE"} {
		if !strings.Contains(front, want) {
			t.Errorf("front unit lacks %q:\n%s", want, front)
		}
	}
}

// From niko-server v0.19.3 the front takes salamander off with the
// devices' passwords, a file of its own it rereads in place
// (spec/salamander-device-v1.md §4): hy2-obfs's backend gets no password
// copied in, nor the front one.
func TestBuildHysteriaSalamanderDevice(t *testing.T) {
	defer render.UseNikoServer("v0.19.3")()
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "rayd.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	provision.Init(ctx, st, provision.Options{Host: "203.0.113.7", Domain: "example.com"})
	if _, err := provision.CreateService(ctx, st, store.Service{Kind: "hy2-obfs", Name: "hy2-obfs", Enabled: true}); err != nil {
		t.Fatal(err)
	}
	m, err := render.CollectForRender(ctx, st)
	if err != nil {
		t.Fatal(err)
	}
	files, _, err := render.Render(m, render.DefaultPaths)
	if err != nil {
		t.Fatal(err)
	}
	p := build(m, files, render.DefaultPaths)
	obfs, front := file(p, "/etc/systemd/system/niko-hy2-obfs.service"), file(p, "/etc/systemd/system/niko-front.service")
	if !strings.Contains(obfs, "/run/niko/hy2-obfs/key.pem") || strings.Contains(obfs, "salamander") {
		t.Errorf("hy2-obfs's unit:\n%s", obfs)
	}
	if strings.Contains(front, "salamander") || !strings.Contains(front, "ExecStart=") {
		t.Errorf("front's unit:\n%s", front)
	}
}

func TestBuildNaive(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "rayd.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	provision.Init(ctx, st, provision.Options{Host: "203.0.113.7", Domain: "example.com"})
	for _, k := range []string{"reality", "naive"} {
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
	p := build(m, files, render.DefaultPaths)
	u := file(p, "/etc/systemd/system/niko-naive.service")
	for _, want := range []string{
		"ExecStart=/usr/local/bin/rayd naive -answer 404 -users /var/lib/raycontrol/rendered/naive/users.json",
		"-socket /run/niko/naive-in/naive.sock", "ExecStartPre=+/usr/local/bin/rayd credential /var/lib raycontrol/rendered/naive/",
		"IPAddressDeny=localhost link-local multicast 10.0.0.0/8", "CapabilityBoundingSet=\n",
	} {
		if !strings.Contains(u, want) {
			t.Errorf("naive unit lacks %q:\n%s", want, u)
		}
	}
	if !strings.Contains(file(p, "/etc/tmpfiles.d/raycontrol.conf"), "d /run/niko/naive-in 2750 niko-naive niko-front -") {
		t.Errorf("no socket directory for the site:\n%s", file(p, "/etc/tmpfiles.d/raycontrol.conf"))
	}
	if len(p.Warnings) != 0 {
		t.Errorf("warnings %v", p.Warnings)
	}
	// ICMP (spec/icmp-v1.md): off unless set; on, naive gets -icmp and
	// apply the ping groups.
	if strings.Contains(u, "-icmp") || p.ICMP {
		t.Errorf("ICMP on by default:\n%s", u)
	}
	if _, err := provision.SetServiceOption(ctx, st, "naive", "icmp", "on"); err != nil {
		t.Fatal(err)
	}
	if m, err = render.CollectForRender(ctx, st); err != nil {
		t.Fatal(err)
	}
	p = build(m, files, render.DefaultPaths)
	if u := file(p, "/etc/systemd/system/niko-naive.service"); !strings.Contains(u, " -icmp\n") || !p.ICMP ||
		!strings.Contains(u, "RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6\n") {
		t.Errorf("ICMP on: plan %v, unit\n%s", p.ICMP, u)
	}
	// UDP as HTTP/3 datagrams (spec/naive-udp-v1.md): off unless set; on,
	// naive gets -udp, and nothing else changes.
	if strings.Contains(file(p, "/etc/systemd/system/niko-naive.service"), "-udp") {
		t.Errorf("UDP on by default")
	}
	if _, err := provision.SetServiceOption(ctx, st, "naive", "udp", "on"); err != nil {
		t.Fatal(err)
	}
	if m, err = render.CollectForRender(ctx, st); err != nil {
		t.Fatal(err)
	}
	withUDP := build(m, files, render.DefaultPaths)
	if u := file(withUDP, "/etc/systemd/system/niko-naive.service"); !strings.Contains(u, " -icmp -udp\n") ||
		strings.Replace(u, " -udp", "", 1) != file(p, "/etc/systemd/system/niko-naive.service") {
		t.Errorf("UDP on, unit\n%s", u)
	}
}

// The ping groups hold the data plane's (render.FrontUID to
// store.LastServiceUID); a range without them is widened, never narrowed;
// what does not read as a range tells nothing.
func TestPingGroups(t *testing.T) {
	first, last := render.FrontUID, store.LastServiceUID
	for value, want := range map[string]string{
		"0 2147483647": "", "100 10000": "", fmt.Sprintf("%d %d", first, last): "",
		"1 0": "9100 9179", "1\t0": "9100 9179",
		"0 0": "0 9179", "9101 9179": "9100 9179", "9100 9178": "9100 9179", "10000 20000": "9100 20000",
	} {
		wide, ok, err := deploy.PingGroups(value)
		if err != nil || ok != (want == "") || (want != "" && wide != want) {
			t.Errorf("%q: %q %v %v, want %q", value, wide, ok, err, want)
		}
	}
	for _, value := range []string{"", "x y", "1", "1 2 3", "0 x", "-"} {
		if wide, ok, err := deploy.PingGroups(value); err == nil || ok || wide != "" {
			t.Errorf("%q: %q %v %v, want nothing told", value, wide, ok, err)
		}
	}
	if _, ok, _ := deploy.PingGroups(fmt.Sprintf("%d %d", first+1, last)); ok {
		t.Error("the front's group left out")
	}
	if _, ok, _ := deploy.PingGroups(fmt.Sprintf("%d %d", first, last-1)); ok {
		t.Error("the last service's group left out")
	}
	// The file sorts before the distribution's and the administrator's:
	// theirs win at boot.
	if name := filepath.Base(deploy.PingSysctl); name >= "50-default.conf" || name >= "90-raycontrol.conf" || filepath.Dir(deploy.PingSysctl) != "/etc/sysctl.d" {
		t.Errorf("%s sorts after others", deploy.PingSysctl)
	}
}

// apply with naive's ICMP on: the range widened in a file of its own and
// loaded, the old value kept for uninstall; a range that holds the groups
// left alone; a warning where the host does not let it change.
func TestApplyPingGroups(t *testing.T) {
	for _, c := range []struct {
		before, after string
		locked        bool // a container: the value does not change
	}{
		{"1 0", "9100 9179", false},
		{"0 0", "0 9179", false},
		{"0 2147483647", "", false},
		{"1 0", "9100 9179", true},
		{"garbled", "?", false}, // nothing told: a warning, nothing written
	} {
		root := t.TempDir()
		value := c.before
		var out bytes.Buffer
		var cmds []string
		h := &deploy.Host{Root: root, Out: &out,
			Run: func(name string, args ...string) ([]byte, error) {
				cmd := name + " " + strings.Join(args, " ")
				cmds = append(cmds, cmd)
				switch {
				case cmd == "sysctl -n "+deploy.PingGroupRange:
					return []byte(strings.ReplaceAll(value, " ", "\t") + "\n"), nil
				case cmd == "sysctl -q -e -p "+deploy.PingSysctl && !c.locked:
					b, _ := os.ReadFile(filepath.Join(root, deploy.PingSysctl))
					for _, l := range strings.Split(string(b), "\n") {
						if v, ok := strings.CutPrefix(l, deploy.PingGroupRange+" = "); ok {
							value = v
						}
					}
				case strings.HasPrefix(cmd, "sysctl -q -w "+deploy.PingGroupRange+"=") && !c.locked:
					// As sysctl -n printed it, with a tab: the kernel reads any space.
					value = strings.Join(strings.Fields(strings.TrimPrefix(cmd, "sysctl -q -w "+deploy.PingGroupRange+"=")), " ")
				}
				return nil, nil
			},
			LookPath: func(string) (string, error) { return "", errors.New("not found") },
		}
		j, err := deploy.OpenJournal(root)
		if err != nil {
			t.Fatal(err)
		}
		h.Journal = j
		if err := h.Apply(deploy.Plan{ICMP: true}); err != nil {
			t.Fatal(err)
		}
		b, err := os.ReadFile(filepath.Join(root, deploy.PingSysctl))
		warned := strings.Contains(out.String(), "warning: naive carries ICMP")
		switch {
		case c.after == "":
			if err == nil || value != c.before || out.Len() != 0 {
				t.Errorf("%s: changed: %q, now %s, said %q", c.before, b, value, out.String())
			}
			continue
		case c.after == "?":
			if err == nil || value != c.before || !strings.Contains(out.String(), "cannot be told") {
				t.Errorf("%s: written %q, now %s, said %q", c.before, b, value, out.String())
			}
			continue
		case !strings.Contains(string(b), deploy.PingGroupRange+" = "+c.after+"\n"):
			t.Errorf("%s: file %q", c.before, b)
		case c.locked != warned || (!c.locked && value != c.after):
			t.Errorf("%s (locked %v): now %s, said %q", c.before, c.locked, value, out.String())
		case !j.Has(deploy.ChangeSysctl, "", deploy.PingGroupRange):
			t.Errorf("%s: the old value not journaled", c.before)
		}
		if c.locked {
			continue
		}
		// Uninstall: the file goes, the value comes back.
		cmds = nil
		if err := h.Uninstall(j, deploy.UninstallOptions{}); err != nil {
			t.Fatal(err)
		}
		if _, err := os.Stat(filepath.Join(root, deploy.PingSysctl)); !os.IsNotExist(err) || value != c.before {
			t.Errorf("%s: after uninstall %v, value %s", c.before, err, value)
		}
	}
	// ICMP off: the range is not even read.
	var cmds []string
	h := &deploy.Host{Root: t.TempDir(), Out: &bytes.Buffer{}, LookPath: func(string) (string, error) { return "", errors.New("not found") },
		Run: func(name string, args ...string) ([]byte, error) {
			cmds = append(cmds, name+" "+strings.Join(args, " "))
			return nil, nil
		}}
	if err := h.Apply(deploy.Plan{}); err != nil {
		t.Fatal(err)
	}
	if slices.ContainsFunc(cmds, func(c string) bool { return strings.Contains(c, deploy.PingGroupRange) }) {
		t.Errorf("ICMP off, the range touched: %v", cmds)
	}
}

// A DNS tunnel that failed to render keeps its earlier files (Q-1); its unit
// must still copy the key in, or the next start runs without one.
func TestBuildDNSKeyWithoutRender(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "rayd.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	provision.Init(ctx, st, provision.Options{Host: "203.0.113.7", Domain: "example.com"})
	for _, k := range []string{"dnstt", "masterdns"} {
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
	others := slices.DeleteFunc(files, func(f render.File) bool { return f.Service == "dnstt" || f.Service == "masterdns" })
	p := build(m, others, render.DefaultPaths)
	for name, key := range map[string]string{"dnstt": "noise.key", "masterdns": "encryption.key"} {
		want := "ExecStartPre=+/usr/local/bin/rayd credential /var/lib raycontrol/rendered/" + name + "/" + key +
			" rayd niko-" + name + " /run/niko/" + name + "/" + key + "\n"
		if u := file(p, "/etc/systemd/system/niko-"+name+".service"); !strings.Contains(u, want) {
			t.Errorf("%s unit lacks %q:\n%s", name, want, u)
		}
	}
}

// rayspa's unit, on a node and on a relay, starts before the interfaces
// come up and is ready once its saved table is in (R4-40): before
// network-pre.target, after the host firewalls only (rayd comes after the
// network: After=rayd.service would be a cycle), Type=notify with a bound
// on how long it may hold the network. Root's check takes the lines; no
// other unit may have them.
func TestRayspaEarly(t *testing.T) {
	node := deploy.Build(deploy.Inputs{}, render.DefaultPaths, deploy.DefaultBinaries)
	for name, p := range map[string]deploy.Plan{"node": node, "relay": deploy.RelayPlan(deploy.DefaultBinaries, 0)} {
		u := file(p, "/etc/systemd/system/rayspa.service")
		// No default dependencies (After=sysinit.target basic.target): with
		// them the unit closes an ordering cycle through cloud-init's
		// network stage (TestRayspaNoOrderingCycle), and none of what it
		// is ordered after brings sysinit.target back.
		head := "[Unit]\nDescription=" + strings.SplitN(strings.SplitN(u, "Description=", 2)[1], "\n", 2)[0] + "\n" +
			"DefaultDependencies=no\nWants=network-pre.target\nBefore=network-pre.target shutdown.target\nConflicts=shutdown.target\n" +
			"After=local-fs.target systemd-tmpfiles-setup.service systemd-sysctl.service nftables.service ufw.service\n" +
			"StartLimitIntervalSec=0\n\n[Service]\n"
		if !strings.Contains(u, head) || strings.Contains(u, "network-online") || strings.Contains(u, "rayd.service") ||
			strings.Contains(u, "firewalld") || strings.Contains(u, "sysinit") || strings.Contains(u, "basic.target") {
			t.Errorf("%s: rayspa's [Unit]:\n%s", name, u)
		}
		for _, want := range []string{"Type=notify\n", "NotifyAccess=main\n", "TimeoutStartSec=30s\n", "[Install]\nWantedBy=multi-user.target\n"} {
			if !strings.Contains(u, want) {
				t.Errorf("%s: rayspa's unit lacks %q", name, want)
			}
		}
		if err := p.Check(); err != nil {
			t.Errorf("%s: %v", name, err)
		}
		// Its ordering is these lines exactly: one more unit after which
		// it starts (firewalld keeps its default dependencies), or the
		// defaults back, fails the check.
		for _, bad := range [][2]string{
			{"ufw.service\n", "ufw.service firewalld.service\n"},
			{"ufw.service\n", "ufw.service sysinit.target\n"},
			{"DefaultDependencies=no\n", ""},
			{"DefaultDependencies=no\n", "DefaultDependencies=yes\n"},
		} {
			q := p
			q.Files = slices.Clone(p.Files)
			for i, f := range q.Files {
				if f.Path == "/etc/systemd/system/rayspa.service" {
					q.Files[i].Content = []byte(strings.Replace(string(f.Content), bad[0], bad[1], 1))
				}
			}
			if err := q.Check(); err == nil {
				t.Errorf("%s: rayspa's unit with %q for %q passed the check", name, bad[1], bad[0])
			}
		}
	}
	// The rest stay after the network, and may not take rayspa's lines.
	if !strings.Contains(file(node, "/etc/systemd/system/rayd.service"), "Wants=network-online.target\nAfter=network-online.target\n") {
		t.Error("rayd's ordering")
	}
	for i, f := range node.Files {
		if f.Path != "/etc/systemd/system/rayd.service" {
			continue
		}
		for l, after := range map[string]string{"Before=network-pre.target": "StartLimitIntervalSec=0\n",
			"DefaultDependencies=no": "StartLimitIntervalSec=0\n", "Conflicts=shutdown.target": "StartLimitIntervalSec=0\n",
			"Type=notify": "[Service]\n", "TimeoutStartSec=30s": "[Service]\n"} {
			bad := node
			bad.Files = slices.Clone(node.Files)
			bad.Files[i].Content = []byte(strings.Replace(string(f.Content), after, after+l+"\n", 1))
			if err := bad.Check(); err == nil {
				t.Errorf("rayd's unit with %q passed the check", l)
			}
		}
	}
}

// A relay host (relay-v1 §3.1): rayspa alone, with the bundle root copies in
// for it at each start, and forwarding on.
func TestRelayPlan(t *testing.T) {
	p := deploy.RelayPlan(deploy.DefaultBinaries, 0)
	if !slices.Equal(p.Units, []string{"rayspa.service", deploy.RelayProbeUnit}) || len(p.Users) != 2 ||
		p.Users[0].Name != "rayspa" || p.Users[1].Name != "rayd" {
		t.Fatalf("plan units %v, users %v", p.Units, p.Users)
	}
	// rayd relay: no privileges, its own copy of the bundle (relay-v1 §9.1).
	probe := file(p, "/etc/systemd/system/"+deploy.RelayProbeUnit)
	for _, want := range []string{
		"ExecStartPre=+/usr/local/bin/rayd credential /etc/raycontrol relay.bundle root rayd /run/rayd-relay/relay.bundle\n",
		"ExecStart=/usr/local/bin/rayd relay -bundle /run/rayd-relay/relay.bundle -state /var/lib/rayd-relay/devices.json",
		"StateDirectory=rayd-relay\n", "StateDirectoryMode=0700",
		"User=rayd", "CapabilityBoundingSet=\n", "After=network-online.target rayspa.service",
		"PartOf=rayspa.service\n", "Requisite=rayspa.service\n", "[Install]\nWantedBy=rayspa.service\n",
	} {
		if !strings.Contains(probe, want) {
			t.Errorf("rayd relay unit lacks %q:\n%s", want, probe)
		}
	}
	u := file(p, "/etc/systemd/system/rayspa.service")
	for _, want := range []string{
		"ExecStartPre=+/usr/local/bin/rayd credential /etc/raycontrol relay.bundle root rayspa /run/rayspa/relay.bundle\n",
		"ExecStart=/usr/local/bin/rayspa run -relay /run/rayspa/relay.bundle -state /var/lib/rayspa/snapshot.pb",
		"User=rayspa", "CapabilityBoundingSet=CAP_NET_ADMIN\n", "RuntimeDirectoryMode=0700",
	} {
		if !strings.Contains(u, want) {
			t.Errorf("relay unit lacks %q:\n%s", want, u)
		}
	}
	if !strings.Contains(file(p, "/etc/sysctl.d/91-raycontrol-relay.conf"), "net.ipv4.ip_forward = 1") ||
		!strings.Contains(file(p, "/etc/sysctl.d/90-raycontrol.conf"), "accept_redirects = 0") {
		t.Error("relay sysctl")
	}
}

// The relay's update by its exit's word (relay-update-remote-v1 §4.1):
// three unit files of its own in the plan, none of them a unit the plan
// enables (root's policy does); the path unit watches the request in
// rayd relay's own state directory; the service runs as root, unsandboxed,
// and only by the path unit; the recover unit once a boot, on the mark.
// The node's update units stay as they were.
func TestRelayUpdateUnits(t *testing.T) {
	p := deploy.RelayPlan(deploy.DefaultBinaries, 0)
	if err := p.Check(); err != nil {
		t.Fatal(err)
	}
	if slices.ContainsFunc(p.Units, func(u string) bool { return strings.HasPrefix(u, "raycontrol-") }) {
		t.Errorf("units %v", p.Units)
	}
	unit := func(name string) string { return file(p, "/etc/systemd/system/"+name) }
	path, svc, recover := unit(deploy.RelayUpdatePath), unit(deploy.RelayUpdateService), unit(deploy.RelayRecover)
	for name, c := range map[string]struct {
		content    string
		want, none []string
	}{
		deploy.RelayUpdatePath: {path, []string{"[Path]\nPathExists=" + nodeupdate.RelayRequestFile + "\n", "[Install]\nWantedBy=multi-user.target\n"}, nil},
		deploy.RelayUpdateService: {svc, []string{"Type=oneshot\n", "ExecStart=/usr/local/bin/rayctl update -request\n",
			"ExecStopPost=-/usr/local/bin/rayctl update -request-ended\n", "TimeoutStartSec=15min\n", "TimeoutStopSec=5min\n",
			"StateDirectory=raycontrol-update\nStateDirectoryMode=0755\n", "Wants=network-online.target\n",
			"After=network-online.target " + deploy.RelayRecover + "\n"},
			[]string{"User=", "[Install]", "ProtectSystem", "NoNewPrivileges"}},
		// On the mark, or on root's status: a run cut short before its
		// first change (the mark goes in before it) has its status settled.
		deploy.RelayRecover: {recover, []string{"ConditionPathExists=|" + deploy.RelayUpdateMark + "\n",
			"ConditionPathExists=|" + nodeupdate.StatusFile + "\n", "Type=oneshot\n",
			"ExecStart=/usr/local/bin/rayctl update -request-recover\n", "TimeoutStartSec=10min\n", "[Install]\nWantedBy=multi-user.target\n"},
			[]string{"User=", "ExecStopPost", "ProtectSystem"}},
	} {
		for _, w := range c.want {
			if !strings.Contains(c.content, w) {
				t.Errorf("%s lacks %q:\n%s", name, w, c.content)
			}
		}
		for _, w := range c.none {
			if strings.Contains(c.content, w) {
				t.Errorf("%s has %q:\n%s", name, w, c.content)
			}
		}
	}
	// The request is in rayd relay's state directory, which only it and
	// root reach (0700).
	probe := unit(deploy.RelayProbeUnit)
	if !strings.Contains(probe, "\nStateDirectory="+strings.TrimPrefix(filepath.Dir(nodeupdate.RelayRequestFile), "/var/lib/")+"\n") ||
		!strings.Contains(probe, "\nStateDirectoryMode=0700\n") || filepath.Dir(filepath.Dir(nodeupdate.RelayRequestFile)) != "/var/lib" {
		t.Errorf("%s is not in rayd relay's state directory:\n%s", nodeupdate.RelayRequestFile, probe)
	}
	// Not one of the plan's enabled units, not as root writes it: refused.
	for name, edit := range map[string]func(*deploy.Plan){
		"the service enabled": func(p *deploy.Plan) { p.Units = append(p.Units, deploy.RelayUpdateService) },
		"recover enabled":     func(p *deploy.Plan) { p.Units = append(p.Units, deploy.RelayRecover) },
		"another command": func(p *deploy.Plan) {
			for i, f := range p.Files {
				if strings.HasSuffix(f.Path, deploy.RelayUpdateService) {
					p.Files[i].Content = bytes.Replace(f.Content, []byte("rayctl update -request\n"), []byte("rayctl update -request; /bin/sh\n"), 1)
				}
			}
		},
		"another file watched": func(p *deploy.Plan) {
			for i, f := range p.Files {
				if strings.HasSuffix(f.Path, deploy.RelayUpdatePath) {
					p.Files[i].Content = bytes.Replace(f.Content, []byte("/var/lib/rayd-relay/"), []byte("/tmp/"), 1)
				}
			}
		},
	} {
		q := p
		q.Files, q.Units = slices.Clone(p.Files), slices.Clone(p.Units)
		edit(&q)
		if err := q.Check(); err == nil {
			t.Errorf("%s: passed the check", name)
		}
	}
	// A node has none of them, and its own update units are the node's.
	node := deploy.Build(deploy.Inputs{}, render.DefaultPaths, deploy.DefaultBinaries)
	for _, f := range node.Files {
		if strings.Contains(f.Path, "raycontrol-relay-") || strings.Contains(string(f.Content), "rayd-relay/update-request") {
			t.Errorf("a node's plan has %s", f.Path)
		}
	}
	if !strings.Contains(file(node, "/etc/systemd/system/"+nodeupdate.PathUnit), "PathExists="+nodeupdate.RequestFile+"\n") ||
		!strings.Contains(file(node, "/etc/systemd/system/"+nodeupdate.ServiceUnit), "TimeoutStartSec=50min\n") {
		t.Error("the node's update units changed")
	}
}

// The relay's update service is ordered against none of the relay's
// units, which its rollback stops and starts: while the service stops
// (systemctl stop of it halfway, test/relay/host.sh), a job of a unit
// ordered against it waits for the stop to end, and the stop waited for
// the rollback until TimeoutStopSec, twice: ten minutes, the status
// failed, the update unfinished. At boot it still comes after rayspa,
// through the network targets.
func TestRelayUpdateServiceOrdering(t *testing.T) {
	p := deploy.RelayPlan(deploy.DefaultBinaries, 0)
	svc := file(p, "/etc/systemd/system/"+deploy.RelayUpdateService)
	for _, l := range strings.Split(svc, "\n") {
		k, v, _ := strings.Cut(l, "=")
		if k != "After" && k != "Before" {
			continue
		}
		for _, u := range strings.Fields(v) {
			if slices.Contains(p.Units, u) {
				t.Errorf("%s: %s=%s, one of the units its rollback stops and starts", deploy.RelayUpdateService, k, u)
			}
		}
	}
	if !strings.Contains(svc, "\nAfter=network-online.target ") ||
		!strings.Contains(file(p, "/etc/systemd/system/rayspa.service"), "\nBefore=network-pre.target ") {
		t.Errorf("not after rayspa at boot:\n%s", svc)
	}
}

// The DNS tunnels share UDP 53 with systemd-resolved's stub: its sockets on
// 127.0.0.53 and 127.0.0.54 draw no warning, another resolver's do; and a
// host where an install before v0.11 turned the stub off gets it back: the
// front restarts before resolved (an older front holds 53 alone, and the
// stub could not bind beside it), and resolv.conf goes back on the stub
// only once the stub is up, else at a later apply. A drop-in that is not
// ours stays, and so does a resolv.conf raycontrol did not change.
func TestPort53(t *testing.T) {
	const (
		restartFront    = "systemctl try-restart niko-front.service"
		restartResolved = "systemctl try-restart systemd-resolved.service"
		header          = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops\n"
		stub            = "  1: 3500007F:0035 00000000:0000 07 00000000:00000000 00:00000000 00000000   991        0 1 2 0 0\n" +
			"  2: 3600007F:0035 00000000:0000 07 00000000:00000000 00:00000000 00000000   991        0 1 2 0 0\n"
		other = "  3: 0100007F:0035 00000000:0000 07 00000000:00000000 00:00000000 00000000   992        0 1 2 0 0\n"
		ours  = "# Generated by raycontrol: the node answers its DNS tunnel zones on port 53.\n[Resolve]\nDNSStubListener=no\n"
	)
	type host struct {
		root string
		h    *deploy.Host
		cmds *[]string
		out  *bytes.Buffer
	}
	// newHost: udp is /proc/net/udp now; stubComes, whether the stub binds
	// when resolved restarts; niko is the installed niko-server's version.
	niko, resolvedState := "v0.8.2", "loaded"
	newHost := func(t *testing.T, udp, dropIn string, oldResolv, stubComes bool) host {
		t.Helper()
		root := t.TempDir()
		os.MkdirAll(filepath.Join(root, "/proc/net"), 0o755)
		procUDP := filepath.Join(root, "/proc/net/udp")
		os.WriteFile(procUDP, []byte(header+udp), 0o644)
		os.MkdirAll(filepath.Join(root, "/etc"), 0o755)
		os.MkdirAll(filepath.Join(root, deploy.DataPlaneDir), 0o755)
		os.WriteFile(filepath.Join(root, deploy.DefaultBinaries.NikoServer), nil, 0o755)
		if dropIn != "" {
			os.MkdirAll(filepath.Join(root, filepath.Dir(deploy.ResolvedDropIn)), 0o755)
			os.WriteFile(filepath.Join(root, deploy.ResolvedDropIn), []byte(dropIn), 0o644)
		}
		j, err := deploy.OpenJournal(root)
		if err != nil {
			t.Fatal(err)
		}
		if oldResolv {
			// What an install before v0.11 did, journaled.
			j.Record(deploy.Change{Kind: deploy.ChangeSymlink, Path: "/etc/resolv.conf", Target: "../run/systemd/resolve/stub-resolv.conf"})
			os.Symlink("/run/systemd/resolve/resolv.conf", filepath.Join(root, "/etc/resolv.conf"))
		} else {
			os.Symlink("../run/systemd/resolve/stub-resolv.conf", filepath.Join(root, "/etc/resolv.conf"))
		}
		out := &bytes.Buffer{}
		var cmds []string
		h := &deploy.Host{
			Root: root, Out: out, Journal: j,
			Run: func(name string, args ...string) ([]byte, error) {
				c := name + " " + strings.Join(args, " ")
				cmds = append(cmds, c)
				switch {
				case c == restartResolved && stubComes:
					os.WriteFile(procUDP, []byte(header+stub+udp), 0o644)
				case c == deploy.DefaultBinaries.NikoServer+" version":
					return []byte("niko-server " + niko + "\n"), nil
				case c == "systemctl show --property=LoadState --value systemd-resolved.service":
					return []byte(resolvedState + "\n"), nil
				case strings.HasPrefix(c, "systemctl show --property=LoadState --value "):
					return []byte("loaded\n"), nil
				}
				return nil, nil
			},
			LookPath:    func(string) (string, error) { return "", errors.New("none") },
			LookupUser:  func(string) (int, error) { return 0, errors.New("unknown") },
			LookupGroup: func(string) (int, error) { return 0, errors.New("unknown") },
		}
		return host{root, h, &cmds, out}
	}
	apply := func(t *testing.T, h host, p deploy.Plan) {
		t.Helper()
		*h.cmds = nil
		if err := h.h.Apply(p, "rayd.service"); err != nil {
			t.Fatal(err)
		}
	}
	resolv := func(h host) string {
		target, _ := os.Readlink(filepath.Join(h.root, "/etc/resolv.conf"))
		return target
	}

	p, _ := plan(t)
	if !p.FrontDNS || !slices.Contains(p.Units, "niko-front.service") {
		t.Fatalf("the test plan has no front or no DNS tunnels: %v", p.Units)
	}

	// A fresh host: the stub stays, untouched and unmentioned.
	h := newHost(t, stub, "", false, true)
	apply(t, h, p)
	if slices.Contains(*h.cmds, restartResolved) || strings.Contains(h.out.String(), "UDP port 53") {
		t.Errorf("the stub touched or reported:\n%s\n%s", strings.Join(*h.cmds, "\n"), h.out)
	}
	// Another resolver on 53: reported.
	h = newHost(t, stub+other, "", false, true)
	apply(t, h, p)
	if !strings.Contains(h.out.String(), "warning: UDP port 53 (127.0.0.1) is taken") {
		t.Errorf("another resolver not reported:\n%s", h.out)
	}
	// After an older install: the front, then resolved, then resolv.conf.
	h = newHost(t, "", ours, true, true)
	apply(t, h, p)
	front, resolved := slices.Index(*h.cmds, restartFront), slices.Index(*h.cmds, restartResolved)
	if _, err := os.Stat(filepath.Join(h.root, deploy.ResolvedDropIn)); !os.IsNotExist(err) || front < 0 || resolved < front {
		t.Errorf("the stub not given back, or resolved before the front: %v\n%s", err, strings.Join(*h.cmds, "\n"))
	}
	if got := resolv(h); got != "../run/systemd/resolve/stub-resolv.conf" {
		t.Errorf("resolv.conf -> %s", got)
	}
	// The stub does not come up: resolv.conf stays on the uplink list, said;
	// the next apply tries resolved again (not the front), and once the
	// stub is up, finishes without restarting anything.
	h = newHost(t, "", ours, true, false)
	apply(t, h, p)
	if got := resolv(h); got != "/run/systemd/resolve/resolv.conf" || !strings.Contains(h.out.String(), "stub is not on 127.0.0.53") {
		t.Errorf("resolv.conf -> %s without the stub:\n%s", got, h.out)
	}
	apply(t, h, p)
	if !slices.Contains(*h.cmds, restartResolved) || slices.Contains(*h.cmds, restartFront) {
		t.Errorf("the next apply: resolved again, the front not:\n%s", strings.Join(*h.cmds, "\n"))
	}
	os.WriteFile(filepath.Join(h.root, "/proc/net/udp"), []byte(header+stub), 0o644)
	apply(t, h, p)
	if got := resolv(h); got != "../run/systemd/resolve/stub-resolv.conf" || slices.Contains(*h.cmds, restartResolved) {
		t.Errorf("resolv.conf -> %s with the stub up, restarts:\n%s", got, strings.Join(*h.cmds, "\n"))
	}
	apply(t, h, p)
	if slices.Contains(*h.cmds, restartResolved) {
		t.Error("resolved restarted again once all is back")
	}
	// Another DNS server holds 53 (the stub off for it): the stub stays off.
	h = newHost(t, other, ours, true, true)
	apply(t, h, p)
	if _, err := os.Stat(filepath.Join(h.root, deploy.ResolvedDropIn)); err != nil || slices.Contains(*h.cmds, restartResolved) {
		t.Errorf("the stub given back over another DNS server: %v\n%s", err, h.out)
	}
	// systemd-resolved gone since: applies go on, again and again.
	resolvedState = "not-found"
	h = newHost(t, "", ours, true, true)
	apply(t, h, p)
	apply(t, h, p)
	resolvedState = "loaded"
	// An older niko-server, which cannot share 53: nothing changes yet.
	niko = "v0.8.1"
	h = newHost(t, "", ours, true, true)
	apply(t, h, p)
	if _, err := os.Stat(filepath.Join(h.root, deploy.ResolvedDropIn)); err != nil || slices.Contains(*h.cmds, restartResolved) ||
		resolv(h) != "/run/systemd/resolve/resolv.conf" || !strings.Contains(h.out.String(), "older than v0.8.2") {
		t.Errorf("the stub given back beside an older front: %v\n%s", err, h.out)
	}
	niko = "v0.8.2"
	// A run that stopped halfway (drop-in moved aside), then uninstall: it
	// goes too.
	mark := filepath.Join(deploy.JournalDir, "resolved-stub.pending")
	h = newHost(t, "", ours, true, false)
	apply(t, h, p)
	if _, err := os.Stat(filepath.Join(h.root, mark)); err != nil {
		t.Fatalf("no mark of the stub being given back: %v", err)
	}
	if _, err := os.Stat(filepath.Join(h.root, deploy.ResolvedDropIn)); !os.IsNotExist(err) {
		t.Fatalf("the drop-in stays: %v", err)
	}
	if err := h.h.Uninstall(h.h.Journal, deploy.UninstallOptions{}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(h.root, mark)); !os.IsNotExist(err) {
		t.Errorf("uninstall left the mark: %v", err)
	}
	if !slices.Contains(*h.cmds, restartResolved) {
		t.Errorf("uninstall did not restart resolved after a halfway give-back:\n%s", strings.Join(*h.cmds, "\n"))
	}
	// v0.11.0's mark, the drop-in moved aside, from a run stopped halfway:
	// the next apply finishes, and the mark goes.
	h = newHost(t, "", ours, true, false)
	os.Rename(filepath.Join(h.root, deploy.ResolvedDropIn), filepath.Join(h.root, deploy.ResolvedDropIn+".gone"))
	os.WriteFile(filepath.Join(h.root, "/proc/net/udp"), []byte(header+stub), 0o644)
	apply(t, h, p)
	if _, err := os.Stat(filepath.Join(h.root, deploy.ResolvedDropIn+".gone")); !os.IsNotExist(err) || resolv(h) != "../run/systemd/resolve/stub-resolv.conf" {
		t.Errorf("v0.11.0's mark: %v, resolv.conf -> %s\n%s", err, resolv(h), h.out)
	}
	// A drop-in of the administrator's at that path stays; a resolv.conf on
	// the uplink list the journal does not know of stays too.
	h = newHost(t, stub, "[Resolve]\nDNSStubListener=no\n", false, true)
	os.Remove(filepath.Join(h.root, "/etc/resolv.conf"))
	os.Symlink("/run/systemd/resolve/resolv.conf", filepath.Join(h.root, "/etc/resolv.conf"))
	apply(t, h, p)
	if _, err := os.Stat(filepath.Join(h.root, deploy.ResolvedDropIn)); err != nil || slices.Contains(*h.cmds, restartResolved) ||
		resolv(h) != "/run/systemd/resolve/resolv.conf" {
		t.Errorf("the administrator's resolver changed: %v %s\n%s", err, resolv(h), strings.Join(*h.cmds, "\n"))
	}
	// Without DNS tunnels, 53 is not the front's: nothing said.
	p.FrontDNS = false
	h = newHost(t, stub+other, "", false, true)
	apply(t, h, p)
	if strings.Contains(h.out.String(), "UDP port 53") {
		t.Errorf("no DNS tunnels, yet:\n%s", h.out)
	}
}

// Under a umask of 077 the directories a plan's files need are still open
// to the services, and an install that left ours closed is opened again;
// nothing else changes.
func TestModesUnderUmask(t *testing.T) {
	old := syscall.Umask(0o077)
	defer syscall.Umask(old)
	root := t.TempDir()
	os.Chmod(root, 0o755)
	h := &deploy.Host{Root: root, Out: &bytes.Buffer{}}
	if _, err := h.WriteFile(deploy.File{Path: deploy.DefaultBinaries.Xray, Mode: 0o755, Content: []byte("x")}); err != nil {
		t.Fatal(err)
	}
	for _, d := range []string{"/usr", "/usr/local", "/usr/local/libexec", deploy.DataPlaneDir} {
		if fi, err := os.Stat(filepath.Join(root, d)); err != nil || fi.Mode().Perm() != 0o755 {
			t.Errorf("%s: %v %v", d, fi.Mode().Perm(), err)
		}
	}

	// As an older install under that umask left them.
	for _, d := range []string{deploy.DataPlaneDir, "/usr/local/libexec", deploy.StateDir, "/etc/private"} {
		os.MkdirAll(filepath.Join(root, d), 0o700)
		os.Chmod(filepath.Join(root, d), 0o700)
	}
	os.Chmod(filepath.Join(root, deploy.DefaultBinaries.Xray), 0o700)
	out := &bytes.Buffer{}
	h = &deploy.Host{Root: root, Out: out, Run: func(string, ...string) ([]byte, error) { return nil, nil },
		LookPath: func(string) (string, error) { return "", errors.New("none") }}
	if err := h.Apply(deploy.Plan{}); err != nil {
		t.Fatal(err)
	}
	for p, want := range map[string]os.FileMode{
		deploy.DataPlaneDir: 0o755, "/usr/local/libexec": 0o755, deploy.StateDir: 0o711,
		deploy.DefaultBinaries.Xray: 0o755, "/etc/private": 0o700,
	} {
		if fi, err := os.Stat(filepath.Join(root, p)); err != nil || fi.Mode().Perm() != want {
			t.Errorf("%s: %v, want %v (%v)", p, fi.Mode().Perm(), want, err)
		}
	}
	if !strings.Contains(out.String(), deploy.DataPlaneDir+" was mode -rwx------, closed to the services") {
		t.Errorf("not said:\n%s", out)
	}

	// A resolv.conf written under that umask, by itself or behind the
	// link to resolved's file, is opened for reading.
	for _, link := range []string{"", "/run/systemd/resolve/stub-resolv.conf", "../run/resolv.conf"} {
		os.Remove(filepath.Join(root, deploy.ResolvConf))
		file := deploy.ResolvConf
		if link != "" {
			file = filepath.Join(filepath.Dir(deploy.ResolvConf), link)
			if filepath.IsAbs(link) {
				file = link
			}
			os.Symlink(link, filepath.Join(root, deploy.ResolvConf))
		}
		os.MkdirAll(filepath.Join(root, filepath.Dir(file)), 0o755)
		os.WriteFile(filepath.Join(root, file), []byte("nameserver 192.0.2.53\n"), 0o600)
		os.Chmod(filepath.Join(root, file), 0o600)
		if err := h.Apply(deploy.Plan{}); err != nil {
			t.Fatal(err)
		}
		if fi, err := os.Stat(filepath.Join(root, file)); err != nil || fi.Mode().Perm() != 0o644 {
			t.Errorf("resolv.conf %q: %v %v", link, fi.Mode().Perm(), err)
		}
	}

	// Two links in a row: the file at the end.
	os.Remove(filepath.Join(root, deploy.ResolvConf))
	os.Symlink("/run/a", filepath.Join(root, deploy.ResolvConf))
	os.Symlink("b", filepath.Join(root, "/run/a"))
	os.WriteFile(filepath.Join(root, "/run/b"), []byte("nameserver 192.0.2.53\n"), 0o600)
	os.Chmod(filepath.Join(root, "/run/b"), 0o600)
	if err := h.Apply(deploy.Plan{}); err != nil {
		t.Fatal(err)
	}
	if fi, _ := os.Stat(filepath.Join(root, "/run/b")); fi.Mode().Perm() != 0o644 {
		t.Errorf("two links: %v", fi.Mode().Perm())
	}
	if p := deploy.ResolverProblem(root); p != "" {
		t.Errorf("two links: %q", p)
	}

	// Another user's file is left alone: resolved's own are open anyway,
	// and a closed one in a directory that user owns could be swapped.
	if os.Geteuid() == 0 {
		os.Chmod(filepath.Join(root, "/run/b"), 0o600)
		os.Chown(filepath.Join(root, "/run/b"), 65534, 65534)
		if err := h.Apply(deploy.Plan{}); err != nil {
			t.Fatal(err)
		}
		if fi, _ := os.Stat(filepath.Join(root, "/run/b")); fi.Mode().Perm() != 0o600 {
			t.Errorf("another user's file opened: %v", fi.Mode().Perm())
		}
		if p := deploy.ResolverProblem(root); !strings.Contains(p, "chmod o+r /run/b") {
			t.Errorf("advice for another user's file: %q", p)
		}
	}
}

// The services resolve names with the host's resolv.conf: it must be
// readable by them and name a server.
func TestResolverProblem(t *testing.T) {
	root := t.TempDir()
	conf := filepath.Join(root, deploy.ResolvConf)
	os.MkdirAll(filepath.Dir(conf), 0o755)
	if p := deploy.ResolverProblem(root); !strings.Contains(p, "no such file") {
		t.Errorf("no resolv.conf: %q", p)
	}
	os.WriteFile(conf, []byte("nameserver 192.0.2.53\n"), 0o600)
	os.Chmod(conf, 0o600)
	if p := deploy.ResolverProblem(root); !strings.Contains(p, "cannot read") {
		t.Errorf("mode 0600: %q", p)
	}
	os.Chmod(conf, 0o644)
	if p := deploy.ResolverProblem(root); p != "" {
		t.Errorf("good: %q", p)
	}
	os.WriteFile(conf, []byte("search example.com\n# nameserver 192.0.2.53\n"), 0o644)
	if p := deploy.ResolverProblem(root); !strings.Contains(p, "no nameserver") {
		t.Errorf("without a server: %q", p)
	}
	// Behind resolved's link, within the root.
	os.Remove(conf)
	stub := filepath.Join(root, "/run/systemd/resolve/stub-resolv.conf")
	os.MkdirAll(filepath.Dir(stub), 0o755)
	os.WriteFile(stub, []byte("nameserver 127.0.0.53\noptions edns0 trust-ad\n"), 0o600)
	os.Chmod(stub, 0o600)
	os.Symlink("/run/systemd/resolve/stub-resolv.conf", conf)
	if p := deploy.ResolverProblem(root); !strings.Contains(p, "cannot read") {
		t.Errorf("link to a closed file: %q", p)
	}
	os.Chmod(stub, 0o644)
	if p := deploy.ResolverProblem(root); p != "" {
		t.Errorf("link: %q", p)
	}
}

// Hysteria2 and Yggdrasil's peers resolve from units that deny loopback and
// the private ranges, all but resolved's stub, past the perimeter's local
// part, which refuses the local networks all but the stub and Azure's
// resolver on 53: one server they reach is enough.
func TestSandboxResolverProblem(t *testing.T) {
	t.Cleanup(deploy.SetOwnAddrs(map[netip.Addr]bool{netip.MustParseAddr("203.0.113.5"): true}))
	root := t.TempDir()
	conf := filepath.Join(root, deploy.ResolvConf)
	os.MkdirAll(filepath.Dir(conf), 0o755)
	if p := deploy.SandboxResolverProblem(root); p != "" {
		t.Errorf("no resolv.conf (ResolverProblem says it): %q", p)
	}
	for conf2, bad := range map[string]bool{
		"nameserver 127.0.0.53\noptions edns0\n":         false,
		"nameserver 127.0.0.54\n":                        false,
		"nameserver 1.1.1.1\n":                           false,
		"nameserver 2606:4700:4700::1111\n":              false,
		"nameserver 10.0.0.2\nnameserver 9.9.9.9\n":      false,
		"nameserver 10.0.0.2\n":                          true,
		"nameserver 169.254.169.254\n":                   true,
		"nameserver 127.0.0.1\nnameserver ::1\n":         true,
		"nameserver 100.100.100.100\n":                   true,
		"nameserver fd00::53\nnameserver fe80::1%eth0\n": true,
		"nameserver 192.168.1.1\n# nameserver 1.1.1.1\n": true,
		"search example.com\n":                           false,
		// Only the first three count.
		"nameserver 10.0.0.1\nnameserver 10.0.0.2\nnameserver 10.0.0.3\nnameserver 1.1.1.1\n": true,
		// The node's own address: the perimeter keeps the data plane from it.
		"nameserver 203.0.113.5\n": true,
		// Azure's platform resolver (RHEL, Rocky with NetworkManager):
		// public for the units, and on 53 past the perimeter's local part.
		"nameserver 168.63.129.16\n": false,
		// The perimeter's local networks the units do not deny: refused
		// there (R4-38), with nothing in the journal of the unit.
		"nameserver 198.18.0.1\n":                           true,
		"nameserver 192.0.0.10\n":                           true,
		"nameserver 240.0.0.1\n":                            true,
		"nameserver 0.0.0.0\n":                              true,
		"nameserver 64:ff9b::a9fe:a9fe\n":                   true,
		"nameserver 2002:c000:201::1\n":                     true,
		"nameserver 198.18.0.1\nnameserver 168.63.129.16\n": false,
	} {
		os.WriteFile(conf, []byte(conf2), 0o644)
		if p := deploy.SandboxResolverProblem(root); (p != "") != bad {
			t.Errorf("%q: %q", conf2, p)
		}
	}
	os.WriteFile(conf, []byte("nameserver 10.0.0.2\nnameserver 172.16.0.2\n"), 0o644)
	if p := deploy.SandboxResolverProblem(root); !strings.Contains(p, "10.0.0.2, 172.16.0.2") {
		t.Errorf("the servers named: %q", p)
	}
}

// What the warning calls reachable is what the units' lines and the
// perimeter's local part let through, from the same lists: every resolver
// of perimeter.LocalResolvers, no other address of LocalNets, nothing the
// units deny.
func TestSandboxReachesAgrees(t *testing.T) {
	deny, allow := deploy.UnitLines()
	if deny != "IPAddressDeny=localhost link-local multicast 10.0.0.0/8 172.16.0.0/12 192.168.0.0/16 100.64.0.0/10 fc00::/7" ||
		allow != "IPAddressAllow=127.0.0.53 127.0.0.54" {
		t.Fatalf("the units' lines: %q %q", deny, allow)
	}
	for _, a := range perimeter.LocalResolvers {
		if !deploy.SandboxReaches(a) {
			t.Errorf("resolver %s not reached", a)
		}
	}
	for _, n := range perimeter.LocalNets {
		p := netip.MustParsePrefix(n)
		for _, a := range []netip.Addr{p.Addr(), p.Addr().Next()} {
			if p.Contains(a) && !slices.Contains(perimeter.LocalResolvers, a) && deploy.SandboxReaches(a) {
				t.Errorf("%s (%s) reached", a, n)
			}
		}
	}
	// The units' own: the stub only, of loopback; link-local, multicast.
	for _, a := range []string{"127.0.0.1", "::1", "169.254.169.253", "fe80::1", "224.0.0.251", "ff02::fb", "10.0.0.2", "100.100.2.136", "fd00::53"} {
		if deploy.SandboxReaches(netip.MustParseAddr(a)) {
			t.Errorf("%s reached", a)
		}
	}
	for _, a := range []string{"1.1.1.1", "8.8.8.8", "2606:4700:4700::1111", "::ffff:9.9.9.9"} {
		if !deploy.SandboxReaches(netip.MustParseAddr(a)) {
			t.Errorf("%s not reached", a)
		}
	}
}

// A credential the render did not write (the salamander password of a
// hy2-obfs service that could not be rendered, say) is not installed: a
// missing file would keep the whole front down (Q-1).
func TestFrontCredentialsOnlyRendered(t *testing.T) {
	m, files := plan2(t, render.DefaultPaths)
	key, line := "/var/lib/raycontrol/rendered/front/dnsprobe.key", " /var/lib raycontrol/rendered/front/dnsprobe.key "
	if !strings.Contains(file(build(m, files, render.DefaultPaths), "/etc/systemd/system/niko-front.service"), line) {
		t.Fatal("the rendered key is not installed")
	}
	partial := slices.DeleteFunc(slices.Clone(files), func(f render.File) bool { return f.Path == key })
	if front := file(build(m, partial, render.DefaultPaths), "/etc/systemd/system/niko-front.service"); front == "" || strings.Contains(front, "dnsprobe.key") {
		t.Fatalf("a key not rendered is installed:\n%s", front)
	}
}

// A node deployed without a dnstt zone (REALITY and masterdns here): the
// front's unit installs the probe key all the same, so a dnstt service
// added later through the API, whose config rayd renders with
// probe_key_file, finds the key and the front stays up.
func TestProbeKeyBeforeDNSTT(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "rayd.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if _, err := provision.Init(ctx, st, provision.Options{Host: "203.0.113.7", Domain: "example.com"}); err != nil {
		t.Fatal(err)
	}
	for _, s := range [][3]string{{"masterdns", "mdns", ""}, {"reality", "reality", `{"target":"www.example.org:443"}`}} {
		if _, err := provision.CreateService(ctx, st, store.Service{Kind: s[0], Name: s[1], Enabled: true, Settings: s[2]}); err != nil {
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
	unit := file(build(m, files, render.DefaultPaths), "/etc/systemd/system/niko-front.service")
	if !strings.Contains(unit, "/run/niko/front/dnsprobe.key") {
		t.Fatalf("the front's unit does not install the probe key:\n%s", unit)
	}
	for _, f := range files {
		if f.Service == "front" && strings.Contains(string(f.Content), "probe_key_file") {
			t.Fatal("probe_key_file without a dnstt zone")
		}
	}
	// Later, through the API: a dnstt service, rendered live.
	if _, err := provision.CreateService(ctx, st, store.Service{Kind: "dnstt", Name: "dns", Enabled: true}); err != nil {
		t.Fatal(err)
	}
	if m, err = render.CollectForRender(ctx, st); err != nil {
		t.Fatal(err)
	}
	if files, _, err = render.Render(m, render.DefaultPaths); err != nil {
		t.Fatal(err)
	}
	for _, f := range files {
		if strings.HasSuffix(f.Path, "/front/front.json") && !strings.Contains(string(f.Content), `"probe_key_file": "/run/niko/front/dnsprobe.key"`) {
			t.Fatalf("live front config:\n%s", f.Content)
		}
	}
}

// A slipstream server (spec/slipstream-v1.md): its own user, in inner's
// group, unix sockets only, its arguments from the settings, its key
// copied in by root, the front started after it; a broken service gets no
// unit.
func TestBuildSlipstream(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "rayd.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	provision.Init(ctx, st, provision.Options{Host: "203.0.113.7", Domain: "example.com"})
	slip, err := provision.CreateService(ctx, st, store.Service{Kind: "slipstream", Name: "slip", Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	ss, _ := provision.ParseSlipstream(slip)
	m, err := render.CollectForRender(ctx, st)
	if err != nil {
		t.Fatal(err)
	}
	files, _, err := render.Render(m, render.DefaultPaths)
	if err != nil {
		t.Fatal(err)
	}
	p := build(m, files, render.DefaultPaths)
	if !slices.Equal(p.Units, []string{"rayd.service", "rayspa.service", "niko-inner.service", "niko-slip.service", "niko-front.service", "raycontrol-update.path", "raycontrol-apply.path"}) || len(p.Warnings) != 0 {
		t.Fatalf("units %v, warnings %v", p.Units, p.Warnings)
	}
	i := slices.IndexFunc(p.Users, func(u deploy.SystemUser) bool { return u.Name == "niko-slip" })
	if i < 0 || p.Users[i].UID != slip.UID || !slices.Equal(p.Users[i].ExtraGroups, []string{"niko-inner"}) {
		t.Fatalf("users %+v", p.Users)
	}
	unit := file(p, "/etc/systemd/system/niko-slip.service")
	args := "--front-socket /run/niko/slip-in/packet.sock --front-uid 9100 --tag-len 8 --target-unix /run/niko/inner/vless.sock" +
		" --cert /var/lib/raycontrol/rendered/slip/cert.pem --key /run/niko/slip/key.pem --domain " + ss.Zone + " --alpn " + ss.ALPN +
		" --max-connections 256 --max-connections-per-device 4"
	for _, want := range []string{
		"Description=slipstream server slip", "ConditionPathExists=/var/lib/raycontrol/rendered/slip/cert.pem\n",
		"User=niko-slip", "Group=niko-slip", "SupplementaryGroups=niko-inner", "PrivateNetwork=yes", "RestrictAddressFamilies=AF_UNIX\n",
		"ExecStart=/usr/local/libexec/raycontrol/slipstream-server " + args + "\n",
		"ExecStartPre=+/usr/local/bin/rayd credential /var/lib raycontrol/rendered/slip/key.pem rayd niko-slip /run/niko/slip/key.pem\n",
		"RuntimeDirectory=niko/slip", "ReadWritePaths=/run/niko/slip-in", "UMask=0007", "CapabilityBoundingSet=\n", "MemoryDenyWriteExecute=yes",
		// In inner's group for its socket, not for its config (review).
		"InaccessiblePaths=-/var/lib/raycontrol/rendered/inner\n",
	} {
		if !strings.Contains(unit, want) {
			t.Errorf("slip unit lacks %q:\n%s", want, unit)
		}
	}
	if !strings.Contains(file(p, "/etc/systemd/system/niko-front.service"), "After=network-online.target niko-slip.service") {
		t.Error("the front does not start after the server")
	}
	// On a host of 1 GiB (docs/spec/memory-v1.md §6): the unit's 313 MiB,
	// a quarter queued towards inner (64 at most), 256 connections fit.
	in := deploy.InputsOf(m, files, render.DefaultPaths)
	in.MemTotal = 1 << 30
	mp := deploy.Build(in, render.DefaultPaths, deploy.DefaultBinaries)
	if err := mp.Check(); err != nil {
		t.Fatal(err)
	}
	if u := file(mp, "/etc/systemd/system/niko-slip.service"); !strings.Contains(u, " --max-connections 256 --max-connections-per-device 4 --max-pending-mib 64\n") ||
		!strings.Contains(u, "Slice=raycontrol-data.slice\n") || !strings.Contains(u, "OOMScoreAdjust=200\n") {
		t.Errorf("slip unit on 1 GiB:\n%s", u)
	}
	if !strings.Contains(file(p, "/etc/tmpfiles.d/raycontrol.conf"), "d /run/niko/slip-in 2750 niko-slip niko-front -") {
		t.Error("no socket directory for the front")
	}
	pr := p.Processes[slices.IndexFunc(p.Processes, func(pr deploy.Process) bool { return pr.Unit == "niko-slip.service" })]
	if pr.Args[0] != deploy.DefaultBinaries.Slipstream || strings.Join(pr.Args[1:], " ") != args ||
		len(pr.Copies) != 1 || pr.Copies[0] != [2]string{"/var/lib/raycontrol/rendered/slip/key.pem", "/run/niko/slip/key.pem"} {
		t.Errorf("process %+v", pr)
	}

	// Broken settings: no unit, a warning.
	if err := st.UpdateService(ctx, slip.ID, store.ServiceUpdate{Settings: `{"zone":"` + ss.Zone + `"}`}); err != nil {
		t.Fatal(err)
	}
	m, _ = render.CollectForRender(ctx, st)
	files, _, _ = render.Render(m, render.DefaultPaths)
	p = build(m, files, render.DefaultPaths)
	if slices.Contains(p.Units, "niko-slip.service") || len(p.Warnings) != 1 || !strings.Contains(p.Warnings[0], "quic_alpn") ||
		strings.Contains(file(p, "/etc/tmpfiles.d/raycontrol.conf"), "slip-in") {
		t.Errorf("broken: units %v, warnings %v", p.Units, p.Warnings)
	}
	// Its front keys file still goes out (a revocation reaches the front),
	// but with no front config there is no front to run (review).
	if !slices.ContainsFunc(files, func(f render.File) bool { return f.Path == render.DefaultPaths.FrontAuthKeys("slip") }) {
		t.Error("no refresh of the front's keys file")
	}
	if slices.Contains(p.Units, "niko-front.service") || slices.ContainsFunc(p.Users, func(u deploy.SystemUser) bool { return u.Name == "niko-front" }) {
		t.Errorf("a front without a config: units %v", p.Units)
	}
}

// The front before its config, as at every install of the default
// REALITY: REALITY, naive, hy2-masq and Yggdrasil render nothing until
// their site has a certificate, nor the front with them, and their socket
// directories are of the front's group all the same. The plan makes every
// group it names, tmpfiles' and the units', and it is the plan of after
// the certificate too: rayd, in the front's group, writes the front's
// config then and starts the units that waited for theirs, with no apply.
// Before, the front's user came with its config only: systemd-tmpfiles
// did not find its group, and the install stopped there.
func TestFrontBeforeItsConfig(t *testing.T) {
	const tmpfiles = "/etc/tmpfiles.d/raycontrol.conf"
	var reality deploy.Plan
	for name, services := range map[string][][3]string{
		"the default REALITY":     {{"reality", "reality", ""}},
		"the guide's, no dnstt":   {{"reality", "reality", ""}, {"hy2-masq", "hy2-masq", ""}, {"naive", "naive", ""}, {"api", "api", ""}},
		"hy2-masq":                {{"hy2-masq", "hy2-masq", ""}},
		"REALITY and Yggdrasil":   {{"reality", "reality", ""}, {"yggdrasil", "ygg", ""}},
		"the guide's, with dnstt": {{"reality", "reality", ""}, {"hy2-masq", "hy2-masq", ""}, {"naive", "naive", ""}, {"dnstt", "dns", ""}, {"api", "api", ""}},
	} {
		m, files := buildModel(t, render.DefaultPaths, services, nil)
		in := deploy.InputsOf(m, files, render.DefaultPaths)
		if in.Front != strings.Contains(name, "with dnstt") {
			t.Fatalf("%s: the front rendered: %v", name, in.Front)
		}
		p := deploy.Build(in, render.DefaultPaths, deploy.DefaultBinaries)
		if name == "the default REALITY" {
			reality = p
		}
		if err := p.Check(); err != nil {
			t.Errorf("%s: %v", name, err)
		}
		made := map[string]bool{"root": true}
		for _, u := range p.Users {
			made[u.Name] = true
		}
		var named []string
		for _, l := range strings.Split(file(p, tmpfiles), "\n") {
			if f := strings.Fields(l); len(f) == 6 && f[0] == "d" {
				named = append(named, f[3], f[4])
			}
		}
		for _, f := range p.Files {
			if !strings.HasPrefix(f.Path, "/etc/systemd/system/") {
				continue
			}
			for _, l := range strings.Split(string(f.Content), "\n") {
				k, v, _ := strings.Cut(l, "=")
				if k == "User" || k == "Group" || k == "SupplementaryGroups" {
					named = append(named, strings.Fields(v)...)
				}
			}
		}
		for _, g := range named {
			if !made[g] {
				t.Errorf("%s: %s is named and not made:\n%s", name, g, file(p, tmpfiles))
			}
		}
		// Its unit waits for its config, and copies the probe key in from
		// the first deploy (TestProbeKeyBeforeDNSTT).
		front := file(p, "/etc/systemd/system/niko-front.service")
		if !slices.Contains(p.Units, "niko-front.service") ||
			!strings.Contains(front, "ConditionPathExists=/var/lib/raycontrol/rendered/front/front.json\n") ||
			!strings.Contains(front, " /var/lib raycontrol/rendered/front/dnsprobe.key rayd niko-front /run/niko/front/dnsprobe.key\n") {
			t.Errorf("%s: no front's unit that waits for its config:\n%s", name, front)
		}
		rayd := p.Users[slices.IndexFunc(p.Users, func(u deploy.SystemUser) bool { return u.Name == "rayd" })]
		if !slices.Contains(rayd.ExtraGroups, "niko-front") {
			t.Errorf("%s: rayd cannot give the front's config its group: %v", name, rayd.ExtraGroups)
		}
		// The certificate stored: the front's config is rendered, its
		// probe key with it, and nothing of the plan changes.
		after := in
		after.Front, after.DNSProbeKey = true, true
		if q := deploy.Build(after, render.DefaultPaths, deploy.DefaultBinaries); !reflect.DeepEqual(p, q) {
			t.Errorf("%s: the plan changes with the front's config:\nbefore %+v\nafter  %+v", name, p, q)
		}
	}

	// The plan of v0.27.0, without the front: refused before anything
	// changes, for the line of a group it does not make.
	old := clonePlan(reality)
	old.Users = slices.DeleteFunc(old.Users, func(u deploy.SystemUser) bool { return u.Name == "niko-front" })
	for i := range old.Users {
		old.Users[i].ExtraGroups = slices.DeleteFunc(old.Users[i].ExtraGroups, func(g string) bool { return g == "niko-front" })
	}
	edit(t, &old, "/etc/systemd/system/rayd.service", "SupplementaryGroups=niko-front ", "SupplementaryGroups=")
	old.Files = slices.DeleteFunc(old.Files, func(f deploy.File) bool { return f.Path == "/etc/systemd/system/niko-front.service" })
	old.Units = slices.DeleteFunc(old.Units, func(u string) bool { return u == "niko-front.service" })
	if err := old.Check(); err == nil || !strings.Contains(err.Error(), "reality-in 2750 niko-reality niko-front") {
		t.Errorf("the plan without the front's user: %v", err)
	}

	// tmpfiles runs when one of its directories is missing, its file as it
	// was: a node that went on with rayctl apply after such an install
	// failed has no reality-in, and the apply that makes the front's group
	// makes the directory too.
	root := t.TempDir()
	var cmds []string
	h := &deploy.Host{Root: root, Out: &bytes.Buffer{},
		Run: func(name string, args ...string) ([]byte, error) {
			cmds = append(cmds, name+" "+strings.Join(args, " "))
			return nil, nil
		},
		LookupUser: func(string) (int, error) { return 0, errors.New("unknown") }, LookupGroup: func(string) (int, error) { return 0, errors.New("unknown") },
		LookPath: func(string) (string, error) { return "", errors.New("none") }}
	for i, step := range []struct {
		before func()
		want   bool
	}{
		{func() {}, true}, // the file is new
		{func() {
			for _, d := range reality.Dirs {
				os.MkdirAll(filepath.Join(root, d), 0o755)
			}
		}, false}, // nothing to make
		{func() { os.Remove(filepath.Join(root, "/run/niko/reality-in")) }, true},
	} {
		step.before()
		cmds = nil
		if err := h.Apply(reality, "rayd.service"); err != nil {
			t.Fatal(err)
		}
		if ran := slices.Contains(cmds, "systemd-tmpfiles --create "+tmpfiles); ran != step.want {
			t.Errorf("apply %d: systemd-tmpfiles %v, want %v: %v", i+1, ran, step.want, cmds)
		}
	}
}
