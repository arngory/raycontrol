package main

import (
	"bufio"
	"cmp"
	"context"
	"errors"
	"flag"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"connectrpc.com/connect"

	"github.com/arngory/raycontrol/internal/api"
	"github.com/arngory/raycontrol/internal/deploy"
	nodev1 "github.com/arngory/raycontrol/internal/gen/raycontrol/node/v1"
	"github.com/arngory/raycontrol/internal/hostcheck"
	"github.com/arngory/raycontrol/internal/memlimit"
	"github.com/arngory/raycontrol/internal/node"
	"github.com/arngory/raycontrol/internal/nodeapply"
	"github.com/arngory/raycontrol/internal/provision"
	"github.com/arngory/raycontrol/internal/render"
)

// sshdPorts reads the ports sshd is configured to listen on (sshd -T):
// those of its listen addresses, which say them all.
func sshdPorts() ([]int, error) { return sshdPortsOf(sshdBinary()) }

// sshdBinary is the host's sshd.
func sshdBinary() string {
	bin, err := exec.LookPath("sshd")
	if err != nil {
		bin = "/usr/sbin/sshd" // su without -: sbin is not in PATH
	}
	return bin
}

// sshdPortsOf is sshdPorts with the sshd at bin.
func sshdPortsOf(bin string) ([]int, error) {
	out, err := exec.Command(bin, "-T").Output() //nolint:gosec // G204: the host's sshd
	if err != nil {
		return nil, fmt.Errorf("sshd -T: %w", err)
	}
	return parseSSHDPorts(string(out))
}

func parseSSHDPorts(out string) ([]int, error) {
	ps, err := provision.SSHDPorts(out)
	if err != nil {
		return nil, err
	}
	ports := make([]int, len(ps))
	for i, p := range ps {
		ports[i] = int(p)
	}
	return ports, nil
}

// sshPort is the port sshd listens on for a node's SSH service: the one
// this session came in on if sshd has several, 22 if it cannot tell.
func sshPort() int {
	ports, err := sshdPorts()
	if err != nil || len(ports) == 0 {
		return 22
	}
	if s := sshSession().port; slices.Contains(ports, s) {
		return s
	}
	return ports[0]
}

// listening tells whether something listens on TCP port on this host
// (/proc/net/tcp and tcp6): sshd, or systemd for ssh.socket.
func listening(port int) bool {
	var tables []string
	for _, f := range []string{"/proc/net/tcp", "/proc/net/tcp6"} {
		if b, err := os.ReadFile(f); err == nil { //nolint:gosec // G304: /proc
			tables = append(tables, string(b))
		}
	}
	return listensOn(tables, port)
}

func listensOn(tables []string, port int) bool {
	want := fmt.Sprintf(":%04X", port)
	for _, t := range tables {
		for _, line := range strings.Split(t, "\n")[1:] {
			// sl local_address rem_address st ...; 0A is LISTEN.
			f := strings.Fields(line)
			if len(f) > 3 && f[3] == "0A" && strings.HasSuffix(f[1], want) {
				return true
			}
		}
	}
	return false
}

// sshClient returns the address of the SSH session this command runs in,
// if any: SSH_CONNECTION (or SSH_CLIENT) of this process or, since sudo and
// su reset the environment, of the nearest parent that has it (root reads
// their environments). Only when the chain of parents reaches sshd: a
// variable left in a tmux or screen session, or set by hand, says nothing
// about where the operator is now.
func sshClient() string {
	return sshSession().addr
}

// session is an SSH session's client address and the server port it came
// in on (0: not said).
type session struct {
	addr string
	port int
}

func sshSession() session {
	return sshSessionIn(os.Getpid(), readProc)
}

// proc is what sshClient reads of a process.
type proc struct {
	comm string
	ppid int
	env  func(string) string
}

func sshSessionIn(self int, read func(pid int) (proc, bool)) session {
	var found session
	pid := self
	for range 32 {
		if pid <= 1 {
			return session{}
		}
		p, ok := read(pid)
		if !ok {
			return session{}
		}
		if p.comm == "sshd" || strings.HasPrefix(p.comm, "sshd-") || p.comm == "dropbear" {
			return found
		}
		if found.addr == "" {
			// SSH_CONNECTION: client, its port, server, its port;
			// SSH_CLIENT (older): client, its port, the server's port.
			for _, v := range []struct {
				name string
				port int
			}{{"SSH_CONNECTION", 3}, {"SSH_CLIENT", 2}} {
				if f := strings.Fields(p.env(v.name)); len(f) > 0 {
					found = session{addr: f[0]}
					if len(f) > v.port {
						found.port, _ = strconv.Atoi(f[v.port])
					}
					break
				}
			}
		}
		pid = p.ppid
	}
	return session{}
}

// readProc reads a process from /proc; this process's environment is its
// own, as it is now.
func readProc(pid int) (proc, bool) {
	stat, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid)) //nolint:gosec // G304: /proc
	if err != nil {
		return proc{}, false
	}
	// pid (comm) state ppid ...: comm may hold spaces and parentheses.
	s := string(stat)
	open, end := strings.IndexByte(s, '('), strings.LastIndexByte(s, ')')
	if open < 0 || end < open {
		return proc{}, false
	}
	f := strings.Fields(s[end+1:])
	if len(f) < 2 {
		return proc{}, false
	}
	ppid, err := strconv.Atoi(f[1])
	if err != nil {
		return proc{}, false
	}
	p := proc{comm: s[open+1 : end], ppid: ppid, env: os.Getenv}
	if pid != os.Getpid() {
		vars := map[string]string{}
		if env, err := os.ReadFile(fmt.Sprintf("/proc/%d/environ", pid)); err == nil { //nolint:gosec // G304: /proc
			for _, kv := range strings.Split(string(env), "\x00") {
				if k, v, ok := strings.Cut(kv, "="); ok {
					vars[k] = v
				}
			}
		}
		p.env = func(k string) string { return vars[k] }
	}
	return p, true
}

// needRoot refuses a user other than root; tests replace it.
var needRoot = func() error {
	if os.Geteuid() != 0 {
		return errors.New("must run as root")
	}
	return nil
}

// install sets the node up on this host. The perimeter goes up last, after
// the admin address and an emergency device exist, so that the operator is
// never locked out.
func (c *cli) install(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("install", flag.ContinueOnError)
	o := installFlags(fs)
	if err := fs.Parse(args); err != nil {
		return errUsage
	}
	return c.installWith(ctx, fs, o)
}

// installOptions are install's flags.
type installOptions struct {
	host, domain, name, admin, packages, cfToken, dataplane, services, relay, ports *string
	checked                                                                         *bool
}

// installFlags defines install's flags on fs: install, and check, which
// takes the same arguments from the bootstrap (TestCheckTakesInstallFlags).
func installFlags(fs *flag.FlagSet) installOptions {
	host := fs.String("host", "", "public address clients use (required)")
	domain := fs.String("domain", "", "base domain (needed for DNS tunnels)")
	name := fs.String("name", "", "the node's name, which clients show with its address (at most 48 characters; rayctl node name later)")
	admin := fs.String("admin", sshClient(), "addresses or networks that reach SSH without SPA, IPv4 or IPv6 (comma-separated, /16 or /48 at the widest; default: this SSH session; rayctl admin later)")
	packages := fs.String("packages", "", "packages the bootstrap installed, as manager:name,name (recorded for uninstall)")
	cfToken := fs.String("cloudflare-token-file", "", "Cloudflare API token file: DNS records and wildcard certificates (needs -domain)")
	dataplane := fs.String("dataplane", "", "directory with the xray and niko-server the bootstrap verified, installed to "+deploy.DataPlaneDir)
	services := fs.String("services", "", "services to set up now: "+strings.Join(installKinds, ", ")+
		" (doh, naive and yggdrasil share TCP 443 with reality, which goes first; default with -domain: reality; \"none\" for none)")
	checked := fs.Bool("checked", false, "the bootstrap has shown the host check: print only required checks that fail now")
	relay := fs.String("relay", "", "make this host a relay in front of an exit (relay-v1): the bundle file from rayctl relay bundle on the exit")
	ports := fs.String("ports", "", "ports of your choice, at the node's first install only (clients learn them at enrollment): "+
		"spa=A-B (the knock, TCP and UDP; one port too), sub=N (subscription, TCP and UDP), api=N (TCP), rotation=A-B|off "+
		"(the services' UDP rotation, a quarter of it each); 1024 and up, the rest random; rayctl ports lists them")
	return installOptions{host: host, domain: domain, name: name, admin: admin, packages: packages, cfToken: cfToken,
		dataplane: dataplane, services: services, relay: relay, ports: ports, checked: checked}
}

func (c *cli) installWith(ctx context.Context, fs *flag.FlagSet, o installOptions) error {
	host, domain, name, admin, packages, cfToken, dataplane, services, relay, ports, checked :=
		o.host, o.domain, o.name, o.admin, o.packages, o.cfToken, o.dataplane, o.services, o.relay, o.ports, o.checked
	if err := needRoot(); err != nil {
		return err
	}
	if *relay != "" {
		if *ports != "" {
			return errors.New("-ports is a node's: a relay takes its ports from the exit's bundle")
		}
		return installRelay(*relay, *packages)
	}
	// Before anything changes: over a running node, install restarts rayd
	// and applies, as an update does.
	if err := takeUpdateLock("install", 0); err != nil {
		return err
	}
	if *host == "" {
		return errors.New("-host is required")
	}
	// The wildcard record every client resolves points at -host
	// (spec/names-v1.md §2): with the records the node's own, it must be an
	// address.
	if _, err := netip.ParseAddr(*host); err != nil && *cfToken != "" {
		return fmt.Errorf("-host %q is a name: with -cloudflare-token-file it must be the node's address, which the record *.<domain> points to", *host)
	}
	// Checked before anything changes; set once rayd is up.
	nodeName, err := node.CleanName(*name)
	if err != nil {
		return fmt.Errorf("-name: %w", err)
	}
	choice, sshArg, err := parseInstallPorts(*ports)
	if err != nil {
		return err
	}
	// Before anything changes: root's swap setting the apply would refuse.
	if _, err := deploy.ReadDataSwap(memorySettingsFile); err != nil {
		return fmt.Errorf("%w; nothing was changed", err)
	}
	// Before anything changes: a host that cannot run a node is left as it
	// was (docs/decisions.md, R4-24).
	if err := hostCheck(ctx, os.Stdout, hostcheck.Options{Host: *host, Domain: *domain, Services: splitList(*services),
		Ports: chosenPorts(choice)}, *checked, false); err != nil {
		return err
	}
	for _, bin := range []string{deploy.DefaultBinaries.Rayd, deploy.DefaultBinaries.Rayspa} {
		if _, err := os.Stat(bin); err != nil {
			return fmt.Errorf("%s is missing: install/bootstrap.sh installs it", bin)
		}
	}
	// An install again names the node's own ports or none (clients know
	// them): asked of rayd's database before anything changes.
	if _, err := os.Stat(deploy.DB); err == nil && !choice.Zero() {
		if err := run("runuser", "-u", "rayd", "--", deploy.DefaultBinaries.Rayd, "init", "-db", deploy.DB, "-ports", choice.String(),
			"-ssh-ports", sshArg, "-check-ports"); err != nil {
			return fmt.Errorf("-ports: %w; nothing was changed", err)
		}
	}
	if *admin == "" {
		return errors.New("no admin address: pass -admin, or install from an SSH session (not from tmux or screen)")
	}
	kinds, err := installServices(*services, *domain, fs)
	if err != nil {
		return err
	}
	// Read before anything changes: a wrong path fails the install early.
	token := ""
	if *cfToken != "" {
		if *domain == "" {
			return errors.New("-cloudflare-token-file needs -domain, the zone's domain")
		}
		t, err := readToken(*cfToken)
		if err != nil {
			return err
		}
		token = t
	}

	h, err := journaledHost()
	if err != nil {
		return err
	}
	// Recorded before anything else changes: rayctl uninstall takes all of
	// it back (docs/decisions.md, R4-2).
	for _, b := range []string{deploy.DefaultBinaries.Rayd, deploy.DefaultBinaries.Rayspa, "/usr/local/bin/rayctl"} {
		if _, err := os.Stat(b); err == nil {
			if err := h.Journal.Record(deploy.Change{Kind: deploy.ChangeBinary, Path: b}); err != nil {
				return err
			}
		}
	}
	if manager, names, ok := strings.Cut(*packages, ":"); ok {
		for _, name := range splitList(names) {
			if err := h.Journal.Record(deploy.Change{Kind: deploy.ChangePackage, Name: name, Value: manager}); err != nil {
				return err
			}
		}
	}
	if _, err := os.Stat(deploy.StateDir); err != nil {
		if err := h.Journal.Record(deploy.Change{Kind: deploy.ChangeState, Path: deploy.StateDir}); err != nil {
			return err
		}
	}
	if err := h.EnsureGroup(deploy.AdminGroup, 0); err != nil {
		return err
	}
	// The data plane the bootstrap downloaded and verified with the release
	// (one signature for all of it), in a directory of its own.
	if *dataplane != "" {
		for _, b := range []struct{ name, dst string }{{"xray", deploy.DefaultBinaries.Xray}, {"niko-server", deploy.DefaultBinaries.NikoServer},
			{"slipstream-server", deploy.DefaultBinaries.Slipstream}} {
			src := filepath.Join(*dataplane, b.name)
			if _, err := os.Stat(src); err != nil {
				fmt.Printf("warning: %s is not in %s: its services stay off until it is installed\n", b.name, *dataplane)
				continue
			}
			if _, err := h.InstallBinary(src, b.dst); err != nil {
				return fmt.Errorf("installing %s: %w", b.name, err)
			}
			fmt.Println("installed", b.dst)
		}
		if err := installData(h, *dataplane); err != nil {
			return err
		}
	}
	// Control plane only: rayd and rayspa units, tmpfiles, polkit, sysctl.
	base := deploy.Build(deploy.Inputs{}, render.DefaultPaths, deploy.DefaultBinaries)
	if err := base.Check(); err != nil {
		return err
	}
	for _, u := range base.Users {
		if err := h.EnsureUser(u); err != nil {
			return err
		}
	}
	var sysctl []deploy.File
	for _, f := range base.Files {
		changed, err := h.WriteFile(f)
		if err != nil {
			return err
		}
		if changed && strings.HasPrefix(f.Path, "/etc/sysctl.d/") {
			sysctl = append(sysctl, f)
		}
	}
	// Now, not at the next boot; the journal keeps the values it replaces.
	h.ApplySysctl(sysctl)
	if err := os.MkdirAll(deploy.StateDir, 0o711); err != nil { //nolint:gosec // G301: services traverse to their rendered files
		return err
	}
	if err := run("chown", "rayd:rayd", deploy.StateDir); err != nil {
		return err
	}
	initArgs := []string{"-u", "rayd", "--", deploy.DefaultBinaries.Rayd, "init", "-db", deploy.DB, "-host", *host}
	if *domain != "" {
		initArgs = append(initArgs, "-domain", *domain)
	}
	if !choice.Zero() {
		// sshd's ports as this root saw them: rayd init, as rayd, cannot
		// ask sshd -T itself.
		initArgs = append(initArgs, "-ports", choice.String(), "-ssh-ports", sshArg)
	}
	if err := run("runuser", initArgs...); err != nil {
		return err
	}
	if err := run("systemctl", "daemon-reload"); err != nil {
		return err
	}
	if err := h.EnableNow("rayd.service"); err != nil {
		return err
	}
	if err := waitSocket(deploy.Socket); err != nil {
		return err
	}
	// Only when given: an install again without -name keeps the name.
	if nodeName != "" {
		if _, err := c.c.SetNodeName(ctx, connect.NewRequest(&nodev1.SetNodeNameRequest{Name: nodeName})); err != nil {
			return err
		}
	}

	// SSH as a service, admin access, emergency device.
	port := sshPort()
	if _, err := c.c.CreateService(ctx, connect.NewRequest(&nodev1.CreateServiceRequest{
		Kind: "ssh", Name: "ssh", SettingsJson: fmt.Sprintf(`{"ports":["tcp/%d"]}`, port)})); err != nil && connect.CodeOf(err) != connect.CodeAlreadyExists {
		return err
	}
	if _, err := c.c.SetAdminAccess(ctx, connect.NewRequest(&nodev1.SetAdminAccessRequest{Cidrs: splitList(*admin)})); err != nil {
		return err
	}
	var bundle string
	if _, err := c.c.CreateUser(ctx, connect.NewRequest(&nodev1.CreateUserRequest{
		Name: "emergency", Services: []string{"ssh"}, Note: "SSH only, for when SPA fails"})); err == nil {
		dev, err := c.c.CreateDevice(ctx, connect.NewRequest(&nodev1.CreateDeviceRequest{User: "emergency", Name: "offline", Role: "admin"}))
		if err != nil {
			return err
		}
		bundle = dev.Msg.Bundle
	} else if connect.CodeOf(err) != connect.CodeAlreadyExists {
		return err
	}

	// The DNS provider before the services: their certificate then goes
	// through DNS-01 from the start.
	if token != "" {
		r, err := c.c.SetDNSProvider(ctx, connect.NewRequest(&nodev1.SetDNSProviderRequest{Provider: "cloudflare", Token: token}))
		if err != nil {
			fmt.Println("warning: Cloudflare not set up (rayctl dns cloudflare later):", err)
		} else {
			fmt.Printf("Cloudflare zone %s: records kept by rayd, certificates through DNS-01.\n", r.Msg.Status.Zone)
			for _, ch := range r.Msg.Status.Changes {
				fmt.Println(" ", ch)
			}
			for _, p := range r.Msg.Status.Problems {
				fmt.Println("  problem:", p)
			}
		}
	}
	var created []string
	for _, k := range kinds {
		_, err := c.c.CreateService(ctx, connect.NewRequest(&nodev1.CreateServiceRequest{Kind: k.kind, Name: k.name}))
		switch {
		case err == nil:
			created = append(created, k.name)
		case connect.CodeOf(err) == connect.CodeAlreadyExists:
		default:
			fmt.Printf("warning: service %s not created (rayctl service add %s %s later): %v\n", k.name, k.kind, k.name, err)
		}
	}

	err = c.deploy(ctx, h, "rayspa.service")
	if errors.Is(err, errOldRayd) {
		// An install over a node: the rayd that answers is the one from
		// before the bootstrap put this release's binaries in place.
		fmt.Println("rayd runs the binary from before: restarting it")
		if err = run("systemctl", "restart", "rayd.service"); err == nil {
			if err = c.waitRayd(ctx, ""); err == nil {
				err = c.deploy(ctx, h, "rayspa.service")
			}
		}
	}
	if err != nil {
		return err
	}
	if err := h.EnableNow("rayspa.service"); err != nil {
		return err
	}
	if len(created) > 0 {
		fmt.Printf("\nServices: %s.", strings.Join(created, ", "))
		if slices.Contains(created, "reality") {
			fmt.Print(" REALITY starts once its certificate is stored (journalctl -u rayd -f).")
		}
		fmt.Println()
	}

	fmt.Printf("\nraycontrol is installed. The perimeter is up: every port is closed except\n"+
		"SPA, public services and SSH (tcp/%d) from %s.\n", port, *admin)
	fmt.Println("More admin addresses or networks (IPv4 /16 or IPv6 /48 at the widest): rayctl admin with all of them, the list is replaced whole.")
	if bundle != "" {
		fmt.Printf("\nEmergency device (SSH only). Store it offline, it is shown once:\n\n%s\n", bundle)
	}
	fmt.Println("\nRecovery from the provider console: rayspa teardown")
	return nil
}

// parseInstallPorts reads -ports, clear of the ports sshd listens on, and
// gives them as rayd init's -ssh-ports takes them ("none": no sshd, or
// ports sshd could not tell). An sshd whose sshd -T fails leaves the
// choice unchecked against it: said on stderr, with how to go on.
func parseInstallPorts(s string) (provision.PortChoice, string, error) {
	if s == "" {
		return provision.PortChoice{}, "", nil
	}
	var taken []uint16
	ps, err := sshdPorts()
	switch {
	case err == nil:
		for _, p := range ps {
			taken = append(taken, uint16(p)) //nolint:gosec // G115: sshd's ports are 1..65535
		}
	case noOpenSSH(sshdBinary(), err):
		// No OpenSSH here: no port of its to keep clear.
	default:
		fmt.Fprintf(os.Stderr, "warning: -ports is not checked against sshd's ports: %v. If sshd listens on a chosen port, "+
			"the perimeter gives that port to SPA or a service and SSH loses it. See what sshd -T says and fix it, or check "+
			"with ss -ltnp that none of the chosen ports is sshd's; then run this again\n", err)
	}
	c, err := provision.ParsePorts(s, taken...)
	return c, provision.SSHPortsArg(taken), err
}

type serviceKind struct{ kind, name string }

// installServices turns -services into the services install creates, by
// kind with their usual names. Without the flag a node with a domain gets
// REALITY (self-steal on its own site); "none" creates none.
func installServices(list, domain string, fs *flag.FlagSet) ([]serviceKind, error) {
	set := false
	fs.Visit(func(f *flag.Flag) { set = set || f.Name == "services" })
	if !set {
		if domain == "" {
			return nil, nil
		}
		list = "reality"
	}
	var out []serviceKind
	for _, k := range splitList(list) {
		if k == "none" {
			return nil, nil
		}
		name, ok := installNames[k]
		if !ok {
			return nil, fmt.Errorf("-services: %q is not one of %s", k, strings.Join(installKinds, ", "))
		}
		// The remote API has a port and a certificate of its own.
		if domain == "" && k != "api" {
			return nil, fmt.Errorf("-services %s needs -domain", k)
		}
		if !slices.ContainsFunc(out, func(s serviceKind) bool { return s.kind == k }) {
			out = append(out, serviceKind{k, name})
		}
	}
	// REALITY first: DoH, naive and Yggdrasil take its site.
	slices.SortStableFunc(out, func(a, b serviceKind) int {
		return cmp.Compare(boolInt(a.kind != "reality"), boolInt(b.kind != "reality"))
	})
	return out, nil
}

// installKinds are the kinds -services takes, and installNames the names
// their services get (as in the cheatsheet's rayctl service add).
var (
	installKinds = []string{"reality", "hy2-masq", "hy2-obfs", "doh", "naive", "yggdrasil", "dnstt", "masterdns", "slipstream", "api"}
	installNames = map[string]string{"reality": "reality", "hy2-masq": "hy2-masq", "hy2-obfs": "hy2-obfs", "doh": "doh",
		"naive": "naive", "yggdrasil": "ygg", "dnstt": "dns", "masterdns": "mdns", "slipstream": "slip", "api": "api"}
)

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

// journaledHost acts on this machine and records every change.
func journaledHost() (*deploy.Host, error) {
	j, err := deploy.OpenJournal("")
	if err != nil {
		return nil, err
	}
	h := deploy.NewHost(os.Stdout)
	h.Journal = j
	return h, nil
}

// uninstall takes back everything rayctl install and apply changed, and
// the node's records in its DNS provider's zone.
func (c *cli) uninstall(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("uninstall", flag.ContinueOnError)
	yes := fs.Bool("yes", false, "do not ask")
	keep := fs.Bool("keep-state", false, "keep "+deploy.StateDir+" (users, keys, certificates) for a later install")
	keepDNS := fs.Bool("keep-dns", false, "leave raycontrol's records in the DNS provider's zone")
	purge := fs.Bool("purge-packages", false, "also remove the packages the bootstrap installed")
	if err := fs.Parse(args); err != nil {
		return errUsage
	}
	if err := needRoot(); err != nil {
		return err
	}
	if !*yes {
		fmt.Print("This stops the node, opens the perimeter and removes raycontrol with its users, keys and data")
		if *keep {
			fmt.Print(" (state kept)")
		}
		fmt.Print(" (rayctl backup first keeps a way back). Type yes to go on: ")
		answer, _ := bufio.NewReader(os.Stdin).ReadString('\n')
		if strings.TrimSpace(answer) != "yes" {
			return errors.New("not confirmed")
		}
	}
	// While rayd still runs: its DNS records go first (it holds the token).
	if !*keepDNS && !*keep {
		if _, err := os.Stat(deploy.Socket); err == nil {
			r, err := c.c.RemoveDNS(ctx, connect.NewRequest(&nodev1.RemoveDNSRequest{}))
			if err != nil {
				fmt.Println("warning: DNS records not removed (rayctl dns remove before uninstall, or by hand):", err)
			} else {
				for _, rec := range r.Msg.Removed {
					fmt.Println("removed DNS record", rec)
				}
			}
		}
	}
	h, err := journaledHost()
	if err != nil {
		return err
	}
	if err := h.Uninstall(h.Journal, deploy.UninstallOptions{KeepState: *keep, PurgePackages: *purge}); err != nil {
		return fmt.Errorf("uninstall finished with errors: %w", err)
	}
	fmt.Println("raycontrol is removed.")
	return nil
}

func run(name string, args ...string) error {
	out, err := exec.Command(name, args...).CombinedOutput() //nolint:gosec // G204: commands rayctl's code names, no shell
	if err != nil {
		return fmt.Errorf("%s %s: %w: %s", name, strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}

func waitSocket(path string) error {
	for i := 0; i < 50; i++ {
		if _, err := os.Stat(path); err == nil {
			return nil
		}
		time.Sleep(200 * time.Millisecond)
	}
	return fmt.Errorf("rayd did not open %s (journalctl -u rayd)", path)
}

// apply installs what the current services need; with -request, as the
// remote apply's runner (spec/remote-apply-v1.md).
func (c *cli) apply(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("apply", flag.ContinueOnError)
	request := fs.Bool("request", false, "run the apply an admin asked for (raycontrol-apply.service: spec/remote-apply-v1.md)")
	requestEnded := fs.Bool("request-ended", false, "mark a remote apply whose runner was killed as failed (the unit's ExecStopPost)")
	if err := fs.Parse(args); err != nil || fs.NArg() > 0 || (*request && *requestEnded) {
		return errUsage
	}
	if err := needRoot(); err != nil {
		return err
	}
	switch {
	case *requestEnded:
		return markApplyInterrupted(nodeapply.StatusFile)
	case *request:
		return c.applyRunner().run(ctx)
	}
	if err := takeUpdateLock("apply", 0); err != nil {
		return err
	}
	// During an update the rayctl that ran it gives the release's files:
	// those it did not know how to install, this one does.
	if stage := os.Getenv(updateStageEnv); stage != "" {
		if filepath.Dir(filepath.Clean(stage)) != deploy.JournalDir {
			return fmt.Errorf("%s=%s: not an update's staging directory", updateStageEnv, stage)
		}
		if err := installBinaries(stage); err != nil {
			return fmt.Errorf("installing the release's files: %w", err)
		}
	}
	h, err := journaledHost()
	if err != nil {
		return err
	}
	return c.deploy(ctx, h)
}

// errOldRayd: rayd does not offer GetDeployInputs. Its binary is older
// than this rayctl's: replaced by hand, or rayd not restarted since.
var errOldRayd = errors.New("rayd does not give the deployment's inputs (GetDeployInputs): it runs an older version than this rayctl. " +
	"Nothing was changed. Restart it (systemctl restart rayd) and run this again; if /usr/local/bin/rayd is older too, " +
	"put rayd and rayctl of one release in place (rayctl update)")

// deployPlan is the deployment root installs (spec/apply-plan-v1.md): what
// rayd reports it is made from, checked, built with this rayctl's own
// paths and binaries, checked again. Nothing of the plan rayd builds
// (GetDeployment) is taken, and there is no going back to it: a rayd that
// broke in would only have to look old. The outside ports are for the
// operator to read.
func (c *cli) deployPlan(ctx context.Context) (deploy.Plan, []deploy.PortRange, error) {
	resp, err := c.c.GetDeployInputs(ctx, connect.NewRequest(&nodev1.GetDeployInputsRequest{}))
	if connect.CodeOf(err) == connect.CodeUnimplemented {
		return deploy.Plan{}, nil, errOldRayd
	}
	if err != nil {
		return deploy.Plan{}, nil, err
	}
	in, err := api.DeployInputs(resp.Msg)
	if err == nil {
		err = in.Check()
	}
	if err != nil {
		return deploy.Plan{}, nil, fmt.Errorf("rayd's deployment inputs: %w; nothing was changed", err)
	}
	// The host's memory as root reads it, not rayd's word, and as systemd
	// takes it for the units' shares (memory-v1 §4); root's swap setting
	// too, from its file.
	in.MemTotal = memlimit.Host()
	swap, err := deploy.ReadDataSwap(memorySettingsFile)
	if err != nil {
		return deploy.Plan{}, nil, fmt.Errorf("%w; nothing was changed", err)
	}
	in.NoDataSwap = !swap
	plan := deploy.Build(in, render.DefaultPaths, deploy.DefaultBinaries)
	plan.HostPorts = in.HostPorts
	plan.Files = append(plan.Files, deploy.FirewallFiles(plan.HostPorts)...)
	if err := plan.Check(); err != nil {
		return deploy.Plan{}, nil, fmt.Errorf("the deployment: %w; nothing was changed", err)
	}
	return plan, in.OutsidePorts, nil
}

// deploy applies the deployment, leaving the units in keep alone. rayd
// comes first: when its unit changed (new service groups) it restarts and
// renders the files of the new services before their units start.
func (c *cli) deploy(ctx context.Context, h *deploy.Host, keep ...string) error {
	plan, outside, err := c.deployPlan(ctx)
	if err != nil {
		return err
	}
	return applyPlan(h, plan, outside, keep...)
}

// applyPlan is deploy's second half: the plan deployPlan built, on h.
func applyPlan(h *deploy.Host, plan deploy.Plan, outside []deploy.PortRange, keep ...string) error {
	h.Ready = func(unit string) error {
		if unit == "rayd.service" {
			// rayd opens its socket after the first render.
			return waitSocket(deploy.Socket)
		}
		return nil
	}
	if err := h.Apply(plan, keep...); err != nil {
		return err
	}
	if err := h.DropUncopiedSalamander(plan, render.DefaultPaths.Rendered); err != nil {
		fmt.Fprintln(os.Stderr, "warning: the old copies of a hy2-obfs password could not be removed:", err)
	}
	if len(outside) > 0 {
		fmt.Println("a firewall of the provider in front of the host (security group, cloud firewall) must let in:",
			outsidePorts(outside))
	}
	return nil
}

// outsidePorts lists port ranges for a person: "tcp+udp 443, tcp 22".
func outsidePorts(rs []deploy.PortRange) string {
	type span struct{ from, to uint16 }
	var order []span
	protos := map[span][]string{}
	for _, r := range rs {
		k := span{r.From, r.To}
		if _, ok := protos[k]; !ok {
			order = append(order, k)
		}
		protos[k] = append(protos[k], r.Proto)
	}
	slices.SortFunc(order, func(a, b span) int { return int(a.from) - int(b.from) })
	var out []string
	for _, k := range order {
		ps := protos[k]
		slices.Sort(ps)
		n := strconv.Itoa(int(k.from))
		if k.to != k.from {
			n += "-" + strconv.Itoa(int(k.to))
		}
		out = append(out, strings.Join(slices.Compact(ps), "+")+" "+n)
	}
	return strings.Join(out, ", ")
}

// adminAccess shows or replaces the addresses that reach SSH without SPA.
func (c *cli) adminAccess(ctx context.Context, args []string) error {
	if len(args) > 0 {
		_, err := c.c.SetAdminAccess(ctx, connect.NewRequest(&nodev1.SetAdminAccessRequest{Cidrs: splitList(strings.Join(args, ","))}))
		if err != nil {
			return err
		}
	}
	r, err := c.c.GetAdminAccess(ctx, connect.NewRequest(&nodev1.GetAdminAccessRequest{}))
	if err != nil {
		return err
	}
	return c.print(r.Msg, func(w *tabwriter.Writer) {
		if len(r.Msg.Cidrs) == 0 {
			fmt.Fprintln(w, "no admin addresses: SSH only after SPA")
		}
		for _, p := range r.Msg.Cidrs {
			fmt.Fprintln(w, p)
		}
	})
}

// installData puts the release's data (the AS database and its notice) in
// deploy.DataDir through the journal; a release without it changes nothing.
func installData(h *deploy.Host, dir string) error {
	for _, name := range deploy.DataFiles {
		b, err := os.ReadFile(filepath.Join(dir, name)) //nolint:gosec // G304: the verified release
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return err
		}
		dst := filepath.Join(deploy.DataDir, name)
		changed, err := h.WriteFile(deploy.File{Path: dst, Mode: 0o644, Content: b})
		if err != nil {
			return fmt.Errorf("installing %s: %w", name, err)
		}
		if changed {
			fmt.Println("installed", dst)
		}
	}
	return nil
}
