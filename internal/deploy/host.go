package deploy

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/arngory/raycontrol/internal/perimeter"
	"github.com/arngory/raycontrol/internal/render"
)

// Host applies a plan to the machine. Root and Run are seams for tests:
// Root prefixes every path, Run executes commands.
type Host struct {
	Root string
	Run  func(name string, args ...string) ([]byte, error)
	Out  io.Writer
	// LookupUser and LookupGroup default to os/user.
	LookupUser  func(name string) (uid int, err error)
	LookupGroup func(name string) (gid int, err error)
	// LookPath finds a command; nil means none is installed.
	LookPath func(name string) (string, error)
	// Ready, if set, is called after each unit is enabled (and restarted if
	// its file changed) and before the next one starts: rayd must render
	// the files the data-plane units read.
	Ready func(unit string) error
	// Journal, if set, gets every change before it is made (rayctl
	// uninstall reverts them).
	Journal *Journal
	// HoldWait is how long Apply waits for systemd to put the running units'
	// and the data slice's limits on their cgroups before it writes them
	// (0: 2 s), for all of them together.
	HoldWait time.Duration
}

// NewHost returns a host that acts on this machine.
func NewHost(out io.Writer) *Host {
	return &Host{
		Run: func(name string, args ...string) ([]byte, error) {
			return exec.Command(name, args...).CombinedOutput() //nolint:gosec // G204: commands the deployment's code names, no shell
		},
		Out:      out,
		LookPath: exec.LookPath,
		LookupUser: func(name string) (int, error) {
			u, err := user.Lookup(name)
			if err != nil {
				return 0, err
			}
			return strconv.Atoi(u.Uid)
		},
		LookupGroup: func(name string) (int, error) {
			g, err := user.LookupGroup(name)
			if err != nil {
				return 0, err
			}
			return strconv.Atoi(g.Gid)
		},
	}
}

func (h *Host) path(p string) string { return filepath.Join(h.Root, p) }

func (h *Host) run(name string, args ...string) error {
	out, err := h.Run(name, args...)
	if err != nil {
		return fmt.Errorf("%s %s: %w: %s", name, strings.Join(args, " "), err, bytes.TrimSpace(out))
	}
	return nil
}

// EnsureGroup creates a system group if it does not exist.
func (h *Host) EnsureGroup(name string, gid int) error {
	if got, err := h.LookupGroup(name); err == nil {
		if gid > 0 && got != gid {
			return fmt.Errorf("group %s exists with gid %d, want %d", name, got, gid)
		}
		return nil
	}
	args := []string{"--system"}
	if gid > 0 {
		args = append(args, "--gid", strconv.Itoa(gid))
	}
	if err := h.Journal.Record(Change{Kind: ChangeGroup, Name: name}); err != nil {
		return err
	}
	return h.run("groupadd", append(args, name)...)
}

// EnsureUser creates a system user with its own group and the given UID.
// An existing user with another UID is an error: nftables rules and
// SO_PEERCRED checks rely on the UID.
func (h *Host) EnsureUser(u SystemUser) error {
	if err := h.EnsureGroup(u.Name, u.UID); err != nil {
		return err
	}
	if got, err := h.LookupUser(u.Name); err == nil {
		if got != u.UID {
			return fmt.Errorf("user %s exists with uid %d, want %d", u.Name, got, u.UID)
		}
		return nil
	}
	if err := h.Journal.Record(Change{Kind: ChangeUser, Name: u.Name}); err != nil {
		return err
	}
	return h.run("useradd", "--system", "--uid", strconv.Itoa(u.UID), "--gid", u.Name,
		"--no-create-home", "--home-dir", "/nonexistent", "--shell", h.nologin(), u.Name)
}

// nologin finds the no-login shell: /usr/sbin on Debian and RHEL, /usr/bin
// on Arch; /bin/false where neither exists.
func (h *Host) nologin() string {
	for _, p := range []string{"/usr/sbin/nologin", "/sbin/nologin", "/usr/bin/nologin"} {
		if _, err := os.Stat(h.path(p)); err == nil {
			return p
		}
	}
	return "/bin/false"
}

// WriteFile writes a file if its content differs and reports whether it did.
func (h *Host) WriteFile(f File) (bool, error) {
	p := h.path(f.Path)
	old, err := os.ReadFile(p) //nolint:gosec // G304: paths come from the deployment plan
	if err == nil && bytes.Equal(old, f.Content) {
		return false, nil
	}
	if err := h.Journal.RecordFile(f.Path); err != nil {
		return false, err
	}
	if err := mkdirAll(filepath.Dir(p), 0o755); err != nil {
		return false, err
	}
	tmp := p + ".raycontrol-new"
	if err := os.WriteFile(tmp, f.Content, os.FileMode(f.Mode)); err != nil {
		return false, err
	}
	if err := os.Chmod(tmp, os.FileMode(f.Mode)); err != nil {
		return false, err
	}
	return true, os.Rename(tmp, p)
}

// mkdirAll makes dir and its missing parents with mode, whatever the umask:
// the services, under their own users, go through them.
func mkdirAll(dir string, mode os.FileMode) error {
	if fi, err := os.Stat(dir); err == nil {
		if !fi.IsDir() {
			return fmt.Errorf("%s is not a directory", dir)
		}
		return nil
	}
	if parent := filepath.Dir(dir); parent != dir {
		if err := mkdirAll(parent, mode); err != nil {
			return err
		}
	}
	if err := os.Mkdir(dir, mode); err != nil && !errors.Is(err, os.ErrExist) {
		return err
	}
	return os.Chmod(dir, mode)
}

// openDirs are directories the services go through (to their binaries,
// the release's data) or, for the state, into:
// before v0.11 an install under a umask of 027 or 077 left them closed to
// everyone but root. repairModes opens them again; nothing is taken away.
var openDirs = []struct {
	path string
	bits os.FileMode
}{
	{filepath.Dir(DataPlaneDir), 0o055}, {DataPlaneDir, 0o055},
	{DataDir, 0o055},
	{StateDir, 0o011},
}

// repairModes gives the directories of openDirs the bits the services need,
// and the data-plane binaries theirs, saying what it changed.
func (h *Host) repairModes() {
	// Opened without following a link and changed through the descriptor:
	// a file swapped for a link after the check cannot turn the chmod onto
	// another file. ours: only a file of the user that runs this (root),
	// for one in a directory others own.
	fix := func(p string, bits os.FileMode, dir, ours bool) {
		f, err := os.OpenFile(h.path(p), os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
		if err != nil {
			return
		}
		defer f.Close()
		fi, err := f.Stat()
		if err != nil || fi.IsDir() != dir || !dir && !fi.Mode().IsRegular() || fi.Mode().Perm()&bits == bits {
			return
		}
		if st, ok := fi.Sys().(*syscall.Stat_t); ours && (!ok || int(st.Uid) != os.Geteuid()) {
			return
		}
		mode := fi.Mode().Perm() | bits
		if err := f.Chmod(mode); err != nil {
			fmt.Fprintf(h.Out, "warning: %s is mode %v, closed to the services: %v\n", p, fi.Mode().Perm(), err)
			return
		}
		fmt.Fprintf(h.Out, "%s was mode %v, closed to the services: now %v\n", p, fi.Mode().Perm(), mode)
	}
	for _, d := range openDirs {
		fix(d.path, d.bits, true, false)
	}
	for _, b := range []string{DefaultBinaries.Xray, DefaultBinaries.NikoServer, DefaultBinaries.Rayd, DefaultBinaries.Rayspa} {
		fix(b, 0o055, false, false)
	}
	// The services resolve names themselves (rayd: ACME, Cloudflare): a
	// resolv.conf they cannot read leaves Go asking localhost. Through
	// its links, as /etc/resolv.conf to resolved's stub file; resolved's
	// own files are its user's, and open already.
	fix(resolvTarget(h.path, ResolvConf), 0o044, false, true)
}

// ResolvConf is the host's resolver configuration.
const ResolvConf = "/etc/resolv.conf"

// ResolverProblem says why the services could not resolve names with the
// host's resolv.conf, or "" when they can: they run under their own users,
// so it must be readable by others, and it must name a server (without
// one Go asks localhost). root is the host's root, "" for this host.
func ResolverProblem(root string) string {
	at := func(p string) string { return filepath.Join(root, p) }
	target := resolvTarget(at, ResolvConf)
	fi, err := os.Stat(at(target))
	if err != nil {
		return fmt.Sprintf("%s: %v: point it at a file with a nameserver line (with systemd-resolved: %s)", ResolvConf, err, stubResolv)
	}
	if fi.Mode().Perm()&0o004 == 0 {
		fix := "rayctl apply opens it"
		if st, ok := fi.Sys().(*syscall.Stat_t); ok && st.Uid != 0 {
			fix = "chmod o+r " + target + " (rayctl apply opens only a file of root's)"
		}
		return fmt.Sprintf("%s is mode %v: the services cannot read it: %s", ResolvConf, fi.Mode().Perm(), fix)
	}
	b, err := os.ReadFile(at(target)) //nolint:gosec // G304: the host's resolv.conf
	if err != nil {
		return fmt.Sprintf("%s: %v", ResolvConf, err)
	}
	for line := range strings.Lines(string(b)) {
		if f := strings.Fields(line); len(f) > 1 && f[0] == "nameserver" {
			return ""
		}
	}
	return ResolvConf + " names no nameserver, so Go asks localhost:53: add a nameserver line"
}

// SandboxResolverProblem says why niko-server's backends that go out
// (Hysteria2, Yggdrasil's peers) could not resolve names with the host's
// resolv.conf, or "" when they can: their units deny loopback and the
// private ranges, all but systemd-resolved's stub (stubAllow), and the
// perimeter's local part (on by default, R4-38) refuses the node's own and
// local networks, all but the resolvers of perimeter.LocalResolvers on 53
// (the stub, Azure's 168.63.129.16). One server they reach is enough. root
// is the host's root, "" for this host.
func SandboxResolverProblem(root string) string {
	at := func(p string) string { return filepath.Join(root, p) }
	b, err := os.ReadFile(at(resolvTarget(at, ResolvConf))) //nolint:gosec // G304: the host's resolv.conf
	if err != nil {
		return "" // ResolverProblem says it
	}
	var out []string
	own := ownAddrs()
	n := 0
	for line := range strings.Lines(string(b)) {
		f := strings.Fields(line)
		if len(f) < 2 || f[0] != "nameserver" {
			continue
		}
		a, err := netip.ParseAddr(f[1])
		if err != nil {
			continue
		}
		// Go and glibc ask the first three only.
		if n++; n > 3 {
			break
		}
		if a = a.Unmap(); sandboxReaches(a) && !own[a] {
			return ""
		}
		out = append(out, a.String())
	}
	if len(out) == 0 {
		return ""
	}
	return fmt.Sprintf("%s names %s, which Hysteria2 and Yggdrasil's peers may not reach (their units deny loopback and private ranges, "+
		"and the perimeter the node's own and local networks): the names their clients ask for fail; "+
		"use systemd-resolved (its stub is let through) or a public resolver", ResolvConf, strings.Join(out, ", "))
}

// ownAddrs are the host's addresses: the perimeter keeps the data plane
// from them (S-2), a resolver there included. Tests replace it.
var ownAddrs = func() map[netip.Addr]bool {
	m := map[netip.Addr]bool{}
	addrs, _ := net.InterfaceAddrs()
	for _, x := range addrs {
		if p, err := netip.ParsePrefix(x.String()); err == nil {
			m[p.Addr().Unmap()] = true
		}
	}
	return m
}

// sandboxReaches reports whether the data plane reaches a's port 53 from
// a unit with denyLocal and stubAllow, past the perimeter's local part:
// what both let through, from the same lists (unitDenied,
// perimeter.LocalNets and LocalResolvers). The node's own addresses, which
// to_node refuses before, are the caller's.
func sandboxReaches(a netip.Addr) bool {
	a = a.Unmap()
	return a.IsValid() && !a.IsUnspecified() && a.Zone() == "" && unitReaches(a) && !perimeter.LocalRefuses53(a)
}

// unitDeniedSets are the prefixes of systemd's names in IPAddressDeny=.
var unitDeniedSets = map[string][]string{
	"localhost":  {"127.0.0.0/8", "::1/128"},
	"link-local": {"169.254.0.0/16", "fe80::/64"},
	"multicast":  {"224.0.0.0/4", "ff00::/8"},
}

// unitReaches reports whether a unit with denyLocal and stubAllow reaches
// a: the allowed addresses win over the denied (systemd.resource-control(5)).
func unitReaches(a netip.Addr) bool {
	a = a.Unmap()
	if slices.Contains(stubAddrs(), a.String()) {
		return true
	}
	for _, d := range unitDenied {
		prefixes, ok := unitDeniedSets[d]
		if !ok {
			prefixes = []string{d}
		}
		for _, p := range prefixes {
			if netip.MustParsePrefix(p).Contains(a) {
				return false
			}
		}
	}
	return true
}

// resolvTarget is the file a resolv.conf link leads to through up to 8
// links, within the host's root, or the path itself.
func resolvTarget(at func(string) string, p string) string {
	for range 8 {
		t, err := os.Readlink(at(p))
		if err != nil {
			return p
		}
		if !filepath.IsAbs(t) {
			t = filepath.Join(filepath.Dir(p), t)
		}
		p = t
	}
	return p
}

// InstallBinary puts an executable in place like any file: journaled, so a
// file that was there comes back at uninstall, and labelled for SELinux.
func (h *Host) InstallBinary(src, dst string) (bool, error) {
	b, err := os.ReadFile(src) //nolint:gosec // G304: a binary the bootstrap verified
	if err != nil {
		return false, err
	}
	changed, err := h.WriteFile(File{Path: dst, Mode: 0o755, Content: b})
	if changed {
		h.relabel(dst)
	}
	return changed, err
}

// stubResolv is the systemd-resolved stub that stops working once its
// listener is off; resolvConf is the file with the real upstream servers.
const (
	stubResolv = "/run/systemd/resolve/stub-resolv.conf"
	resolvConf = "/run/systemd/resolve/resolv.conf"
)

// Apply installs the plan: users, files, units. It enables the units whose
// executables exist, in plan order, and restarts those whose files changed.
// Units listed in keep are left alone (rayctl install starts rayspa last).
// A plan that is not one raycontrol makes (Plan.Check) changes nothing.
func (h *Host) Apply(plan Plan, keep ...string) (err error) {
	if err := plan.Check(); err != nil {
		return fmt.Errorf("the deployment is not one raycontrol makes, nothing was changed: %w", err)
	}
	// An account in the way of the plan's that is not a stale one of
	// raycontrol's: refused before any change (accounts.go).
	if err := h.CheckAccounts(plan); err != nil {
		return fmt.Errorf("%w; nothing was changed", err)
	}
	h.repairModes()
	// The units of services gone first: a stale account in the way of a
	// new service's has no process left then, and goes (freeAccounts).
	if err := h.removeStale(plan); err != nil {
		return err
	}
	stopped, restart, err := h.stopRenamed(plan)
	// The units stopRenamed stopped and the loop below has not started:
	// started again if Apply fails on the way (freeAccounts refuses, a
	// user cannot be made, a file cannot be written), the plan's accounts
	// made first if any went (rollBack).
	pending := slices.Clone(stopped)
	var recreated bool
	defer func() {
		if err != nil {
			err = h.rollBack(plan, pending, recreated, err)
		}
	}()
	if err != nil {
		return err
	}
	recreated, err = h.freeAccounts(plan)
	if err != nil {
		return err
	}
	for _, u := range plan.Users {
		if err := h.EnsureUser(u); err != nil {
			return err
		}
	}
	// Exactly these groups: systemd starts a unit with the user's groups
	// from /etc/group, so one the plan no longer lists must go (the front
	// left the backends' groups, S-1). These users are raycontrol's own.
	for _, u := range plan.Users {
		if err := h.run("usermod", "--groups", strings.Join(u.ExtraGroups, ","), u.Name); err != nil {
			return err
		}
	}

	changedUnits := map[string]bool{}
	changedFiles := map[string]bool{}
	var written []string
	var sysctlChanged, tmpfilesChanged bool
	for _, f := range plan.Files {
		if h.skipFile(f.Path) {
			continue
		}
		changed, err := h.WriteFile(f)
		if err != nil {
			return fmt.Errorf("writing %s: %w", f.Path, err)
		}
		if !changed {
			continue
		}
		fmt.Fprintln(h.Out, "wrote", f.Path)
		changedFiles[f.Path] = true
		written = append(written, f.Path)
		switch {
		case strings.HasPrefix(f.Path, "/etc/systemd/system/"):
			changedUnits[filepath.Base(f.Path)] = true
		case strings.HasPrefix(f.Path, "/etc/sysctl.d/"):
			sysctlChanged = true
		case strings.HasPrefix(f.Path, "/etc/tmpfiles.d/"):
			tmpfilesChanged = true
		}
	}

	// A unit in a renamed user's group: its process has the old ID.
	for _, u := range restart {
		changedUnits[u] = true
	}

	h.relabel(written...)
	// Also when one of its directories is missing and the file is as it
	// was: a line whose group was not there made none, and an apply that
	// makes the group later would not run it again (the front's group
	// before its config, up to v0.27.0: a node that went on with rayctl
	// apply after its install failed). And when freeAccounts removed an
	// account: a name back with another ID, or an ID under another name,
	// leaves the directories the lines give it (/run/niko/<service>-in,
	// -api) with the ID they had, and the file is as it was (the lines
	// name the owner); d sets the owner of one that exists.
	if tmpfilesChanged || recreated || slices.ContainsFunc(plan.Dirs, func(d string) bool {
		_, err := os.Stat(h.path(d))
		return errors.Is(err, os.ErrNotExist)
	}) {
		if err := h.run("systemd-tmpfiles", "--create", "/etc/tmpfiles.d/raycontrol.conf"); err != nil {
			return err
		}
	}
	if sysctlChanged {
		h.ApplySysctl(plan.Files)
	}
	if plan.ICMP {
		h.pingGroups()
	}
	if plan.Conntrack {
		h.Conntrack()
		h.TCPMemory()
	}
	// Before the units (re)start: the ports they listen on are not given
	// to outgoing connections meanwhile.
	h.ReservePorts(plan.HostPorts)
	if err := h.giveBackStub(); err != nil {
		return err
	}
	// The running units this apply does not restart, and the data slice:
	// their limits on their cgroups after the reload (holdCgroups).
	restarted := map[string]bool{}
	for u := range changedUnits {
		restarted[u] = !slices.Contains(keep, u)
	}
	hold := h.cgroupsBefore(plan, restarted)
	if err := h.run("systemctl", "daemon-reload"); err != nil {
		return err
	}
	h.holdCgroups(hold)
	if err := h.hostFirewalls(plan, changedFiles); err != nil {
		return err
	}
	if plan.FrontDNS && slices.Contains(plan.Units, "niko-front.service") {
		h.warnPort53(render.FrontUID)
	}

	for _, unit := range plan.Units {
		if slices.Contains(keep, unit) {
			continue
		}
		exe := execOf(plan, unit)
		if exe != "" {
			if _, err := os.Stat(h.path(exe)); err != nil {
				fmt.Fprintf(h.Out, "warning: %s not enabled: %s is missing\n", unit, exe)
				continue
			}
		}
		if err := h.EnableNow(unit); err != nil {
			return err
		}
		// Stopped by stopRenamed: started just now, with its new file.
		wasStopped := slices.Contains(pending, unit)
		pending = slices.DeleteFunc(pending, func(u string) bool { return u == unit })
		if changedUnits[unit] && !wasStopped {
			if err := h.run("systemctl", "try-restart", unit); err != nil {
				return err
			}
		}
		if h.Ready != nil {
			if err := h.Ready(unit); err != nil {
				return err
			}
		}
	}
	// Some are rayd's (its database's): without what a terminal acts on.
	for i, w := range plan.Warnings {
		if i == MaxWarnings {
			fmt.Fprintf(h.Out, "warning: %d more not shown\n", len(plan.Warnings)-i)
			break
		}
		fmt.Fprintln(h.Out, "warning:", PrintableWarning(w))
	}
	return nil
}

// MaxWarnings bounds the warnings Apply prints, and rayd's that rayctl takes
// (api.DeployInputs).
const MaxWarnings = 100

// EnableNow enables and starts a unit, noting it for uninstall.
func (h *Host) EnableNow(unit string) error {
	if err := h.Journal.Record(Change{Kind: ChangeUnit, Name: unit}); err != nil {
		return err
	}
	return h.run("systemctl", "enable", "--now", unit)
}

// ApplySysctl loads the sysctl files among files now, not at the next
// boot, noting first the values they change (for uninstall).
func (h *Host) ApplySysctl(files []File) {
	h.recordSysctl(files)
	for _, f := range files {
		if strings.HasPrefix(f.Path, "/etc/sysctl.d/") {
			// -e: keys this host does not have (net.ipv6.* with IPv6 off)
			// are skipped, not errors.
			if err := h.run("sysctl", "-q", "-e", "-p", f.Path); err != nil {
				fmt.Fprintln(h.Out, "warning:", err)
			}
		}
	}
	h.checkSysctl(files)
}

// Ping groups (spec/icmp-v1.md §3): naive's ICMP datagram sockets need the
// process's group in net.ipv4.ping_group_range, which holds for IPv6 too.
const (
	PingGroupRange = "net.ipv4.ping_group_range"
	// PingSysctl widens the range when it lacks the data plane's groups. It
	// sorts first: a distribution's or the administrator's files after it
	// win at boot (apply and check warn then).
	PingSysctl = "/etc/sysctl.d/10-raycontrol-icmp.conf"
	// The data plane's groups: each service user's group has its UID
	// (render.FrontUID to store.LastServiceUID, perimeter.DataPlaneUIDs).
	firstDataPlaneGID, lastDataPlaneGID = 9100, 9179
)

// PingGroups reports whether a ping_group_range value ("lo hi") holds the
// data plane's groups, and gives the range that holds them and every group
// it held: widened, never narrowed. An empty range ("1 0", ping sockets
// off) becomes the data plane's groups alone. A value that does not read
// as a range tells nothing: an error.
func PingGroups(value string) (wide string, ok bool, err error) {
	bad := fmt.Errorf("%s %q is not a range", PingGroupRange, value)
	f := strings.Fields(value)
	if len(f) != 2 {
		return "", false, bad
	}
	lo, err1 := strconv.ParseInt(f[0], 10, 64)
	hi, err2 := strconv.ParseInt(f[1], 10, 64)
	if err1 != nil || err2 != nil {
		return "", false, bad
	}
	if lo <= firstDataPlaneGID && lastDataPlaneGID <= hi {
		return fmt.Sprintf("%d %d", lo, hi), true, nil
	}
	if lo > hi {
		return fmt.Sprintf("%d %d", firstDataPlaneGID, lastDataPlaneGID), false, nil
	}
	return fmt.Sprintf("%d %d", min(lo, firstDataPlaneGID), max(hi, lastDataPlaneGID)), false, nil
}

// pingGroups puts the data plane's groups in net.ipv4.ping_group_range for
// naive's ICMP: a range without them is widened in a sysctl file of its
// own, which stays (a later apply finds the range wide enough); one with
// them is left alone, and so is one that does not read as a range. It
// warns when the range lacks them still, or cannot be told.
func (h *Host) pingGroups() {
	read := func() (string, error) {
		out, err := h.Run("sysctl", "-n", PingGroupRange)
		return strings.Join(strings.Fields(string(out)), " "), err
	}
	was, err := read()
	if err != nil {
		fmt.Fprintf(h.Out, "warning: naive carries ICMP (icmp=on), and %s cannot be read: %v\n", PingGroupRange, err)
		return
	}
	wide, ok, err := PingGroups(was)
	switch {
	case err != nil:
		fmt.Fprintf(h.Out, "warning: naive carries ICMP (icmp=on), and whether its ICMP sockets open cannot be told: %v; nothing written\n", err)
		return
	case ok:
		return
	}
	f := File{Path: PingSysctl, Mode: 0o644, Content: fmt.Appendf(nil,
		"# Generated by raycontrol (spec/icmp-v1.md): naive's ICMP sockets need the data plane's\n"+
			"# groups (%d-%d) in this range. Widened from %s by rayctl apply, never narrowed.\n"+
			"# Files that sort later win at boot; rayctl apply and check warn then.\n%s = %s\n",
		firstDataPlaneGID, lastDataPlaneGID, was, PingGroupRange, wide)}
	changed, err := h.WriteFile(f)
	if err != nil {
		fmt.Fprintf(h.Out, "warning: naive carries ICMP (icmp=on), and %s cannot be written: %v\n", f.Path, err)
		return
	}
	if changed {
		fmt.Fprintln(h.Out, "wrote", f.Path)
		h.relabel(f.Path)
	}
	h.ApplySysctl([]File{f})
	now, err := read()
	if _, ok, perr := PingGroups(now); err != nil || perr != nil || !ok {
		fmt.Fprintf(h.Out, "warning: naive carries ICMP (icmp=on), but its ICMP sockets do not open: %s is %s, not %s\n", PingGroupRange, now, wide)
		return
	}
	fmt.Fprintf(h.Out, "%s was %s, now %s: naive's ICMP sockets open (icmp=on)\n", PingGroupRange, was, now)
}

// recordSysctl notes the values the sysctl files are about to change.
func (h *Host) recordSysctl(files []File) {
	if h.Journal == nil {
		return
	}
	for _, f := range files {
		if !strings.HasPrefix(f.Path, "/etc/sysctl.d/") {
			continue
		}
		for _, line := range strings.Split(string(f.Content), "\n") {
			key, _, ok := strings.Cut(line, "=")
			key = strings.TrimSpace(key)
			if !ok || key == "" || strings.HasPrefix(key, "#") || h.Journal.Has(ChangeSysctl, "", key) {
				continue
			}
			if out, err := h.Run("sysctl", "-n", key); err == nil && len(bytes.TrimSpace(out)) > 0 {
				_ = h.Journal.Record(Change{Kind: ChangeSysctl, Name: key, Value: strings.TrimSpace(string(out))})
			}
		}
	}
}

// checkSysctl warns about values another file sets differently: at boot
// files sort by name, and a provider's 99-*.conf comes after raycontrol's.
func (h *Host) checkSysctl(files []File) {
	for _, f := range files {
		if !strings.HasPrefix(f.Path, "/etc/sysctl.d/") {
			continue
		}
		for _, u := range SysctlUnset(f.Content, func(key string) (string, error) {
			out, err := h.Run("sysctl", "-n", key)
			return string(out), err
		}) {
			fmt.Fprintf(h.Out, "warning: %s is %s, not %s: %s\n", u.Key, u.Got, u.Want, UnsetCause(u, f.Path, func(key string) (string, error) {
				out, err := h.Run("sysctl", "-n", key)
				return string(out), err
			}))
		}
	}
}

// congestionKey is the sysctl the install sets to bbr (deploy.go).
const congestionKey = "net.ipv4.tcp_congestion_control"

// UnsetCause says why a key of the sysctl file is not the file's value, for
// a warning (the install's check, a relay's restore). A congestion control
// the kernel lacks, built in or loadable, is named as such: setting the
// sysctl loads its module when there is one, so after sysctl -p an
// algorithm missing from tcp_available_congestion_control is one the
// kernel does not have. A container's root cannot load a module (the
// kernel asks for CAP_NET_ADMIN in the initial user namespace), so there
// it may be the host that has not loaded it. TCP stays on the kernel's default (cubic, which
// loses most of its rate at 0.1 % loss on a long path). Else another file
// overrides this one, or the host does not let the key change. read gives
// a key's value (sysctl -n); a list it cannot read gives the second cause.
func UnsetCause(u Unset, file string, read func(key string) (string, error)) string {
	if u.Key == congestionKey && read != nil {
		if avail, err := read("net.ipv4.tcp_available_congestion_control"); err == nil &&
			!slices.Contains(strings.Fields(avail), u.Want) {
			return fmt.Sprintf("the kernel has no tcp_%s (neither built in nor a module it can load), or, in a container, the host has not loaded it; "+
				"TCP stays on %s, which holds up much worse on lossy paths", u.Want, u.Got)
		}
	}
	return fmt.Sprintf("another sysctl file overrides %s, or the host does not let it change (a container)", file)
}

// Unset is a key of a sysctl file whose value in the kernel is another.
type Unset struct{ Key, Got, Want string }

// SysctlUnset lists the keys of a sysctl file's content whose value, as
// read gives it (sysctl -n), is not the file's. A key read fails on (the
// host has none, which sysctl -e skipped) is not among them.
func SysctlUnset(content []byte, read func(key string) (string, error)) []Unset {
	var out []Unset
	for _, line := range strings.Split(string(content), "\n") {
		key, want, ok := strings.Cut(line, "=")
		key, want = strings.TrimSpace(key), strings.TrimSpace(want)
		if !ok || key == "" || strings.HasPrefix(key, "#") {
			continue
		}
		v, err := read(key)
		if got := strings.Join(strings.Fields(v), " "); err == nil && got != want {
			out = append(out, Unset{Key: key, Got: got, Want: want})
		}
	}
	return out
}

// relabel restores the SELinux labels of written files (RHEL family), so
// that systemd and polkit may read them whatever created them.
func (h *Host) relabel(paths ...string) {
	if len(paths) == 0 || !h.lookPath("restorecon") {
		return
	}
	if _, err := os.Stat(h.path("/sys/fs/selinux/enforce")); err != nil {
		return
	}
	if out, err := h.Run("restorecon", paths...); err != nil {
		fmt.Fprintf(h.Out, "warning: restorecon: %v: %s\n", err, bytes.TrimSpace(out))
	}
}

// execOf returns the executable of a unit in the plan.
func execOf(plan Plan, unit string) string {
	for _, f := range plan.Files {
		if f.Path != "/etc/systemd/system/"+unit {
			continue
		}
		for _, line := range strings.Split(string(f.Content), "\n") {
			if rest, ok := strings.CutPrefix(line, "ExecStart="); ok {
				return strings.Fields(rest)[0]
			}
		}
	}
	return ""
}

// MissingBinaries lists the units of plan whose binary is not on the host,
// as "unit (binary)": Apply writes their files but leaves them off with a
// warning. A remote apply refuses before any change instead
// (spec/remote-apply-v1.md): a package or a release's file to put in place
// is root's to do on the node.
func (h *Host) MissingBinaries(plan Plan) []string {
	var out []string
	for _, unit := range plan.Units {
		exe := execOf(plan, unit)
		if exe == "" {
			continue
		}
		if _, err := os.Stat(h.path(exe)); err != nil {
			out = append(out, unit+" ("+exe+")")
		}
	}
	return out
}

// staleUnits are the niko-* units installed that the plan no longer has.
func (h *Host) staleUnits(plan Plan) ([]string, error) {
	matches, err := filepath.Glob(h.path("/etc/systemd/system/niko-*.service"))
	if err != nil {
		return nil, err
	}
	var out []string
	for _, m := range matches {
		if unit := filepath.Base(m); !slices.Contains(plan.Units, unit) {
			out = append(out, unit)
		}
	}
	return out, nil
}

// removeStale stops and removes niko-* units the plan no longer has.
func (h *Host) removeStale(plan Plan) error {
	units, err := h.staleUnits(plan)
	if err != nil {
		return err
	}
	for _, unit := range units {
		_ = h.run("systemctl", "disable", "--now", unit)
		if err := os.Remove(h.path("/etc/systemd/system/" + unit)); err != nil {
			return err
		}
		fmt.Fprintln(h.Out, "removed", unit)
	}
	return nil
}

// stubPending marks a stub being given back: the drop-in is gone, the stub
// not yet seen back. It is ours, so it lives in the install journal's
// directory, root's alone (the state directory is rayd's: a link put there
// could turn root's write elsewhere), not in resolved's; stubPendingOld is
// v0.11.0's mark there, the drop-in moved aside (resolved reads *.conf
// only), honoured and removed alike.
const (
	stubPending    = JournalDir + "/resolved-stub.pending"
	stubPendingOld = ResolvedDropIn + ".gone"
)

// stubMarked reports whether a stub is being given back.
func (h *Host) stubMarked() bool {
	for _, p := range []string{stubPending, stubPendingOld} {
		if _, err := os.Stat(h.path(p)); err == nil {
			return true
		}
	}
	return false
}

// unmarkStub removes the marks; it reports whether there was one.
func (h *Host) unmarkStub() (bool, error) {
	was := false
	for _, p := range []string{stubPending, stubPendingOld} {
		err := os.Remove(h.path(p))
		switch {
		case err == nil:
			was = true
		case !errors.Is(err, os.ErrNotExist):
			return was, err
		}
	}
	return was, nil
}

// SharesDNSFrom is the first niko-server whose front shares UDP 53 with
// systemd-resolved's stub (SO_REUSEADDR).
var SharesDNSFrom = [3]int{0, 8, 2}

// giveBackStub undoes what installs before v0.11 did for the DNS tunnels:
// they turned systemd-resolved's stub off and pointed /etc/resolv.conf at
// the uplink servers, which left a host whose resolved has only its
// fallback servers without a resolver. The front shares UDP 53 with the
// stub from niko-server v0.8.2; with an older one installed, nothing
// changes yet.
//
// The front restarts first: an older one holds 53 without SO_REUSEADDR,
// and the stub, which resolved does not retry, could not bind beside it.
// Then resolved, and resolv.conf goes back to what the journal says it was
// only once the stub is seen on 127.0.0.53; until then it stays on the
// uplink list, and the next apply tries again (resolved only). A stub up
// already is not restarted. A drop-in that is not ours, and a resolv.conf
// the journal does not say raycontrol changed, stay.
func (h *Host) giveBackStub() error {
	dropIn := false
	if b, err := os.ReadFile(h.path(ResolvedDropIn)); err == nil {
		dropIn = bytes.HasPrefix(b, []byte("# Generated by raycontrol"))
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	pending := h.stubMarked()
	rc := h.path("/etc/resolv.conf")
	target, _ := os.Readlink(rc)
	orig, journaled := h.Journal.Original(ChangeSymlink, "/etc/resolv.conf", "")
	pointed := target == resolvConf && journaled && orig.Target != "" && orig.Target != resolvConf
	if !dropIn && !pending && !pointed {
		return nil
	}
	if ok, why := h.frontSharesDNS(); !ok {
		fmt.Fprintf(h.Out, "warning: %s: systemd-resolved's stub stays off for now\n", why)
		return nil
	}
	if dropIn {
		// Another DNS server on 53 (with the stub off for it, since the
		// DNS tunnels went perhaps): the stub would take 127.0.0.53 from
		// it at the next boot.
		if others := h.OthersOn53(render.FrontUID); len(others) > 0 {
			fmt.Fprintf(h.Out, "warning: UDP 53 is held by %s %s: systemd-resolved's stub stays off (%s stays)\n",
				others[0].Owner, others[0].Addr, ResolvedDropIn)
			return nil
		}
		// The front first, while the drop-in is still in place: an older
		// one holds 53 alone, and a run stopped after this starts again
		// here.
		if !h.stubOn53() && h.loadState("niko-front.service") == "loaded" {
			if err := h.tryRestart("niko-front.service"); err != nil {
				return err
			}
		}
		// The mark first: a run stopped between the two finds it and the
		// drop-in, and starts here again.
		if err := mkdirAll(h.path(JournalDir), 0o700); err != nil {
			return err
		}
		f, err := os.OpenFile(h.path(stubPending), os.O_WRONLY|os.O_CREATE|syscall.O_NOFOLLOW, 0o600)
		if err != nil {
			return err
		}
		f.Close()
		if err := os.Remove(h.path(ResolvedDropIn)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		fmt.Fprintln(h.Out, "removed", ResolvedDropIn+": the DNS tunnels share UDP 53 with systemd-resolved's stub")
	}
	if h.loadState("systemd-resolved.service") == "not-found" {
		_, err := h.unmarkStub()
		return err
	}
	if !h.stubOn53() {
		if err := h.tryRestart("systemd-resolved.service"); err != nil {
			return err
		}
	}
	if !h.stubOn53() {
		fmt.Fprintf(h.Out, "warning: systemd-resolved's stub is not on 127.0.0.53: /etc/resolv.conf stays where it is, "+
			"and the next rayctl apply tries again (journalctl -u systemd-resolved says why)\n")
		return nil
	}
	if _, err := h.unmarkStub(); err != nil {
		return err
	}
	if !pointed {
		return nil
	}
	tmp := rc + ".raycontrol-new"
	_ = os.Remove(tmp)
	if err := os.Symlink(orig.Target, tmp); err != nil {
		return err
	}
	if err := os.Rename(tmp, rc); err != nil {
		return err
	}
	fmt.Fprintln(h.Out, "/etc/resolv.conf points to", orig.Target, "again")
	return nil
}

// loadState is a unit's LoadState: "loaded", "not-found", or "" when
// systemctl does not say (--value, not -P: systemd 245 has no -P).
func (h *Host) loadState(unit string) string {
	out, _ := h.Run("systemctl", "show", "--property=LoadState", "--value", unit)
	return strings.TrimSpace(string(out))
}

// tryRestart restarts a unit if it runs; its failure is a warning.
func (h *Host) tryRestart(unit string) error {
	if err := h.run("systemctl", "try-restart", unit); err != nil {
		var ee *exec.ExitError
		if !errors.As(err, &ee) {
			return err
		}
		fmt.Fprintln(h.Out, "warning:", err)
	}
	return nil
}

// frontSharesDNS reports whether the installed niko-server shares UDP 53
// with systemd-resolved's stub (SharesDNSFrom or newer), or why not. With
// no niko-server there is no front to hold 53.
func (h *Host) frontSharesDNS() (bool, string) {
	if _, err := os.Stat(h.path(DefaultBinaries.NikoServer)); errors.Is(err, os.ErrNotExist) {
		return true, ""
	}
	out, err := h.Run(DefaultBinaries.NikoServer, "version")
	f := strings.Fields(string(out))
	var v [3]int
	if err != nil || len(f) < 2 {
		return false, fmt.Sprintf("cannot tell niko-server's version (%q)", strings.TrimSpace(string(out)))
	}
	if _, err := fmt.Sscanf(strings.TrimPrefix(f[1], "v"), "%d.%d.%d", &v[0], &v[1], &v[2]); err != nil {
		return false, fmt.Sprintf("cannot tell niko-server's version (%q)", f[1])
	}
	if slices.Compare(v[:], SharesDNSFrom[:]) < 0 {
		return false, fmt.Sprintf("niko-server %s is older than v%d.%d.%d, which shares UDP 53 with the stub", f[1],
			SharesDNSFrom[0], SharesDNSFrom[1], SharesDNSFrom[2])
	}
	return true, ""
}
