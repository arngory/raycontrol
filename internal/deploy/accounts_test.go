package deploy_test

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/arngory/raycontrol/internal/deploy"
	"github.com/arngory/raycontrol/internal/render"
)

// accountsHost is a host whose /etc/passwd, /etc/group and /proc are files
// under Root, and whose groupadd, useradd, userdel and groupdel change them
// as shadow-utils does on Debian (USERGROUPS_ENAB yes): an ID or a name
// taken is refused, userdel refuses a user a process runs as and takes
// the user's own group along unless another user has it as primary, and
// groupdel refuses a primary group. systemctl disable --now and stop end
// the unit's processes, unless they outlive it (stubborn).
type accountsHost struct {
	t        *testing.T
	root     string
	h        *deploy.Host
	cmds     []string
	out      bytes.Buffer
	stubborn bool   // processes outlive their unit's stop
	stopFail bool   // systemctl stop fails
	failCmd  string // a command that fails once: its name
	// startFails: units that never start.
	startFails map[string]bool
}

func newAccountsHost(t *testing.T) *accountsHost {
	t.Helper()
	a := &accountsHost{t: t, root: t.TempDir()}
	for _, d := range []string{"/etc/systemd/system", "/proc"} {
		if err := os.MkdirAll(filepath.Join(a.root, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	a.write("/etc/passwd", "root:x:0:0:root:/root:/bin/bash\n")
	a.write("/etc/group", "root:x:0:\n")
	a.h = &deploy.Host{
		Root: a.root,
		Out:  &a.out,
		Run:  a.run,
		LookupUser: func(n string) (int, error) {
			if e, ok := a.find("/etc/passwd", func(f []string) bool { return f[0] == n }); ok {
				return strconv.Atoi(e[2])
			}
			return 0, errors.New("unknown user " + n)
		},
		LookupGroup: func(n string) (int, error) {
			if e, ok := a.find("/etc/group", func(f []string) bool { return f[0] == n }); ok {
				return strconv.Atoi(e[2])
			}
			return 0, errors.New("unknown group " + n)
		},
	}
	return a
}

func (a *accountsHost) write(p, s string) {
	a.t.Helper()
	if err := os.MkdirAll(filepath.Join(a.root, filepath.Dir(p)), 0o755); err != nil {
		a.t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(a.root, p), []byte(s), 0o644); err != nil {
		a.t.Fatal(err)
	}
}

func (a *accountsHost) mkdir(p string) {
	a.t.Helper()
	if err := os.MkdirAll(filepath.Join(a.root, p), 0o750); err != nil {
		a.t.Fatal(err)
	}
}

func (a *accountsHost) lines(p string) [][]string {
	b, _ := os.ReadFile(filepath.Join(a.root, p))
	var out [][]string
	for l := range strings.Lines(string(b)) {
		if l = strings.TrimSpace(l); l != "" {
			out = append(out, strings.Split(l, ":"))
		}
	}
	return out
}

func (a *accountsHost) find(p string, ok func([]string) bool) ([]string, bool) {
	for _, f := range a.lines(p) {
		if ok(f) {
			return f, true
		}
	}
	return nil, false
}

func (a *accountsHost) add(p string, fields ...string) {
	b, _ := os.ReadFile(filepath.Join(a.root, p))
	a.write(p, string(b)+strings.Join(fields, ":")+"\n")
}

func (a *accountsHost) drop(p, name string) {
	var keep []string
	for _, f := range a.lines(p) {
		if f[0] != name {
			keep = append(keep, strings.Join(f, ":")+"\n")
		}
	}
	a.write(p, strings.Join(keep, ""))
}

// account adds a user and its group with one ID, as raycontrol makes them.
func (a *accountsHost) account(name string, id int) {
	a.add("/etc/group", name, "x", strconv.Itoa(id), "")
	a.add("/etc/passwd", name, "x", strconv.Itoa(id), strconv.Itoa(id), "", "/nonexistent", "/usr/sbin/nologin")
}

// process puts a process in /proc with this uid and gid, in unit's cgroup.
func (a *accountsHost) process(pid, uid, gid int, unit string) {
	dir := fmt.Sprintf("/proc/%d", pid)
	a.write(dir+"/status", fmt.Sprintf("Name:\tsleep\nUid:\t%d\t%d\t%d\t%d\nGid:\t%d\t%d\t%d\t%d\nGroups:\t\n", uid, uid, uid, uid, gid, gid, gid, gid))
	a.write(dir+"/cgroup", "0::/system.slice/"+unit+"\n")
}

// unitAccounts says why systemd would not start unit, as its file on
// disk names its user and groups: 217/USER, 216/GROUP, or 0.
func (a *accountsHost) unitAccounts(unit string) (int, string) {
	b, _ := os.ReadFile(filepath.Join(a.root, "/etc/systemd/system", unit))
	for l := range strings.Lines(string(b)) {
		k, v, _ := strings.Cut(strings.TrimSpace(l), "=")
		switch k {
		case "User":
			if _, ok := a.find("/etc/passwd", func(f []string) bool { return f[0] == v }); !ok {
				return 217, "Failed at step USER: " + v
			}
		case "Group", "SupplementaryGroups":
			for _, g := range strings.Fields(v) {
				if _, ok := a.find("/etc/group", func(f []string) bool { return f[0] == g }); !ok {
					return 216, "Failed at step GROUP: " + g
				}
			}
		}
	}
	return 0, ""
}

// procs are the pids of /proc whose status has field (Uid: or Gid:) with
// id, or all with unit as their cgroup's when unit is set.
func (a *accountsHost) procs(field string, id int, unit string) []string {
	entries, _ := os.ReadDir(filepath.Join(a.root, "/proc"))
	var out []string
	for _, e := range entries {
		dir := filepath.Join(a.root, "/proc", e.Name())
		if unit != "" {
			if c, _ := os.ReadFile(filepath.Join(dir, "cgroup")); strings.HasSuffix(strings.TrimSpace(string(c)), "/"+unit) {
				out = append(out, e.Name())
			}
			continue
		}
		b, _ := os.ReadFile(filepath.Join(dir, "status"))
		for l := range strings.Lines(string(b)) {
			if f := strings.Fields(l); len(f) > 1 && f[0] == field && slices.Contains(f[1:], strconv.Itoa(id)) {
				out = append(out, e.Name())
			}
		}
	}
	return out
}

func (a *accountsHost) has(p, name string, id int) bool {
	_, ok := a.find(p, func(f []string) bool { return f[0] == name && f[2] == strconv.Itoa(id) })
	return ok
}

func (a *accountsHost) run(name string, args ...string) ([]byte, error) {
	a.cmds = append(a.cmds, name+" "+strings.Join(args, " "))
	fail := func(code int, msg string) ([]byte, error) {
		return []byte(name + ": " + msg), fmt.Errorf("exit status %d", code)
	}
	last := ""
	if len(args) > 0 {
		last = args[len(args)-1]
	}
	flag := func(f string) string {
		if i := slices.Index(args, f); i >= 0 && i+1 < len(args) {
			return args[i+1]
		}
		return ""
	}
	byName := func(f []string) bool { return f[0] == last }
	if name == a.failCmd {
		a.failCmd = ""
		return fail(1, "failed")
	}
	if name == "systemctl" && len(args) == 2 && args[0] == "start" {
		if a.startFails[last] {
			return fail(1, "Job for "+last+" failed")
		}
		if code, msg := a.unitAccounts(last); code != 0 {
			return fail(code, msg)
		}
	}
	switch name {
	case "groupadd":
		if _, ok := a.find("/etc/group", byName); ok {
			return fail(9, fmt.Sprintf("group '%s' already exists", last))
		}
		gid := flag("--gid")
		if _, ok := a.find("/etc/group", func(f []string) bool { return f[2] == gid }); ok {
			return fail(4, fmt.Sprintf("GID '%s' already exists", gid))
		}
		a.add("/etc/group", last, "x", gid, "")
	case "useradd":
		if _, ok := a.find("/etc/passwd", byName); ok {
			return fail(9, fmt.Sprintf("user '%s' already exists", last))
		}
		uid := flag("--uid")
		if _, ok := a.find("/etc/passwd", func(f []string) bool { return f[2] == uid }); ok {
			return fail(4, fmt.Sprintf("UID %s is not unique", uid))
		}
		g, ok := a.find("/etc/group", func(f []string) bool { return f[0] == flag("--gid") })
		if !ok {
			return fail(6, fmt.Sprintf("group '%s' does not exist", flag("--gid")))
		}
		a.add("/etc/passwd", last, "x", uid, g[2], "", "/nonexistent", "/usr/sbin/nologin")
	case "systemctl":
		if args[0] == "stop" && a.stopFail {
			return fail(1, "Job for "+last+" failed")
		}
		if (args[0] == "disable" || args[0] == "stop") && !a.stubborn {
			for _, pid := range a.procs("", 0, last) {
				os.RemoveAll(filepath.Join(a.root, "/proc", pid))
			}
		}
	case "userdel":
		u, ok := a.find("/etc/passwd", byName)
		if !ok {
			return fail(6, fmt.Sprintf("user '%s' does not exist", last))
		}
		if uid, _ := strconv.Atoi(u[2]); len(a.procs("Uid:", uid, "")) > 0 {
			return fail(8, fmt.Sprintf("user %s is currently used by process %s", last, a.procs("Uid:", uid, "")[0]))
		}
		a.drop("/etc/passwd", last)
		if g, ok := a.find("/etc/group", byName); ok && g[2] == u[3] {
			if _, other := a.find("/etc/passwd", func(f []string) bool { return f[3] == g[2] }); !other {
				a.drop("/etc/group", last)
			}
		}
	case "groupdel":
		g, ok := a.find("/etc/group", byName)
		if !ok {
			return fail(6, fmt.Sprintf("group '%s' does not exist", last))
		}
		if u, ok := a.find("/etc/passwd", func(f []string) bool { return f[3] == g[2] }); ok {
			return fail(8, fmt.Sprintf("cannot remove the primary group of user '%s'", u[0]))
		}
		a.drop("/etc/group", last)
	}
	return nil, nil
}

// planUser is the plan's service user called name.
func planUser(t *testing.T, p deploy.Plan, name string) deploy.SystemUser {
	t.Helper()
	for _, u := range p.Users {
		if u.Name == name {
			return u
		}
	}
	t.Fatalf("no user %s in the plan", name)
	return deploy.SystemUser{}
}

// accountsPlan is the test node's plan, every binary on the host and its
// users there already but niko-dns, whose service is new: its UID was a
// deleted service's. The host keeps a journal.
func accountsPlan(t *testing.T, a *accountsHost) (deploy.Plan, deploy.SystemUser) {
	t.Helper()
	p, _ := plan(t)
	for _, b := range []string{deploy.DefaultBinaries.Xray, deploy.DefaultBinaries.Rayd, deploy.DefaultBinaries.NikoServer, deploy.DefaultBinaries.Rayspa} {
		a.write(b, "")
		os.Chmod(filepath.Join(a.root, b), 0o755)
	}
	dns := planUser(t, p, "niko-dns")
	for _, u := range p.Users {
		if u.Name != dns.Name {
			a.account(u.Name, u.UID)
		}
	}
	j, err := deploy.OpenJournal(a.root)
	if err != nil {
		t.Fatal(err)
	}
	a.h.Journal = j
	return p, dns
}

// removals are the userdel and groupdel commands run.
func (a *accountsHost) removals() []string {
	var out []string
	for _, c := range a.cmds {
		if strings.HasPrefix(c, "userdel ") || strings.HasPrefix(c, "groupdel ") {
			out = append(out, c)
		}
	}
	return out
}

// untouched fails the test unless the apply changed nothing: no command
// but the reads, no file, no journal entry.
func (a *accountsHost) untouched(err error, want string) {
	a.t.Helper()
	if err == nil || !strings.Contains(err.Error(), want) || !strings.Contains(err.Error(), "nothing was changed") {
		a.t.Fatalf("apply: %v, want %q and nothing was changed", err, want)
	}
	if len(a.cmds) > 0 {
		a.t.Errorf("commands run: %v", a.cmds)
	}
	if _, err := os.Stat(filepath.Join(a.root, "/etc/systemd/system/niko-dns.service")); err == nil {
		a.t.Error("a unit written")
	}
	if j, _ := deploy.OpenJournal(a.root); j.Exists() {
		a.t.Errorf("journal: %+v", j.Changes)
	}
}

// The node's case (CZ, 2026-12-01): service test-ra deleted and its unit
// removed by an apply, its user and group left; a new service got its UID.
// groupadd failed: GID '9120' already exists. Now the stale account goes,
// the new one comes, with the ID; the plan's own accounts stay.
func TestStaleAccountMakesWay(t *testing.T) {
	a := newAccountsHost(t)
	p, dns := accountsPlan(t, a)
	a.account("niko-test-ra", dns.UID)
	if err := a.h.CheckAccounts(p); err != nil {
		t.Fatal(err)
	}
	if err := a.h.Apply(p); err != nil {
		t.Fatalf("apply: %v\n%s", err, a.out.String())
	}
	if a.has("/etc/passwd", "niko-test-ra", dns.UID) || a.has("/etc/group", "niko-test-ra", dns.UID) {
		t.Error("the stale account stayed")
	}
	if !a.has("/etc/passwd", "niko-dns", dns.UID) || !a.has("/etc/group", "niko-dns", dns.UID) {
		t.Errorf("niko-dns not made with %d:\n%v\n%v", dns.UID, a.lines("/etc/passwd"), a.lines("/etc/group"))
	}
	// userdel took the group along: no groupdel.
	if got := a.removals(); !slices.Equal(got, []string{"userdel niko-test-ra"}) {
		t.Errorf("removals %v", got)
	}
	all := strings.Join(a.cmds, "\n")
	if del, add := strings.Index(all, "userdel niko-test-ra"), strings.Index(all, "groupadd --system --gid "+strconv.Itoa(dns.UID)+" niko-dns"); add < 0 || del > add {
		t.Errorf("userdel at %d, groupadd at %d:\n%s", del, add, all)
	}
	for _, u := range p.Users {
		if !a.has("/etc/passwd", u.Name, u.UID) || !a.has("/etc/group", u.Name, u.UID) {
			t.Errorf("%s not there with %d", u.Name, u.UID)
		}
	}
	id := strconv.Itoa(dns.UID)
	if want := "removed stale user niko-test-ra (uid " + id + "): in the way of niko-dns (" + id + ")"; !strings.Contains(a.out.String(), want) {
		t.Errorf("%q not said:\n%s", want, a.out.String())
	}
	// The journal has both removals, and uninstall leaves them.
	j, err := deploy.OpenJournal(a.root)
	if err != nil {
		t.Fatal(err)
	}
	for _, kind := range []string{deploy.ChangeUserRemoved, deploy.ChangeGroupRemoved} {
		if c, ok := j.Original(kind, "", "niko-test-ra"); !ok || c.Value != id {
			t.Errorf("journal: %s niko-test-ra %v %+v", kind, ok, c)
		}
	}
	// Again: nothing in the way, nothing removed or made.
	a.cmds = nil
	if err := a.h.Apply(p); err != nil {
		t.Fatal(err)
	}
	if all := strings.Join(a.cmds, "\n"); len(a.removals()) > 0 || strings.Contains(all, "useradd") || strings.Contains(all, "groupadd") {
		t.Errorf("second apply:\n%s", all)
	}
	a.cmds = nil
	if err := a.h.Uninstall(j, deploy.UninstallOptions{}); err != nil {
		t.Fatal(err)
	}
	if got := a.removals(); slices.ContainsFunc(got, func(c string) bool { return strings.HasSuffix(c, " niko-test-ra") }) {
		t.Errorf("uninstall: %v", got)
	}
}

// The group alone left (userdel without USERGROUPS_ENAB, a group made by
// hand): groupdel.
func TestStaleGroupMakesWay(t *testing.T) {
	a := newAccountsHost(t)
	p, dns := accountsPlan(t, a)
	a.add("/etc/group", "niko-test-ra", "x", strconv.Itoa(dns.UID), "")
	if err := a.h.Apply(p); err != nil {
		t.Fatalf("apply: %v", err)
	}
	if got := a.removals(); !slices.Equal(got, []string{"groupdel niko-test-ra"}) {
		t.Errorf("removals %v", got)
	}
	if !a.has("/etc/group", "niko-dns", dns.UID) {
		t.Error("niko-dns's group not made")
	}
}

// A service deleted and added again under its name, which got another UID:
// its old account goes too, and comes back with the new one.
func TestStaleAccountSameName(t *testing.T) {
	a := newAccountsHost(t)
	p, dns := accountsPlan(t, a)
	a.account("niko-dns", 9150)
	if err := a.h.Apply(p); err != nil {
		t.Fatalf("apply: %v", err)
	}
	if !a.has("/etc/passwd", "niko-dns", dns.UID) || a.has("/etc/passwd", "niko-dns", 9150) {
		t.Errorf("passwd %v", a.lines("/etc/passwd"))
	}
}

// What holds the ID and is not a stale account of raycontrol's is refused
// before any change: a name of another's, an ID outside the data plane's,
// a process running with the ID, a group another user keeps as primary.
func TestAccountInTheWayRefused(t *testing.T) {
	for _, c := range []struct {
		name string
		set  func(a *accountsHost, id int)
		want string
	}{
		{"another's name", func(a *accountsHost, id int) { a.account("postgres", id) }, "is held by postgres on this host"},
		{"another's group", func(a *accountsHost, id int) { a.add("/etc/group", "video2", "x", strconv.Itoa(id), "") }, "gid %d is held by video2"},
		{"outside the range", func(a *accountsHost, _ int) { a.account("niko-dns", 1005) }, "user niko-dns exists with uid 1005, the plan wants %d"},
		{"a process as the user", func(a *accountsHost, id int) {
			a.account("niko-test-ra", id)
			a.process(4242, id, 0, "session-3.scope")
		}, "uid %d is held by niko-test-ra, a stale account of raycontrol's, and process 4242 (sleep, ) still runs"},
		{"a process with the group", func(a *accountsHost, id int) {
			a.account("niko-test-ra", id)
			a.process(4242, 0, id, "cron.service")
		}, "gid %d is held by niko-test-ra, a stale account of raycontrol's, and process 4242 (sleep, cron.service) still runs"},
		{"a primary group", func(a *accountsHost, id int) {
			a.add("/etc/group", "niko-test-ra", "x", strconv.Itoa(id), "")
			a.add("/etc/passwd", "kept", "x", "1001", strconv.Itoa(id), "", "/home/kept", "/bin/sh")
		}, "the primary group of user kept"},
	} {
		t.Run(c.name, func(t *testing.T) {
			a := newAccountsHost(t)
			p, dns := accountsPlan(t, a)
			c.set(a, dns.UID)
			want := c.want
			if strings.Contains(want, "%d") {
				want = fmt.Sprintf(want, dns.UID)
			}
			want = strings.ReplaceAll(want, "(sleep, )", "(sleep)")
			if err := a.h.CheckAccounts(p); err == nil || !strings.Contains(err.Error(), want) {
				t.Errorf("CheckAccounts: %v, want %q", err, want)
			}
			a.untouched(a.h.Apply(p), want)
		})
	}
}

// The deleted service's unit still runs (no apply since): its process
// does not hold the pre-checks up, removeStale stops it before the account
// goes. One that outlives its unit's stop is still refused, and nothing
// is removed.
func TestStaleUnitStoppedFirst(t *testing.T) {
	for _, stubborn := range []bool{false, true} {
		a := newAccountsHost(t)
		p, dns := accountsPlan(t, a)
		a.account("niko-test-ra", dns.UID)
		a.write("/etc/systemd/system/niko-test-ra.service", "x")
		a.process(4242, dns.UID, dns.UID, "niko-test-ra.service")
		a.stubborn = stubborn
		if err := a.h.CheckAccounts(p); err != nil {
			t.Fatalf("CheckAccounts: %v", err)
		}
		err := a.h.Apply(p)
		all := strings.Join(a.cmds, "\n")
		if stop := strings.Index(all, "systemctl disable --now niko-test-ra.service"); stop < 0 || stop > strings.Index(all, "groupadd") && strings.Contains(all, "groupadd") {
			t.Errorf("stubborn %v: the unit not stopped first:\n%s", stubborn, all)
		}
		if !stubborn {
			if err != nil || !a.has("/etc/passwd", "niko-dns", dns.UID) {
				t.Errorf("apply: %v", err)
			}
			continue
		}
		want := fmt.Sprintf("uid %d is held by niko-test-ra, a stale account of raycontrol's, and process 4242 (sleep, niko-test-ra.service) still runs", dns.UID)
		if err == nil || !strings.Contains(err.Error(), want) || len(a.removals()) > 0 || !a.has("/etc/passwd", "niko-test-ra", dns.UID) {
			t.Errorf("stubborn: %v, removals %v", err, a.removals())
		}
	}
}

// The service deleted and added again under its name, with no apply
// between: the store gave it another UID, and its unit still runs as the
// old account. The pre-checks pass, Apply stops the unit, the account
// comes back with the new ID, the unit starts again, rayd, in the
// service's group, restarts with the new ID, and systemd-tmpfiles gives
// the service's directories (-in, -api) the new owner, though the plan's
// files and directories are as they were. A process that outlives the
// stop, or a stop that fails, is refused, nothing is removed, and the
// unit runs again.
func TestRenamedUnitStoppedFirst(t *testing.T) {
	const old = 9150
	for _, c := range []struct {
		name               string
		stubborn, stopFail bool
	}{{"stopped", false, false}, {"outlives the stop", true, false}, {"stop fails", true, true}} {
		t.Run(c.name, func(t *testing.T) {
			a := newAccountsHost(t)
			p, dns := accountsPlan(t, a)
			if !slices.Contains(planUser(t, p, "rayd").ExtraGroups, "niko-dns") {
				t.Fatal("rayd not in niko-dns's group")
			}
			a.account("niko-dns", old)
			// The plan's files and directories are in place already: no
			// unit and no tmpfiles line changed, nothing missing.
			for _, f := range p.Files {
				a.write(f.Path, string(f.Content))
				os.Chmod(filepath.Join(a.root, f.Path), os.FileMode(f.Mode))
			}
			for _, d := range p.Dirs {
				os.MkdirAll(filepath.Join(a.root, d), 0o755)
			}
			a.process(4242, old, old, "niko-dns.service")
			a.stubborn, a.stopFail = c.stubborn, c.stopFail
			if err := a.h.CheckAccounts(p); err != nil {
				t.Fatalf("CheckAccounts: %v", err)
			}
			err := a.h.Apply(p)
			all := strings.Join(a.cmds, "\n")
			stop := strings.Index(all, "systemctl stop niko-dns.service")
			if stop < 0 {
				t.Fatalf("not stopped:\n%s", all)
			}
			said := strings.Contains(a.out.String(), "stopped niko-dns.service")
			if c.stubborn {
				want := fmt.Sprintf("uid %d is held by niko-dns, a stale account of raycontrol's, and process 4242 (sleep, niko-dns.service) still runs", old)
				if err == nil || !strings.Contains(err.Error(), want) || len(a.removals()) > 0 || !a.has("/etc/passwd", "niko-dns", old) {
					t.Errorf("%v, removals %v", err, a.removals())
				}
				// Started again only once stopped; said stopped only then.
				if start := strings.Index(all, "systemctl start niko-dns.service"); c.stopFail != (start < 0) || !c.stopFail && start < stop || said == c.stopFail {
					t.Errorf("start at %d, said stopped %v:\n%s\n%s", start, said, all, a.out.String())
				}
				return
			}
			if err != nil {
				t.Fatalf("apply: %v", err)
			}
			del := strings.Index(all, "userdel niko-dns")
			add := strings.Index(all, "useradd --system --uid "+strconv.Itoa(dns.UID)+" --gid niko-dns")
			tmp := strings.Index(all, "systemd-tmpfiles --create")
			start := strings.Index(all, "systemctl enable --now niko-dns.service")
			if !said || stop > del || del > add || add > tmp || tmp > start || strings.Contains(all, "systemctl start ") {
				t.Errorf("stop %d, userdel %d, useradd %d, tmpfiles %d, enable %d:\n%s", stop, del, add, tmp, start, all)
			}
			if !a.has("/etc/passwd", "niko-dns", dns.UID) || !a.has("/etc/group", "niko-dns", dns.UID) || a.has("/etc/passwd", "niko-dns", old) {
				t.Errorf("accounts:\n%v\n%v", a.lines("/etc/passwd"), a.lines("/etc/group"))
			}
			if !strings.Contains(all, "systemctl try-restart rayd.service") || strings.Contains(all, "systemctl try-restart niko-dns.service") ||
				strings.Contains(all, "systemctl try-restart niko-front.service") {
				t.Errorf("restarts: rayd's alone wanted:\n%s", all)
			}
			// Only the renamed user's unit stops; the others run on, rayd
			// too: the old ID goes to no one.
			if strings.Count(all, "systemctl stop ") != 1 {
				t.Errorf("stops:\n%s", all)
			}
			// Again, nothing removed: no tmpfiles, no restart.
			a.cmds = nil
			if err := a.h.Apply(p); err != nil {
				t.Fatal(err)
			}
			if all := strings.Join(a.cmds, "\n"); strings.Contains(all, "systemd-tmpfiles") || strings.Contains(all, "try-restart") || strings.Contains(all, "systemctl stop") {
				t.Errorf("second apply:\n%s", all)
			}
		})
	}
}

// A deleted service's rendered directory whose group is an ID about to be
// freed (left by a rayd before v0.37.2, or a removal that failed): the
// service that gets the ID would read it, so refused before any change.
// Not when it is gone, a link (not followed), of another group (a
// disabled service's: its UID is its own), or the plan's service's own.
func TestStaleRenderedRefused(t *testing.T) {
	rendered := render.DefaultPaths.Rendered
	for _, c := range []struct {
		name    string
		set     func(a *accountsHost, id int) (gids map[string]int)
		refused bool
	}{
		{"its gid", func(a *accountsHost, id int) map[string]int {
			a.mkdir(rendered + "/test-ra")
			return map[string]int{"test-ra": id}
		}, true},
		{"gone", func(a *accountsHost, id int) map[string]int {
			a.mkdir(rendered + "/kept")
			return map[string]int{"test-ra": id}
		}, false},
		{"a link", func(a *accountsHost, id int) map[string]int {
			a.mkdir("/elsewhere/test-ra")
			a.mkdir(rendered)
			if err := os.Symlink(filepath.Join(a.root, "/elsewhere/test-ra"), filepath.Join(a.root, rendered, "test-ra")); err != nil {
				a.t.Fatal(err)
			}
			return map[string]int{"test-ra": id}
		}, false},
		{"another gid", func(a *accountsHost, id int) map[string]int {
			a.mkdir(rendered + "/test-ra") // the test's own group
			a.mkdir(rendered + "/off")
			return map[string]int{"off": 9170}
		}, false},
		{"the plan's service", func(a *accountsHost, id int) map[string]int {
			a.mkdir(rendered + "/dns")
			return map[string]int{"dns": id}
		}, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			a := newAccountsHost(t)
			p, dns := accountsPlan(t, a)
			a.account("niko-test-ra", dns.UID)
			gids := c.set(a, dns.UID)
			defer deploy.SetDirGID(func(name string) (int, bool) { id, ok := gids[name]; return id, ok })()
			want := fmt.Sprintf("rendered/test-ra of a deleted service still has gid %d; rayd removes it at its next render (or remove it): apply again", dns.UID)
			err := a.h.CheckAccounts(p)
			if !c.refused {
				if err != nil {
					t.Fatalf("CheckAccounts: %v", err)
				}
				if err := a.h.Apply(p); err != nil || !a.has("/etc/passwd", "niko-dns", dns.UID) {
					t.Fatalf("apply: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), want) {
				t.Fatalf("CheckAccounts: %v, want %q", err, want)
			}
			a.untouched(a.h.Apply(p), want)
			if !a.has("/etc/passwd", "niko-test-ra", dns.UID) {
				t.Error("the account went")
			}
		})
	}
}

// X deleted, Z added with its UID, X added again with another, all before
// an apply: rayd rendered X's files with the group niko-X had then, Z's
// ID, and they keep it until rayd renders under its new groups (fixMeta
// sets the group by name). A running rayd would render meanwhile and
// restart Z, which then reads X's files (CZ, 2026-12-01). So Apply stops
// rayd before the accounts change, starts it in its units' loop and
// waits for it (Ready: rayctl waits for its socket, which it opens after
// its first render) before any data-plane unit. If Apply fails on the
// way (refused, or failed later), rayd starts again. Only then: a name back with another ID that no
// one takes leaves rayd running (TestRenamedUnitStoppedFirst).
func TestRaydRendersBeforeFreedIDStarts(t *testing.T) {
	for _, c := range []struct {
		stubborn, usermodFails bool
		useraddFails           bool   // after userdel: the accounts gone
		raydGroup              string // in rayd's unit of before, not the plan's
		raydDown               bool   // rayd never starts
	}{{}, {stubborn: true}, {usermodFails: true}, {useraddFails: true},
		{useraddFails: true, raydGroup: "niko-gone"}, {useraddFails: true, raydDown: true}} {
		stubborn := c.stubborn
		a := newAccountsHost(t)
		p, dns := accountsPlan(t, a)
		if c.usermodFails {
			a.failCmd = "usermod"
		}
		if c.useraddFails {
			a.failCmd = "useradd"
		}
		if c.raydDown {
			a.startFails = map[string]bool{"rayd.service": true}
		}
		rayd := planUser(t, p, "rayd")
		for _, u := range p.Users {
			if strings.HasPrefix(u.Name, "niko-") && !slices.Contains(rayd.ExtraGroups, u.Name) {
				t.Errorf("%s not in rayd's groups", u.Name)
			}
		}
		// X is reality: its account has dns's ID (Z), its unit runs as it.
		reality := planUser(t, p, "niko-reality")
		a.drop("/etc/passwd", "niko-reality")
		a.drop("/etc/group", "niko-reality")
		a.account("niko-reality", dns.UID)
		for _, f := range p.Files {
			a.write(f.Path, string(f.Content))
			os.Chmod(filepath.Join(a.root, f.Path), os.FileMode(f.Mode))
		}
		for _, d := range p.Dirs {
			os.MkdirAll(filepath.Join(a.root, d), 0o755)
		}
		raydUnit := "/etc/systemd/system/rayd.service"
		if c.raydGroup != "" {
			b, _ := os.ReadFile(filepath.Join(a.root, raydUnit))
			a.write(raydUnit, strings.Replace(string(b), "SupplementaryGroups=", "SupplementaryGroups="+c.raydGroup+" ", 1))
		}
		a.process(4242, dns.UID, dns.UID, "niko-reality.service")
		a.stubborn = stubborn
		a.h.Ready = func(unit string) error {
			a.cmds = append(a.cmds, "ready "+unit)
			return nil
		}
		err := a.h.Apply(p)
		all := strings.Join(a.cmds, "\n")
		at := func(c string) int { return slices.Index(a.cmds, c) }
		stop := at("systemctl stop rayd.service")
		if stop < 0 || stop > at("systemctl stop niko-reality.service") {
			t.Fatalf("stubborn %v: rayd not stopped first:\n%s", stubborn, all)
		}
		if c.useraddFails {
			// Failed after userdel: the plan's accounts are made, rayd and
			// the unit start again, rayd with the plan's unit if its own
			// names a group gone for good; a rayd that does not start is
			// said first.
			if err == nil || len(a.removals()) == 0 {
				t.Fatalf("useradd failed: %v:\n%s", err, all)
			}
			if c.raydDown {
				if !strings.HasPrefix(err.Error(), "rayd is not running: apply stopped it and could not start it again") ||
					!strings.Contains(err.Error(), "run rayctl apply again on the node; the apply: ") {
					t.Errorf("rayd down: %v", err)
				}
				continue
			}
			if strings.Contains(err.Error(), "rayd is not running") || !strings.Contains(a.out.String(), "started rayd.service again") ||
				!strings.Contains(a.out.String(), "started niko-reality.service again") {
				t.Errorf("not started again: %v:\n%s\n%s", err, all, a.out.String())
			}
			for _, u := range []deploy.SystemUser{dns, reality} {
				if !a.has("/etc/passwd", u.Name, u.UID) || !a.has("/etc/group", u.Name, u.UID) {
					t.Errorf("%s not made again: %v", u.Name, a.lines("/etc/passwd"))
				}
			}
			if code, msg := a.unitAccounts("rayd.service"); code != 0 {
				t.Errorf("rayd's unit: %s", msg)
			}
			if b, _ := os.ReadFile(filepath.Join(a.root, raydUnit)); c.raydGroup != "" && string(b) != file(p, raydUnit) {
				t.Error("rayd's unit not the plan's")
			}
			continue
		}
		if c.usermodFails {
			// Failed after the accounts changed: rayd and the unit start
			// again, with the new accounts.
			if err == nil || at("systemctl start rayd.service") < 0 || at("systemctl start niko-reality.service") < 0 || len(a.removals()) == 0 {
				t.Errorf("usermod failed: %v:\n%s", err, all)
			}
			continue
		}
		if stubborn {
			// Refused: rayd and the unit start again.
			if err == nil || at("systemctl start rayd.service") < stop || at("systemctl start niko-reality.service") < 0 || len(a.removals()) > 0 {
				t.Errorf("refused: %v:\n%s", err, all)
			}
			continue
		}
		if err != nil {
			t.Fatalf("apply: %v\n%s", err, all)
		}
		if !a.has("/etc/passwd", "niko-dns", dns.UID) || !a.has("/etc/passwd", "niko-reality", reality.UID) {
			t.Fatalf("accounts: %v", a.lines("/etc/passwd"))
		}
		start, ready := at("systemctl enable --now rayd.service"), at("ready rayd.service")
		if del := at("userdel niko-reality"); del < stop || start < del || ready < start {
			t.Fatalf("stop %d, userdel %d, start %d, ready %d:\n%s", stop, del, start, ready, all)
		}
		// Started once, not restarted besides, and never started by hand.
		if strings.Contains(all, "try-restart rayd.service") || strings.Contains(all, "systemctl start ") {
			t.Errorf("rayd restarted again:\n%s", all)
		}
		for i, c := range a.cmds {
			if strings.HasPrefix(c, "systemctl enable --now niko-") && i < ready {
				t.Errorf("%s before rayd's first render:\n%s", c, all)
			}
		}
	}
}

func TestCgroupUnit(t *testing.T) {
	for in, want := range map[string]string{
		"0::/system.slice/niko-a.service\n":                                   "niko-a.service",
		"0::/raycontrol.slice/raycontrol-data.slice/niko-b.service\n":         "niko-b.service",
		"12:pids:/system.slice/x.service\n1:name=systemd:/user.slice/u.scope": "x.service",
		"0::/user.slice/user-0.slice/session-3.scope\n":                       "",
		"0::/system.slice/niko-c.service/sub\n":                               "niko-c.service",
	} {
		if got := deploy.CgroupUnit(in); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
}
