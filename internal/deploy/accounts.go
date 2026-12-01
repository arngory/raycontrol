package deploy

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"

	"github.com/arngory/raycontrol/internal/render"
	"github.com/arngory/raycontrol/internal/store"
)

// A service's user and group outlive it: its unit goes with the apply
// after its deletion (removeStale), its account stays, unused. The store
// hands its UID to the next service, whose groupadd then fails on the
// stale group (GID taken), and every apply after it. Apply removes such an
// account before it makes the new one, when it is surely a stale one of
// raycontrol's (staleRule); anything else holding the ID is refused before
// any change. The same holds for an account under a plan user's name with
// another ID (the service deleted and added again under its name): its
// unit is stopped first, and comes back with the new account. An account
// in nobody's way stays: the plan has no disabled services, whose UIDs
// the store keeps.

// account is a user of /etc/passwd or a group of /etc/group: the files
// useradd and groupadd write and userdel and groupdel change.
type account struct {
	group bool
	name  string
	id    int
	gid   int // a user's primary group
	// of is the plan's user it is in the way of, and want that one's ID.
	of   string
	want int
}

func (a account) String() string {
	if a.group {
		return fmt.Sprintf("group %s (gid %d)", a.name, a.id)
	}
	return fmt.Sprintf("user %s (uid %d)", a.name, a.id)
}

// accounts reads the host's users, or its groups. A file that is not
// there has none (a test's root).
func (h *Host) accounts(group bool) ([]account, error) {
	p := "/etc/passwd"
	if group {
		p = "/etc/group"
	}
	f, err := os.Open(h.path(p))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var out []account
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fields := strings.Split(sc.Text(), ":")
		if len(fields) < 3 || fields[0] == "" || strings.HasPrefix(fields[0], "#") || strings.HasPrefix(fields[0], "+") || strings.HasPrefix(fields[0], "-") {
			continue
		}
		id, err := strconv.Atoi(fields[2])
		if err != nil {
			continue
		}
		a := account{group: group, name: fields[0], id: id, gid: -1}
		if !group && len(fields) > 3 {
			if a.gid, err = strconv.Atoi(fields[3]); err != nil {
				a.gid = -1
			}
		}
		out = append(out, a)
	}
	return out, sc.Err()
}

// dataPlaneID reports whether id is in the data plane's range: the
// front's and the services' (render.FrontUID to store.LastServiceUID,
// perimeter.DataPlaneUIDs).
func dataPlaneID(id int) bool { return id >= render.FrontUID && id <= store.LastServiceUID }

// renamed are the plan's service users the host has under another ID: a
// service deleted and added again under its name before an apply, whose
// unit may still run as the old account. units are the plan's units that
// run as one of them: Apply stops them before the account goes (their
// processes would keep the old ID otherwise), and starts them again with
// the new one.
func renamed(plan Plan, accounts []account) (names map[string]bool, units []string) {
	want := map[string]int{}
	for _, u := range plan.Users {
		want[u.Name] = u.UID
	}
	names = map[string]bool{}
	for _, a := range accounts {
		if id, ok := want[a.name]; ok && id != a.id && strings.HasPrefix(a.name, "niko-") {
			names[a.name] = true
		}
	}
	for _, u := range plan.Units {
		if strings.HasPrefix(u, "niko-") && names[unitUser(u)] {
			units = append(units, u)
		}
	}
	return names, units
}

// hostAccounts are the host's users, then its groups.
func (h *Host) hostAccounts() (users, groups []account, err error) {
	if users, err = h.accounts(false); err != nil {
		return nil, nil, err
	}
	groups, err = h.accounts(true)
	return users, groups, err
}

// inTheWay lists the accounts of the host that keep Apply from making the
// plan's: one with a plan user's ID under another name, and one with a
// plan user's name and another ID (groupadd and useradd fail on the
// first, EnsureUser refuses the second). Each is a stale account of
// raycontrol's Apply may remove (staleRule), or an error says what holds
// the ID, the first such. Before Apply stops units (stale true) the
// processes of those it stops do not count: the units of services gone
// (removeStale) and those of renamed users (stopRenamed).
func (h *Host) inTheWay(plan Plan, stale bool) ([]account, error) {
	users, groups, err := h.hostAccounts()
	if err != nil {
		return nil, err
	}
	want := map[string]int{}
	owner := map[int]string{}
	for _, u := range plan.Users {
		want[u.Name], owner[u.UID] = u.UID, u.Name
	}
	var leaving map[string]bool
	if stale {
		units, err := h.staleUnits(plan)
		if err != nil {
			return nil, err
		}
		_, restarting := renamed(plan, slices.Concat(users, groups))
		leaving = map[string]bool{}
		for _, u := range slices.Concat(units, restarting) {
			leaving[u] = true
		}
	}
	var out []account
	for _, a := range slices.Concat(users, groups) {
		id, named := want[a.name]
		name, owned := owner[a.id]
		if named && id == a.id || !named && !owned {
			continue // the plan's own, or nobody's way
		}
		if err := h.staleRule(a, name, id, leaving); err != nil {
			return nil, err
		}
		if a.of, a.want = name, a.id; !owned {
			a.of, a.want = a.name, id
		}
		out = append(out, a)
	}
	// A group goes only with the users it is the primary group of:
	// groupdel refuses it otherwise.
	for _, g := range out {
		if !g.group {
			continue
		}
		for _, u := range users {
			if u.gid == g.id && !slices.ContainsFunc(out, func(o account) bool { return !o.group && o.name == u.name }) {
				return nil, fmt.Errorf("gid %d is held by group %s on this host, the primary group of user %s, which stays: "+
					"give %s another group, or remove it, then rayctl apply again", g.id, g.name, u.name, u.name)
			}
		}
	}
	if err := h.staleRendered(plan, out); err != nil {
		return nil, err
	}
	return out, nil
}

// dirGID is a file's group (tests: one root would set).
var dirGID = func(fi os.FileInfo) (int, bool) {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, false
	}
	return int(st.Gid), true
}

// staleRendered refuses while a directory of rendered/ that is no
// service's of the plan has as its group an ID about to be freed: the
// files of a deleted service (0640, a config with users' credentials),
// which the service that gets the ID would read once it starts. rayd
// removes them at its render (live.Applier.dropDeleted), right after the
// deletion as a rule; they are left by a rayd older than v0.37.2 (the
// service deleted before it, or rayd not restarted since) or a removal
// that failed. Root does not remove them: rayd's directory, where a link
// could turn root's removal elsewhere. Read without following links: a
// link is no directory of a service's. A disabled service's directory has
// its UID, which the store keeps for it: never one freed.
func (h *Host) staleRendered(plan Plan, out []account) error {
	if len(out) == 0 {
		return nil
	}
	freed := map[int]bool{}
	for _, a := range out {
		freed[a.id] = true
	}
	ours := map[string]bool{}
	for _, u := range plan.Users {
		if s, ok := strings.CutPrefix(u.Name, "niko-"); ok {
			ours[s] = true
		}
	}
	dir := h.path(render.DefaultPaths.Rendered)
	entries, err := os.ReadDir(dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("whether a deleted service's rendered files keep an ID about to be freed cannot be told: %w", err)
	}
	for _, e := range entries {
		if ours[e.Name()] {
			continue
		}
		fi, err := os.Lstat(filepath.Join(dir, e.Name()))
		if err != nil || !fi.IsDir() {
			continue // gone meanwhile, a link, a file
		}
		if gid, ok := dirGID(fi); ok && freed[gid] {
			return fmt.Errorf("rendered/%s of a deleted service still has gid %d; rayd removes it at its next render (or remove it): apply again",
				e.Name(), gid)
		}
	}
	return nil
}

// staleRule says why the account a in the way of the plan's user (the
// owner of its ID, or with its name at want) cannot be removed, or nil
// when it can: a name of raycontrol's (niko-), an ID of the data plane's,
// not the plan's (a name and ID pair of the plan never gets here), and no
// process running with the ID as its user or group (not counting
// supplementary groups: rayd's are its unit's, which the plan rewrites,
// and the apply restarts it). Removed with a process still running, the
// ID would hand that process the new service's files.
func (h *Host) staleRule(a account, owner string, want int, leaving map[string]bool) error {
	what := "uid"
	if a.group {
		what = "gid"
	}
	if !strings.HasPrefix(a.name, "niko-") || !dataPlaneID(a.id) {
		if owner == "" {
			return fmt.Errorf("%s %s exists with %s %d, the plan wants %d, and is not a stale account of raycontrol's "+
				"(a niko- name with an ID in %d-%d): remove it or give it another name, then rayctl apply again",
				map[bool]string{true: "group", false: "user"}[a.group], a.name, what, a.id, want, render.FrontUID, store.LastServiceUID)
		}
		return fmt.Errorf("%s %d is held by %s on this host, which is not a stale account of raycontrol's "+
			"(a niko- name with an ID in %d-%d); %s needs it: free it (give %s another ID, or remove it), then rayctl apply again",
			what, a.id, a.name, render.FrontUID, store.LastServiceUID, owner, a.name)
	}
	procs, err := h.processesOf(a.id, a.group)
	if err != nil {
		return fmt.Errorf("%s %d is held by %s, a stale account of raycontrol's, and whether a process runs with it cannot be told: %w", what, a.id, a.name, err)
	}
	procs = slices.DeleteFunc(procs, func(p process) bool { return leaving[p.unit] })
	if len(procs) > 0 {
		return fmt.Errorf("%s %d is held by %s, a stale account of raycontrol's, and %s still runs with it: stop it, then rayctl apply again",
			what, a.id, a.name, procs[0])
	}
	return nil
}

// process is one of /proc.
type process struct {
	pid  string
	name string
	unit string // its systemd unit, "" if none
}

func (p process) String() string {
	s := "process " + p.pid + " (" + p.name
	if p.unit != "" {
		s += ", " + p.unit
	}
	return s + ")"
}

// processesOf lists the processes whose real, effective, saved or
// filesystem uid (group false) or gid (group true) is id.
func (h *Host) processesOf(id int, group bool) ([]process, error) {
	dir := h.path("/proc")
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	key := "Uid:"
	if group {
		key = "Gid:"
	}
	want := strconv.Itoa(id)
	var out []process
	for _, e := range entries {
		if _, err := strconv.Atoi(e.Name()); err != nil {
			continue
		}
		b, err := os.ReadFile(filepath.Join(dir, e.Name(), "status")) //nolint:gosec // G304: /proc
		if err != nil {
			continue // gone meanwhile
		}
		p := process{pid: e.Name()}
		held := false
		for l := range strings.Lines(string(b)) {
			f := strings.Fields(l)
			switch {
			case len(f) > 1 && f[0] == "Name:":
				p.name = f[1]
			case len(f) > 1 && f[0] == key:
				held = slices.Contains(f[1:], want)
			}
		}
		if !held {
			continue
		}
		if c, err := os.ReadFile(filepath.Join(dir, e.Name(), "cgroup")); err == nil { //nolint:gosec // G304: /proc
			p.unit = cgroupUnit(string(c))
		}
		out = append(out, p)
	}
	return out, nil
}

// cgroupUnit is the service a /proc/PID/cgroup puts the process in
// (cgroup v2's line, or v1's), "" if none.
func cgroupUnit(c string) string {
	for l := range strings.Lines(c) {
		parts := strings.SplitN(strings.TrimSpace(l), ":", 3)
		if len(parts) < 3 {
			continue
		}
		for _, s := range slices.Backward(strings.Split(parts[2], "/")) {
			if strings.HasSuffix(s, ".service") {
				return s
			}
		}
	}
	return ""
}

// CheckAccounts says what keeps the plan's users from being made, before
// any change, or nil: an account in their way that is no stale one of
// raycontrol's, or one with a process still running that is not of a
// unit Apply stops first: a unit of a service gone (removeStale), or one
// of the plan's that runs as a user the host has under another ID
// (stopRenamed). Apply checks the same, and the processes again once
// those units are stopped (freeAccounts); a remote apply refuses on it
// before its first change (spec/remote-apply-v1.md).
func (h *Host) CheckAccounts(plan Plan) error {
	_, err := h.inTheWay(plan, true)
	return err
}

// stopRenamed stops the plan's units that run as a renamed user (renamed),
// before freeAccounts removes the account: EnableNow starts them again
// with the new one; and rayd, when a renamed user's old ID goes to another
// user (below). It returns the units it stopped, which Apply starts
// again if it fails before its units' loop, and the units of the plan to restart
// besides: those whose user is in a renamed user's group (rayd, in every
// service's), whose processes keep the old group's ID until then. A stop
// that fails is not an error here: freeAccounts refuses while a process
// keeps the ID.
func (h *Host) stopRenamed(plan Plan) (stopped, restart []string, err error) {
	users, groups, err := h.hostAccounts()
	if err != nil {
		return nil, nil, err
	}
	names, units := renamed(plan, slices.Concat(users, groups))
	// rayd first, when a renamed user's old ID goes to another of the
	// plan's: rayd rendered the renamed service's files (its config, with
	// users' credentials) with the group its name had, that ID, and cannot
	// set the new one until it runs with its new groups. Running, it
	// would render meanwhile (a change, its minute), set the other
	// service's group on that one's files (it is in the old ID's group)
	// and restart it: a process with the ID that reads the renamed
	// service's files (seen on CZ, 2026-12-01: a second). Stopped, it is
	// started by the units' loop, and Apply waits for its first render
	// (Ready), which sets every group, before any data-plane unit.
	owner := map[int]string{}
	for _, u := range plan.Users {
		owner[u.UID] = u.Name
	}
	if slices.ContainsFunc(slices.Concat(users, groups), func(a account) bool {
		_, taken := owner[a.id] // by another: a renamed account's ID is not its name's
		return names[a.name] && taken
	}) && slices.Contains(plan.Units, "rayd.service") {
		if err := h.run("systemctl", "stop", "rayd.service"); err != nil {
			return nil, nil, fmt.Errorf("rayd must not render while an ID goes from one service to another, and could not be stopped: %w", err)
		}
		stopped = append(stopped, "rayd.service")
		fmt.Fprintln(h.Out, "stopped rayd.service: an ID goes from one service to another; it starts again, and renders, before the services")
	}
	for _, u := range units {
		if err := h.run("systemctl", "stop", u); err != nil {
			fmt.Fprintln(h.Out, "warning:", err)
			continue
		}
		stopped = append(stopped, u)
		fmt.Fprintf(h.Out, "stopped %s: its user %s comes back with the plan's ID\n", u, unitUser(u))
	}
	for _, u := range plan.Units {
		user := unitUser(u)
		if user == "" {
			continue
		}
		for _, pu := range plan.Users {
			if pu.Name == user && slices.ContainsFunc(pu.ExtraGroups, func(g string) bool { return names[g] }) {
				restart = append(restart, u)
			}
		}
	}
	return stopped, restart, nil
}

// rollBack starts again the units stopRenamed stopped (pending) when Apply
// failed before its units' loop, and returns failed with what stays down.
// When accounts went (recreated), the plan's are made first, as far as
// they can be: the units' files of before name them (rayd's its groups, a
// renamed service's its user), and systemd starts no unit whose user or
// group is missing (216/GROUP, 217/USER). rayd's file of before may still
// name a group that went for good (a deleted service's, whose ID another
// took): then the plan's file goes in place, whose groups are the plan's.
// A rayd that still does not run is an error of its own: no API, no
// subscriptions, no snapshots for rayspa.
func (h *Host) rollBack(plan Plan, pending []string, recreated bool, failed error) error {
	if len(pending) == 0 {
		return failed
	}
	if recreated {
		for _, u := range plan.Users {
			if err := h.EnsureUser(u); err != nil {
				fmt.Fprintln(h.Out, "warning:", err)
			}
		}
	}
	var down error
	for _, u := range pending {
		err := h.run("systemctl", "start", u)
		if err != nil && u == "rayd.service" {
			err = h.raydFromPlan(plan, err)
		}
		switch {
		case err == nil:
			fmt.Fprintln(h.Out, "started", u, "again")
		case u == "rayd.service":
			down = fmt.Errorf("rayd is not running: apply stopped it and could not start it again (%w); run rayctl apply again on the node", err)
		default:
			fmt.Fprintln(h.Out, "warning:", err)
		}
	}
	if down != nil {
		// First, on one line: the remote apply's status shows it so.
		return fmt.Errorf("%w; the apply: %w", down, failed)
	}
	return failed
}

// raydFromPlan starts rayd with the plan's unit, after its unit of before
// failed to start (why).
func (h *Host) raydFromPlan(plan Plan, why error) error {
	i := slices.IndexFunc(plan.Files, func(f File) bool { return f.Path == "/etc/systemd/system/rayd.service" })
	if i < 0 {
		return why
	}
	if _, err := h.WriteFile(plan.Files[i]); err != nil {
		return errors.Join(why, err)
	}
	h.relabel(plan.Files[i].Path)
	if err := h.run("systemctl", "daemon-reload"); err != nil {
		return errors.Join(why, err)
	}
	if err := h.run("systemctl", "start", "rayd.service"); err != nil {
		return errors.Join(why, err)
	}
	return nil
}

// freeAccounts removes the stale accounts in the way of the plan's users,
// each noted in the journal first: the users first, then the groups that
// are still there (userdel takes a user's own group along, with
// USERGROUPS_ENAB). Every account is checked before the first goes. It
// reports whether it removed any.
func (h *Host) freeAccounts(plan Plan) (bool, error) {
	gone, err := h.inTheWay(plan, false)
	if err != nil {
		return false, err
	}
	slices.SortStableFunc(gone, func(a, b account) int { return boolInt(a.group) - boolInt(b.group) })
	for _, a := range gone {
		kind := ChangeUserRemoved
		if a.group {
			kind = ChangeGroupRemoved
		}
		if err := h.Journal.Record(Change{Kind: kind, Name: a.name, Value: strconv.Itoa(a.id)}); err != nil {
			return false, err
		}
	}
	for _, a := range gone {
		cmd := "userdel"
		if a.group {
			groups, err := h.accounts(true)
			if err != nil {
				return true, err
			}
			cmd = "groupdel"
			if !slices.ContainsFunc(groups, func(g account) bool { return g.name == a.name && g.id == a.id }) {
				cmd = "" // gone with its user
			}
		}
		if cmd != "" {
			if err := h.run(cmd, a.name); err != nil {
				return true, err
			}
		}
		fmt.Fprintf(h.Out, "removed stale %s: in the way of %s (%d)\n", a, a.of, a.want)
	}
	return len(gone) > 0, nil
}
