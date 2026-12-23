package main

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/arngory/raycontrol/internal/deploy"
	perimeterv1 "github.com/arngory/raycontrol/internal/gen/raycontrol/perimeter/v1"
	"github.com/arngory/raycontrol/internal/node"
	"github.com/arngory/raycontrol/internal/nodeupdate"
	"github.com/arngory/raycontrol/internal/perimeter"
	"github.com/arngory/raycontrol/internal/release"
)

// A relay's update (spec/node-update-v1.md §5): rayctl update on the relay
// host, as root. The release is chosen, verified and handed to its own
// rayctl as a node's is (stageRelease); what differs is the install, which
// is the relay install's (rayctl install -relay with the stored bundle, by
// the rayctl the update put in place), and the rollback, which puts the
// relay back as it ran before: binaries, unit and sysctl files, rayspa's
// last snapshot, its units' states.

// relayUnitFile is rayspa's unit as the relay install writes it: on a
// relay its ExecStart runs rayspa -relay.
var relayUnitFile = "/etc/systemd/system/" + relayUnit

// hostKind is what rayctl update finds on this host.
type hostKind int

const (
	noHost hostKind = iota
	nodeHost
	relayHost
)

// updateHost says what this host is for rayctl update: a node (its
// database), a relay (its bundle, or rayspa's unit run with -relay: a
// relay whose bundle is gone is still a relay, and is told so), or
// neither.
func updateHost(db, bundle, unit string) (hostKind, error) {
	if _, err := os.Stat(db); err == nil {
		return nodeHost, nil
	}
	if _, err := os.Stat(bundle); err == nil {
		return relayHost, nil
	}
	if b, err := os.ReadFile(unit); err == nil && strings.Contains(string(b), " run -relay ") { //nolint:gosec // G304: a fixed path
		return relayHost, nil
	}
	return noHost, errors.New("raycontrol is not installed here (install/bootstrap.sh)")
}

// errRelayByHand refuses a node's request on a relay: a relay has no rayd
// API for devices, and no update of its own by schedule; it takes the
// releases its exit names (relayRequests), or root's by hand.
var errRelayByHand = errors.New("this host is a relay: a node's updates by request do not apply to it " +
	"(a relay has no rayd API for devices); rayctl update on this host updates it, rayctl update remote on takes the releases its exit names")

// relayUpdateSince is the first release whose rayctl updates a relay; an
// older one is installed on a relay by its own bootstrap.sh -relay.
const relayUpdateSince = "v0.26.0"

// relayBinaries are a relay's binaries by archive name: rayspa (perimeter,
// SPA, forwarding), rayd (rayspa's unit copies the bundle in with it, and
// rayd relay is the probe endpoint) and rayctl. The release's others are a
// node's.
var relayBinaries = map[string]string{
	"rayspa": deploy.DefaultBinaries.Rayspa,
	"rayd":   deploy.DefaultBinaries.Rayd,
	"rayctl": "/usr/local/bin/rayctl",
}

// relayTarget refuses a release whose rayctl cannot update a relay: going
// back below relayUpdateSince takes that release's bootstrap.sh.
func relayTarget(to string) error {
	if release.IsRelease(to) && release.Newer(relayUpdateSince, to) {
		return withReason(nodeupdate.ReasonVersion, fmt.Errorf("%s cannot be installed on a relay by rayctl update (it can from %s): "+
			"RAYCONTROL_VERSION=%s bash bootstrap.sh -relay %s installs it", to, relayUpdateSince, to, deploy.RelayBundle))
	}
	return nil
}

// relayBundleAt reads the relay's stored bundle before anything changes:
// the install that the update runs takes it from there.
func relayBundleAt(path string) (node.RelayBundle, error) {
	b, err := node.ReadRelayBundle(path)
	switch {
	case errors.Is(err, os.ErrNotExist):
		return b, withReason(nodeupdate.ReasonBundle, fmt.Errorf("this host is a relay, but its bundle %s is missing: nothing changed; put the relay's bundle "+
			"there (0600), or a new one from rayctl relay bundle on the exit (it replaces the old one)", path))
	case err != nil:
		return b, withReason(nodeupdate.ReasonBundle,
			fmt.Errorf("the relay's bundle %s: %w: nothing changed; a new one comes from rayctl relay bundle on the exit", path, err))
	}
	return b, nil
}

// relayBefore checks, before anything changes, what the relay install the
// update runs checks after it: sshd on one port, this session on it, and
// the relay's perimeter as it is now letting this session in. The admin
// addresses come from the exit, not from the release: if they do not let
// this session in now, the update's install would fail on them and leave
// the host open, so the update refuses. port is sshd's.
func relayBefore(sshd func() ([]int, error), listening func(int) bool, sess session,
	snapshot func() (*perimeterv1.Snapshot, error), name string) (port int, warning string, err error) {
	ports, err := sshd()
	if err != nil {
		return 0, "", fmt.Errorf("a relay closes all but its SSH port, and sshd's cannot be told (%w): fix sshd first; nothing changed", err)
	}
	if port, err = relaySSHPort(ports, listening, sess.port); err != nil {
		return 0, "", fmt.Errorf("%w; nothing changed", err)
	}
	snap, err := snapshot()
	if err != nil {
		return 0, "", fmt.Errorf("the relay's perimeter cannot be read (%w): nothing changed; is rayspa running (systemctl status rayspa)? "+
			"bash bootstrap.sh -relay %s installs the relay again", err, deploy.RelayBundle)
	}
	warning, err = checkRelaySSH(snap, port, sess.addr, name, "rayctl update again")
	if err != nil {
		return 0, "", fmt.Errorf("%w (nothing changed)", err)
	}
	return port, warning, nil
}

// relayKept is what an update keeps of the relay before it changes it, in
// previousDir beside the binaries: the files the relay install writes (or
// that one was not there), whether rayspa's last snapshot was kept, and
// its units' states. Written last: its presence says the copy is whole.
type relayKept struct {
	Version  string             `json:"version"`
	Files    map[string]bool    `json:"files"`
	Snapshot bool               `json:"snapshot"`
	Units    map[string]unitWas `json:"units"`
}

// unitWas is a unit's state before the update.
type unitWas struct {
	Enabled bool `json:"enabled"`
	Active  bool `json:"active"`
}

const relayKeptFile = "relay.json"

// relayMark is relayMarkFile. Its states, the only two written:
// "updating", by an update from From to To once its copy is whole and
// before its first change, gone once the relay is checked, updated or
// back (or when nothing was placed); "open", by open, when an update or a
// rollback did not bring the relay back. A mark that does not read counts
// as "updating" (readMark). rayctl update refuses while it is there and
// says how to recover (advice).
type relayMark struct {
	State string `json:"state"`
	From  string `json:"from,omitempty"`
	To    string `json:"to,omitempty"`
	// By is markByExit for an update by the exit's word, run under the
	// relay's update unit (spec/relay-update-remote-v1.md §4.2): with no
	// one in an SSH session to recover it, root's units roll it back
	// themselves (§4.3). "" by hand: a person was there and was told
	// what to do, and nothing rolls it back for them.
	By string `json:"by,omitempty"`
}

// markByExit is relayMark.By of an update by the exit's word.
const markByExit = nodeupdate.Exit

// advice is what to do about m; whole says whether a whole copy of the
// relay from before is there to roll back to. Without one, -rollback has
// nothing to put back: the relay's own bootstrap.sh installs it anew, and
// ends the mark.
func (m relayMark) advice(whole bool) string {
	if !whole {
		return fmt.Sprintf("an update or rollback of this relay did not end, and no whole copy of the relay from before it "+
			"is left to roll back to: bash bootstrap.sh -relay %s installs the relay anew", deploy.RelayBundle)
	}
	if m.State == "open" {
		return fmt.Sprintf("the last update or rollback of this relay did not bring it back (open and not forwarding, unless its rayspa still runs): rayctl update -rollback "+
			"tries %s again, or bash bootstrap.sh -relay %s installs the relay anew", cmp.Or(m.From, "the kept version"), deploy.RelayBundle)
	}
	return fmt.Sprintf("an update of this relay from %s to %s was interrupted: rayctl update -rollback puts %s back",
		m.From, m.To, m.From)
}

// relayFiles are the files a relay install writes: its plan's (units,
// sysctl), and those it writes once the relay is up (deploy.Host's
// Conntrack and ReservePorts). The install's journal is not among them:
// it only grows, and rayctl uninstall takes back what it records. The
// paths are the same with the units' memory lines or without (a relay
// installed before them).
func relayFiles() []string {
	var files []string
	// With the entry's: absent on a relay without one, and kept as that.
	for _, f := range deploy.RelayEntryPlan(deploy.DefaultBinaries, 0, nil).Files {
		files = append(files, f.Path)
	}
	return append(files, deploy.ConntrackSysctl, deploy.ModulesLoad, deploy.PortsSysctl)
}

// relayOps are the relay host's parts an update keeps and puts back, with
// the host's operations given so that a test can follow them.
type relayOps struct {
	dir       string            // previousDir
	bins      map[string]string // relayBinaries
	files     []string          // relayFiles
	sysctlDir string            // where of them are sysctl's, applied again after a restore
	snapshot  string            // rayspa's last snapshot
	// units are rayspa's unit, then the probe's (Requisite on rayspa),
	// then those of the update by the exit's word: rayspa first (open's
	// check), the path unit started after rayspa and the probe (restore).
	units []string
	// enableOnly are of units the ones a restore or open never stops or
	// starts, only enables as they were: the recover unit runs once at
	// boot, and may be what runs the rollback; and it must stay enabled
	// on a host left open, to roll it back after the next boot.
	enableOnly  []string
	state       func(unit string) unitWas
	loaded      func(unit string) bool
	run         func(name string, args ...string) error
	place       func(src, dst string) error // placeBinary
	disarm      func()                      // the install's guard timer off, if one is left
	unforward   func()                      // our forwarding file gone, the value before raycontrol back
	tableGone   func() bool
	rayspa      string                              // its binary, for teardown
	settle      time.Duration                       // how long open waits to look at the table again
	rename      func(oldpath, newpath string) error // keep's renames; os.Rename when nil
	sysctlValue func(key string) (string, error)    // sysctl -n: a restore reads back what it loaded
	entry       entryOps
}

// entryOps are the relay's entry (relay-entry-v1 §17) for a restore: the
// files that are there only with it, whether root has it on now, and its
// settings made to say off, its keys and data gone.
type entryOps struct {
	files []string
	on    func() bool
	off   func() error
}

// savedName is a file's name among the kept ones.
func savedName(path string) string {
	return strings.ReplaceAll(strings.TrimPrefix(path, "/"), "/", "_")
}

// keep puts the relay as it runs aside, version being the one installed.
// The copy is made beside the one of an earlier update, which it replaces
// only once whole: a keep that fails leaves that one as it was.
func (o relayOps) keep(version string) (relayKept, error) {
	next, old := o.dir+".new", o.dir+".old"
	rename := o.rename
	if rename == nil {
		rename = os.Rename
	}
	if _, err := os.Lstat(o.dir); errors.Is(err, os.ErrNotExist) {
		_ = rename(old, o.dir) // cut off between the renames below
	}
	for _, d := range []string{next, old} {
		if err := os.RemoveAll(d); err != nil {
			return relayKept{}, err
		}
	}
	k, err := o.keepIn(next, version)
	if err == nil {
		if err = rename(o.dir, old); errors.Is(err, os.ErrNotExist) {
			err = nil
		}
	}
	if err == nil {
		if err = rename(next, o.dir); err != nil {
			_ = rename(old, o.dir)
		}
	}
	if err != nil {
		_ = os.RemoveAll(next)
		return k, err
	}
	_ = os.RemoveAll(old)
	return k, nil
}

// keepIn is keep's copy, in dir.
func (o relayOps) keepIn(dir, version string) (relayKept, error) {
	k := relayKept{Version: version, Files: map[string]bool{}, Units: map[string]unitWas{}}
	if err := os.MkdirAll(filepath.Join(dir, "files"), 0o700); err != nil {
		return k, err
	}
	for name, p := range o.bins {
		if b, err := os.ReadFile(p); err == nil { //nolint:gosec // G304: fixed paths
			if err := os.WriteFile(filepath.Join(dir, name), b, 0o600); err != nil { //nolint:gosec // G703: the keep's directory, fixed names; b is what goes in them
				return k, err
			}
		}
	}
	for _, f := range o.files {
		b, err := os.ReadFile(f) //nolint:gosec // G304: the relay's files
		switch {
		case errors.Is(err, os.ErrNotExist):
			k.Files[f] = false
			continue
		case err != nil:
			return k, err
		}
		if err := os.WriteFile(filepath.Join(dir, "files", savedName(f)), b, 0o600); err != nil { //nolint:gosec // G703: as above
			return k, err
		}
		k.Files[f] = true
	}
	// rayspa's directory: read without following a link.
	switch b, err := readRegular(o.snapshot); {
	case err == nil:
		if err := os.WriteFile(filepath.Join(dir, "snapshot.pb"), b, 0o600); err != nil {
			return k, err
		}
		k.Snapshot = true
	case !errors.Is(err, os.ErrNotExist):
		return k, fmt.Errorf("rayspa's snapshot: %w", err)
	}
	for _, u := range o.units {
		k.Units[u] = o.state(u)
	}
	if err := os.WriteFile(filepath.Join(dir, "VERSION"), []byte(version+"\n"), 0o600); err != nil {
		return k, err
	}
	j, err := json.Marshal(k)
	if err != nil {
		return k, err
	}
	return k, os.WriteFile(filepath.Join(dir, relayKeptFile), j, 0o600)
}

// kept reads what the last update kept.
func (o relayOps) kept() (relayKept, error) {
	var k relayKept
	b, err := os.ReadFile(filepath.Join(o.dir, relayKeptFile)) //nolint:gosec // G304: root's directory
	if err != nil {
		return k, errors.New("no copy of the relay from before an update: nothing to roll back to")
	}
	return k, json.Unmarshal(b, &k)
}

// adviceOf is m's advice, as the copy kept is.
func (o relayOps) adviceOf(m relayMark) string {
	_, err := o.kept()
	return m.advice(err == nil)
}

// mark writes relayMarkFile; unmark removes it; readMark reads it.
func (o relayOps) mark(m relayMark) error {
	j, err := json.Marshal(m)
	if err != nil {
		return err
	}
	return writeAtomic(filepath.Join(o.dir, relayMarkFile), j, 0o600)
}

func (o relayOps) unmark() { _ = os.Remove(filepath.Join(o.dir, relayMarkFile)) }

func (o relayOps) readMark() (relayMark, bool) {
	var m relayMark
	b, err := os.ReadFile(filepath.Join(o.dir, relayMarkFile)) //nolint:gosec // G304: root's directory
	if err != nil {
		return m, false
	}
	if json.Unmarshal(b, &m) != nil || m.State == "" {
		m.State = "updating" // there, whatever it says
	}
	return m, true
}

// restore puts the kept relay back: binaries (one already as kept stays),
// files (one that was not there goes), rayspa's snapshot when
// withSnapshot, and the units enabled and started as they were. rayspa
// starts from the snapshot it had, so the relay comes back with the
// perimeter it had, the exit reachable or not.
func (o relayOps) restore(withSnapshot bool) (relayKept, error) {
	k, err := o.kept()
	if err != nil {
		return k, err
	}
	fmt.Printf("putting the relay back as it ran on %s\n", k.Version)
	entryBack, entryOff := o.entryBack(&k)
	o.disarm()
	// Stopped for sure: a rayspa that runs on would keep the new binary
	// and its table, and the check after would look at it.
	stop := o.running()
	slices.Reverse(stop)
	for _, u := range stop {
		if !o.loaded(u) {
			continue
		}
		if err := o.run("systemctl", unitJob("stop", u)...); err != nil {
			return k, fmt.Errorf("stopping %s: %w", u, err)
		}
	}
	for _, name := range sortedKeys(o.bins) {
		src := filepath.Join(o.dir, name)
		b, err := os.ReadFile(src) //nolint:gosec // G304: root's directory
		if err != nil {
			continue
		}
		if now, err := os.ReadFile(o.bins[name]); err == nil && bytes.Equal(now, b) {
			continue
		}
		if err := o.place(src, o.bins[name]); err != nil {
			return k, err
		}
	}
	var sysctl []string
	content := map[string][]byte{} // of the sysctl files, read back after they load
	for _, f := range sortedKeys(k.Files) {
		if !k.Files[f] {
			if err := os.Remove(f); err != nil && !errors.Is(err, os.ErrNotExist) {
				return k, err
			}
			continue
		}
		b, err := os.ReadFile(filepath.Join(o.dir, "files", savedName(f))) //nolint:gosec // G304: root's directory
		if err != nil {
			return k, err
		}
		if err := writeAtomic(f, b, 0o644); err != nil {
			return k, err
		}
		if strings.HasPrefix(f, o.sysctlDir) {
			sysctl, content[f] = append(sysctl, f), b
		}
	}
	if withSnapshot && k.Snapshot {
		b, err := os.ReadFile(filepath.Join(o.dir, "snapshot.pb")) //nolint:gosec // G304: root's directory
		if err != nil {
			return k, err
		}
		// rayspa's directory, as rayspa's: placeDB neither follows a link
		// there nor gives one away. Gone (a fresh StateDirectory comes with
		// the start), rayspa asks its exit.
		if _, err := os.Lstat(filepath.Dir(o.snapshot)); err == nil {
			if err := placeDB(o.snapshot, b); err != nil {
				return k, fmt.Errorf("rayspa's snapshot: %w", err)
			}
		}
	}
	if entryOff {
		if err := o.entry.off(); err != nil {
			fmt.Println("warning: the settings of the relay's entry:", err)
		}
	}
	if err := o.run("systemctl", "daemon-reload"); err != nil {
		return k, err
	}
	// Forwarding first (91-), the hardening after (90-raycontrol.conf):
	// writing net.ipv4.ip_forward resets accept_redirects (unforwardAt).
	// As the install loads them (deploy.Host.ApplySysctl): -e, so that keys
	// this host does not have (net.ipv6.* with IPv6 off, a kernel without
	// bbr) are skipped, and a failure is only a warning. What the relay
	// needs of them, forwarding, the check after reads in /proc.
	slices.Reverse(sysctl)
	for _, f := range sysctl {
		if err := o.run("sysctl", "-q", "-e", "-p", f); err != nil {
			fmt.Println("warning:", err)
		}
	}
	// Read back, as the install does (deploy.Host's checkSysctl): a key
	// another file overrides, one the host does not let change (a
	// container), or a bbr the kernel lacks is said (deploy.UnsetCause),
	// never a failure. Forwarding is the check's.
	if o.sysctlValue != nil {
		for _, f := range sysctl {
			for _, u := range deploy.SysctlUnset(content[f], o.sysctlValue) {
				if u.Key != forwardKey {
					fmt.Printf("warning: after the restore %s is %s, not %s: %s\n", u.Key, u.Got, u.Want,
						deploy.UnsetCause(u, f, o.sysctlValue))
				}
			}
		}
	}
	for _, u := range o.units {
		if k.Units[u].Enabled {
			if err := o.run("systemctl", "enable", u); err != nil {
				if entryBack && slices.Contains(deploy.RelayEntryUnits, u) {
					fmt.Println("warning: the relay's entry:", err)
					continue
				}
				return k, err
			}
		} else {
			_ = o.run("systemctl", "disable", u) // perhaps no such unit
		}
	}
	for _, u := range o.running() {
		if k.Units[u].Active {
			if err := o.run("systemctl", unitJob("start", u)...); err != nil {
				if entryBack && slices.Contains(deploy.RelayEntryUnits, u) {
					// Its extra: the relay works without it.
					fmt.Printf("warning: the relay's entry did not start (%v): rayctl relay entry on tries again\n", err)
					continue
				}
				return k, err
			}
		}
	}
	return k, nil
}

// entryBack settles the relay's entry in what is put back: it comes back
// only when root has it on now and the relay kept had it. Root's settings
// and keys are not in the copy, and are as root left them since: units of
// an entry turned off after the copy would find no key, and rayd relay's
// none of its settings, and the whole relay would not come back. Otherwise
// k loses the entry's units and files; off says that the settings must say
// so too.
func (o relayOps) entryBack(k *relayKept) (back, off bool) {
	if o.entry.on == nil {
		return false, false
	}
	had, on := k.Units[deploy.RelayEntryUnit].Enabled, o.entry.on()
	if had && on {
		return true, false
	}
	k.Units, k.Files = maps.Clone(k.Units), maps.Clone(k.Files)
	if k.Files == nil {
		k.Files = map[string]bool{}
	}
	for _, u := range deploy.RelayEntryUnits {
		delete(k.Units, u)
	}
	if had || on {
		for _, f := range o.entry.files {
			k.Files[f] = false
		}
	}
	switch {
	case had:
		fmt.Println("the relay's entry is off here since: it stays off")
	case on:
		fmt.Println("warning: this copy of the relay is from before its entry: the entry goes off, with its keys. The exit shows it " +
			"silent in 10 minutes; rayctl relay set -entry off there closes its port")
	}
	return false, had || on
}

// running are the units a restore stops and starts, and open takes down:
// units but enableOnly, in their order.
func (o relayOps) running() []string {
	return slices.DeleteFunc(slices.Clone(o.units), func(u string) bool { return slices.Contains(o.enableOnly, u) })
}

// unitJob is systemctl's arguments for a job (stop, start) of unit, a
// path unit's queued (--no-block): the path unit of the update by the
// exit's word is ordered before the service it starts (systemd.path), so
// while that service stops (systemctl stop of it, a shutdown), with the
// rollback it set off under way, a job of the path unit waits for the
// stop to end, which waits for the rollback. Queued, the job runs once
// the service has stopped; at any other time, at once. The path unit
// runs no binary of the relay, and nothing waits for it.
func unitJob(verb, unit string) []string {
	if strings.HasSuffix(unit, ".path") {
		return []string{verb, "--no-block", unit}
	}
	return []string{verb, unit}
}

// open takes rayspa down and its table off: the relay forwards nothing,
// and its host is open. The last way to keep the admin in, when the relay
// does not come back at all. The mark says so to the next rayctl update.
// An error says the host may not be open: whether SSH from an address
// outside the relay's admin addresses gets in.
func (o relayOps) open() error {
	m, _ := o.readMark()
	m.State = "open"
	_ = o.mark(m)
	stop := o.running()
	slices.Reverse(stop)
	// rayspa and the probe in a call of their own: the units of the
	// update by the exit's word go first, each only if systemd has it, its
	// failure no matter. A rollback to a release from before them has
	// removed their files, and systemctl disable fails on a unit with no
	// file before it stops anything (systemd 252, 255): rayspa would run
	// on, the host not open. A path unit's job is queued, as unitJob has
	// it: it waits for the update service's stop, which waits for us.
	var own []string
	for _, u := range stop {
		switch {
		case slices.Contains(o.units[:min(2, len(o.units))], u):
			own = append(own, u)
		case o.loaded(u):
			args := []string{"disable", "--now", u}
			if strings.HasSuffix(u, ".path") {
				args = []string{"disable", "--now", "--no-block", u}
			}
			_ = o.run("systemctl", args...)
		}
	}
	disable := o.run("systemctl", append([]string{"disable", "--now"}, own...)...)
	tear := o.run(o.rayspa, "teardown")
	o.unforward()
	if !o.tableGone() {
		return fmt.Errorf("its table is still there%s", paren(disable, tear))
	}
	// A rayspa that did not stop (systemctl stop ends in a SIGKILL, so
	// that is systemd or D-Bus not answering) puts its table back within a
	// second: looked at again a moment later.
	time.Sleep(o.settle)
	if o.state(o.units[0]).Active || !o.tableGone() {
		return fmt.Errorf("rayspa still runs and puts its table back%s: the host is NOT open, SSH gets in only from the "+
			"relay's admin addresses", paren(disable, tear))
	}
	return nil
}

// sortedKeys are a map's keys in order.
func sortedKeys[V any](m map[string]V) []string { return slices.Sorted(maps.Keys(m)) }

// writeAtomic writes a root file: a new file beside it, renamed over it.
func writeAtomic(path string, b []byte, mode os.FileMode) error {
	f, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	_, err = f.Write(b)
	if err == nil {
		err = f.Chmod(mode)
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(tmp, path)
	}
	if err != nil {
		_ = os.Remove(tmp)
	}
	return err
}

// placeRelayBinaries puts the staged relay binaries in place; renamed
// says whether any was, so that a failure before the first changes
// nothing to undo.
func placeRelayBinaries(stage string, bins map[string]string, place func(src, dst string) error) (renamed bool, err error) {
	for _, name := range sortedKeys(bins) {
		src := filepath.Join(stage, name)
		if _, err := os.Stat(src); err != nil {
			continue
		}
		if err := place(src, bins[name]); err != nil {
			return renamed, err
		}
		renamed = true
	}
	return renamed, nil
}

// relayInstallCommand is rayctl install -relay with the stored bundle, by
// the rayctl the update put in place: the update's own variables stay
// with the update, and the install lock it holds goes on as fd 3.
func relayInstallCommand(rayctl, bundle string, lock *os.File) *exec.Cmd {
	cmd := exec.Command(rayctl, "install", "-relay", bundle) //nolint:gosec // G204: the rayctl the update put in place
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	cmd.Env = applyEnv("")
	if lock != nil {
		cmd.ExtraFiles = []*os.File{lock}
		cmd.Env = append(cmd.Env, relayLockEnv+"=3")
	}
	return cmd
}

// runSaying runs cmd, a rayctl, and when it fails says why as it did: its
// last "rayctl: ..." line on stderr, which still goes where cmd sends it.
// Without it the relay's status, the exit's and the admin's phone would
// read "exit status 1" and nothing else.
func runSaying(cmd *exec.Cmd) error {
	why := &lastSaid{prefix: "rayctl: "}
	if cmd.Stderr != nil {
		cmd.Stderr = io.MultiWriter(cmd.Stderr, why)
	} else {
		cmd.Stderr = why
	}
	err := cmd.Run()
	if err != nil && why.said != "" {
		return fmt.Errorf("%s (%w)", why.said, err)
	}
	return err
}

// lastSaid keeps the last whole line written to it that starts with
// prefix, without the prefix; a line longer than maxSaid is cut.
type lastSaid struct {
	prefix string
	line   []byte // the line under way
	said   string
}

const maxSaid = 400

func (l *lastSaid) Write(p []byte) (int, error) {
	n := len(p)
	for len(p) > 0 {
		i := bytes.IndexByte(p, '\n')
		chunk := p
		if i >= 0 {
			chunk = p[:i]
		}
		if room := maxSaid - len(l.line); room > 0 {
			l.line = append(l.line, chunk[:min(len(chunk), room)]...)
		}
		if i < 0 {
			break
		}
		if s, ok := strings.CutPrefix(string(l.line), l.prefix); ok && strings.TrimSpace(s) != "" {
			l.said = strings.TrimSpace(s)
		}
		l.line, p = l.line[:0], p[i+1:]
	}
	return n, nil
}

// relayHealth is the check of a relay after its update or its rollback:
//   - rayspa runs, and the rayspa that runs is the binary on disk (started
//     again since it was placed: a process left running from before is not
//     the version checked);
//   - its table has applied the perimeter rayspa runs from (its snapshot,
//     the exit's latest or the one a rollback put back, not the one from
//     before the change: the exit's admin may have changed it since):
//     admin addresses, and, when that snapshot has services the relay
//     forwards (perimeter.Forwarded), the forwarding to the exit
//     (relay_dnat's DNAT, relay_fwd's ports);
//   - the kernel forwards;
//   - the perimeter lets SSH in from the admin addresses (this session
//     among them, when it is known);
//   - rayspa is the version wanted, and the probe endpoint runs if it ran
//     before.
type relayHealth struct {
	rayspa, probe func() (map[string]string, error)
	probeRan      bool
	exe           func() error                         // the running rayspa is the binary on disk
	nft           func(args ...string) (string, error) // nft's output
	forwarding    func() ([]byte, error)
	snapshot      func() (*perimeterv1.Snapshot, error)
	version       func() string // rayspa version
	want          string        // a release, or anything (not a release)
	port          int
	client, name  string
}

func running(st map[string]string) bool {
	return st["ActiveState"] == "active" && st["SubState"] == "running"
}

// unitActive is whether unit, in state st, runs as a restore starts it
// again: a service running, a path unit active (its SubState is waiting,
// or running while its service runs).
func unitActive(unit string, st map[string]string) bool {
	if strings.HasSuffix(unit, ".path") {
		return st["ActiveState"] == "active"
	}
	return running(st)
}

// nftBlock is the lines of one set or chain ("set admin4") of an nft
// listing, trimmed; nil if it is not there.
func nftBlock(listing, head string) []string {
	var block []string
	in := false
	for _, l := range strings.Split(listing, "\n") {
		l = strings.TrimSpace(l)
		switch {
		case !in && l == head+" {":
			in, block = true, []string{}
		case in && l == "}":
			return block
		case in:
			block = append(block, l)
		}
	}
	return block
}

// hasElements tells whether a set of a listing has elements.
func hasElements(listing, set string) bool {
	return slices.ContainsFunc(nftBlock(listing, "set "+set), func(l string) bool { return strings.HasPrefix(l, "elements = ") })
}

func (h relayHealth) check() error {
	if st, err := h.rayspa(); err != nil || !running(st) {
		return fmt.Errorf("rayspa is %s/%s: journalctl -u rayspa says why", st["ActiveState"], st["SubState"])
	}
	if err := h.exe(); err != nil {
		return err
	}
	snap, err := h.snapshot()
	if err != nil {
		return fmt.Errorf("rayspa's perimeter cannot be read: %w", err)
	}
	table, err := h.nft("list", "table", "inet", perimeter.Table)
	if err != nil {
		return fmt.Errorf("rayspa holds no perimeter table (%v): journalctl -u rayspa says why", strings.TrimSpace(err.Error()))
	}
	if !hasElements(table, "admin4") && !hasElements(table, "admin6") {
		return errors.New("rayspa's table lets no admin address in: it has applied no perimeter (journalctl -u rayspa)")
	}
	// relay_fwd's elements are there from the snapshot on, not from a
	// client's knock; none to forward, none there (relay_dnat's rule is).
	if len(perimeter.Forwarded(snap.Services)) > 0 {
		dnat := slices.ContainsFunc(nftBlock(table, "chain relay_dnat"), func(l string) bool { return strings.Contains(l, " dnat ") })
		if !dnat || !hasElements(table, "relay_fwd") {
			return errors.New("rayspa's table forwards no service to the exit (relay_dnat, relay_fwd), its perimeter has some: " +
				"journalctl -u rayspa says why")
		}
	}
	if v, err := h.forwarding(); err != nil || strings.TrimSpace(string(v)) != "1" {
		return fmt.Errorf("the relay does not forward (net.ipv4.ip_forward %q)", strings.TrimSpace(string(v)))
	}
	if _, err := checkRelaySSH(snap, h.port, h.client, h.name, "rayctl update again"); err != nil {
		return err
	}
	if release.IsRelease(h.want) {
		if v := h.version(); v != h.want {
			return fmt.Errorf("rayspa reports %q, not %s", v, h.want)
		}
	}
	if h.probeRan {
		if st, err := h.probe(); err != nil || !running(st) {
			return fmt.Errorf("rayd relay (the probe endpoint) ran before and is %s/%s now: journalctl -u %s says why",
				st["ActiveState"], st["SubState"], deploy.RelayProbeUnit)
		}
	}
	return nil
}

// runningBinary checks that the unit's main process runs bin as it is on
// disk now (/proc/PID/exe is the file it was started from, renamed over
// or not). mainPID is systemd's MainPID of the unit.
func runningBinary(unit, bin string, mainPID func(unit string) string) func() error {
	return func() error {
		pid := mainPID(unit)
		if pid == "" || pid == "0" {
			return fmt.Errorf("%s has no main process", unit)
		}
		run, rerr := os.Stat("/proc/" + pid + "/exe")
		disk, derr := os.Stat(bin)
		if rerr != nil || derr != nil {
			return fmt.Errorf("which binary %s runs cannot be told: %w", unit, errors.Join(rerr, derr))
		}
		if !os.SameFile(run, disk) {
			return fmt.Errorf("the %s that runs (pid %s) is not %s as it is now: it was not started again", unit, pid, bin)
		}
		return nil
	}
}

// waitHealthy waits until check passes, within limit, and checks again a
// moment later (settle, past rayspa's RestartSec): a rayspa that dies once
// started fails it.
func waitHealthy(ctx context.Context, check func() error, limit, settle, every time.Duration) error {
	deadline := time.Now().Add(limit)
	for {
		err := check()
		if err == nil {
			break
		}
		if time.Now().After(deadline) {
			return err
		}
		select {
		case <-ctx.Done():
			return errInterrupted
		case <-time.After(every):
		}
	}
	return settleFor(ctx, settle, check)
}

// relayUpdate is a relay's update once the release is staged, its steps
// given so that a test can follow them.
type relayUpdate struct {
	keep      func() error         // the relay as it runs, aside
	mark      func() error         // relayMarkFile: changes begin
	place     func() (bool, error) // the release's binaries in place; whether any was
	install   func() error         // rayctl install -relay with the stored bundle, by the rayctl now in place
	check     func() error         // relayHealth, of the new version
	restore   func() error         // the kept relay back
	checkBack func() error         // relayHealth, of the previous version
	open      func() error         // rayspa down, table off
	unmark    func()               // the relay is checked: the mark goes
}

// run updates the relay. Nothing changes before the copy is whole and the
// mark is written; a failure to place the first binary changes nothing
// either. Once anything changed, a failure brings the relay back as it
// ran; only if it does not come back is the host left open (rayspa
// stopped and disabled, its table off, no forwarding), so that its admin
// is never shut out. The mark goes once the relay is checked, updated or
// back. A failure carries the code of its place (reasonOf).
func (u relayUpdate) run() error {
	if err := u.keep(); err != nil {
		return fmt.Errorf("keeping the relay as it runs: %w (nothing changed)", err)
	}
	if err := u.mark(); err != nil {
		return fmt.Errorf("marking the update as begun: %w (nothing changed)", err)
	}
	renamed, err := u.place()
	if err != nil && !renamed {
		u.unmark()
		return withReason(nodeupdate.ReasonPlace, fmt.Errorf("installing: %w (nothing changed: the relay runs as it did)", err))
	}
	if err != nil {
		err = withReason(nodeupdate.ReasonInstall, fmt.Errorf("installing: %w", err))
	} else if err = u.install(); err != nil {
		err = withReason(nodeupdate.ReasonInstall, fmt.Errorf("the relay install: %w", err))
	} else if err = u.check(); err != nil {
		err = withReason(nodeupdate.ReasonCheck, fmt.Errorf("after the install: %w", err))
	}
	if err == nil {
		u.unmark()
		return nil
	}
	fmt.Println(relayFailedLine, err)
	err = backOrOpen(err, u.restore, u.checkBack, u.open)
	if rb := (rolledBack{}); errors.As(err, &rb) {
		u.unmark()
	}
	return err
}

// backOrOpen brings the previous relay back after cause; if it does not
// come back, it opens the host and says so (open, whatever cause's code).
func backOrOpen(cause error, restore, checkBack, open func() error) error {
	berr := restore()
	if berr == nil {
		berr = checkBack()
	}
	if berr == nil {
		return rolledBack{cause}
	}
	if oerr := open(); oerr != nil {
		return withReason(nodeupdate.ReasonOpen, fmt.Errorf("%w; the previous relay did not come back either (%v), and rayspa could NOT be taken down (%v): "+
			"run systemctl disable --now %s && %s teardown before you leave this session",
			cause, berr, oerr, relayUnit, deploy.DefaultBinaries.Rayspa))
	}
	return withReason(nodeupdate.ReasonOpen, fmt.Errorf("%w; the previous relay did not come back either (%v): rayspa is stopped and disabled, the host "+
		"left open and not forwarding; bash bootstrap.sh -relay %s installs the relay again", cause, berr, deploy.RelayBundle))
}

// healthWant is what a check after a change expects: the version, the
// probe endpoint if it ran, sshd's port, this session's address, the
// relay's name.
type healthWant struct {
	want         string
	probeRan     bool
	port         int
	client, name string
}

// relayEnv is rayctl update on a relay with its host given: its paths and
// commands, so that a test runs the whole of it on directories of its
// own.
type relayEnv struct {
	bundle      string
	ops         relayOps
	session     session
	before      func(name string) (port int, warning string, err error) // relayBefore
	sshPort     func() int                                              // sshd's one port, 0 if it cannot be told
	hostOpen    func() bool                                             // rayspa not running, or its table gone
	lock        func(what string) error                                 // the update lock
	installLock func() (*os.File, error)                                // the relay install's
	newStage    func() (string, error)
	stage       func(ctx context.Context, o updateOpts, stage, installed string) (staged, error)
	place       func(stage string) (bool, error)
	install     func(lock *os.File) error
	health      func(healthWant) func() error
	confirm     func(prompt string) bool
	// signals catches, from the point of no return, what would end this
	// rayctl halfway (catchSignals).
	signals func() (caught func() bool, stop func())
	// interrupt is, for an update by the exit's word, its unit's stop
	// taken from the start (stopOnSignal): ctx ends at the signal, so that
	// the download stops, and caught says it came.
	interrupt func(ctx context.Context) (_ context.Context, caught func() bool, stop func())
	// result is where an update by the exit's word writes how it ended
	// (nodeupdate.ResultEnv, given by the relay's runner); "" by hand.
	result string
	policy string // root's policy (nodeupdate.PolicyFile): -check says whether the exit's word updates the relay
	// status is root's status of the relay's updates (nodeupdate.StatusFile):
	// a rollback by hand says it there (noteRollback); "" says nothing.
	status string
}

// updateRelay is rayctl update on this relay host.
func (c *cli) updateRelay(ctx context.Context, o updateOpts, rollback bool, installed string) error {
	return c.relayEnvHere(ctx).update(ctx, o, rollback, installed)
}

func (e relayEnv) update(ctx context.Context, o updateOpts, rollback bool, installed string) (err error) {
	o.host = "relay"
	// Signals caught from the point of no return stay caught to the very
	// end, the outcome written: deferred first, this runs last.
	stopSignals := func() {}
	defer func() { stopSignals() }()
	// Under the relay's runner (spec/relay-update-remote-v1.md §4.2): how
	// the update ended, as a node's does (writeResult), unless the
	// release's rayctl it was handed to wrote it. touched: the first
	// binary went in.
	var (
		newVersion      string
		touched, handed bool
	)
	// The unit's stop (its timeout during a slow download, systemctl stop,
	// a shutdown) may come before the point of no return too: taken from
	// the start, it ends the download, and the update stops before its
	// first change, saying so (interrupted, untouched), never killed with
	// no word. By hand Ctrl-C ends it there as ever.
	interrupted := func() bool { return false }
	if e.result != "" && !o.check && !rollback {
		var stop func()
		ctx, interrupted, stop = e.interrupt(ctx)
		defer stop()
		defer func() {
			if !handed {
				if err != nil && !touched && interrupted() && reasonOf(err) != nodeupdate.ReasonInterrupted {
					err = withReason(nodeupdate.ReasonInterrupted, fmt.Errorf("stopped before any change (the update unit's timeout or stop): %w", err))
				}
				writeRelayResult(e.result, err, touched, installed, newVersion)
			}
		}()
	}
	b, err := relayBundleAt(e.bundle)
	if err != nil {
		return err
	}
	if rollback {
		return e.rollback(o.yes, b.Name, installed)
	}
	if !o.check {
		if err := e.lock("update"); err != nil {
			return withReason(nodeupdate.ReasonBusy, err)
		}
	}
	// An update that did not end: one way back, said before anything
	// else, never "installed, the newest release".
	if m, marked := e.ops.readMark(); marked {
		if !o.check {
			return withReason(nodeupdate.ReasonUnfinished, errors.New(e.ops.adviceOf(m)))
		}
		fmt.Println("warning:", e.ops.adviceOf(m))
	}
	port, warning, err := e.before(b.Name)
	switch {
	case err != nil && o.check:
		fmt.Println("warning: the update would refuse:", err)
	case err != nil:
		return withReason(nodeupdate.ReasonSSH, err)
	case warning != "":
		fmt.Fprintln(os.Stderr, "warning:", warning)
	}
	if os.Getenv(handoffEnv) == "1" {
		fmt.Printf("rayctl %s updates the relay, handed over by the rayctl of %s\n", version, installed)
	}
	st, err := e.newStage()
	if err != nil {
		return err
	}
	defer func() { _ = os.RemoveAll(st) }()
	s, err := e.stage(ctx, o, st, installed)
	newVersion, handed = s.version, s.handed
	if o.check && !s.handed {
		take := "rayctl update remote on takes the releases its exit names"
		if nodeupdate.ReadPolicy(e.policy).Remote == "on" {
			take = "the releases its exit names update it too (rayctl update remote off)"
		}
		fmt.Println("this host is a relay " + b.Name + ": rayctl update here updates it; " + take)
	}
	if err != nil || s.done {
		return err
	}
	// Here, not before the handoff: the release's rayctl takes it. Held
	// from the first change through the install, which takes it on.
	il, err := e.installLock()
	if err != nil {
		return withReason(nodeupdate.ReasonBusy, fmt.Errorf("%w (nothing changed)", err))
	}
	defer il.Close()
	if !o.yes && !e.confirm(fmt.Sprintf("Update relay %s from %s to %s? rayspa restarts: forwarding stops, usually for under a minute, "+
		"at most about 5 minutes (the exit's first snapshot, then a rollback if it fails); clients reconnect. Type yes to go on: ",
		b.Name, installed, s.version)) {
		return errors.New("not confirmed")
	}
	// From here the update goes to its end: Ctrl-C, a closed SSH
	// connection or SIGTERM reach the install (its process group is the
	// terminal's; under the relay's unit, its stop reaches every process
	// of it), which stops as on any failure, and this rayctl takes the
	// relay back; a reader of its output gone does not stop it either.
	caught, stop := e.signals()
	stopSignals = stop
	// Told to stop on the way here (while the release was staged): the
	// install would not get the signal, which came before it.
	if interrupted() {
		return errStoppedFirst
	}

	// The mark says who runs the update: by the exit's word, root's units
	// roll back one that did not end (spec/relay-update-remote-v1.md §4.3).
	by := ""
	if e.result != "" {
		by = markByExit
	}
	var k relayKept
	u := relayUpdate{
		keep: func() (err error) { k, err = e.ops.keep(installed); return err },
		mark: func() error { return e.ops.mark(relayMark{State: "updating", From: installed, To: s.version, By: by}) },
		place: func() (bool, error) {
			renamed, err := e.place(st)
			touched = touched || renamed
			return renamed, err
		},
		install: func() error { return e.install(il) },
		check: func() error {
			return e.health(healthWant{want: s.version, probeRan: k.Units[deploy.RelayProbeUnit].Active, port: port, client: e.session.addr, name: b.Name})()
		},
		restore:   func() error { _, err := e.ops.restore(true); return err },
		checkBack: func() error { return relayBack(k, e.health, port, e.session.addr, b.Name) },
		open:      e.ops.open,
		unmark:    e.ops.unmark,
	}
	if err := u.run(); err != nil {
		// Rolled back because a signal cut the install short (the unit's
		// timeout or stop, a shutdown): that is where it failed.
		if rb := (rolledBack{}); (caught() || interrupted()) && errors.As(err, &rb) {
			return withReason(nodeupdate.ReasonInterrupted, err)
		}
		return err
	}
	fmt.Printf("relay %s runs raycontrol %s; the previous binaries are kept for rayctl update -rollback\n", b.Name, s.version)
	return nil
}

// relayBack checks the relay put back as kept: as relayHealth if rayspa
// ran before, else nothing (it was not running, and is not).
func relayBack(k relayKept, health func(healthWant) func() error, port int, client, name string) error {
	if !k.Units[relayUnit].Active {
		return nil
	}
	return health(healthWant{want: k.Version, probeRan: k.Units[deploy.RelayProbeUnit].Active, port: port, client: client, name: name})()
}

// rollback is rayctl update -rollback on a relay: the kept relay back.
// rayspa's snapshot comes back too after an update that did not end, or
// when the host is open (the install removes it); else it stays the one
// rayspa has now (the exit's latest perimeter, which let this session
// in). A host that is open is not checked against its perimeter first:
// there is none, and nothing to lose by restoring one. installed is the
// version that runs now; once back, the status says so (noteRollback).
func (e relayEnv) rollback(yes bool, name, installed string) error {
	if err := e.lock("rollback"); err != nil {
		return err
	}
	il, err := e.installLock()
	if err != nil {
		return fmt.Errorf("%w: once it has ended, rayctl update -rollback (nothing changed)", err)
	}
	defer il.Close()
	m, marked := e.ops.readMark()
	k, err := e.ops.kept()
	if err != nil && marked {
		return errors.New(m.advice(false))
	}
	if err != nil {
		return err
	}
	open := e.hostOpen()
	var port int
	if open {
		port = e.sshPort()
		fmt.Println("the relay is open now (rayspa is not running or holds no table): this session is not checked against a perimeter first")
	} else {
		p, warning, err := e.before(name)
		if err != nil {
			return err
		}
		if warning != "" {
			fmt.Fprintln(os.Stderr, "warning:", warning)
		}
		port = p
	}
	if !yes && !e.confirm(fmt.Sprintf("Roll the relay back to %s? rayspa restarts: forwarding stops for a moment. Type yes to go on: ", k.Version)) {
		return errors.New("not confirmed")
	}
	_, stop := e.signals()
	defer stop()
	err = backOrOpen(errors.New("asked for"), func() error { _, err := e.ops.restore(marked || open); return err },
		func() error { return relayBack(k, e.health, port, e.session.addr, name) }, e.ops.open)
	if rb := (rolledBack{}); errors.As(err, &rb) {
		e.ops.unmark()
		fmt.Printf("the relay runs %s again\n", k.Version)
		from := installed
		if marked && release.IsRelease(m.To) {
			from = m.To // the update that did not end went there
		}
		e.noteRollback(from, k.Version)
		return nil
	}
	return err
}

// rollbackByRunnerEnv tells rayctl update -rollback that the relay's
// runner (its ExecStopPost, the recover unit) runs it, and writes the
// status of the update it rolls back itself.
const rollbackByRunnerEnv = "RAYCONTROL_RELAY_ROLLBACK_BY_RUNNER"

// noteRollback: the relay rolled back by hand from from to to is root's
// own doing, a status of kind local, which rayd relay tells the exit as
// none of its offers (idle). Without it the last status would go on
// saying what it said: an update by the exit's word failed (open) and
// unfinished, or done for from, which rayd relay would take for the
// release it runs and never ask for again. from is held, as on a node (an
// update that did not hold): only a newer release moves the relay on, or
// rayctl update -version by hand. Not under the runner, which writes its
// own status after the rollback it runs.
func (e relayEnv) noteRollback(from, to string) {
	if e.status == "" || os.Getenv(rollbackByRunnerEnv) == "1" {
		return
	}
	if _, err := os.Stat(filepath.Dir(e.status)); err != nil {
		return // no update by the exit's word ever ran here
	}
	held := nodeupdate.ReadStatus(e.status).Holding()
	if from != to {
		held = nodeupdate.Hold(held, from)
	}
	now := time.Now().UTC()
	st := nodeupdate.Status{ID: nodeupdate.NewID(), State: nodeupdate.RolledBack, From: from, To: to, Target: from, By: "root (rayctl update -rollback)",
		Kind: nodeupdate.Local, Error: "rolled back by hand", Requested: now, Started: now, Ended: now, Held: held}
	if release.IsRelease(from) {
		st.Release = from
	}
	if err := writeRelayStatus(e.status, st); err != nil {
		fmt.Fprintln(os.Stderr, "rayctl: the update's status:", err)
	}
}

// catchSignals takes, until stop, what would end rayctl halfway: Ctrl-C,
// Ctrl-\, SIGHUP, SIGTERM, and SIGPIPE (a write to a reader gone, such as
// tee after the SSH connection dropped, fails instead). Caught, not
// ignored: the install it starts gets them as usual. caught says whether
// one came since.
func catchSignals() (caught func() bool, stop func()) {
	sigs := make(chan os.Signal, 1)
	signal.Notify(sigs, os.Interrupt, syscall.SIGQUIT, syscall.SIGHUP, syscall.SIGTERM, syscall.SIGPIPE)
	got := false
	return func() bool {
		select {
		case <-sigs:
			got = true
		default:
		}
		return got
	}, func() { signal.Stop(sigs) }
}

// errStoppedFirst is an update by the exit's word told to stop before its
// first change.
var errStoppedFirst = withReason(nodeupdate.ReasonInterrupted,
	errors.New("stopped before any change (the update unit's timeout or stop): nothing changed"))

// stopOnSignal takes, until stop, what the update unit's stop sends
// (SIGTERM; SIGINT, SIGHUP and SIGQUIT as well): the first ends ctx, and
// caught says from then on that one came. Caught, not ignored: the
// commands the update starts get them as usual.
func stopOnSignal(ctx context.Context) (_ context.Context, caught func() bool, stop func()) {
	ctx, cancel := context.WithCancel(ctx)
	sigs := make(chan os.Signal, 1)
	signal.Notify(sigs, os.Interrupt, syscall.SIGTERM, syscall.SIGHUP, syscall.SIGQUIT)
	var got atomic.Bool
	done := make(chan struct{})
	go func() {
		select {
		case <-sigs:
			got.Store(true)
			cancel()
		case <-done:
		}
	}()
	var once sync.Once
	return ctx, got.Load, func() {
		once.Do(func() {
			signal.Stop(sigs)
			close(done)
			cancel()
		})
	}
}

// askYes asks prompt on the terminal; yes is the only yes.
func askYes(prompt string) bool {
	fmt.Print(prompt)
	answer, _ := bufio.NewReader(os.Stdin).ReadString('\n')
	return strings.TrimSpace(answer) == "yes"
}

// relayEnvHere is relayEnv on this host.
func (c *cli) relayEnvHere(ctx context.Context) relayEnv {
	sess := sshSession()
	hctx := context.WithoutCancel(ctx) // the checks after a change have their own time
	ops := relayOps{
		dir: previousDir, bins: relayBinaries, files: relayFiles(), sysctlDir: "/etc/sysctl.d/", snapshot: relaySnapshot,
		units:      []string{relayUnit, deploy.RelayProbeUnit, deploy.RelayUpdatePath, deploy.RelayRecover, deploy.RelayEntrySockUnit, deploy.RelayEntryUnit},
		enableOnly: []string{deploy.RelayRecover},
		state: func(u string) unitWas {
			en, _ := commandApart("systemctl", "is-enabled", u).Output()
			st, _ := unitState(u)()
			return unitWas{Enabled: strings.TrimSpace(string(en)) == "enabled", Active: unitActive(u, st)}
		},
		loaded: unitLoaded,
		run:    runApart,
		place:  placeBinary,
		disarm: func() {
			if l, err := os.OpenFile(guardLock, os.O_RDWR|os.O_CREATE, 0o600); err == nil { //nolint:gosec // G304: a fixed path
				// Under the guard's lock: it has gone off, or it never will.
				_ = syscall.Flock(int(l.Fd()), syscall.LOCK_EX)
				_ = os.Remove(guardArmed)
				_ = l.Close()
			}
			_ = runApart("systemctl", "stop", relayGuard+".timer")
		},
		unforward: func() {
			h, err := journaledHost()
			if err != nil {
				_ = os.Remove(deploy.RelaySysctl)
				return
			}
			unforwardAt(deploy.RelaySysctl, procForward,
				func() (string, bool) {
					c, ok := h.Journal.Original(deploy.ChangeSysctl, "", forwardKey)
					return c.Value, ok
				},
				func() { _ = runApart("sysctl", "-q", "-e", "-p", deploy.HardeningSysctl) })
		},
		tableGone: tableGone,
		entry: entryOps{files: entryFiles(), on: func() bool { return entryHere().isOn() },
			off: func() error { return entryHere().offForRestore(deploy.RelayEntryLeft) }},
		rayspa: deploy.DefaultBinaries.Rayspa,
		settle: 2 * time.Second,
		sysctlValue: func(key string) (string, error) {
			out, err := commandApart("sysctl", "-n", key).Output()
			return string(out), err
		},
	}
	return relayEnv{
		bundle: deploy.RelayBundle, ops: ops, session: sess,
		before: func(name string) (int, string, error) {
			return relayBefore(sshdPorts, listening, sess, func() (*perimeterv1.Snapshot, error) { return readSnapshot(relaySnapshot) }, name)
		},
		sshPort: func() int {
			if p, err := sshdPorts(); err == nil && len(p) == 1 {
				return p[0]
			}
			return 0
		},
		hostOpen: func() bool {
			st, _ := showUnit()
			return !running(st) || tableGone()
		},
		lock:        func(what string) error { return takeUpdateLock(what, 0) },
		installLock: func() (*os.File, error) { return takeInstallLock(relayInstallLock) },
		newStage:    newStage,
		stage: func(ctx context.Context, o updateOpts, stage, installed string) (staged, error) {
			// Downloaded and verified, before the handoff: an update told
			// to stop meanwhile (by the exit's word, interrupt) hands over
			// to no one; the release's rayctl would not get the signal,
			// which came before it ran.
			return c.stageRelease(ctx, o, stage, installed, relayBinaries, func(to string) error {
				if err := relayTarget(to); err != nil {
					return err
				}
				if err := ctx.Err(); err != nil {
					return fmt.Errorf("nothing changed: %w", err)
				}
				return nil
			})
		},
		place: func(stage string) (bool, error) { return placeRelayBinaries(stage, relayBinaries, placeBinary) },
		install: func(lock *os.File) error {
			return runSaying(relayInstallCommand("/usr/local/bin/rayctl", deploy.RelayBundle, lock))
		},
		health: func(w healthWant) func() error {
			h := realHealth(w)
			return func() error { return waitHealthy(hctx, h.check, 30*time.Second, 3*time.Second, time.Second) }
		},
		confirm:   askYes,
		signals:   catchSignals,
		interrupt: stopOnSignal,
		result:    os.Getenv(nodeupdate.ResultEnv),
		policy:    nodeupdate.PolicyFile,
		status:    nodeupdate.StatusFile,
	}
}

// realHealth is relayHealth on this host.
func realHealth(w healthWant) relayHealth {
	return relayHealth{
		rayspa: showUnit, probe: unitState(deploy.RelayProbeUnit), probeRan: w.probeRan,
		exe: runningBinary(relayUnit, deploy.DefaultBinaries.Rayspa, func(unit string) string {
			out, _ := commandApart("systemctl", "show", "-p", "MainPID", "--value", unit).Output()
			return strings.TrimSpace(string(out))
		}),
		nft: func(args ...string) (string, error) {
			out, err := commandApart("nft", args...).Output()
			return string(out), err
		},
		forwarding: func() ([]byte, error) { return os.ReadFile(procForward) },
		snapshot:   func() (*perimeterv1.Snapshot, error) { return readSnapshot(relaySnapshot) },
		version: func() string {
			out, _ := commandApart(deploy.DefaultBinaries.Rayspa, "version").Output()
			return strings.TrimSpace(string(out))
		},
		want: w.want, port: w.port, client: w.client, name: w.name,
	}
}

// errRelayAuto refuses rayctl update auto on a relay: it has no checks of
// GitHub of its own, it goes where its exit went.
var errRelayAuto = errors.New("a relay follows its exit: rayctl update remote on takes the releases the exit names")

// relayPolicyAt is rayctl update status|remote on a relay with its host
// given, so that a test runs it on directories of its own.
type relayPolicyAt struct {
	dir             string // previousDir: the copy an update kept, its mark
	policy, status  string // nodeupdate.PolicyFile, StatusFile
	request         string // nodeupdate.RelayRequestFile
	units           string // where the unit files are
	root            func() error
	enable, disable func(unit string, now bool) error // journaled, for enable
	probeEnabled    func() bool                       // rayd relay's unit enabled: it takes the exit's word
	pathActive      func() bool
	rayspa          func() string // rayspa's version
	entry           func() string // the relay's entry in a line, "" off (relay-entry-v1 §17.1)
}

// relayPolicyHere is relayPolicyAt on this host.
func relayPolicyHere() relayPolicyAt {
	is := func(verb, unit, want string) bool {
		out, _ := commandApart("systemctl", verb, unit).Output()
		return strings.TrimSpace(string(out)) == want
	}
	return relayPolicyAt{
		dir: previousDir, policy: nodeupdate.PolicyFile, status: nodeupdate.StatusFile, request: nodeupdate.RelayRequestFile,
		units: "/etc/systemd/system", root: needRoot,
		enable: func(u string, now bool) error {
			h, err := journaledHost()
			if err != nil {
				return err
			}
			return enableUnit(h, u, now)
		},
		disable:      disableUnit,
		probeEnabled: func() bool { return is("is-enabled", deploy.RelayProbeUnit, "enabled") },
		pathActive:   func() bool { return is("is-active", deploy.RelayUpdatePath, "active") },
		rayspa: func() string {
			out, _ := exec.Command(deploy.DefaultBinaries.Rayspa, "version").Output() //nolint:gosec // G204: a fixed path
			return strings.TrimSpace(string(out))
		},
		entry: func() string { return entryHere().line() },
	}
}

// relayPolicy is rayctl update status|remote|auto on a relay
// (spec/relay-update-remote-v1.md §9.1). remote is root's switch for the
// releases the exit names, in the policy file a node has, which rayd
// relay reads and cannot write; auto does not apply. status says what is
// installed, what the last update kept, whether one did not end, the
// switch and the last update by the exit's word.
func (c *cli) relayPolicy(args []string, at relayPolicyAt) error {
	switch {
	case args[0] == "status" && len(args) == 1:
		return c.relayStatus(at)
	case args[0] == "remote" && len(args) == 2 && (args[1] == "on" || args[1] == "off"):
		return at.remote(args[1] == "on")
	case args[0] == "auto":
		return errRelayAuto
	}
	return errUsage
}

// remote turns the update by the exit's word on or off. On only with the
// units for it (an install from before them updates first) and with rayd
// relay, which takes the exit's word; then the path unit runs, and the
// recover unit is there for the next boot. Off: no unit runs it, and a
// request waiting goes.
func (at relayPolicyAt) remote(on bool) error {
	if err := at.root(); err != nil {
		return err
	}
	if on {
		for _, u := range []string{deploy.RelayUpdatePath, deploy.RelayUpdateService, deploy.RelayRecover} {
			if _, err := os.Stat(filepath.Join(at.units, u)); err != nil {
				return fmt.Errorf("this relay has no %s yet (installed by a release before the update by the exit's word): rayctl update first", u)
			}
		}
		if !at.probeEnabled() {
			return fmt.Errorf("the relay's probe endpoint (rayd relay) does not run: it takes the exit's word; a new bundle from the exit has one (rayctl relay bundle there, then bash bootstrap.sh -relay %s here)",
				deploy.RelayBundle)
		}
	}
	p := nodeupdate.ReadPolicy(at.policy)
	p.Remote = map[bool]string{true: "on", false: "off"}[on]
	if err := nodeupdate.WritePolicy(at.policy, p); err != nil {
		return err
	}
	if on {
		if err := relayRemoteUnits(true, at.enable, at.disable); err != nil {
			return fmt.Errorf("remote is on, but its units did not start: %w", err)
		}
		fmt.Println("the exit may now name a release for this relay: a signed one, newer than it; the relay downloads and verifies it itself (rayctl update remote off)")
		return nil
	}
	// Off whatever the units say: the runner reads the policy again.
	if err := relayRemoteUnits(false, at.enable, at.disable); err != nil {
		fmt.Println("warning:", err)
	}
	if err := nodeupdate.RemoveRequest(at.request); err != nil {
		return err
	}
	fmt.Println("the releases the exit names no longer update this relay (rayctl update remote on)")
	return nil
}

// relayStatus is rayctl update status on a relay.
func (c *cli) relayStatus(at relayPolicyAt) error {
	rayspa := at.rayspa()
	var previous string
	if b, err := os.ReadFile(filepath.Join(at.dir, relayKeptFile)); err == nil { //nolint:gosec // G304: root's directory
		var k relayKept
		if json.Unmarshal(b, &k) == nil {
			previous = k.Version
		}
	}
	ops := relayOps{dir: at.dir}
	m, marked := ops.readMark()
	remote := nodeupdate.ReadPolicy(at.policy).Remote
	last := relayLast(nodeupdate.ReadStatus(at.status), time.Now())
	// root's and rayd relay's alone (writeRelayStatus): another user sees
	// no status, and is told why, not "none".
	unreadable := false
	if f, err := os.Open(at.status); err == nil {
		_ = f.Close()
	} else {
		unreadable = errors.Is(err, os.ErrPermission)
	}
	entry := ""
	if at.entry != nil {
		entry = at.entry()
	}
	if c.json {
		held := last.Held
		if held == nil {
			held = []string{}
		}
		st := map[string]any{"host": "relay", "installed": version, "rayspa": rayspa, "previous": previous, "remote": remote, "auto": "n/a",
			"held": held, "last": nil}
		if last.State != nodeupdate.Idle {
			st["last"] = last
		}
		if marked {
			st["unfinished"] = ops.adviceOf(m)
		}
		if unreadable {
			st["last_unreadable"] = true // root's and rayd relay's alone
		}
		if entry != "" {
			st["entry"] = entry
		}
		j, err := json.MarshalIndent(st, "", "  ")
		if err != nil {
			return err
		}
		fmt.Println(string(j))
		return nil
	}
	// What the status file says, shown as text: no control characters
	// reach the terminal (WriteStatus made them so; a file put there by
	// another hand is read the same).
	p := nodeupdate.Printable
	fmt.Printf("host       relay\ninstalled  %s (rayctl)\n", version)
	if rayspa != "" && rayspa != version {
		fmt.Printf("rayspa     %s\n", p(rayspa))
	}
	if previous != "" {
		fmt.Printf("previous   %s (rayctl update -rollback)\n", p(previous))
	}
	if marked {
		fmt.Printf("unfinished %s\n", p(ops.adviceOf(m)))
	}
	if remote == "on" {
		active := at.pathActive()
		state := map[bool]string{true: "active", false: "not active"}[active]
		fmt.Printf("remote     on: the exit names the release (%s %s); rayctl update remote off\n", deploy.RelayUpdatePath, state)
		if !active {
			fmt.Printf("warning: %s is not active: systemctl enable --now %s\n", deploy.RelayUpdatePath, deploy.RelayUpdatePath)
		}
	} else {
		fmt.Println("remote     off (default): rayctl update remote on takes the releases the exit names")
	}
	switch {
	case unreadable:
		fmt.Println("last       not readable by this user (root's and rayd relay's): sudo rayctl update status")
	case last.State == nodeupdate.Idle:
		fmt.Println("last       none")
	default:
		state := last.State
		if last.Reason != "" {
			state += " (" + last.Reason + ")"
		}
		line := fmt.Sprintf("last       %s: %s → %s, by %s", p(state), p(last.From), p(cmp.Or(last.To, "?")), p(last.By))
		if !last.Ended.IsZero() {
			line += ", " + last.Ended.UTC().Format(time.RFC3339)
		} else if !last.Requested.IsZero() {
			line += ", asked " + last.Requested.UTC().Format(time.RFC3339)
		}
		fmt.Println(line)
	}
	if len(last.Held) > 0 {
		fmt.Printf("held       %s (did not hold here: the exit's word does not take them again; rayctl update -version V by hand)\n", p(strings.Join(last.Held, ", ")))
	}
	if last.Error != "" {
		fmt.Printf("error      %s\n", p(last.Error))
	}
	if entry != "" {
		fmt.Printf("entry      %s\n", p(entry))
	}
	fmt.Println("latest     rayctl update -check asks GitHub")
	fmt.Println("auto       does not apply: a relay follows its exit")
	return nil
}

// relayLast is the last update by the exit's word as it stands at now: a
// run with no outcome after nodeupdate.Stale (no word, no stop hook: a
// power cut the recover unit has not seen to) failed.
func relayLast(s nodeupdate.Status, now time.Time) nodeupdate.Status {
	if s.State == nodeupdate.Running && now.Sub(s.Started) >= nodeupdate.Stale {
		s.State = nodeupdate.Failed
		s.Error = "interrupted: no outcome within " + nodeupdate.Stale.String() + " (journalctl -u " + deploy.RelayUpdateService + ")"
	}
	return s
}
