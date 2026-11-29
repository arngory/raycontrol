package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/arngory/raycontrol/internal/api"
	"github.com/arngory/raycontrol/internal/deploy"
	"github.com/arngory/raycontrol/internal/hostcheck"
	"github.com/arngory/raycontrol/internal/memlimit"
)

// settingsIn points memorySettingsFile at a file of the test's.
func settingsIn(t *testing.T) string {
	t.Helper()
	old := memorySettingsFile
	memorySettingsFile = filepath.Join(t.TempDir(), "memory.json")
	t.Cleanup(func() { memorySettingsFile = old })
	return memorySettingsFile
}

// rayctl memory swap off writes root's file and applies: the data slice
// gets MemorySwapMax=0 at daemon-reload, and no unit restarts for it; on
// removes the file and the line, again with no restart.
func TestSetDataSwap(t *testing.T) {
	if memlimit.Host() == 0 {
		t.Skip("the host's memory is not known here: no data slice")
	}
	file := settingsIn(t)
	f := &fakeRayd{inputs: api.DeployInputsProto(nodeInputs())}
	h, root, cmds, _ := testHost(t)
	// The units' binaries but rayd's (whose socket Ready waits for): they
	// are enabled, and restarted when their files change.
	for _, b := range []string{deploy.DefaultBinaries.Xray, deploy.DefaultBinaries.NikoServer, deploy.DefaultBinaries.Rayspa} {
		if err := os.MkdirAll(filepath.Dir(filepath.Join(root, b)), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root, b), nil, 0o755); err != nil { //nolint:gosec // G306: a binary's stand-in
			t.Fatal(err)
		}
	}
	// The slice's running cgroup. systemd, after daemon-reload, puts the
	// slice file's swap on it from its queue (here at once, or late, or
	// never); what it has not put there in HoldWait the apply writes.
	const cg = "/raycontrol.slice/raycontrol-data.slice"
	kernel := filepath.Join(root, "sys/fs/cgroup", cg, "memory.swap.max")
	if err := os.MkdirAll(filepath.Dir(kernel), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(kernel, []byte("max\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	slice := filepath.Join(root, deploy.UnitPath(deploy.DataSlice))
	swapMax := func() string {
		b, _ := os.ReadFile(slice) //nolint:gosec // G304: the test's
		if strings.Contains(string(b), "\nMemorySwapMax=0\n") {
			return "0"
		}
		return "infinity"
	}
	systemd := "at once" // what systemd does at daemon-reload: at once, late, never
	h.HoldWait = 300 * time.Millisecond
	run := h.Run
	h.Run = func(name string, args ...string) ([]byte, error) {
		out, err := run(name, args...)
		switch a := strings.Join(args, " "); {
		case name != "systemctl":
		case a == "show -p ControlGroup --value "+deploy.DataSlice:
			return []byte(cg + "\n"), nil
		case a == "show -p MemoryMax -p MemoryHigh -p MemorySwapMax "+deploy.DataSlice:
			return []byte("MemorySwapMax=" + swapMax() + "\n"), nil
		case a == "daemon-reload" && systemd != "never":
			v := strings.Replace(swapMax(), "infinity", "max", 1) + "\n"
			put := func() { _ = os.WriteFile(kernel, []byte(v), 0o600) }
			if systemd == "late" {
				time.AfterFunc(100*time.Millisecond, put)
			} else {
				put()
			}
		}
		return out, err
	}
	c := &cli{c: f.client(t)}
	if err := c.deploy(context.Background(), h); err != nil {
		t.Fatal(err)
	}
	restarts := func() []string {
		return slices.DeleteFunc(slices.Clone(*cmds), func(c string) bool { return !strings.Contains(c, "restart") })
	}
	if len(restarts()) == 0 {
		t.Fatalf("the first apply restarted nothing: %v", *cmds)
	}
	for i, on := range []bool{false, true, false, true} {
		systemd = []string{"at once", "late", "never", "never"}[i]
		*cmds = nil
		var out bytes.Buffer
		h.Out = &out
		if err := c.setDataSwap(context.Background(), &out, h, file, on); err != nil {
			t.Fatal(err)
		}
		v := map[bool]string{true: "0 → max", false: "max → 0"}[on]
		if said := map[string]string{"at once": "data slice: memory.swap.max " + v + " by systemd after 0.00 s",
			"late":  "data slice: memory.swap.max " + v + " by systemd after 0.",
			"never": "data slice: memory.swap.max " + v + " written by rayctl: systemd did not apply it in 300ms"}[systemd]; !strings.Contains(out.String(), said) {
			t.Errorf("%s, on %v: no %q in\n%s", systemd, on, said, out.String())
		}
		if systemd == "late" && strings.Contains(out.String(), "after 0.00 s") {
			t.Errorf("late, at once:\n%s", out.String())
		}
		b, _ := os.ReadFile(slice) //nolint:gosec // G304: the test's
		if strings.Contains(string(b), "\nMemorySwapMax=0\n") == on {
			t.Errorf("on %v: slice\n%s", on, b)
		}
		if k, _ := os.ReadFile(kernel); string(k) != map[bool]string{true: "max\n", false: "0\n"}[on] { //nolint:gosec // G304: the test's
			t.Errorf("on %v: memory.swap.max %q", on, k)
		}
		if got, err := deploy.ReadDataSwap(file); got != on || err != nil {
			t.Errorf("on %v: the setting %v, %v", on, got, err)
		}
		if r := restarts(); len(r) != 0 || !slices.Contains(*cmds, "systemctl daemon-reload") {
			t.Errorf("on %v: ran %v", on, *cmds)
		}
		if want := map[bool]string{true: "may use the host's swap again", false: "nothing is reclaimed at this moment"}[on]; !strings.Contains(out.String(), want) ||
			!strings.Contains(out.String(), "anything else pending is applied with it") {
			t.Errorf("on %v: said\n%s", on, out.String())
		}
	}
	if _, err := os.Stat(file); !os.IsNotExist(err) {
		t.Fatal(err)
	}
}

// When the apply fails the file is as it was: none, or what it held,
// malformed too; past the plan the slice may differ, and it says so.
func TestSetDataSwapFails(t *testing.T) {
	file := settingsIn(t)
	h, _, _, _ := testHost(t)
	old := &cli{c: (&fakeRayd{}).client(t)} // a rayd before GetDeployInputs
	if err := old.setDataSwap(context.Background(), &bytes.Buffer{}, h, file, false); !errors.Is(err, errOldRayd) ||
		!strings.Contains(err.Error(), "is as it was") || strings.Contains(err.Error(), "may differ") {
		t.Fatalf("%v", err)
	}
	if _, err := os.Stat(file); !os.IsNotExist(err) {
		t.Errorf("the file left: %v", err)
	}
	for _, prev := range []string{"{\"data_swap\": false}\n", `{"data_swap": fals}`} {
		if err := os.WriteFile(file, []byte(prev), 0o644); err != nil { //nolint:gosec // G306: as rayctl writes it
			t.Fatal(err)
		}
		h, _, _, _ := testHost(t)
		h.Run = func(name string, args ...string) ([]byte, error) {
			if name == "systemctl" && slices.Contains(args, "daemon-reload") {
				return nil, errors.New("no systemd")
			}
			return nil, nil
		}
		c := &cli{c: (&fakeRayd{inputs: api.DeployInputsProto(nodeInputs())}).client(t)}
		var out bytes.Buffer
		err := c.setDataSwap(context.Background(), &out, h, file, true)
		if err == nil || !strings.Contains(err.Error(), "is as it was; the slice may differ: run rayctl apply") {
			t.Errorf("%q: %v", prev, err)
		}
		if b, _ := os.ReadFile(file); string(b) != prev { //nolint:gosec // G304: the test's
			t.Errorf("%q: put back %q", prev, b)
		}
		if strings.Contains(prev, "fals}") != strings.Contains(out.String(), "warning: ") {
			t.Errorf("%q: said %s", prev, out.String())
		}
	}
}

// A file that does not read as a setting: the apply refuses, names the file
// and the fix, and changes nothing.
func TestApplyBadSwapSetting(t *testing.T) {
	file := settingsIn(t)
	if err := os.WriteFile(file, []byte(`{"data_swap": "off"}`), 0o644); err != nil { //nolint:gosec // G306: root's file
		t.Fatal(err)
	}
	h, root, cmds, _ := testHost(t)
	err := (&cli{c: (&fakeRayd{inputs: api.DeployInputsProto(nodeInputs())}).client(t)}).deploy(context.Background(), h)
	if err == nil || !strings.Contains(err.Error(), file) || !strings.Contains(err.Error(), "rayctl memory swap on|off rewrites it") ||
		!strings.Contains(err.Error(), "nothing was changed") {
		t.Fatalf("%v", err)
	}
	if left, _ := os.ReadDir(root); len(left) != 0 || len(*cmds) != 0 {
		t.Errorf("changed the host: %v, ran %v", left, *cmds)
	}
}

// rayctl memory, status and check: the setting, the slice as systemd has
// it, and the kernel's memory.swap.max; a difference is said.
func TestSwapShown(t *testing.T) {
	root := t.TempDir()
	cg := "/raycontrol.slice/raycontrol-data.slice"
	props := map[string]string{deploy.DataSlice + " LoadState": "loaded", deploy.DataSlice + " MemorySwapMax": "infinity"}
	var setting error
	on := true
	swap := int64(0)
	h := memoryHost{
		relay:       func() bool { return false },
		show:        func(u, p string) string { return props[u+" "+p] },
		cgroupRoot:  root,
		swapSetting: func() (bool, error) { return on, setting },
		swapTotal:   func() int64 { return swap },
	}
	show := func() string {
		var b bytes.Buffer
		if err := memoryShow(&b, h); err != nil {
			t.Fatal(err)
		}
		return b.String()
	}
	one := func(rs []hostcheck.Result) hostcheck.Result {
		t.Helper()
		if len(rs) != 1 {
			t.Fatalf("results %+v", rs)
		}
		return rs[0]
	}
	kernel := func(v string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Join(root, cg), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root, cg, "memory.swap.max"), []byte(v+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	// The default: nothing in status, nothing in check without a kernel
	// file.
	if s := show(); !strings.Contains(s, "on: the host's swap") || !strings.Contains(s, "MemorySwapMax=infinity") || strings.Contains(s, "WARNING") {
		t.Errorf("on:\n%s", s)
	}
	if s := swapStatus(readSwap(h)); s != "" {
		t.Errorf("status %q", s)
	}
	if rs := swapResults(h, cg); len(rs) != 0 {
		t.Errorf("check %+v", rs)
	}
	kernel("max")
	if rs := swapResults(h, cg); len(rs) != 0 {
		t.Errorf("check %+v", rs)
	}

	// Off and applied: status says it, check sees the kernel hold it.
	on, props[deploy.DataSlice+" MemorySwapMax"] = false, "0"
	kernel("0")
	if s := show(); !strings.Contains(s, "off: the data plane does not swap") || strings.Contains(s, "WARNING") {
		t.Errorf("off:\n%s", s)
	}
	if s := swapStatus(readSwap(h)); s != "data plane swap off (rayctl memory)" {
		t.Errorf("status %q", s)
	}
	if r := one(swapResults(h, cg)); !r.OK {
		t.Errorf("check %+v", r)
	}
	// The kernel not as systemd: said.
	kernel("max")
	if r := one(swapResults(h, cg)); r.OK || !strings.Contains(r.Detail, "memory.swap.max of raycontrol-data.slice is max, systemd's MemorySwapMax 0") {
		t.Errorf("check %+v", r)
	}
	// No kernel file: fine without swap, said with it.
	if err := os.Remove(filepath.Join(root, cg, "memory.swap.max")); err != nil {
		t.Fatal(err)
	}
	if rs := swapResults(h, cg); len(rs) != 0 {
		t.Errorf("no swap: %+v", rs)
	}
	swap = 1 << 30
	if r := one(swapResults(h, cg)); r.OK || !strings.Contains(r.Detail, "no memory.swap.max") {
		t.Errorf("swap: %+v", r)
	}

	// Set off, the slice without the line (an older rayctl rewrote it).
	props[deploy.DataSlice+" MemorySwapMax"] = "infinity"
	if s := show(); !strings.Contains(s, "set off, not applied: rayctl apply") {
		t.Errorf("not applied:\n%s", s)
	}
	if s := swapStatus(readSwap(h)); !strings.Contains(s, "WARNING data plane swap set off, not applied") {
		t.Errorf("status %q", s)
	}
	if r := one(swapResults(h, "")); r.OK || r.Fix != "rayctl apply" {
		t.Errorf("check %+v", r)
	}
	// No slice yet (no data-plane service, or the host's memory not known):
	// off holds from the first one, which no apply would bring; no warning.
	delete(props, deploy.DataSlice+" LoadState")
	if s := show(); !strings.Contains(s, "no raycontrol-data.slice: off; holds from the first data-plane service") || strings.Contains(s, "WARNING") {
		t.Errorf("no slice:\n%s", s)
	}
	if s := swapStatus(readSwap(h)); s != "data plane swap off; holds from the first data-plane service (rayctl memory)" {
		t.Errorf("no slice: status %q", s)
	}
	if rs := swapResults(h, ""); len(rs) != 0 {
		t.Errorf("no slice: %+v", rs)
	}
	on = true
	if s := show(); !strings.Contains(s, "no raycontrol-data.slice (no data plane yet)") || strings.Contains(s, "WARNING") {
		t.Errorf("no slice, on:\n%s", s)
	}
	if s := swapStatus(readSwap(h)); s != "" {
		t.Errorf("no slice, on: status %q", s)
	}
	on = false

	// A file root's alone may read: not known, nothing refused.
	setting = fmt.Errorf("/etc/raycontrol/memory.json: %w", fs.ErrPermission)
	if s := show(); !strings.Contains(s, "not known") || strings.Contains(s, "refuse") {
		t.Errorf("unreadable:\n%s", s)
	}
	if s := swapStatus(readSwap(h)); s != "" {
		t.Errorf("unreadable: status %q", s)
	}
	if r := one(swapResults(h, cg)); !strings.Contains(r.Detail, "not known") || strings.Contains(r.Detail, "refuse") || r.Fix != "rayctl check as root" {
		t.Errorf("unreadable: check %+v", r)
	}

	// A file that does not read: everywhere.
	setting = errors.New("/etc/raycontrol/memory.json: not the settings rayctl writes; rayctl memory swap on|off rewrites it")
	if s := show(); !strings.Contains(s, "WARNING /etc/raycontrol/memory.json") {
		t.Errorf("bad file:\n%s", s)
	}
	if s := swapStatus(readSwap(h)); !strings.Contains(s, "refuse until then") {
		t.Errorf("status %q", s)
	}
	if r := one(swapResults(h, cg)); r.OK {
		t.Errorf("check %+v", r)
	}

	// A relay: no data plane.
	h.relay = func() bool { return true }
	if s := show(); !strings.Contains(s, "a relay") {
		t.Errorf("relay:\n%s", s)
	}
}

// A relay has no data plane: its install (and so its update) does not read
// root's swap setting, even malformed; a node's install refuses it before
// anything changes.
func TestInstallSwapSetting(t *testing.T) {
	saved := needRoot
	needRoot = func() error { return nil }
	t.Cleanup(func() { needRoot = saved })
	file := settingsIn(t)
	if err := os.WriteFile(file, []byte(`{"data_swap": nope}`), 0o644); err != nil { //nolint:gosec // G306: root's file
		t.Fatal(err)
	}
	missing := filepath.Join(t.TempDir(), "relay.bundle")
	err := (&cli{}).install(context.Background(), []string{"-relay", missing})
	if err == nil || strings.Contains(err.Error(), file) {
		t.Errorf("relay: %v", err)
	}
	if _, statErr := os.Stat(deploy.DB); statErr == nil {
		t.Skip("a node's database on this host")
	}
	lock := updateLockPath
	updateLockPath = filepath.Join(t.TempDir(), "update.lock")
	t.Setenv(lockEnv, "")
	t.Cleanup(func() {
		updateLockPath = lock
		if heldLock != nil {
			heldLock.Close()
			heldLock = nil
		}
	})
	err = (&cli{}).install(context.Background(), []string{"-host", "192.0.2.1"})
	if err == nil || !strings.Contains(err.Error(), file) || !strings.Contains(err.Error(), "nothing was changed") {
		t.Errorf("node: %v", err)
	}
}

// A running unit whose file this apply does not change (a share the same
// at two host sizes, its bytes not) is held as the slice is: its kernel
// values become systemd's, nothing restarts; one this apply restarts is
// not held, its new cgroup has them. One wait for all of them.
func TestHoldUnits(t *testing.T) {
	h, root, cmds, out := testHost(t)
	settingsIn(t)
	for _, b := range []string{deploy.DefaultBinaries.Xray, deploy.DefaultBinaries.NikoServer, deploy.DefaultBinaries.Rayspa} {
		if err := os.MkdirAll(filepath.Dir(filepath.Join(root, b)), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root, b), nil, 0o755); err != nil { //nolint:gosec // G306: a binary's stand-in
			t.Fatal(err)
		}
	}
	units := map[string]string{"niko-dns.service": "/raycontrol.slice/raycontrol-data.slice/niko-dns.service",
		"rayspa.service": "/system.slice/rayspa.service"}
	put := func(u, file, v string) {
		t.Helper()
		p := filepath.Join(root, "sys/fs/cgroup", units[u], file)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(v+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	get := func(u, file string) string {
		b, _ := os.ReadFile(filepath.Join(root, "sys/fs/cgroup", units[u], file)) //nolint:gosec // G304: the test's
		return strings.TrimSpace(string(b))
	}
	for u := range units {
		put(u, "memory.max", "100000000")
		put(u, "memory.high", "max")
	}
	h.HoldWait = 200 * time.Millisecond
	run := h.Run
	h.Run = func(name string, args ...string) ([]byte, error) {
		out, err := run(name, args...)
		a := strings.Join(args, " ")
		for u, cg := range units {
			switch a {
			case "show -p ControlGroup --value " + u:
				return []byte(cg + "\n"), nil
			case "show -p MemoryMax -p MemoryHigh " + u:
				return []byte("MemoryMax=328830976\nMemoryHigh=287727616\n"), nil
			}
		}
		return out, err
	}
	c := &cli{c: (&fakeRayd{inputs: api.DeployInputsProto(nodeInputs())}).client(t)}
	// The first apply writes every file and restarts the units: none held.
	if err := c.deploy(context.Background(), h); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out.String(), "niko-dns.service: memory") || get("niko-dns.service", "memory.max") != "100000000" {
		t.Fatalf("a restarted unit held:\n%s", out.String())
	}
	// Again, nothing changed in the files: both held, at once.
	*cmds = nil
	out.Reset()
	start := time.Now()
	if err := c.deploy(context.Background(), h); err != nil {
		t.Fatal(err)
	}
	if took := time.Since(start); took > 2*h.HoldWait+time.Second {
		t.Errorf("took %v: a wait for each", took)
	}
	for u := range units {
		if get(u, "memory.max") != "328830976" || get(u, "memory.high") != "287727616" {
			t.Errorf("%s: %s, %s", u, get(u, "memory.max"), get(u, "memory.high"))
		}
		for _, l := range []string{u + ": memory.max 100000000 → 328830976 written by rayctl: systemd did not apply it in 200ms",
			u + ": memory.high max → 287727616 written by rayctl"} {
			if !strings.Contains(out.String(), l) {
				t.Errorf("no %q in\n%s", l, out.String())
			}
		}
	}
	for _, c := range *cmds {
		if strings.Contains(c, "restart") {
			t.Errorf("ran %s", c)
		}
	}
	// Held now: no line.
	out.Reset()
	if err := c.deploy(context.Background(), h); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out.String(), "memory.") {
		t.Errorf("held again:\n%s", out.String())
	}
}
