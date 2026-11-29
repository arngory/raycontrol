package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"slices"
	"strings"
	"text/tabwriter"

	"github.com/arngory/raycontrol/internal/deploy"
	"github.com/arngory/raycontrol/internal/hostcheck"
)

// memorySettingsFile is root's swap setting (deploy.MemorySettingsFile;
// tests give their own).
var memorySettingsFile = deploy.MemorySettingsFile

// swapState is the data plane's swap: root's setting and what systemd has
// of it on the data slice (docs/spec/memory-v1.md §4).
type swapState struct {
	on     bool   // the setting: the data plane may swap (no file)
	err    error  // the file does not read as a setting
	loaded bool   // systemd has the data slice
	max    string // systemd's MemorySwapMax of the data slice
}

// readSwap reads the setting and the slice as h sees them.
func readSwap(h memoryHost) swapState {
	s := swapState{on: true}
	if h.swapSetting != nil {
		s.on, s.err = h.swapSetting()
	}
	s.loaded = h.show(deploy.DataSlice, "LoadState") == "loaded"
	s.max = h.show(deploy.DataSlice, "MemorySwapMax")
	return s
}

// applied reports whether the slice is as the setting says. Without a
// slice (no data-plane service, or the host's memory not known) there is
// nothing to hold, and no apply would change that: off holds from the
// first data-plane service.
func (s swapState) applied() bool {
	if !s.loaded {
		return true
	}
	return s.on == (s.max == "infinity")
}

// setting is the setting in words.
func (s swapState) setting() string {
	if s.on {
		return "on"
	}
	return "off"
}

// slice is systemd's MemorySwapMax of the data slice in words.
func (s swapState) slice() string {
	switch {
	case !s.loaded && s.on:
		return "no " + deploy.DataSlice + " (no data plane yet)"
	case !s.loaded:
		return "no " + deploy.DataSlice + ": off; holds from the first data-plane service"
	}
	return deploy.DataSlice + " MemorySwapMax=" + s.max
}

// memoryCmd: rayctl memory [show] | swap on|off.
func (c *cli) memoryCmd(ctx context.Context, args []string) error {
	switch {
	case len(args) == 0 || len(args) == 1 && args[0] == "show":
		return memoryShow(os.Stdout, defaultMemoryHost)
	case len(args) != 2 || args[0] != "swap" || args[1] != "on" && args[1] != "off":
		return errUsage
	}
	if err := needRoot(); err != nil {
		return err
	}
	if defaultMemoryHost.relay() {
		return errors.New("this host is a relay: it has no data plane, and its units use the host's swap as it is; rayctl memory swap is a node's setting")
	}
	if err := takeUpdateLock("memory swap", 0); err != nil {
		return err
	}
	h, err := journaledHost()
	if err != nil {
		return err
	}
	return c.setDataSwap(ctx, os.Stdout, h, memorySettingsFile, args[1] == "on")
}

// setDataSwap writes root's setting (or removes the file, for on) and
// applies the deployment with it, as rayctl apply does: the data slice
// gets or loses its line, at daemon-reload; no unit restarts for it, the
// slice not being one to start. When the apply fails the file is put back
// as it was.
func (c *cli) setDataSwap(ctx context.Context, out io.Writer, h *deploy.Host, file string, on bool) error {
	// What to put back: none, or the file as it was, malformed too; one
	// that does not read (too large, no regular file) cannot be.
	prev, err := deploy.ReadMemorySettings(file)
	kept := err == nil || errors.Is(err, fs.ErrNotExist)
	if errors.Is(err, fs.ErrNotExist) {
		prev = nil
	}
	if _, err := deploy.ReadDataSwap(file); err != nil {
		fmt.Fprintf(out, "warning: %v: replaced\n", err)
	}
	if err := deploy.WriteMemorySettings(file, deploy.DataSwapContent(on)); err != nil {
		return err
	}
	putBack := func(err error, more string) error {
		if !kept {
			return fmt.Errorf("%w; %s did not read before, so it stays as written now%s", err, file, more)
		}
		if rerr := deploy.WriteMemorySettings(file, prev); rerr != nil {
			return fmt.Errorf("%w; %s could not be put back as it was: %w%s", err, file, rerr, more)
		}
		return fmt.Errorf("%w; %s is as it was%s", err, file, more)
	}
	fmt.Fprintln(out, "applying the deployment, as rayctl apply does: anything else pending is applied with it")
	plan, outside, err := c.deployPlan(ctx)
	if err != nil {
		return putBack(err, "")
	}
	if err := applyPlan(h, plan, outside); err != nil {
		return putBack(err, "; the slice may differ: run rayctl apply")
	}
	if !slices.ContainsFunc(plan.Files, func(f deploy.File) bool { return f.Path == deploy.UnitPath(deploy.DataSlice) }) {
		fmt.Fprintf(out, "the data swap is %s; there is no %s yet (no data-plane service): it holds from the first one\n",
			map[bool]string{true: "on", false: "off"}[on], deploy.DataSlice)
		return nil
	}
	if on {
		fmt.Fprintf(out, "the data plane may use the host's swap again, the default: %s has no MemorySwapMax, %s is removed; no unit restarted\n",
			deploy.DataSlice, file)
		return nil
	}
	fmt.Fprintf(out, "the data plane's swap is off: MemorySwapMax=0 on %s, written to %s; rayd and rayspa keep the host's swap.\n"+
		"On a running node nothing is reclaimed at this moment: what the data plane has in swap stays there until it is read back.\n"+
		"From now on only its page cache can be reclaimed under its limits: MemoryHigh throttles it harder, and a unit can\n"+
		"reach its MemoryMax and restart (OOMPolicy=stop, Restart=always). No unit restarted for this. rayctl memory swap on\n"+
		"goes back to the default; a rollback to a release without this setting does too.\n", deploy.DataSlice, file)
	return nil
}

// memoryShow: rayctl memory, the setting and the slice as systemd has it.
func memoryShow(out io.Writer, h memoryHost) error {
	w := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
	if h.relay() {
		fmt.Fprintln(w, "data swap\ta relay: no data plane, its units use the host's swap as it is (rayctl memory swap is a node's)")
		return w.Flush()
	}
	s := readSwap(h)
	switch {
	case errors.Is(s.err, fs.ErrPermission):
		fmt.Fprintf(w, "data swap\tnot known: %v (rayctl memory as root)\n", s.err)
	case s.err != nil:
		fmt.Fprintf(w, "data swap\tWARNING %v: install, update and apply refuse until then\n", s.err)
	case s.on:
		fmt.Fprintln(w, "data swap\ton: the host's swap is the data plane's safety net (the default; rayctl memory swap off)")
	default:
		fmt.Fprintln(w, "data swap\toff: the data plane does not swap, rayd and rayspa do (rayctl memory swap on)")
	}
	fmt.Fprintf(w, "applied\t%s\n", s.slice())
	if s.err == nil && !s.applied() {
		fmt.Fprintf(w, "WARNING\tset %s, not applied: rayctl apply\n", s.setting())
	}
	fmt.Fprintf(w, "settings\t%s (no file: on)\n", memorySettingsFile)
	return w.Flush()
}

// swapStatus is rayctl status's line of the data swap: only when it is off,
// when the setting and the slice differ, or when the file does not read
// (to a user who may read it: /etc/raycontrol may be closed but to root).
func swapStatus(s swapState) string {
	switch {
	case errors.Is(s.err, fs.ErrPermission):
		return ""
	case s.err != nil:
		return fmt.Sprintf("WARNING %v: install, update and apply refuse until then", s.err)
	case !s.applied():
		return fmt.Sprintf("WARNING data plane swap set %s, not applied: rayctl apply (rayctl memory)", s.setting())
	case !s.on && !s.loaded:
		return "data plane swap off; holds from the first data-plane service (rayctl memory)"
	case !s.on:
		return "data plane swap off (rayctl memory)"
	}
	return ""
}

// swapResults are rayctl check's of the data swap: the setting against
// the slice systemd has (an older rayctl rewrites the slice without the
// line), and systemd's MemorySwapMax against the kernel's memory.swap.max
// of the slice's cgroup (cg, empty while the slice runs nothing).
func swapResults(h memoryHost, cg string) []hostcheck.Result {
	s := readSwap(h)
	const name = "data plane swap"
	switch {
	case errors.Is(s.err, fs.ErrPermission):
		return []hostcheck.Result{{Level: hostcheck.Advised, Name: name, OK: false, Detail: "not known: " + s.err.Error(),
			Fix: "rayctl check as root"}}
	case s.err != nil:
		return []hostcheck.Result{{Level: hostcheck.Advised, Name: name, OK: false, Detail: s.err.Error() + ": install, update and apply refuse",
			Fix: "rayctl memory swap on, or off"}}
	case !s.loaded:
		return nil
	case !s.applied():
		return []hostcheck.Result{{Level: hostcheck.Advised, Name: name, OK: false,
			Detail: fmt.Sprintf("set %s, but %s (an older rayctl rewrote the slice, or no apply since)", s.setting(), s.slice()),
			Fix:    "rayctl apply"}}
	case cg == "":
		return nil
	}
	b, err := os.ReadFile(path.Join(h.cgroupRoot, cg, "memory.swap.max")) //nolint:gosec // G304: the data slice's cgroup
	if err != nil {
		// No swap accounting, or no memory controller here: nothing holds a
		// MemorySwapMax, which matters only with swap to take.
		if s.max == "infinity" || h.swapTotal == nil || h.swapTotal() == 0 {
			return nil
		}
		return []hostcheck.Result{{Level: hostcheck.Advised, Name: name, OK: false,
			Detail: fmt.Sprintf("the kernel has no memory.swap.max for %s (no swap accounting, or no memory controller for systemd here): "+
				"the data plane can swap, MemorySwapMax=%s is not held", deploy.DataSlice, s.max),
			Fix: "a kernel with swap accounting (cgroup v2, no swapaccount=0), or a VM"}}
	}
	kernel := strings.TrimSpace(string(b))
	if kernel == "max" && s.max == "infinity" || kernel == s.max || sameLimit(kernel, s.max) {
		if s.on {
			return nil
		}
		return []hostcheck.Result{{Level: hostcheck.Advised, Name: name, OK: true,
			Detail: "off: the kernel holds the data plane to no swap (memory.swap.max 0)"}}
	}
	return []hostcheck.Result{{Level: hostcheck.Advised, Name: name, OK: false,
		Detail: fmt.Sprintf("the kernel's memory.swap.max of %s is %s, systemd's MemorySwapMax %s", deploy.DataSlice, kernel, s.max),
		Fix:    "rayctl apply; systemctl daemon-reload"}}
}
