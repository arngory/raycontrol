package deploy

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"
)

// heldLimit is a limit Apply holds: systemd's property and the kernel's
// file of the unit's cgroup.
type heldLimit struct{ prop, file string }

var (
	unitLimits  = []heldLimit{{"MemoryMax", "memory.max"}, {"MemoryHigh", "memory.high"}}
	sliceLimits = []heldLimit{{"MemoryMax", "memory.max"}, {"MemoryHigh", "memory.high"}, {"MemorySwapMax", "memory.swap.max"}}
)

// heldCgroup is a running unit's cgroup and its kernel values before
// daemon-reload (cgroupsBefore).
type heldCgroup struct {
	name   string // as Apply says it: the unit, or "data slice"
	unit   string
	dir    string // the cgroup's directory
	limits []heldLimit
	before map[string]string // kernel file → its value
}

// cgroupsBefore reads, before the reload, the kernel values of the plan's
// running units with memory lines that this apply does not restart (their
// file is as it was: a share can be the same at two host sizes while its
// bytes are not) and of the data slice.
func (h *Host) cgroupsBefore(plan Plan, restarted map[string]bool) []*heldCgroup {
	var out []*heldCgroup
	for _, f := range plan.Files {
		unit, ok := strings.CutPrefix(f.Path, "/etc/systemd/system/")
		if !ok || strings.Contains(unit, "/") {
			continue
		}
		var c *heldCgroup
		switch {
		case unit == DataSlice:
			c = &heldCgroup{name: "data slice", unit: unit, limits: sliceLimits}
		case strings.Contains(string(f.Content), "\nMemoryMax=") && slices.Contains(plan.Units, unit) && !restarted[unit]:
			c = &heldCgroup{name: unit, unit: unit, limits: unitLimits}
		default:
			continue
		}
		cg, err := h.Run("systemctl", "show", "-p", "ControlGroup", "--value", unit)
		p := strings.TrimSpace(string(cg))
		if err != nil || !strings.HasPrefix(p, "/") || strings.Contains(p, "..") || strings.ContainsAny(p, "\n\x00") {
			continue // not running: its cgroup is made with the new values
		}
		c.dir = h.path(filepath.Join("/sys/fs/cgroup", p))
		c.before = map[string]string{}
		for _, l := range c.limits {
			c.before[l.file] = c.kernel(l.file)
		}
		out = append(out, c)
	}
	return out
}

// kernel is a kernel file's value, "" without the file.
func (c *heldCgroup) kernel(file string) string {
	b, err := os.ReadFile(filepath.Join(c.dir, file)) //nolint:gosec // G304: a unit's cgroup
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

// holdCgroups puts each unit's limits, as systemd has them after the
// reload (bytes or infinity), on its running cgroup. By its source systemd
// re-applies a running unit's cgroup values after daemon-reload from its
// queue; in CI (systemd 257, a container of 1 GiB) it did not within 2 s,
// for the slice's swap nor for its MemoryMax and MemoryHigh. Apply waits up
// to HoldWait for all of them together and writes what still differs. A
// value that changed is said: by systemd after how long, or written by
// rayctl. A kernel file that is not there (no memory controller for
// systemd, no swap accounting) is left alone; a write that fails is a
// warning. Nothing restarts.
func (h *Host) holdCgroups(cs []*heldCgroup) {
	type value struct {
		c          *heldCgroup
		file, want string // want: systemd's value as the kernel writes it
	}
	var values []value
	for _, c := range cs {
		args := []string{"show"}
		for _, l := range c.limits {
			args = append(args, "-p", l.prop)
		}
		out, err := h.Run("systemctl", append(args, c.unit)...)
		if err != nil {
			continue
		}
		props := map[string]string{}
		for _, line := range strings.Split(string(out), "\n") {
			k, v, _ := strings.Cut(strings.TrimSpace(line), "=")
			props[k] = v
		}
		for _, l := range c.limits {
			v := props[l.prop]
			if v == "infinity" {
				v = "max"
			}
			if _, err := strconv.ParseUint(v, 10, 64); (v == "max" || err == nil) && c.kernel(l.file) != "" {
				values = append(values, value{c, l.file, v})
			}
		}
	}
	wait := h.HoldWait
	if wait <= 0 {
		wait = 2 * time.Second
	}
	start := time.Now()
	held := make([]time.Duration, len(values)) // when each first held systemd's value; -1 not yet
	for i := range held {
		held[i] = -1
	}
	for {
		all := true
		for i, v := range values {
			if held[i] < 0 && KernelHolds(v.c.kernel(v.file), v.want) {
				held[i] = time.Since(start)
			}
			all = all && held[i] >= 0
		}
		if all || time.Since(start) >= wait {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	for i, v := range values {
		before := v.c.before[v.file]
		switch {
		case held[i] < 0:
			if err := os.WriteFile(filepath.Join(v.c.dir, v.file), []byte(v.want+"\n"), 0); err != nil { //nolint:gosec // G306: a cgroup file, the mode unused
				fmt.Fprintf(h.Out, "warning: %s: %s %s not applied by systemd in %v, and rayctl could not write it: %v\n", v.c.name, v.file, v.want, wait, err)
				continue
			}
			fmt.Fprintf(h.Out, "%s: %s %s → %s written by rayctl: systemd did not apply it in %v\n", v.c.name, v.file, before, v.want, wait)
		case !KernelHolds(before, v.want):
			fmt.Fprintf(h.Out, "%s: %s %s → %s by systemd after %.2f s\n", v.c.name, v.file, before, v.want, held[i].Seconds())
		}
	}
}

// KernelHolds reports whether a kernel's memory file (bytes or max) holds
// systemd's value v (bytes, infinity or max): the kernel keeps bytes in
// pages, so within one page (64 KiB, the largest).
func KernelHolds(kernel, v string) bool {
	if v == "infinity" || v == "max" {
		return kernel == "max"
	}
	k, err1 := strconv.ParseInt(kernel, 10, 64)
	w, err2 := strconv.ParseInt(v, 10, 64)
	return err1 == nil && err2 == nil && k-w > -64<<10 && k-w < 64<<10
}
