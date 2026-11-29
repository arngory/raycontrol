package deploy

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// sliceLimits are the data slice's limits Apply holds: systemd's property
// and the kernel's file of the slice's cgroup.
var sliceLimits = [...][2]string{{"MemoryMax", "memory.max"}, {"MemoryHigh", "memory.high"}, {"MemorySwapMax", "memory.swap.max"}}

// heldSlice is the data slice's running cgroup and its kernel values
// before daemon-reload (sliceBefore).
type heldSlice struct {
	dir    string            // the cgroup's directory
	before map[string]string // kernel file → its value
}

// sliceBefore reads the data slice's kernel values before the reload, when
// the plan has the slice and it runs; nil otherwise.
func (h *Host) sliceBefore(plan Plan) *heldSlice {
	in := false
	for _, f := range plan.Files {
		in = in || f.Path == UnitPath(DataSlice)
	}
	if !in {
		return nil
	}
	out, err := h.Run("systemctl", "show", "-p", "ControlGroup", "--value", DataSlice)
	cg := strings.TrimSpace(string(out))
	if err != nil || !strings.HasPrefix(cg, "/") || strings.Contains(cg, "..") || strings.ContainsAny(cg, "\n\x00") {
		return nil
	}
	s := &heldSlice{dir: h.path(filepath.Join("/sys/fs/cgroup", cg)), before: map[string]string{}}
	for _, l := range sliceLimits {
		s.before[l[1]] = s.kernel(l[1])
	}
	return s
}

// kernel is a kernel file's value, "" without the file.
func (s *heldSlice) kernel(file string) string {
	b, err := os.ReadFile(filepath.Join(s.dir, file)) //nolint:gosec // G304: the data slice's cgroup
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

// holdSlice puts the data slice's limits, as systemd has them after the
// reload (bytes or infinity), on its running cgroup. By its source systemd
// re-applies a running unit's cgroup values after daemon-reload from its
// queue; in CI (systemd 257, a container of 1 GiB) it did not within 2 s,
// for the swap nor for MemoryMax and MemoryHigh. Apply waits up to
// HoldWait for it and writes what still differs. A value
// that changed is said: by systemd after how long, or written by rayctl. A
// kernel file that is not there (no memory controller for systemd, no
// swap accounting) is left alone; a write that fails is a warning.
func (h *Host) holdSlice(s *heldSlice) {
	if s == nil {
		return
	}
	args := []string{"show"}
	for _, l := range sliceLimits {
		args = append(args, "-p", l[0])
	}
	out, err := h.Run("systemctl", append(args, DataSlice)...)
	if err != nil {
		return
	}
	want := map[string]string{} // kernel file → systemd's value as the kernel writes it
	for _, line := range strings.Split(string(out), "\n") {
		k, v, _ := strings.Cut(strings.TrimSpace(line), "=")
		for _, l := range sliceLimits {
			if k != l[0] {
				continue
			}
			if v == "infinity" {
				v = "max"
			}
			if _, err := strconv.ParseUint(v, 10, 64); v == "max" || err == nil {
				if s.kernel(l[1]) != "" {
					want[l[1]] = v
				}
			}
		}
	}
	wait := h.HoldWait
	if wait <= 0 {
		wait = 2 * time.Second
	}
	start := time.Now()
	held := map[string]time.Duration{} // kernel file → when it first held systemd's value
	for {
		for file, v := range want {
			if _, ok := held[file]; !ok && kernelHolds(s.kernel(file), v) {
				held[file] = time.Since(start)
			}
		}
		if len(held) == len(want) || time.Since(start) >= wait {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	for _, l := range sliceLimits {
		file := l[1]
		v, ok := want[file]
		if !ok {
			continue
		}
		after, inTime := held[file]
		switch {
		case !inTime:
			if err := os.WriteFile(filepath.Join(s.dir, file), []byte(v+"\n"), 0); err != nil { //nolint:gosec // G306: a cgroup file, the mode unused
				fmt.Fprintf(h.Out, "warning: data slice: %s %s not applied by systemd in %v, and rayctl could not write it: %v\n", file, v, wait, err)
				continue
			}
			fmt.Fprintf(h.Out, "data slice: %s %s → %s written by rayctl: systemd did not apply it in %v\n", file, s.before[file], v, wait)
		case !kernelHolds(s.before[file], v):
			fmt.Fprintf(h.Out, "data slice: %s %s → %s by systemd after %.2f s\n", file, s.before[file], v, after.Seconds())
		}
	}
}

// kernelHolds reports whether a kernel's memory file holds systemd's value
// v (bytes or max): the kernel keeps bytes in pages, so within one page
// (64 KiB, the largest).
func kernelHolds(kernel, v string) bool {
	if kernel == v {
		return true
	}
	k, err1 := strconv.ParseInt(kernel, 10, 64)
	w, err2 := strconv.ParseInt(v, 10, 64)
	return err1 == nil && err2 == nil && k-w > -64<<10 && k-w < 64<<10
}
