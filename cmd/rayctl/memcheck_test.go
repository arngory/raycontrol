package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/arngory/raycontrol/internal/deploy"
	"github.com/arngory/raycontrol/internal/hostcheck"
	"github.com/arngory/raycontrol/internal/memlimit"
)

// The budget of the host; a unit the kernel does not hold to its limit; the
// data plane at its high mark. Nothing without the host's memory.
func TestMemoryResults(t *testing.T) {
	root := t.TempDir()
	write := func(p, s string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(filepath.Join(root, p)), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root, p), []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	props := map[string]string{
		"rayd.service ActiveState": "active", "rayd.service MemoryMax": "241590272", "rayd.service ControlGroup": "/system.slice/rayd.service",
		"niko-dns.service ActiveState": "active", "niko-dns.service MemoryMax": "328830976",
		"niko-dns.service ControlGroup":    "/raycontrol.slice/raycontrol-data.slice/niko-dns.service",
		"niko-off.service ActiveState":     "inactive",
		deploy.DataSlice + " ControlGroup": "/raycontrol.slice/raycontrol-data.slice",
	}
	h := memoryHost{
		host:       func() memlimit.HostMemory { return memlimit.HostMemory{MemTotal: 1 << 30} },
		relay:      func() bool { return false },
		units:      func() []string { return []string{"rayd.service", "niko-dns.service", "niko-off.service"} },
		show:       func(u, p string) string { return props[u+" "+p] },
		cgroupRoot: root,
	}
	write("system.slice/rayd.service/memory.max", "241590272\n")
	write("raycontrol.slice/raycontrol-data.slice/niko-dns.service/memory.max", "328830976\n")
	write("raycontrol.slice/raycontrol-data.slice/memory.current", "104857600\n")
	write("raycontrol.slice/raycontrol-data.slice/memory.high", "576716800\n")

	byName := func(rs []hostcheck.Result) map[string]hostcheck.Result {
		m := map[string]hostcheck.Result{}
		for _, r := range rs {
			m[r.Name] = r
		}
		return m
	}
	rs := byName(memoryResults(h))
	if b := rs["memory budget"]; !b.OK || !strings.Contains(b.Detail, "921 MiB of 1024 for raycontrol: rayd 230, rayspa 64, the data plane 627 (each of its units up to 313)") {
		t.Errorf("budget %+v", b)
	}
	if l := rs["memory limits"]; !l.OK || !strings.Contains(l.Detail, "the 2 running units") {
		t.Errorf("limits %+v", l)
	}
	if _, ok := rs["data plane memory"]; ok {
		t.Error("data plane at its high mark at 100 MiB of 550")
	}

	// A container without a memory controller: memory.max is "max".
	write("raycontrol.slice/raycontrol-data.slice/niko-dns.service/memory.max", "max\n")
	// The data plane at its high mark.
	write("raycontrol.slice/raycontrol-data.slice/memory.current", "576716800\n")
	rs = byName(memoryResults(h))
	if l := rs["memory limits"]; l.OK || !strings.Contains(l.Detail, "niko-dns.service") || strings.Contains(l.Detail, "rayd.service") {
		t.Errorf("limits %+v", l)
	}
	if d := rs["data plane memory"]; d.OK || !strings.Contains(d.Detail, "uses 550 MiB, at its high mark 550 MiB") {
		t.Errorf("data plane %+v", d)
	}

	// A container's limit below the host's memory: its budget.
	h.host = func() memlimit.HostMemory { return memlimit.HostMemory{MemTotal: 16 << 30, Limit: 1 << 30} }
	if b := byName(memoryResults(h))["memory budget"]; !b.OK ||
		!strings.Contains(b.Detail, "921 MiB of a 1024 MiB container limit (the host has 16384) for raycontrol: rayd 230, rayspa 64, the data plane 627") {
		t.Errorf("budget %+v", b)
	}
	// Too small for the least limits: one result says so, every limit
	// the host's all at most.
	h.host = func() memlimit.HostMemory { return memlimit.HostMemory{MemTotal: 16 << 30, Limit: 100 << 20} }
	if b := byName(memoryResults(h))["memory budget"]; b.OK || b.Fix == "" || !strings.Contains(b.Detail, "rayd 100, rayspa 64, the data plane 100 (each of its units up to 100)") ||
		!strings.Contains(b.Detail, "at their least (128, 64 and 128 MiB) take more than the budget, and no limit is above the host's 100 MiB") {
		t.Errorf("budget %+v", b)
	}

	// A relay: its budget, its two units, no data plane.
	h.relay = func() bool { return true }
	h.host = func() memlimit.HostMemory { return memlimit.HostMemory{MemTotal: 1 << 30} }
	props["rayd-relay.service ActiveState"], props["rayd-relay.service MemoryMax"] = "active", "268435456"
	props["rayd-relay.service ControlGroup"] = "/system.slice/rayd-relay.service"
	write("system.slice/rayd-relay.service/memory.max", "268435456\n")
	h.units = func() []string { return []string{"rayd-relay.service"} }
	rs = byName(memoryResults(h))
	if b := rs["memory budget"]; !b.OK || b.Detail != "921 MiB of 1024 for the relay: rayspa 64, rayd relay 256" {
		t.Errorf("relay budget %+v", b)
	}
	if l := rs["memory limits"]; !l.OK || !strings.Contains(l.Detail, "the 1 running units") {
		t.Errorf("relay limits %+v", l)
	}
	if _, ok := rs["data plane memory"]; ok || len(rs) != 2 {
		t.Errorf("relay: %+v", rs)
	}
	h.host = func() memlimit.HostMemory { return memlimit.HostMemory{MemTotal: 160 << 20} }
	if b := byName(memoryResults(h))["memory budget"]; b.OK || !strings.Contains(b.Detail, "rayspa 64, rayd relay 128: rayspa and rayd relay at their least (64 and 128 MiB) take more than the budget") ||
		strings.Contains(b.Detail, "no limit is above") {
		t.Errorf("small relay budget %+v", b)
	}

	// The host's memory not known: nothing.
	h.host = func() memlimit.HostMemory { return memlimit.HostMemory{} }
	if rs := memoryResults(h); len(rs) != 0 {
		t.Errorf("without the host's memory: %+v", rs)
	}
}

func TestSameLimit(t *testing.T) {
	for _, c := range []struct {
		kernel, systemd string
		want            bool
	}{
		{"328830976", "328830976", true},
		{"328826880", "328830976", true}, // a page less
		{"max", "328830976", false},
		{"104857600", "328830976", false},
		{"328830976", "infinity", false},
	} {
		if got := sameLimit(c.kernel, c.systemd); got != c.want {
			t.Errorf("sameLimit(%s, %s) = %v", c.kernel, c.systemd, got)
		}
	}
}

// The data slice's own limits, MemoryHigh too, are checked with the units':
// a slice whose cgroup the reload left as it was is named.
func TestMemoryResultsSlice(t *testing.T) {
	root := t.TempDir()
	cg := "/raycontrol.slice/raycontrol-data.slice"
	if err := os.MkdirAll(filepath.Join(root, cg), 0o700); err != nil {
		t.Fatal(err)
	}
	put := func(f, v string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(root, cg, f), []byte(v+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	props := map[string]string{deploy.DataSlice + " ActiveState": "active", deploy.DataSlice + " ControlGroup": cg,
		deploy.DataSlice + " MemoryMax": "657719296", deploy.DataSlice + " MemoryHigh": "575504384"}
	h := memoryHost{
		host:       func() memlimit.HostMemory { return memlimit.HostMemory{MemTotal: 1 << 30} },
		relay:      func() bool { return false },
		units:      func() []string { return []string{"niko-off.service"} },
		show:       func(u, p string) string { return props[u+" "+p] },
		cgroupRoot: root,
	}
	limits := func() hostcheck.Result {
		t.Helper()
		for _, r := range memoryResults(h) {
			if r.Name == "memory limits" {
				return r
			}
		}
		t.Fatal("no memory limits")
		return hostcheck.Result{}
	}
	put("memory.max", "657719296")
	put("memory.high", "575504384")
	if r := limits(); !r.OK || !strings.Contains(r.Detail, "the 1 running units") {
		t.Errorf("held: %+v", r)
	}
	put("memory.high", "max")
	if r := limits(); r.OK || !strings.Contains(r.Detail, deploy.DataSlice) {
		t.Errorf("high not held: %+v", r)
	}
	put("memory.high", "575504384")
	put("memory.max", "700000000")
	if r := limits(); r.OK || !strings.Contains(r.Detail, deploy.DataSlice) {
		t.Errorf("max not held: %+v", r)
	}
	props[deploy.DataSlice+" MemoryHigh"] = "infinity"
	put("memory.max", "657719296")
	put("memory.high", "max")
	if r := limits(); !r.OK {
		t.Errorf("high infinity: %+v", r)
	}
}
