package deploy_test

import (
	"path"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/arngory/raycontrol/internal/deploy"
	"github.com/arngory/raycontrol/internal/render"
)

const mib = 1 << 20

// The budget (docs/spec/memory-v1.md §1, §4): the system's tenth on a small
// host, 256 MiB at most, a twentieth at least; rayd a quarter of the rest
// within 128–512 MiB, rayspa 64 MiB, the data slice what is left, each data
// unit half of it, 128 MiB at least.
func TestMemoryOf(t *testing.T) {
	for _, c := range []struct {
		total                                         int64
		budget, rayd, rayspa, slice, unitLimit        int64
		raydShare, sliceShare, unitShare, rayspaShare string
	}{
		// 512 MiB: a tenth (51.2 MiB) for the system.
		{512 * mib, 512*mib - 53687091, 128 * mib, 64 * mib, 512*mib - 53687091 - 192*mib, (512*mib - 53687091 - 192*mib) / 2,
			"25.00%", "52.50%", "26.24%", "12.50%"},
		// 4 GiB: 256 MiB for the system (a tenth would be 409.6).
		{4096 * mib, 3840 * mib, 512 * mib, 64 * mib, 3264 * mib, 1632 * mib, "12.50%", "79.68%", "39.84%", "1.56%"},
		// 16 GiB: a twentieth (819.2 MiB) for the system.
		{16384 * mib, 16384*mib - 858993459, 512 * mib, 64 * mib, 16384*mib - 858993459 - 576*mib, (16384*mib - 858993459 - 576*mib) / 2,
			"3.12%", "91.48%", "45.74%", "0.39%"},
		// 256 MiB: too small; the slice and units get their least.
		{256 * mib, 256*mib - 26843545, 128 * mib, 64 * mib, 128 * mib, 128 * mib, "50.00%", "50.00%", "50.00%", "25.00%"},
	} {
		m := deploy.MemoryOf(c.total)
		got := []int64{m.Budget, m.Rayd, m.Rayspa, m.Slice, m.Unit}
		want := []int64{c.budget, c.rayd, c.rayspa, c.slice, c.unitLimit}
		if !slices.Equal(got, want) {
			t.Errorf("%d MiB: budget, rayd, rayspa, slice, unit %v, want %v", c.total/mib, got, want)
		}
		shares := []string{m.Share(m.Rayd), m.Share(m.Slice), m.Share(m.Unit), m.Share(m.Rayspa)}
		if wantShares := []string{c.raydShare, c.sliceShare, c.unitShare, c.rayspaShare}; !slices.Equal(shares, wantShares) {
			t.Errorf("%d MiB: shares %v, want %v", c.total/mib, shares, wantShares)
		}
	}
	if m := deploy.MemoryOf(0); m != (deploy.Memory{}) {
		t.Errorf("unknown memory: %+v", m)
	}
}

// memPlan is the test node's plan on a host of 1 GiB.
func memPlan(t *testing.T) deploy.Plan {
	t.Helper()
	in := goodInputs()
	in.MemTotal = 1 << 30
	p := deploy.Build(in, render.DefaultPaths, deploy.DefaultBinaries)
	if len(p.Warnings) != 0 {
		t.Fatalf("warnings: %v", p.Warnings)
	}
	return p
}

func unitFile(t *testing.T, p deploy.Plan, unit string) string {
	t.Helper()
	for _, f := range p.Files {
		if f.Path == deploy.UnitPath(unit) {
			return string(f.Content)
		}
	}
	t.Fatalf("no %s in the plan", unit)
	return ""
}

// With the host's memory each unit has its limits and OOM score, the data
// units are in the data slice, and the plan passes its check; without it
// there are none.
func TestBuildMemory(t *testing.T) {
	p := memPlan(t)
	if err := p.Check(); err != nil {
		t.Fatal(err)
	}
	slice := unitFile(t, p, deploy.DataSlice)
	if !strings.Contains(slice, "\n[Slice]\nMemoryMax=61.25%\nMemoryHigh=53.59%\n") {
		t.Errorf("slice:\n%s", slice)
	}
	if slices.Contains(p.Units, deploy.DataSlice) {
		t.Error("the slice among the units to start")
	}
	for unit, want := range map[string][]string{
		"rayd.service":         {"MemoryMax=22.49%", "MemoryHigh=19.68%", "OOMPolicy=stop", "OOMScoreAdjust=-800"},
		"rayspa.service":       {"MemoryMax=6.25%", "MemoryHigh=5.46%", "OOMScoreAdjust=-900"},
		"niko-front.service":   {"Slice=raycontrol-data.slice", "MemoryMax=30.62%", "MemoryHigh=26.79%", "OOMScoreAdjust=-500"},
		"niko-inner.service":   {"Slice=raycontrol-data.slice", "OOMScoreAdjust=-200"},
		"niko-reality.service": {"Slice=raycontrol-data.slice", "OOMScoreAdjust=-200"},
		"niko-site.service":    {"Slice=raycontrol-data.slice", "OOMScoreAdjust=0"},
		"niko-dns.service":     {"Slice=raycontrol-data.slice", "OOMScoreAdjust=200"},
		"niko-naive.service":   {"Slice=raycontrol-data.slice", "MemoryMax=30.62%", "OOMScoreAdjust=200"},
		"niko-doh.service":     {"Slice=raycontrol-data.slice", "MemoryMax=22.49%", "OOMScoreAdjust=200"}, // rayd's
	} {
		lines := strings.Split(unitFile(t, p, unit), "\n")
		for _, l := range want {
			if !slices.Contains(lines, l) {
				t.Errorf("%s: no %q", unit, l)
			}
		}
		if (unit == "rayd.service" || unit == "rayspa.service") && slices.ContainsFunc(lines, func(l string) bool { return strings.HasPrefix(l, "Slice=") }) {
			t.Errorf("%s in a slice", unit)
		}
	}
	// No memory known: no lines, no slice.
	plain := deploy.Build(goodInputs(), render.DefaultPaths, deploy.DefaultBinaries)
	for _, f := range plain.Files {
		if f.Path == deploy.UnitPath(deploy.DataSlice) || strings.Contains(string(f.Content), "OOMScoreAdjust") || strings.Contains(string(f.Content), "MemoryMax") {
			t.Fatalf("%s: memory lines without the host's memory", f.Path)
		}
	}
}

// What rayctl never writes of memory is refused: a score not of the unit's
// kind, rayd in the data slice, another slice, a share systemd would read
// otherwise, a line twice, a slice unit changed.
func TestPlanCheckMemory(t *testing.T) {
	const (
		dns   = "/etc/systemd/system/niko-dns.service"
		rayd  = "/etc/systemd/system/rayd.service"
		slice = "/etc/systemd/system/" + deploy.DataSlice
	)
	for name, c := range map[string]struct{ path, old, new string }{
		"a score to outlive the front": {dns, "OOMScoreAdjust=200", "OOMScoreAdjust=-1000"},
		"Xray's score on a backend":    {dns, "OOMScoreAdjust=200", "OOMScoreAdjust=-200"},
		"rayd's score unset":           {rayd, "OOMScoreAdjust=-800", "OOMScoreAdjust=0"},
		"rayd in the data slice":       {rayd, "OOMPolicy=stop", "OOMPolicy=stop\nSlice=raycontrol-data.slice"},
		"another slice":                {dns, "Slice=raycontrol-data.slice", "Slice=system.slice"},
		"OOMPolicy continue":           {dns, "OOMPolicy=stop", "OOMPolicy=continue"},
		"three decimals":               {dns, "MemoryMax=30.62%", "MemoryMax=30.625%"},
		"above the host":               {dns, "MemoryMax=30.62%", "MemoryMax=130.00%"},
		"nothing":                      {dns, "MemoryMax=30.62%", "MemoryMax=0.00%"},
		"a specifier":                  {dns, "MemoryMax=30.62%", "MemoryMax=%h"},
		"a share elsewhere":            {dns, "OOMPolicy=stop", "OOMPolicy=stop\nDescription=30.62%"},
		"MemoryMax twice":              {dns, "MemoryMax=30.62%", "MemoryMax=30.62%\nMemoryMax=99.00%"},
		"infinity":                     {dns, "MemoryMax=30.62%", "MemoryMax=infinity"},
		"a slice's line more":          {slice, "MemoryHigh=53.59%\n", "MemoryHigh=53.59%\nDelegate=yes\n"},
		"a slice's share bad":          {slice, "MemoryMax=61.25%", "MemoryMax=61%"},
		"a slice's description":        {slice, "Description=raycontrol data plane", "Description=x"},
	} {
		p := clonePlan(memPlan(t))
		edit(t, &p, c.path, c.old, c.new)
		if err := p.Check(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// shares are the MemoryMax and MemoryHigh shares of a plan's units and
// slice, in per ten thousand.
func shares(t *testing.T, p deploy.Plan) map[string][2]int {
	t.Helper()
	out := map[string][2]int{}
	for _, f := range p.Files {
		if !strings.HasPrefix(f.Path, "/etc/systemd/system/") {
			continue
		}
		var s [2]int
		for _, l := range strings.Split(string(f.Content), "\n") {
			for i, k := range []string{"MemoryMax=", "MemoryHigh="} {
				if v, ok := strings.CutPrefix(l, k); ok {
					whole, frac, _ := strings.Cut(strings.TrimSuffix(v, "%"), ".")
					w, err1 := strconv.Atoi(whole)
					d, err2 := strconv.Atoi(frac)
					if err1 != nil || err2 != nil {
						t.Fatalf("%s: %q", f.Path, l)
					}
					s[i] = w*100 + d
				}
			}
		}
		if s != [2]int{} {
			out[path.Base(f.Path)] = s
		}
	}
	return out
}

// On a host too small for the least limits every limit is the host's all
// at most: a share of 100.00% at most, the plan passes its check, a node's
// and a relay's.
func TestMemorySmallHosts(t *testing.T) {
	for _, total := range []int64{64 * mib, 100 * mib, 128 * mib, 214 * mib, 256 * mib} {
		in := goodInputs()
		in.MemTotal = total
		for name, p := range map[string]deploy.Plan{
			"node":  deploy.Build(in, render.DefaultPaths, deploy.DefaultBinaries),
			"relay": deploy.RelayPlan(deploy.DefaultBinaries, total),
		} {
			if len(p.Warnings) != 0 {
				t.Fatalf("%s at %d MiB: warnings %v", name, total/mib, p.Warnings)
			}
			if err := p.Check(); err != nil {
				t.Fatalf("%s at %d MiB: %v", name, total/mib, err)
			}
			s := shares(t, p)
			if want := map[string]int{"node": 10, "relay": 2}[name]; len(s) != want {
				t.Errorf("%s at %d MiB: %d units with limits, want %d: %v", name, total/mib, len(s), want, s)
			}
			for u, v := range s {
				if v[0] > 10000 || v[1] > v[0] || v[1] == 0 {
					t.Errorf("%s at %d MiB: %s max %d high %d", name, total/mib, u, v[0], v[1])
				}
			}
		}
	}
	// 64 MiB: each limit the host's all, rayspa's 64 MiB too.
	m := deploy.MemoryOf(64 * mib)
	for _, n := range []int64{m.Rayd, m.Rayspa, m.Slice, m.Unit} {
		if m.Limit(n) != 64*mib || m.Share(m.Limit(n)) != "100.00%" {
			t.Errorf("64 MiB: %d as %d, %s", n, m.Limit(n), m.Share(m.Limit(n)))
		}
	}
}

// A relay (memory-v1 §4): the system's share as on a node, rayspa 64 MiB,
// rayd relay the rest within 128–256 MiB, no slice; their OOM scores.
func TestRelayMemory(t *testing.T) {
	for _, c := range []struct {
		total, probe int64
	}{
		{256 * mib, 256*mib - 26843545 - 96*mib}, // a tenth for the system, the rest
		{512 * mib, 256 * mib},
		{160 * mib, 128 * mib}, // its least
		{16384 * mib, 256 * mib},
	} {
		m := deploy.RelayMemoryOf(c.total)
		if m.Rayspa != 96*mib || m.RelayProbe != c.probe || m.Rayd != 0 || m.Slice != 0 {
			t.Errorf("%d MiB: %+v, want rayd relay %d", c.total/mib, m, c.probe)
		}
	}
	if m := deploy.RelayMemoryOf(0); m != (deploy.Memory{}) {
		t.Errorf("unknown memory: %+v", m)
	}
	p := deploy.RelayPlan(deploy.DefaultBinaries, 1<<30)
	if err := p.Check(); err != nil {
		t.Fatal(err)
	}
	for unit, want := range map[string][]string{
		"rayspa.service":      {"MemoryMax=9.37%", "MemoryHigh=8.20%", "OOMPolicy=stop", "OOMScoreAdjust=-900"},
		deploy.RelayProbeUnit: {"MemoryMax=25.00%", "MemoryHigh=21.87%", "OOMPolicy=stop", "OOMScoreAdjust=-500"},
	} {
		u := unitFile(t, p, unit)
		lines := strings.Split(u, "\n")
		for _, l := range want {
			if !slices.Contains(lines, l) {
				t.Errorf("%s: no %q:\n%s", unit, l, u)
			}
		}
		if strings.Contains(u, "Slice=") {
			t.Errorf("%s in a slice", unit)
		}
	}
	if slices.ContainsFunc(p.Files, func(f deploy.File) bool { return f.Path == deploy.UnitPath(deploy.DataSlice) }) {
		t.Error("a data slice on a relay")
	}
	// Without the host's memory: no lines, as before.
	for _, f := range deploy.RelayPlan(deploy.DefaultBinaries, 0).Files {
		if strings.Contains(string(f.Content), "MemoryMax") || strings.Contains(string(f.Content), "OOMScoreAdjust") {
			t.Errorf("%s: memory lines without the host's memory", f.Path)
		}
	}
	// What rayctl never writes is refused, as on a node.
	probe := deploy.UnitPath(deploy.RelayProbeUnit)
	for name, c := range map[string]struct{ path, old, new string }{
		"rayd relay as a backend":   {probe, "OOMScoreAdjust=-500", "OOMScoreAdjust=200"},
		"rayd relay as rayspa":      {probe, "OOMScoreAdjust=-500", "OOMScoreAdjust=-900"},
		"rayd relay in the slice":   {probe, "OOMPolicy=stop", "OOMPolicy=stop\nSlice=raycontrol-data.slice"},
		"rayd relay above the host": {probe, "MemoryMax=25.00%", "MemoryMax=125.00%"},
		"rayspa's score as a front": {deploy.UnitPath("rayspa.service"), "OOMScoreAdjust=-900", "OOMScoreAdjust=-500"},
	} {
		q := clonePlan(p)
		edit(t, &q, c.path, c.old, c.new)
		if err := q.Check(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// Root's swap off (MemorySettingsFile): one line in the data slice, for
// the whole data plane; nothing else of the plan changes, the slice is
// not a unit to start, so no unit restarts for it.
func TestDataSwapOff(t *testing.T) {
	on := memPlan(t)
	in := goodInputs()
	in.MemTotal, in.NoDataSwap = 1<<30, true
	off := deploy.Build(in, render.DefaultPaths, deploy.DefaultBinaries)
	if err := off.Check(); err != nil {
		t.Fatal(err)
	}
	if slice := unitFile(t, off, deploy.DataSlice); !strings.HasSuffix(slice, "\n[Slice]\nMemoryMax=61.25%\nMemoryHigh=53.59%\nMemorySwapMax=0\n") {
		t.Errorf("slice:\n%s", slice)
	}
	if strings.Contains(unitFile(t, on, deploy.DataSlice), "MemorySwapMax") {
		t.Error("swap off by default")
	}
	if !slices.Equal(on.Units, off.Units) || slices.Contains(off.Units, deploy.DataSlice) || len(on.Files) != len(off.Files) {
		t.Fatalf("units %v, then %v", on.Units, off.Units)
	}
	for i, f := range off.Files {
		if f.Path != on.Files[i].Path || f.Path != deploy.UnitPath(deploy.DataSlice) && string(f.Content) != string(on.Files[i].Content) {
			t.Errorf("%s differs", f.Path)
		}
		if f.Path != deploy.UnitPath(deploy.DataSlice) && strings.Contains(string(f.Content), "MemorySwapMax") {
			t.Errorf("%s: MemorySwapMax", f.Path)
		}
	}
}

// MemorySwapMax is the data slice's only, in the two forms rayctl writes:
// in any unit, in another form, or twice it is refused.
func TestPlanCheckSwap(t *testing.T) {
	in := goodInputs()
	in.MemTotal, in.NoDataSwap = 1<<30, true
	off := deploy.Build(in, render.DefaultPaths, deploy.DefaultBinaries)
	slice := deploy.UnitPath(deploy.DataSlice)
	units := 0
	for _, base := range []deploy.Plan{memPlan(t), off, deploy.RelayPlan(deploy.DefaultBinaries, 1<<30)} {
		for _, f := range base.Files {
			if !strings.HasPrefix(f.Path, "/etc/systemd/system/") || f.Path == slice || !strings.Contains(string(f.Content), "\nOOMPolicy=stop\n") {
				continue
			}
			units++
			for _, l := range []string{"MemorySwapMax=0", "MemorySwapMax=infinity", "MemorySwapMax=50%"} {
				p := clonePlan(base)
				edit(t, &p, f.Path, "\nOOMPolicy=stop\n", "\nOOMPolicy=stop\n"+l+"\n")
				if err := p.Check(); err == nil {
					t.Errorf("%s: %s accepted", f.Path, l)
				}
			}
		}
	}
	if units < 15 {
		t.Fatalf("%d units", units)
	}
	for name, c := range map[string]struct {
		p        deploy.Plan
		old, new string
	}{
		"infinity":      {off, "MemorySwapMax=0\n", "MemorySwapMax=infinity\n"},
		"a share":       {off, "MemorySwapMax=0\n", "MemorySwapMax=10.00%\n"},
		"twice":         {off, "MemorySwapMax=0\n", "MemorySwapMax=0\nMemorySwapMax=0\n"},
		"before":        {off, "MemoryHigh=53.59%\nMemorySwapMax=0\n", "MemorySwapMax=0\nMemoryHigh=53.59%\n"},
		"zero swap set": {memPlan(t), "MemoryHigh=53.59%\n", "MemoryHigh=53.59%\nMemorySwapMax=00\n"},
	} {
		p := clonePlan(c.p)
		edit(t, &p, slice, c.old, c.new)
		if err := p.Check(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
