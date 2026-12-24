package deploy

import (
	"fmt"
	"path"
	"regexp"
	"strconv"
	"strings"
)

// DataSlice is the slice of the data plane's units (docs/spec/memory-v1.md
// §4): the front, the backends, Xray and the site, under one limit within
// the node's budget. rayd and rayspa are outside it, with limits of their
// own: the control plane and SSH outlive any data plane.
const DataSlice = "raycontrol-data.slice"

// dataSliceDescription is the slice unit's description.
const dataSliceDescription = "raycontrol data plane (docs/spec/memory-v1.md)"

// The node's memory as rayctl apply sizes it (docs/spec/memory-v1.md §1,
// §4): what the units are given, in bytes of a host of MemTotal.
const (
	// systemReserveCap: the system's share of the host is a tenth, but no
	// more than this, and no less than a twentieth.
	systemReserveCap = 256 << 20
	// rayspaMemory is rayspa's limit: nftables, the SPA keys, a few MiB
	// of heap.
	rayspaMemory = 64 << 20
	// relayRayspaMemory is rayspa's limit on a relay: nft, its child in the
	// same cgroup, loads the subnets of the relay's country for its entry
	// (relaydest.MaxRanges; relay-entry-v1 §9.1).
	relayRayspaMemory = 96 << 20
	// raydMemoryMin, raydMemoryMax bound rayd's limit, a quarter of the
	// budget: the database, the API and subscriptions.
	raydMemoryMin = 128 << 20
	raydMemoryMax = 512 << 20
	// unitMemoryMin is a data unit's least limit.
	unitMemoryMin = 128 << 20
	// relayProbeMin, relayProbeMax bound a relay's rayd relay, the budget
	// less rayspa's: its probe endpoint and the update requests. The
	// forwarding is nftables in the kernel, charged to no unit.
	relayProbeMin = 128 << 20
	relayProbeMax = 256 << 20
	// A relay's entry (relay-entry-v1), where root turned it on: what
	// rayspa and rayd relay leave, a quarter of it the helper's (the
	// phones' chains, the relayed connections), within these.
	relayEntryMin     = 128 << 20
	relayEntryMax     = 1 << 30
	relayEntrySockMin = 96 << 20
	relayEntrySockMax = 256 << 20
)

// Memory is the budget of a node with Total bytes (docs/spec/memory-v1.md
// §1, §4), each limit in bytes. Zero without a known Total: the units then
// get no memory lines.
type Memory struct {
	Total  int64 // the host's memory as systemd takes it (memlimit.Host)
	Budget int64 // Total less the system's share: all of raycontrol fits in it
	Rayd   int64 // rayd's MemoryMax
	Rayspa int64 // rayspa's MemoryMax
	Slice  int64 // the data slice's MemoryMax: the budget less rayd and rayspa
	Unit   int64 // each data unit's MemoryMax: half the slice, unitMemoryMin at least
	// RelayProbe is a relay's rayd relay's MemoryMax (RelayMemoryOf); 0 on
	// a node.
	RelayProbe int64
	// Entry and EntrySock are the MemoryMax of a relay's entry and its
	// helper (RelayMemoryOf); 0 on a node.
	Entry, EntrySock int64
}

// MemoryOf is the budget of a host of total bytes; the zero Memory when
// total is not known (0 or less).
func MemoryOf(total int64) Memory {
	if total <= 0 {
		return Memory{}
	}
	m := Memory{Total: total, Budget: total - reserveOf(total), Rayspa: rayspaMemory}
	m.Rayd = min(max(m.Budget/4, raydMemoryMin), raydMemoryMax)
	// A host too small for the slice's least (under some 400 MiB): the
	// slice gets a unit's least; rayctl check says the host is too small.
	m.Slice = max(m.Budget-m.Rayd-m.Rayspa, unitMemoryMin)
	m.Unit = max(m.Slice/2, unitMemoryMin)
	return m
}

// RelayMemoryOf is the budget of a relay host of total bytes
// (docs/spec/memory-v1.md §4): the system's share as on a node, rayspa's
// limit relayRayspaMemory, rayd relay the rest within 128–256 MiB; no rayd, no
// data slice. The zero Memory when total is not known.
func RelayMemoryOf(total int64) Memory {
	if total <= 0 {
		return Memory{}
	}
	m := Memory{Total: total, Budget: total - reserveOf(total), Rayspa: relayRayspaMemory}
	m.RelayProbe = min(max(m.Budget-m.Rayspa, relayProbeMin), relayProbeMax)
	rest := m.Budget - m.Rayspa - m.RelayProbe
	m.EntrySock = min(max(rest/4, relayEntrySockMin), relayEntrySockMax)
	m.Entry = min(max(rest-m.EntrySock, relayEntryMin), relayEntryMax)
	return m
}

// reserveOf is the system's share of a host of total bytes (§1).
func reserveOf(total int64) int64 { return max(total/20, min(total/10, systemReserveCap)) }

// high is the MemoryHigh of a MemoryMax: 7/8 of it, where the kernel
// throttles and reclaims before it kills.
func high(n int64) int64 { return n / 8 * 7 }

// MemoryHigh is the MemoryHigh a unit of MemoryMax n gets (high): for the
// budgets inside the processes, as their cgroups will have it.
func MemoryHigh(n int64) int64 { return high(n) }

// Share is n as systemd's share of the host's memory: a percentage with
// two decimals (systemd takes no more), rounded down, 0.01% at least.
// systemd recomputes it when the host's size changes; rayctl apply
// recomputes the bytes.
func (m Memory) Share(n int64) string {
	pm := max(n*10000/m.Total, 1) // per ten thousand
	return fmt.Sprintf("%d.%02d%%", pm/100, pm%100)
}

// shareLine matches a share as Share writes it, at most 100.00%.
var shareLine = regexp.MustCompile(`^(100\.00|[1-9]?[0-9]\.[0-9]{2})%$`)

// memoryShareLine reports whether a unit's line is a memory limit as a
// share: the one place a % may be, which systemd takes as is there.
func memoryShareLine(l string) bool {
	k, v, _ := strings.Cut(l, "=")
	return (k == "MemoryMax" || k == "MemoryHigh") && validShare(v)
}

// validShare reports whether v is a share as Share writes it, above 0.
func validShare(v string) bool { return shareLine.MatchString(v) && v != "0.00%" }

// OOM scores of the units (docs/spec/memory-v1.md §4): under the kernel's
// OOM killer a backend dies first and rayspa last.
const (
	oomRayspa  = -900
	oomRayd    = -800
	oomFront   = -500
	oomXray    = -200
	oomSite    = 0
	oomBackend = 200
	// oomRelayProbe: a relay's rayd relay, as a node's front (the relay
	// forwards in the kernel without it), before rayspa.
	oomRelayProbe = -500
)

// oomScore is the OOMScoreAdjust of a unit by its name and command line.
func oomScore(unit, execStart string) int {
	switch unit {
	case "rayspa.service":
		return oomRayspa
	case "rayd.service":
		return oomRayd
	case "niko-front.service":
		return oomFront
	case RelayProbeUnit:
		return oomRelayProbe
	}
	f := strings.Fields(execStart)
	switch {
	case len(f) > 0 && path.Base(f[0]) == "xray":
		return oomXray
	case len(f) > 1 && path.Base(f[0]) == "rayd" && f[1] == "site":
		return oomSite
	}
	return oomBackend
}

// controlUnit reports whether a unit is of the control plane: outside the
// data slice.
func controlUnit(unit string) bool { return unit == "rayd.service" || unit == "rayspa.service" }

// relayUnit reports whether a unit is a relay's: outside the data slice,
// which a relay has not.
func relayUnit(unit string) bool {
	return unit == RelayProbeUnit || unit == RelayEntryUnit || unit == RelayEntrySockUnit
}

// Limit is the limit n as a unit gets it: no more than Total, which is
// all systemd can give (a share of 100.00% at most). On a host too small
// for the least limits (rayctl check says so) they are the host's all.
func (m Memory) Limit(n int64) int64 { return min(n, m.Total) }

// lines are a unit's memory lines: its slice (a node's data units), its
// limits and its OOM score; none without a known Total. A relay's
// units are outside any slice (RelayMemoryOf).
func (m Memory) lines(u unit) []string {
	if m.Total <= 0 {
		return nil
	}
	var exec string
	for _, l := range u.service {
		if v, ok := strings.CutPrefix(l, "ExecStart="); ok {
			exec = v
		}
	}
	limit := m.Unit
	switch u.name {
	case "rayd.service":
		limit = m.Rayd
	case "rayspa.service":
		limit = m.Rayspa
	case RelayProbeUnit:
		limit = m.RelayProbe
	case RelayEntryUnit:
		limit = m.Entry
	case RelayEntrySockUnit:
		limit = m.EntrySock
	}
	if f := strings.Fields(exec); len(f) > 1 && path.Base(f[0]) == "rayd" && f[1] == "doh" {
		// What bounds DoH's connections (internal/dohconn, §5): as when they
		// were rayd's own.
		limit = min(m.Rayd, m.Unit)
	}
	limit = m.Limit(limit)
	var out []string
	if !controlUnit(u.name) && !relayUnit(u.name) {
		out = append(out, "Slice="+DataSlice)
	}
	return append(out,
		"MemoryMax="+m.Share(limit),
		"MemoryHigh="+m.Share(high(limit)),
		"OOMPolicy=stop",
		"OOMScoreAdjust="+strconv.Itoa(oomScore(u.name, exec)),
	)
}

// sliceFile is the data slice's unit; noSwap: the host's swap is off for
// the data plane (MemorySettingsFile), one line for all of it, as the
// kernel's memory.swap.max holds for a cgroup and those under it.
func (m Memory) sliceFile(noSwap bool) File {
	slice := m.Limit(m.Slice)
	return File{Path: UnitPath(DataSlice), Mode: 0o644, Content: []byte(sliceContent(m.Share(slice), m.Share(high(slice)), noSwap))}
}

func sliceContent(memoryMax, memoryHigh string, noSwap bool) string {
	s := "# Generated by raycontrol; changes are overwritten by rayctl apply.\n[Unit]\nDescription=" + dataSliceDescription +
		"\n\n[Slice]\nMemoryMax=" + memoryMax + "\nMemoryHigh=" + memoryHigh + "\n"
	if noSwap {
		s += "MemorySwapMax=0\n"
	}
	return s
}

// checkSlice checks the data slice's unit: as sliceFile writes it, with
// two shares, with the swap or without.
func checkSlice(content string) error {
	var memoryMax, memoryHigh string
	for _, l := range strings.Split(content, "\n") {
		if v, ok := strings.CutPrefix(l, "MemoryMax="); ok {
			memoryMax = v
		}
		if v, ok := strings.CutPrefix(l, "MemoryHigh="); ok {
			memoryHigh = v
		}
	}
	if !validShare(memoryMax) || !validShare(memoryHigh) ||
		content != sliceContent(memoryMax, memoryHigh, false) && content != sliceContent(memoryMax, memoryHigh, true) {
		return fmt.Errorf("not the data slice as rayctl writes it")
	}
	return nil
}
