// Package memlimit reads the memory a process may have: the limits of its
// cgroup and of the cgroup's ancestors, and the host's MemTotal
// (docs/spec/memory-v1.md §3). systemd sets a unit's limits as
// shares of the host's memory (MemoryMax, MemoryHigh) and recomputes them
// when the host's size changes; a process reads what they came to at its
// start, and sizes its Go memory limit (GoLimit) and its budgets by it.
//
// A copy of niko-server's nikoserver/memlimit (and of the Xray fork's
// common/memlimit): a fix in one goes into the others. The copies differ
// since ReadHost (the host's memory as systemd takes it), which only
// raycontrol has: rayctl and rayd size the units by it.
package memlimit

import (
	"bufio"
	"errors"
	"os"
	"path"
	"slices"
	"strconv"
	"strings"
)

// Paths are where Read looks: /proc/self/cgroup, the process's mounts,
// the cgroup mount, and /proc/meminfo (System); the tests give their own.
type Paths struct {
	Cgroup string // the process's cgroups, /proc/self/cgroup's format
	// Mountinfo is the process's mounts, /proc/self/mountinfo's format:
	// where cgroup v2 and v1's memory controller (co-mounted with others or
	// not, cpu,memory) are mounted, and which of their cgroups each mount
	// is. Without it, or without either there, Root's.
	Mountinfo string
	Root      string // cgroup v2's mount; v1's memory hierarchy is Root/memory
	Meminfo   string
}

// System are the paths of the running process.
var System = Paths{Cgroup: "/proc/self/cgroup", Mountinfo: "/proc/self/mountinfo", Root: "/sys/fs/cgroup", Meminfo: "/proc/meminfo"}

// Init are the paths ReadHost takes on this host: PID 1's cgroups, never
// the caller's own (rayd in its unit would see its own limit as the host).
// No mountinfo: systemd takes the cgroup's path under Root as it is.
var Init = Paths{Cgroup: "/proc/1/cgroup", Root: "/sys/fs/cgroup", Meminfo: "/proc/meminfo"}

// mount is a cgroup hierarchy's mount: where (point), and which of its
// cgroups is mounted there (root, "/" for the hierarchy's own root). Of
// several mounts of a hierarchy (bind mounts of its cgroups) Read takes
// the one whose root is the longest prefix of the process's cgroup.
type mount struct{ point, root string }

// mounts reads where cgroup v2 and v1's memory controller are mounted,
// from mountinfo: all of each, but those whose root is outside the
// process's cgroup namespace ("..").
func mounts(mountinfo string) (v2, v1 []mount) {
	b, err := os.ReadFile(mountinfo) //nolint:gosec // G304: /proc/self/mountinfo, or a test's
	if err != nil {
		return nil, nil
	}
	for line := range strings.SplitSeq(string(b), "\n") {
		// id parent major:minor root point options [optional...] - type source super
		left, right, ok := strings.Cut(line, " - ")
		f, r := strings.Fields(left), strings.Fields(right)
		if !ok || len(f) < 5 || len(r) < 1 {
			continue
		}
		root := unescape(f[3])
		if slices.Contains(strings.Split(root, "/"), "..") {
			continue
		}
		m := mount{point: unescape(f[4]), root: path.Clean("/" + root)}
		switch {
		case r[0] == "cgroup2":
			v2 = append(v2, m)
		case r[0] == "cgroup" && len(r) >= 3 && slices.Contains(strings.Split(r[2], ","), "memory"):
			v1 = append(v1, m)
		}
	}
	return v2, v1
}

// pick is the mount of ms for the cgroup dir: the one whose root is the
// longest prefix of dir, else the first (dir not under any: read from its
// root up), else none.
func pick(ms []mount, dir, fallback string) mount {
	dir = path.Clean("/" + dir)
	best := -1
	for i, m := range ms {
		if m.root != "/" && dir != m.root && !strings.HasPrefix(dir, m.root+"/") {
			continue
		}
		if best < 0 || len(m.root) > len(ms[best].root) {
			best = i
		}
	}
	switch {
	case best >= 0:
		return ms[best]
	case len(ms) > 0:
		return ms[0]
	}
	return mount{point: fallback, root: "/"}
}

// unescape undoes mountinfo's octal escapes (\040 a space).
func unescape(s string) string {
	if !strings.Contains(s, "\\") {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+3 < len(s) {
			if n, err := strconv.ParseUint(s[i+1:i+4], 8, 8); err == nil {
				b.WriteByte(byte(n))
				i += 3
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

// under is the cgroup dir as a path under a mount of the cgroup root:
// dir less root when it is under it, else dir (not under the mount: read
// from the mount's root up).
func under(dir, root string) string {
	dir = path.Clean("/" + dir)
	if root == "/" {
		return dir
	}
	if rel, ok := strings.CutPrefix(dir, root); ok && (rel == "" || rel[0] == '/') {
		return path.Clean("/" + rel)
	}
	return dir
}

// Limits are the memory of a process: each 0 when none is known.
type Limits struct {
	// Max is the least memory.max (v2) or memory.limit_in_bytes (v1) of
	// the process's cgroup and its ancestors: past it the kernel reclaims
	// and then kills.
	Max int64
	// High is the least memory.high (v2) of the same: past it the kernel
	// throttles the cgroup and reclaims hard. v1 has none.
	High int64
	// MemTotal is the host's memory (/proc/meminfo).
	MemTotal int64
}

// Read reads the limits at p. "max", a value that does not parse and one
// of 0 or less are no limit; a file missing is none. A cgroup's path from
// p.Cgroup is taken under the mount of its hierarchy (Mountinfo, less the
// cgroup mounted there); one not under the mount (a container's own
// cgroup mounted as the root, unknown to mountinfo) is read from the
// mount's root up: each directory from the path's own to the root that
// has the file counts.
func Read(p Paths) Limits {
	var l Limits
	least := func(at *int64, n int64) {
		if n > 0 && (*at == 0 || n < *at) {
			*at = n
		}
	}
	limits := func(dir, mount, file string, at *int64) {
		for dir = path.Clean("/" + dir); ; dir = path.Dir(dir) {
			if b, err := os.ReadFile(path.Join(mount, dir, file)); err == nil { //nolint:gosec // G304: a memory.* file of a cgroup mount
				n, _ := strconv.ParseInt(strings.TrimSpace(string(b)), 10, 64) // "max", garbage: 0
				least(at, n)
			}
			if dir == "/" {
				return
			}
		}
	}
	v2s, v1s := mounts(p.Mountinfo)
	if b, err := os.ReadFile(p.Cgroup); err == nil {
		for line := range strings.SplitSeq(string(b), "\n") {
			f := strings.SplitN(line, ":", 3)
			switch {
			case len(f) < 3:
			case f[0] == "0" && f[1] == "":
				m := pick(v2s, f[2], p.Root)
				limits(under(f[2], m.root), m.point, "memory.max", &l.Max)
				limits(under(f[2], m.root), m.point, "memory.high", &l.High)
			case slices.Contains(strings.Split(f[1], ","), "memory"):
				m := pick(v1s, f[2], path.Join(p.Root, "memory"))
				limits(under(f[2], m.root), m.point, "memory.limit_in_bytes", &l.Max)
			}
		}
	}
	if f, err := os.Open(p.Meminfo); err == nil {
		defer f.Close()
		for s := bufio.NewScanner(f); s.Scan(); {
			if v, ok := strings.CutPrefix(s.Text(), "MemTotal:"); ok {
				kb, _ := strconv.ParseInt(strings.TrimSuffix(strings.TrimSpace(v), " kB"), 10, 64)
				if kb > 0 && kb < 1<<42 {
					l.MemTotal = kb << 10
				}
			}
		}
	}
	return l
}

// below is n when it is a limit: at or under MemTotal (when that is known)
// and under 2^62 (v1's "unlimited" is 2^63 less a page); else 0. At
// MemTotal counts: under lxcfs (LXC, Incus, Proxmox) /proc/meminfo is the
// container's memory.max, and systemd's MemoryMax=100% is the host's
// memory, a limit either way.
func (l Limits) below(n int64) int64 {
	if n <= 0 || n >= 1<<62 || l.MemTotal > 0 && n > l.MemTotal {
		return 0
	}
	return n
}

// Limit is the cgroup's limit, the less of High and Max, when it is not
// above the host; else 0: a limit above MemTotal limits nothing.
func (l Limits) Limit() int64 {
	h, m := l.below(l.High), l.below(l.Max)
	if h == 0 || m > 0 && m < h {
		return m
	}
	return h
}

// Memory is what the process may have: its cgroup's Limit, else MemTotal;
// 0 when neither is known.
func (l Limits) Memory() int64 {
	if n := l.Limit(); n > 0 {
		return n
	}
	return l.MemTotal
}

// GoLimitFloor is the least Go memory limit GoLimit gives.
const GoLimitFloor = 64 << 20

// GoLimit is the Go runtime's memory limit for a process under the
// limits: num/den of the less of High and 15/16 of Max (Max's last
// sixteenth for what Go does not count: the kernel's buffers charged to
// the cgroup, the binary's pages), GoLimitFloor at least; 0 without a
// limit below the host, where a limit from the host's memory would do
// nothing.
func (l Limits) GoLimit(num, den int64) int64 {
	base := l.Base()
	if base == 0 || num <= 0 || den <= 0 {
		return 0
	}
	return max(base/den*num, GoLimitFloor)
}

// Base is what the Go memory limit and the budgets are shares of: the less
// of High and 15/16 of Max, each below the host; 0 without either.
func (l Limits) Base() int64 {
	base := l.below(l.High)
	if m := l.below(l.Max) / 16 * 15; m > 0 && (base == 0 || m < base) {
		base = m
	}
	return base
}

// Throttle is where the kernel starts to hold the cgroup back: the less of
// High and 15/16 of Max (Base): a High above Max is never reached, the
// kernel reclaims and kills at Max first. 0 without either.
func (l Limits) Throttle() int64 { return l.Base() }

// SetGoLimit gives the runtime GoLimit(num, den) through set (the
// runtime's debug.SetMemoryLimit) unless the environment (getenv) has
// GOMEMLIMIT: the runtime took that one at its start, and a unit that
// sets it means it. It returns the limit set, 0 when none was.
func SetGoLimit(l Limits, num, den int64, getenv func(string) string, set func(int64) int64) int64 {
	if getenv("GOMEMLIMIT") != "" {
		return 0
	}
	n := l.GoLimit(num, den)
	if n > 0 {
		set(n)
	}
	return n
}

// StatFile is the memory.stat of the process's own cgroup (v2) at p: the
// first of its directory and its ancestors' that has one, as Read takes
// the limits; "" on cgroup v1 or without one. naive reads the kernel's
// socket buffers there (Sock).
func StatFile(p Paths) string {
	b, err := os.ReadFile(p.Cgroup)
	if err != nil {
		return ""
	}
	v2s, _ := mounts(p.Mountinfo)
	for line := range strings.SplitSeq(string(b), "\n") {
		f := strings.SplitN(line, ":", 3)
		if len(f) < 3 || f[0] != "0" || f[1] != "" {
			continue
		}
		m := pick(v2s, f[2], p.Root)
		for dir := under(f[2], m.root); ; dir = path.Dir(dir) {
			file := path.Join(m.point, dir, "memory.stat")
			if _, err := os.Stat(file); err == nil {
				return file
			}
			if dir == "/" {
				return ""
			}
		}
	}
	return ""
}

// Sock is the sock line of a memory.stat: the kernel's socket buffers
// charged to the cgroup, in bytes.
func Sock(file string) (int64, error) {
	b, err := os.ReadFile(file) //nolint:gosec // G304: a cgroup's memory.stat (StatFile)
	if err != nil {
		return 0, err
	}
	for line := range strings.SplitSeq(string(b), "\n") {
		if v, ok := strings.CutPrefix(line, "sock "); ok {
			return strconv.ParseInt(strings.TrimSpace(v), 10, 64)
		}
	}
	return 0, errors.New("memlimit: no sock in " + file)
}

// HostMemory is the host's memory as systemd takes it for a unit's
// MemoryMax=N% (physical_memory()): MemTotal, or the memory.max (v1:
// memory.limit_in_bytes) of PID 1's cgroup when that is less, a container
// limited by its engine (docker --memory, a VPS of LXC or OpenVZ without
// lxcfs). Each in bytes, rounded down to a page; 0 when not known.
type HostMemory struct {
	MemTotal int64 // /proc/meminfo
	Limit    int64 // PID 1's cgroup's limit, 0 without one
}

// Total is the host's memory: the less of MemTotal and Limit; 0 while
// MemTotal is not known (off Linux).
func (h HostMemory) Total() int64 {
	if h.MemTotal <= 0 {
		return 0
	}
	if h.Limit > 0 && h.Limit < h.MemTotal {
		return h.Limit
	}
	return h.MemTotal
}

// Limited reports whether the cgroup's limit is the host's memory, below
// MemTotal.
func (h HostMemory) Limited() bool { return h.MemTotal > 0 && h.Limit > 0 && h.Limit < h.MemTotal }

// Host is this host's memory in bytes (ReadHost of Init), 0 when not known.
func Host() int64 { return ReadHost(Init).Total() }

// ReadHost reads the host's memory at p (Init on the host) as systemd's
// physical_memory() does: p.Cgroup is PID 1's cgroups, whose path less a
// last /init.scope (where systemd puts itself, cg_get_root_path) is taken
// under p.Root as it is, never mapped through mountinfo: where systemd
// finds no file (a cgroup bind-mounted as a subtree without a cgroup
// namespace) its shares are of MemTotal, and so must ours be. cgroup v2's
// memory.max on a host of v2 alone (p.Root has cgroup.controllers, as
// systemd's cg_all_unified), else v1's memory.limit_in_bytes under
// p.Root/memory; that cgroup's own file and no ancestor's. Without
// p.Cgroup (a /proc that hides PID 1), the cgroup namespace's root's.
// memory.high does not count: systemd does not take it either.
func ReadHost(p Paths) HostMemory { return readHost(p, int64(os.Getpagesize())) }

func readHost(p Paths, page int64) HostMemory {
	var h HostMemory
	if l := Read(Paths{Meminfo: p.Meminfo}); l.MemTotal > 0 {
		h.MemTotal = l.MemTotal / page * page
	}
	_, err := os.Stat(path.Join(p.Root, "cgroup.controllers"))
	unified := err == nil
	dir := "/"
	if b, err := os.ReadFile(p.Cgroup); err == nil {
		// systemd's own hierarchy: v2's line, or v1's name=systemd.
		var v1, v2 string
		for line := range strings.SplitSeq(string(b), "\n") {
			f := strings.SplitN(line, ":", 3)
			switch {
			case len(f) < 3:
			case f[0] == "0" && f[1] == "":
				v2 = f[2]
			case f[1] == "name=systemd":
				v1 = f[2]
			}
		}
		dir = v2
		if !unified && v1 != "" {
			dir = v1
		}
		if dir == "" {
			return h
		}
	}
	dir = path.Clean("/" + dir)
	if d, ok := strings.CutSuffix(dir, "/init.scope"); ok {
		dir = path.Clean("/" + d)
	}
	file := path.Join(p.Root, "memory", dir, "memory.limit_in_bytes")
	if unified {
		file = path.Join(p.Root, dir, "memory.max")
	}
	b, err := os.ReadFile(file) //nolint:gosec // G304: a memory.* file of the cgroup mount
	if err != nil {
		return h
	}
	// "max" and garbage are none; so is 2^62 and above, which also takes
	// v1's "unlimited" (2^63 less a page).
	n, err := strconv.ParseInt(strings.TrimSpace(string(b)), 10, 64)
	if err != nil || n <= 0 || n >= 1<<62 {
		return h
	}
	h.Limit = n / page * page
	return h
}
