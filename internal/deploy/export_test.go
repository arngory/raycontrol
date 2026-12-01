package deploy

import (
	"net/netip"
	"os"
)

// LegacyBuild is Build before Inputs (legacy_build_test.go).
var LegacyBuild = legacyBuild

// CgroupUnit is cgroupUnit.
var CgroupUnit = cgroupUnit

// SetDirGID makes the group of the directories gid says one of (ok)
// that, until the returned func; the others' is theirs.
func SetDirGID(gid func(name string) (int, bool)) func() {
	saved := dirGID
	dirGID = func(fi os.FileInfo) (int, bool) {
		if id, ok := gid(fi.Name()); ok {
			return id, true
		}
		return saved(fi)
	}
	return func() { dirGID = saved }
}

// SetOwnAddrs makes the host's addresses these, until the returned func.
func SetOwnAddrs(m map[netip.Addr]bool) func() {
	saved := ownAddrs
	ownAddrs = func() map[netip.Addr]bool { return m }
	return func() { ownAddrs = saved }
}

// SandboxReaches is sandboxReaches; UnitLines are denyLocal and stubAllow.
var (
	SandboxReaches = sandboxReaches
	UnitLines      = func() (deny, allow string) { return denyLocal, stubAllow }
)
