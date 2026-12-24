package deploy_test

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/arngory/raycontrol/internal/deploy"
)

func TestTCPMem(t *testing.T) {
	for unit, want := range map[uint64][3]uint64{
		64 << 20: {}, 128 << 20: {4608, 6144, 9216}, 384 << 20: {26112, 34816, 52224}, 64 << 30: {196608, 262144, 393216},
	} {
		if got := deploy.TCPMem(unit, 4096); got != want {
			t.Errorf("units of %d MiB: %v, want %v", unit>>20, got, want)
		}
	}
	if got := deploy.TCPMem(384<<20, 16384); got != [3]uint64{6528, 8704, 13056} {
		t.Errorf("pages of 16 KiB: %v", got)
	}
}

// All sockets together stay under a unit's MemoryHigh, with room for the
// service itself: at MemoryHigh, with sockets the kernel cannot reclaim,
// it stands still.
func TestTCPMemUnderUnit(t *testing.T) {
	for _, mib := range []int64{256, 512, 1024, 2048, 4096, 16384} {
		unit := deploy.MemoryOf(mib << 20).Unit
		if top := int64(deploy.TCPMem(uint64(unit), 4096)[2]) * 4096; top*5/4+64<<20 > deploy.MemoryHigh(unit) && top > 0 {
			t.Errorf("%d MiB: %d MiB of sockets, a unit is held at %d", mib, top>>20, deploy.MemoryHigh(unit)>>20)
		}
	}
}

// The bounds go up from the kernel's default and are journaled; the next
// apply changes nothing; they follow the memory while they are
// raycontrol's; what the administrator sets since stays, on apply and on
// uninstall, unless it is lower; uninstall puts the default back.
func TestHostTCPMemory(t *testing.T) {
	if os.Getpagesize() != 4096 {
		t.Skip("numbers of 4 KiB pages")
	}
	const def = "10524\t14034\t21048"
	of := func(mib int64) string {
		return strings.Trim(fmt.Sprint(deploy.TCPMem(uint64(deploy.MemoryOf(mib<<20).Unit), 4096)), "[]")
	}
	gib, two := of(1024), of(2048)
	k := kernelDefaults(t.TempDir())
	k.vals[deploy.TCPMemKey] = def
	apply := func(mib int) *deploy.Host {
		t.Helper()
		h := memHost(t, mib, k)
		if err := h.Apply(deploy.Plan{Conntrack: true}); err != nil {
			t.Fatal(err)
		}
		return h
	}
	is := func(want string) {
		t.Helper()
		if got := k.vals[deploy.TCPMemKey]; got != want {
			t.Fatalf("%q, want %q", got, want)
		}
	}
	h := apply(1024)
	is(gib)
	if c, ok := h.Journal.Original(deploy.ChangeSysctl, "", deploy.TCPMemKey); !ok || strings.Join(strings.Fields(c.Value), "\t") != def {
		t.Fatalf("not journaled: %+v", c)
	}
	k.cmds = nil
	apply(1024)
	if strings.Contains(strings.Join(k.cmds, "\n"), "-p "+deploy.TCPMemSysctl) {
		t.Fatalf("the second apply loaded it: %v", k.cmds)
	}
	apply(2048)
	is(two)
	apply(1024)
	is(gib)
	// A boot that did not load the file: set again.
	k.vals[deploy.TCPMemKey] = def
	apply(1024)
	is(gib)
	if err := h.Uninstall(h.Journal, deploy.UninstallOptions{}); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(strings.Fields(k.vals[deploy.TCPMemKey]), "\t"); got != def {
		t.Fatalf("after uninstall %q", got)
	}
	if _, err := os.Stat(filepath.Join(k.root, deploy.TCPMemSysctl)); err == nil {
		t.Fatal("the file is left")
	}
}

func TestHostTCPMemoryAdmin(t *testing.T) {
	if os.Getpagesize() != 4096 {
		t.Skip("numbers of 4 KiB pages")
	}
	// Higher already: no file, no change.
	k := kernelDefaults(t.TempDir())
	k.vals[deploy.TCPMemKey] = "40000 60000 80000"
	h := memHost(t, 1024, k)
	h.TCPMemory()
	if _, err := os.Stat(filepath.Join(k.root, deploy.TCPMemSysctl)); err == nil || k.vals[deploy.TCPMemKey] != "40000 60000 80000" {
		t.Fatalf("changed: %q", k.vals[deploy.TCPMemKey])
	}
	// 512 MiB: no room beside a service, the kernel's stays.
	k = kernelDefaults(t.TempDir())
	k.vals[deploy.TCPMemKey] = "5229 6975 10458"
	h = memHost(t, 464, k)
	h.TCPMemory()
	if _, err := os.Stat(filepath.Join(k.root, deploy.TCPMemSysctl)); err == nil || k.vals[deploy.TCPMemKey] != "5229 6975 10458" {
		t.Fatalf("512 MiB: changed: %q", k.vals[deploy.TCPMemKey])
	}
	// Raised by hand after raycontrol's: left, by uninstall too.
	k = kernelDefaults(t.TempDir())
	k.vals[deploy.TCPMemKey] = "10524 14034 21048"
	h = memHost(t, 1024, k)
	h.TCPMemory()
	k.vals[deploy.TCPMemKey] = "50000 70000 90000"
	h.TCPMemory()
	if err := h.Uninstall(h.Journal, deploy.UninstallOptions{}); err != nil {
		t.Fatal(err)
	}
	if k.vals[deploy.TCPMemKey] != "50000 70000 90000" {
		t.Fatalf("the administrator's: %q", k.vals[deploy.TCPMemKey])
	}
	// A container: said, no file, and none when the key is not there.
	k = kernelDefaults(t.TempDir())
	k.vals[deploy.TCPMemKey] = "10524 14034 21048"
	k.locked = map[string]bool{deploy.TCPMemKey: true}
	h = memHost(t, 1024, k)
	h.TCPMemory()
	if out := h.Out.(*bytes.Buffer).String(); !strings.Contains(out, "cannot be changed here") {
		t.Fatalf("said %q", out)
	}
	delete(k.vals, deploy.TCPMemKey)
	h.TCPMemory()
	if _, err := os.Stat(filepath.Join(k.root, deploy.TCPMemSysctl)); err == nil {
		t.Fatal("a file without the key")
	}
}
