package deploy_test

import (
	"net/netip"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/arngory/raycontrol/internal/deploy"
	"github.com/arngory/raycontrol/internal/perimeter"
)

func entryPlan(mem int64, resolvers ...string) deploy.Plan {
	var r []netip.Addr
	for _, s := range resolvers {
		r = append(r, netip.MustParseAddr(s))
	}
	return deploy.RelayEntryPlan(deploy.DefaultBinaries, mem, deploy.EntryResolvers(r))
}

// A relay with its entry (relay-entry-v1 §4.1, §9.3, §17): a relay's plan
// and two units more, each under its own UID of the relay's table, with
// nothing privileged, beside rayspa only; the plan passes its check.
func TestRelayEntryPlan(t *testing.T) {
	bare := deploy.RelayPlan(deploy.DefaultBinaries, 1<<30)
	p := entryPlan(1<<30, "10.0.0.2", "127.0.0.53", "192.0.2.53")
	if err := p.Check(); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(p.Units, slices.Concat(bare.Units, []string{deploy.RelayEntrySockUnit, deploy.RelayEntryUnit})) {
		t.Fatalf("units %v", p.Units)
	}
	ids := map[string]int{}
	for _, u := range p.Users[len(bare.Users):] {
		ids[u.Name] = u.UID
		if len(u.ExtraGroups) != 0 {
			t.Errorf("%s in groups %v", u.Name, u.ExtraGroups)
		}
	}
	if len(ids) != 2 || ids["rayd-entry"] != perimeter.EntryUID || ids["rayd-entry-sock"] != perimeter.AttestedUID {
		t.Fatalf("users %v", ids)
	}
	// Every other file is as without the entry but rayd relay's unit.
	for _, f := range bare.Files {
		same := file(p, f.Path) == string(f.Content)
		if probe := f.Path == deploy.UnitPath(deploy.RelayProbeUnit); same == probe {
			t.Errorf("%s: the same with the entry %v", f.Path, same)
		}
	}
	entry, sock, probe := unitFile(t, p, deploy.RelayEntryUnit), unitFile(t, p, deploy.RelayEntrySockUnit), unitFile(t, p, deploy.RelayProbeUnit)
	for name, c := range map[string]struct {
		unit       string
		want, none []string
	}{
		"the entry": {entry, []string{
			"User=rayd-entry", "Group=rayd-entry", "CapabilityBoundingSet=", "Requisite=rayspa.service", "PartOf=rayspa.service", "WantedBy=rayspa.service",
			"ExecStartPre=+/usr/local/bin/rayd credential /etc/raycontrol relay-entry/current.pem root rayd-entry /run/rayd-relay-entry/cert.pem",
			"RuntimeDirectory=rayd-relay-entry", "RuntimeDirectoryMode=0700",
			"IPAddressAllow=127.0.0.53 127.0.0.54 10.0.0.2",
			"NoNewPrivileges=yes", "ProtectSystem=strict",
		}, []string{"spare", "relay.bundle", "SupplementaryGroups", "ReadWritePaths", "/attest", "Slice="}},
		"the helper": {sock, []string{
			"User=rayd-entry-sock", "Group=rayd-entry-sock", "CapabilityBoundingSet=", "Requisite=rayspa.service", "PartOf=rayspa.service", "WantedBy=rayspa.service",
			"StateDirectory=rayd-relay-entry-sock", "StateDirectoryMode=0700", "ReadWritePaths=/run/raycontrol-entry",
		}, []string{".pem", "relay.bundle", "SupplementaryGroups", "IPAddressAllow", "users.json", "Slice="}},
		"rayd relay": {probe, []string{
			"User=rayd", "ReadWritePaths=-/var/lib/raycontrol-entry",
		}, []string{".pem"}},
	} {
		lines := strings.Split(c.unit, "\n")
		for _, w := range c.want {
			if !slices.Contains(lines, w) {
				t.Errorf("%s: no %q:\n%s", name, w, c.unit)
			}
		}
		for _, n := range c.none {
			if strings.Contains(c.unit, n) {
				t.Errorf("%s has %q:\n%s", name, n, c.unit)
			}
		}
		if !slices.ContainsFunc(lines, func(l string) bool { return strings.HasPrefix(l, "IPAddressDeny=") }) && name != "rayd relay" {
			t.Errorf("%s reaches the local networks:\n%s", name, c.unit)
		}
	}
	if !strings.Contains(probe, " -entry-conf /run/rayd-relay/entry.json ") || strings.Contains(unitFile(t, bare, deploy.RelayProbeUnit), "entry") {
		t.Errorf("rayd relay's flags:\n%s", probe)
	}
	// The groups keep the two apart: the users file is the entry's to
	// read, the chains the helper's, and neither writes them.
	dirs := file(p, deploy.RelayEntryTmpfiles)
	for _, want := range []string{
		"d /var/lib/raycontrol-entry/users 2750 rayd rayd-entry -\n", "d /var/lib/raycontrol-entry/attest 2750 rayd rayd-entry-sock -\n",
		"d /run/raycontrol-entry 2750 rayd-entry-sock rayd-entry -\n",
	} {
		if !strings.Contains(dirs, want) {
			t.Errorf("no %q:\n%s", want, dirs)
		}
	}
}

// Root writes nothing else in the entry's units: what rayctl never writes
// is refused.
func TestRelayEntryPlanCheck(t *testing.T) {
	good := entryPlan(1<<30, "10.0.0.2")
	entry, sock, probe := deploy.UnitPath(deploy.RelayEntryUnit), deploy.UnitPath(deploy.RelayEntrySockUnit), deploy.UnitPath(deploy.RelayProbeUnit)
	for name, c := range map[string]struct{ path, old, new string }{
		"the spare's key to the entry":   {entry, "relay-entry/current.pem", "relay-entry/spare.pem"},
		"the bundle to the entry":        {entry, "relay-entry/current.pem", "relay.bundle"},
		"the key to the helper":          {sock, "relay-entry/entry.json", "relay-entry/current.pem"},
		"the key to rayd relay":          {probe, "relay-entry/entry.json", "relay-entry/current.pem"},
		"the entry as rayd":              {entry, "User=rayd-entry", "User=rayd"},
		"the entry as root":              {entry, "User=rayd-entry", "User=root"},
		"the helper as the entry":        {sock, "User=rayd-entry-sock", "User=rayd-entry"},
		"the entry without rayspa":       {entry, "Requisite=rayspa.service", "Requisite=rayd.service"},
		"a capability":                   {entry, "CapabilityBoundingSet=", "CapabilityBoundingSet=CAP_NET_ADMIN"},
		"loopback":                       {entry, "127.0.0.54 10.0.0.2", "127.0.0.54 127.0.0.1"},
		"a network":                      {entry, "127.0.0.54 10.0.0.2", "127.0.0.54 10.0.0.0/8"},
		"four resolvers":                 {entry, "127.0.0.54 10.0.0.2", "127.0.0.54 10.0.0.2 10.0.0.3 10.0.0.4 10.0.0.5"},
		"a resolver for the helper":      {sock, "IPAddressDeny=", "IPAddressAllow=127.0.0.53 127.0.0.54 10.0.0.2\nIPAddressDeny="},
		"another command":                {entry, "rayd relay-entry ", "rayd serve "},
		"a second command":               {sock, "relay-entry-sock -conf", "relay-entry-sock ; /bin/sh -conf"},
		"the helper writes elsewhere":    {sock, "ReadWritePaths=/run/raycontrol-entry", "ReadWritePaths=/etc"},
		"rayd relay writes elsewhere":    {probe, "ReadWritePaths=-/var/lib/raycontrol-entry", "ReadWritePaths=/etc"},
		"rayspa writes in /run/niko":     {deploy.UnitPath("rayspa.service"), "NoNewPrivileges=yes", "NoNewPrivileges=yes\nReadWritePaths=/run/niko/x"},
		"the entry's directory for all":  {deploy.RelayEntryTmpfiles, "/users 2750", "/users 2777"},
		"another directory in tmpfiles":  {deploy.RelayEntryTmpfiles, "d /run/raycontrol-entry", "d /etc/cron.d"},
		"the entry above rayspa's score": {entry, "OOMScoreAdjust=200", "OOMScoreAdjust=-900"},
	} {
		q := clonePlan(good)
		edit(t, &q, c.path, c.old, c.new)
		if err := q.Check(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	q := clonePlan(good)
	for i := range q.Users {
		if q.Users[i].Name == "rayd-entry" {
			q.Users[i].UID = perimeter.EntryUID + 5
		}
	}
	if err := q.Check(); err == nil {
		t.Error("the entry under a UID the relay's table does not hold back: accepted")
	}
}

// The resolvers the entry's unit must be let reach by name: private ones,
// not the public (allowed anyway), nor this host's own.
func TestEntryResolvers(t *testing.T) {
	var in []netip.Addr
	for _, s := range []string{"127.0.0.53", "127.0.0.1", "::1", "8.8.8.8", "10.1.2.3", "::ffff:192.168.1.1", "169.254.169.253", "fd00::53", "224.0.0.1", "0.0.0.0"} {
		in = append(in, netip.MustParseAddr(s))
	}
	var got []string
	for _, a := range deploy.EntryResolvers(in) {
		got = append(got, a.String())
	}
	if want := []string{"10.1.2.3", "192.168.1.1", "169.254.169.253", "fd00::53"}; !slices.Equal(got, want) {
		t.Errorf("%v, want %v", got, want)
	}
}

// The entry's limits: what rayspa and rayd relay leave, a quarter the
// helper's.
func TestRelayEntryMemory(t *testing.T) {
	for _, c := range []struct{ total, entry, sock int64 }{
		{256 * mib, 128 * mib, 96 * mib}, // the least
		{1024 * mib, 451*mib + 209715, 150*mib + 419430},
		{16384 * mib, 1024 * mib, 256 * mib}, // the most
	} {
		m := deploy.RelayMemoryOf(c.total)
		if d := m.Entry - c.entry; d < -mib || d > mib {
			t.Errorf("%d MiB: the entry %d, want about %d", c.total/mib, m.Entry, c.entry)
		}
		if d := m.EntrySock - c.sock; d < -mib || d > mib {
			t.Errorf("%d MiB: the helper %d, want about %d", c.total/mib, m.EntrySock, c.sock)
		}
	}
	for _, total := range []int64{64 * mib, 128 * mib, 256 * mib, 1 << 30} {
		if err := entryPlan(total).Check(); err != nil {
			t.Errorf("%d MiB: %v", total/mib, err)
		}
	}
	lines := strings.Split(unitFile(t, entryPlan(1<<30), deploy.RelayEntryUnit), "\n")
	if !slices.Contains(lines, "OOMScoreAdjust=200") || !slices.Contains(lines, "OOMPolicy=stop") {
		t.Errorf("the entry's memory lines: %v", lines)
	}
}

// What the entry leaves on the host lies under the paths uninstall and
// rayctl relay entry off remove.
func TestRelayEntryPaths(t *testing.T) {
	left := append([]string{deploy.RelayEntryDir}, deploy.RelayEntryLeft...)
	for _, p := range []string{deploy.RelayEntryConf, deploy.RelayEntryCert, deploy.RelayEntryUsers, deploy.RelayEntryPolicy, deploy.RelayEntryAttest, deploy.RelayEntryDest,
		deploy.RelayEntryLists, deploy.RelayEntryState} {
		if !slices.ContainsFunc(left, func(d string) bool { return p == d || strings.HasPrefix(p, d+string(filepath.Separator)) }) {
			t.Errorf("%s stays", p)
		}
	}
}
