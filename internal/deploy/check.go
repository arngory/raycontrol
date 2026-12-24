package deploy

import (
	"bytes"
	"errors"
	"fmt"
	"maps"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"

	"github.com/arngory/raycontrol/internal/nodeapply"
	"github.com/arngory/raycontrol/internal/nodeupdate"
	"github.com/arngory/raycontrol/internal/perimeter"
	"github.com/arngory/raycontrol/internal/render"
	"github.com/arngory/raycontrol/internal/store"
)

// Check is the last barrier before root installs a plan
// (spec/apply-plan-v1.md §2.2, §3.2): what root writes, whom it creates,
// what it starts, against a closed list of the node's layout
// (render.DefaultPaths, DefaultBinaries). Host.Apply checks every plan
// before it changes anything. The plans are rayctl's own (Build from
// checked inputs, RelayPlan): this catches Build, should it ever let
// through what rayd gave it.
//
// Files: the units of rayd, rayspa, niko-<name> and the relay's probe,
// the node's two update units and the relay's three, tmpfiles, polkit, two
// sysctl files, two firewall files; mode 0644 or 0755, nothing else (no
// setuid, setgid or sticky bit). Fixed files must be as rayctl writes
// them; units only have the lines of their templates; tmpfiles only
// directories under the data plane's runtime directory. Users: rayd,
// rayspa, niko-<name> with their UIDs, in niko-* groups only. Units: only
// those whose files the plan has, never an update service (its path unit
// starts it) nor the relay's recover unit (its boot does).
func (p Plan) Check() error {
	users := map[string]bool{}
	uids := map[int]bool{}
	for _, u := range p.Users {
		if err := checkUser(u); err != nil {
			return err
		}
		if users[u.Name] || uids[u.UID] {
			return fmt.Errorf("user %s or UID %d twice", u.Name, u.UID)
		}
		users[u.Name], uids[u.UID] = true, true
	}
	for _, u := range p.Users {
		for _, g := range u.ExtraGroups {
			if !strings.HasPrefix(g, "niko-") || !users[g] {
				return fmt.Errorf("user %s in group %q: only the plan's niko-* groups", u.Name, g)
			}
		}
	}
	for _, r := range p.HostPorts {
		if err := r.Check(); err != nil {
			return err
		}
	}
	firewall := map[string][]byte{}
	for _, f := range FirewallFiles(p.HostPorts) {
		firewall[f.Path] = f.Content
	}
	fixed := map[string]string{
		HardeningSysctl: sysctl,
		RelaySysctl:     relaySysctl,
		"/etc/polkit-1/rules.d/50-raycontrol.rules":     polkitRule,
		"/etc/systemd/system/" + nodeupdate.PathUnit:    updatePath,
		"/etc/systemd/system/" + nodeupdate.ServiceUnit: updateService,
		"/etc/systemd/system/" + nodeapply.PathUnit:     applyPath,
		"/etc/systemd/system/" + nodeapply.ServiceUnit:  applyService,
		"/etc/systemd/system/" + RelayUpdatePath:        relayUpdatePath,
		"/etc/systemd/system/" + RelayUpdateService:     relayUpdateService,
		"/etc/systemd/system/" + RelayRecover:           relayRecover,
		RelayEntryTmpfiles:                              relayEntryDirs,
	}
	files := map[string]bool{}
	for _, f := range p.Files {
		if files[f.Path] {
			return fmt.Errorf("%s twice", f.Path)
		}
		files[f.Path] = true
		if f.Mode != 0o644 && f.Mode != 0o755 {
			return fmt.Errorf("%s: mode %#o, want 0644 or 0755", f.Path, f.Mode)
		}
		var err error
		want, isFixed := fixed[f.Path]
		fw, isFirewall := firewall[f.Path]
		unit, isUnit := strings.CutPrefix(f.Path, "/etc/systemd/system/")
		switch {
		case isFixed:
			if string(f.Content) != want {
				err = errors.New("not as rayctl writes it")
			}
		case isFirewall:
			if !bytes.Equal(f.Content, fw) {
				err = errors.New("not the host ports'")
			}
		case f.Path == tmpfilesConf:
			err = checkTmpfiles(string(f.Content), users)
		case f.Path == UnitPath(DataSlice):
			err = checkSlice(string(f.Content))
		case isUnit && unitUser(unit) != "":
			err = checkUnit(unit, string(f.Content), users)
		default:
			err = errors.New("not a file raycontrol installs")
		}
		if err != nil {
			return fmt.Errorf("%s: %w", f.Path, err)
		}
	}
	seen := map[string]bool{}
	for _, u := range p.Units {
		switch {
		case seen[u]:
			return fmt.Errorf("unit %s twice", u)
		case u == nodeupdate.ServiceUnit || u == RelayUpdateService || u == nodeapply.ServiceUnit:
			return fmt.Errorf("unit %s: started by its path unit only", u)
		case u == RelayRecover:
			return fmt.Errorf("unit %s: run at boot only, by its condition", u)
		case !files["/etc/systemd/system/"+u]:
			return fmt.Errorf("unit %q: not one of the plan's files", u)
		}
		seen[u] = true
	}
	return nil
}

// tmpfilesConf is the plan's tmpfiles.d file.
const tmpfilesConf = "/etc/tmpfiles.d/raycontrol.conf"

// checkUser checks a system user of a plan: its name, UID and groups.
func checkUser(u SystemUser) error {
	want := map[string]int{"rayd": render.RaydUID, "rayspa": render.RayspaUID, render.GroupName("front"): render.FrontUID,
		entryUser: perimeter.EntryUID, entrySockUser: perimeter.AttestedUID}
	uid, fixed := want[u.Name]
	name, isService := strings.CutPrefix(u.Name, "niko-")
	switch {
	case fixed && u.UID != uid:
		return fmt.Errorf("user %s: UID %d, want %d", u.Name, u.UID, uid)
	case fixed:
	case !isService || store.CheckProcessName(name) != nil:
		return fmt.Errorf("user %q: not one of raycontrol's", u.Name)
	case u.UID < store.FirstServiceUID || u.UID > store.LastServiceUID:
		return fmt.Errorf("user %s: UID %d outside %d-%d", u.Name, u.UID, store.FirstServiceUID, store.LastServiceUID)
	}
	return nil
}

// unitUser is the user a unit of raycontrol's runs as, or "" for a unit
// that is not one Check takes (the update's units, the node's and the
// relay's, are fixed files).
func unitUser(unit string) string {
	switch unit {
	case "rayd.service", RelayProbeUnit:
		return "rayd"
	case "rayspa.service":
		return "rayspa"
	case RelayEntryUnit:
		return entryUser
	case RelayEntrySockUnit:
		return entrySockUser
	}
	name, ok := strings.CutSuffix(unit, ".service")
	if s, isService := strings.CutPrefix(name, "niko-"); ok && isService && (s == "front" || store.CheckProcessName(s) == nil) {
		return name
	}
	return ""
}

// unitDirs are the runtime and state directories a unit may have.
func unitDirs(unit string) (runtime, state string) {
	switch unit {
	case "rayd.service":
		return "raycontrol", "raycontrol"
	case "rayspa.service":
		return "rayspa", "rayspa"
	case RelayProbeUnit:
		return "rayd-relay", "rayd-relay"
	case RelayEntryUnit:
		return "rayd-relay-entry", ""
	case RelayEntrySockUnit:
		return "rayd-relay-entry-sock", "rayd-relay-entry-sock"
	}
	return strings.TrimPrefix(path.Join(render.DefaultPaths.Run, strings.TrimSuffix(strings.TrimPrefix(unit, "niko-"), ".service")), "/run/"), ""
}

// unitCommand is the kind of command a unit runs (commands).
func unitCommand(unit string) string {
	switch {
	case unit == "niko-front.service":
		return "front"
	case strings.HasPrefix(unit, "niko-"):
		return "service"
	}
	return unit
}

// commands are the binaries and subcommands each kind of unit may start
// (ExecStart's first two words), as Build and RelayPlan write them.
var commands = map[string][]string{
	"rayd.service":     {DefaultBinaries.Rayd + " serve"},
	"rayspa.service":   {DefaultBinaries.Rayspa + " run"},
	RelayProbeUnit:     {DefaultBinaries.Rayd + " relay"},
	RelayEntryUnit:     {DefaultBinaries.Rayd + " relay-entry"},
	RelayEntrySockUnit: {DefaultBinaries.Rayd + " relay-entry-sock"},
	"front":            {DefaultBinaries.NikoServer + " front"},
	"service": {DefaultBinaries.Xray + " run", DefaultBinaries.Rayd + " site", DefaultBinaries.Rayd + " naive", DefaultBinaries.Rayd + " xhttp",
		DefaultBinaries.NikoServer + " backend", DefaultBinaries.Slipstream + " --front-socket"},
}

// relayCopies are root's files a relay's units copy in: the bundle, and
// for the entry its settings, its certificate and its key; the spare's key
// goes to none.
var relayCopies = map[string][]string{
	"rayspa.service":   {RelayBundle},
	RelayProbeUnit:     {RelayBundle, RelayEntryConf},
	RelayEntryUnit:     {RelayEntryConf, RelayEntryCert},
	RelayEntrySockUnit: {RelayEntryConf},
}

// execWord is a word of a command line: what systemd would neither split
// nor expand (no ;, quotes, $, \, %).
var execWord = regexp.MustCompile(`^[A-Za-z0-9_./:,=+@-]+$`)

// words reports whether each of f is one execWord.
func words(f []string) bool {
	return !slices.ContainsFunc(f, func(w string) bool { return !execWord.MatchString(w) })
}

// hardeningLines are the hardening block's settings, each wanted once in
// every unit, with its value.
var hardeningLines = func() map[string]string {
	m := map[string]string{}
	for _, l := range strings.Split(strings.TrimSpace(hardening), "\n") {
		k, v, _ := strings.Cut(l, "=")
		m[k] = v
	}
	return m
}()

// under reports whether p is a clean absolute path below dir.
func under(p, dir string) bool {
	return path.IsAbs(p) && path.Clean(p) == p && strings.HasPrefix(p, dir+"/") && token(p)
}

// checkUnit checks a unit file of a plan line by line against the
// templates of Build and RelayPlan: only their settings, with values of
// their forms, the user its name says, the hardening block whole.
func checkUnit(unit, content string, users map[string]bool) error {
	user := unitUser(unit)
	runtimeDir, stateDir := unitDirs(unit)
	isNiko := strings.HasPrefix(unit, "niko-")
	service := strings.TrimSuffix(strings.TrimPrefix(unit, "niko-"), ".service")
	rendered := render.DefaultPaths.Rendered
	oneOf := func(v string, ok ...string) bool { return slices.Contains(ok, v) }
	fieldsOf := func(v string, ok func(string) bool) bool {
		f := strings.Split(v, " ")
		return len(f) > 0 && !slices.ContainsFunc(f, func(s string) bool { return !ok(s) })
	}
	group := func(g string) bool { return strings.HasPrefix(g, "niko-") && users[g] }
	afterUnit := func(u string) bool {
		return oneOf(u, "network-online.target", "rayd.service", "rayspa.service", "nftables.service", "firewalld.service", "ufw.service", RelayProbeUnit, RelayEntrySockUnit) ||
			strings.HasPrefix(u, "niko-") && unitUser(u) != ""
	}
	// rayspa's ordering (R4-40) is these lines exactly; no other unit has
	// them.
	early := unit == "rayspa.service"
	earlyAfterLine := strings.Join(append(slices.Clone(earlyAfter), rayspaAfter...), " ")
	caps := func(v string) bool {
		return v == "" || v == "CAP_NET_BIND_SERVICE" && isNiko || v == "CAP_NET_ADMIN" && unit == "rayspa.service"
	}
	var copies [][2]string // user, destination of each copy
	var execStart, oom string
	check := map[string]map[string]func(string) bool{
		"[Unit]": {
			"Description": func(string) bool { return true },
			// rayspa before the interfaces come up (R4-40), every other
			// unit after the network.
			"Wants": func(v string) bool {
				return v == map[bool]string{true: "network-pre.target", false: "network-online.target"}[early]
			},
			"DefaultDependencies": func(v string) bool { return early && v == "no" },
			"Before":              func(v string) bool { return early && v == "network-pre.target shutdown.target" },
			"Conflicts":           func(v string) bool { return early && v == "shutdown.target" },
			"After": func(v string) bool {
				if early {
					return v == earlyAfterLine
				}
				return fieldsOf(v, afterUnit)
			},
			"StartLimitIntervalSec": func(v string) bool { return v == "0" },
			"ConditionPathExists":   func(v string) bool { return under(v, rendered) },
			"PartOf":                func(v string) bool { return relayUnit(unit) && v == "rayspa.service" },
			"Requisite":             func(v string) bool { return relayUnit(unit) && v == "rayspa.service" },
		},
		"[Service]": {
			"User":                func(v string) bool { return v == user },
			"Group":               func(v string) bool { return v == user },
			"SupplementaryGroups": func(v string) bool { return fieldsOf(v, group) },
			// The unit's command, by its binary and subcommand; words only
			// (no ;, quotes, $ or \ for systemd to split or expand).
			"ExecStart": func(v string) bool {
				execStart = v
				f := strings.Split(v, " ")
				return len(f) >= 2 && slices.Contains(commands[unitCommand(unit)], f[0]+" "+f[1]) && words(f)
			},
			// Only rayd's credential copy: from the unit's own rendered
			// directory (rayd's files), or the relay's bundle (root's) for
			// the relay's two units.
			"ExecStartPre": func(v string) bool {
				f := strings.Split(v, " ")
				if len(f) != 7 || f[0] != "+"+DefaultBinaries.Rayd || f[1] != CredentialCommand || !words(f) {
					return false
				}
				anchor, rel, owner, dst := f[2], f[3], f[4], f[6]
				src := path.Join(anchor, rel)
				// Clean paths only: a destination ending in /.. or /. is
				// refused here, not at the start (rayd credential would).
				if path.IsAbs(rel) || path.Clean(rel) != rel || strings.HasPrefix(rel, "../") || path.Clean(anchor) != anchor || path.Clean(dst) != dst {
					return false
				}
				switch anchor {
				case renderedAnchor(render.DefaultPaths):
					if !isNiko || owner != renderedOwner || path.Dir(src) != path.Join(rendered, service) {
						return false
					}
				case path.Dir(RelayBundle):
					if owner != bundleOwner || !slices.Contains(relayCopies[unit], src) {
						return false
					}
				default:
					return false
				}
				copies = append(copies, [2]string{f[5], dst})
				return true
			},
			// An Xray unit's roots (render.Paths.TLSRootsEnv): the file
			// of its own rendered directory and SSL_CERT_DIR=/dev/null,
			// after its ExecStart.
			"Environment": func(v string) bool {
				return isNiko && strings.HasPrefix(execStart, DefaultBinaries.Xray+" ") &&
					slices.Contains(render.Paths{Rendered: rendered}.TLSRootsEnv(service), v)
			},
			"RuntimeDirectory":     func(v string) bool { return v == runtimeDir },
			"RuntimeDirectoryMode": func(v string) bool { return oneOf(v, "0700", "0710", "0755") },
			"StateDirectory":       func(v string) bool { return stateDir != "" && v == stateDir },
			"StateDirectoryMode":   func(v string) bool { return oneOf(v, "0700", "0711") },
			"ReadWritePaths": func(v string) bool {
				switch unit {
				case RelayProbeUnit:
					return v == "-"+RelayEntryData
				case RelayEntrySockUnit:
					return v == relayEntryRun
				}
				return isNiko && under(v, render.DefaultPaths.Run)
			},
			"InaccessiblePaths":     func(v string) bool { return strings.HasPrefix(v, "-") && under(v[1:], rendered) },
			"UMask":                 func(v string) bool { return oneOf(v, "0007", "0027") },
			"AmbientCapabilities":   caps,
			"CapabilityBoundingSet": caps,
			"RestrictAddressFamilies": func(v string) bool {
				return fieldsOf(v, func(f string) bool { return oneOf(f, "AF_UNIX", "AF_INET", "AF_INET6", "AF_NETLINK") })
			},
			"IPAddressDeny": func(v string) bool { return v == strings.TrimPrefix(denyLocal, "IPAddressDeny=") },
			"IPAddressAllow": func(v string) bool {
				return unit == RelayEntryUnit && checkEntryAllow(v) || oneOf(v, "127.0.0.1", strings.TrimPrefix(stubAllow, "IPAddressAllow="))
			},
			"PrivateNetwork": func(v string) bool { return v == "yes" },
			// The unit's memory (docs/spec/memory-v1.md §4): shares of the
			// host's, the data units in their slice, the OOM score of its
			// kind (checked once ExecStart is known, below).
			"Slice":          func(v string) bool { return v == DataSlice && !controlUnit(unit) && isNiko },
			"MemoryMax":      validShare,
			"MemoryHigh":     validShare,
			"OOMPolicy":      func(v string) bool { return v == "stop" },
			"OOMScoreAdjust": func(v string) bool { oom = v; return true },
			// rayspa's ready (rayspaReady).
			"Type":            func(v string) bool { return unit == "rayspa.service" && v == "notify" },
			"NotifyAccess":    func(v string) bool { return unit == "rayspa.service" && v == "main" },
			"TimeoutStartSec": func(v string) bool { return unit == "rayspa.service" && v == "30s" },
		},
		"[Install]": {
			"WantedBy": func(v string) bool {
				return v == "multi-user.target" || relayUnit(unit) && v == "rayspa.service"
			},
		},
	}
	for k, v := range hardeningLines {
		check["[Service]"][k] = func(got string) bool { return got == v }
	}
	once := map[string]int{}
	section := ""
	for i, l := range strings.Split(content, "\n") {
		switch {
		case strings.ContainsFunc(l, unicode.IsControl) || strings.ContainsAny(l, `%\`) && !memoryShareLine(l):
			return fmt.Errorf("line %d: a control character, a specifier or a continuation", i+1)
		case l == "" || strings.HasPrefix(l, "# Generated by raycontrol"):
			continue
		case check[l] != nil:
			section = l
			continue
		}
		k, v, _ := strings.Cut(l, "=")
		ok := check[section][k]
		if ok == nil || !ok(v) {
			return fmt.Errorf("line %d: %q is not in the unit's template", i+1, l)
		}
		once[k]++
	}
	for _, k := range slices.Concat([]string{"User", "Group", "ExecStart"}, slices.Collect(maps.Keys(hardeningLines))) {
		if once[k] != 1 {
			return fmt.Errorf("%s %d times, want once", k, once[k])
		}
	}
	if early {
		for _, k := range []string{"DefaultDependencies", "Before", "Conflicts", "After"} {
			if once[k] != 1 {
				return fmt.Errorf("rayspa's %s %d times, want once", k, once[k])
			}
		}
	}
	if once["OOMScoreAdjust"] == 1 && oom != strconv.Itoa(oomScore(unit, execStart)) {
		return fmt.Errorf("OOMScoreAdjust=%s: not the score of its kind", oom)
	}
	for _, k := range []string{"RuntimeDirectory", "StateDirectory", "SupplementaryGroups", "Slice", "MemoryMax", "MemoryHigh", "OOMPolicy", "OOMScoreAdjust"} {
		if once[k] > 1 {
			return fmt.Errorf("%s %d times", k, once[k])
		}
	}
	if !users[user] {
		return fmt.Errorf("its user %s is not the plan's", user)
	}
	// A copy is for the unit's own user, into its own runtime directory.
	for _, c := range copies {
		if c[0] != user || once["RuntimeDirectory"] != 1 || path.Dir(c[1]) != path.Join("/run", runtimeDir) || !token(path.Base(c[1])) {
			return fmt.Errorf("a credential for %s at %s: not the unit's user and runtime directory", c[0], c[1])
		}
	}
	return nil
}

// checkTmpfiles checks the tmpfiles.d file of a plan: only directories
// (d) of the data plane's runtime directory and one level below it, with
// the modes and owners Build gives them. A d line also sets the mode and
// owner of a directory that is there: whose a directory becomes is
// checked against its name. The front's group is the plan's too: one
// systemd-tmpfiles does not find fails the apply (the install of REALITY
// alone did, up to v0.27.0).
func checkTmpfiles(content string, users map[string]bool) error {
	run := render.DefaultPaths.Run
	front := render.GroupName("front")
	for i, l := range strings.Split(content, "\n") {
		if l == "" || i == 0 && l == "# Generated by raycontrol." {
			continue
		}
		f := strings.Split(l, " ")
		ok := len(f) == 6 && f[0] == "d" && f[5] == "-" && !strings.ContainsAny(l, `%\`) && !strings.ContainsFunc(l, unicode.IsControl)
		if ok && f[1] == run {
			ok = f[2] == "0755" && f[3] == "root" && f[4] == "root"
		} else if ok {
			ok = under(f[1], run) && path.Dir(f[1]) == run && f[2] == "2750"
			base := path.Base(f[1])
			api, isAPI := strings.CutSuffix(base, "-api")
			in, isIn := strings.CutSuffix(base, "-in")
			switch {
			case isAPI: // Xray's API socket: the service's, rayd's group
				ok = ok && f[3] == render.GroupName(api) && users[f[3]] && f[4] == "rayd"
			case isIn: // what the front passes: the service's, the front's group
				ok = ok && f[3] == render.GroupName(in) && users[f[3]] && f[4] == front && users[front]
			default: // DoH's socket: rayd's, the front's group; no unit's runtime directory
				ok = ok && store.CheckProcessName(base) == nil && !users[render.GroupName(base)] && f[3] == "rayd" && f[4] == front && users[front]
			}
		}
		if !ok {
			return fmt.Errorf("line %d: %q: only directories of %s", i+1, l, run)
		}
	}
	return nil
}
