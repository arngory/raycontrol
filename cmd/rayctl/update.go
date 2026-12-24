package main

import (
	"bufio"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"math"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"syscall"
	"time"

	"connectrpc.com/connect"

	"github.com/arngory/raycontrol/internal/deploy"
	nodev1 "github.com/arngory/raycontrol/internal/gen/raycontrol/node/v1"
	"github.com/arngory/raycontrol/internal/node"
	"github.com/arngory/raycontrol/internal/nodeupdate"
	"github.com/arngory/raycontrol/internal/release"
	"github.com/arngory/raycontrol/internal/store"
)

// previousDir keeps the binaries an update replaced, for rollback; root
// only, removed with the install journal at uninstall.
var previousDir = filepath.Join(deploy.JournalDir, "previous")

// updateStageEnv names the update's staging directory for the rayctl it
// installed: that rayctl's apply installs what the release brings and the
// rayctl that ran the update did not know (release.Extract).
const updateStageEnv = "RAYCONTROL_UPDATE_STAGE"

// The handoff (docs/RELEASE.md): the rayctl on the node verifies a newer
// release and hands the update to that release's own rayctl, which knows
// its archive and how to install it. The child learns the version it
// updates from (updateFromEnv), and does not hand over again
// (handoffEnv).
const (
	updateFromEnv = "RAYCONTROL_UPDATE_FROM"
	handoffEnv    = "RAYCONTROL_UPDATE_HANDOFF"
	// noRelaysEnv is -no-relays, for the release's rayctl: the one that
	// updates notes the update (noteUpdate), and the handoff's command
	// line is frozen.
	noRelaysEnv = "RAYCONTROL_UPDATE_NO_RELAYS"
)

// releaseKey checks releases: release.PubKey (a test build may take
// another, testkey.go).
var releaseKey = release.PubKey

// handsOff reports whether this rayctl hands the update to the release's
// own: a release newer than the node, a rayctl of another version than
// this one, not already handed over, not refused (-no-handoff).
//
// Nor a target before overlapSince over a node that names no release (a
// dev build): that release's rayctl would not renew what its rayd never
// finishes (renewForOlder, R4-43); this one does, as for going back.
func handsOff(refused bool, target, installed string) bool {
	return os.Getenv(handoffEnv) != "1" && !refused && target != version && release.Newer(target, installed) &&
		(!beforeOverlap(target) || release.IsRelease(installed))
}

// installedVersion is the version on the node: this rayctl's, or, in an
// update handed over to it, the one of the rayctl that handed it over.
func installedVersion() string {
	if os.Getenv(handoffEnv) != "1" {
		return version
	}
	v := os.Getenv(updateFromEnv)
	if v == "" || len(v) > 40 || strings.Trim(v, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789.-+") != "" {
		return version
	}
	return v
}

// nodeBinaries are the installed binaries by archive name.
var nodeBinaries = map[string]string{
	"rayd":        deploy.DefaultBinaries.Rayd,
	"rayspa":      deploy.DefaultBinaries.Rayspa,
	"rayctl":      "/usr/local/bin/rayctl",
	"xray":        deploy.DefaultBinaries.Xray,
	"niko-server": deploy.DefaultBinaries.NikoServer,
	// v0.16.0: installed by this apply when an older rayctl updates
	// (updateStageEnv), whose list lacks it.
	"slipstream-server": deploy.DefaultBinaries.Slipstream,
}

// update replaces the node's binaries with a verified release, restarts
// what runs them and applies the new version's deployment; if the node does
// not come back healthy, the previous binaries return (R4-12).
func (c *cli) update(ctx context.Context, args []string) (err error) {
	fs := flag.NewFlagSet("update", flag.ContinueOnError)
	want := fs.String("version", "latest", "release to install: latest or vX.Y.Z (an older one only when named)")
	check := fs.Bool("check", false, "only say whether a newer release exists")
	from := fs.String("from", "", "directory with SHA256SUMS, SHA256SUMS.minisig, SHA256SUMS.mldsa65 (from v0.38.0) and the archive, downloaded by hand (verified the same way)")
	yes := fs.Bool("yes", false, "do not ask")
	force := fs.Bool("force", false, "install even if the release is not newer")
	rollback := fs.Bool("rollback", false, "put back the binaries the last update replaced")
	noCarry := fs.Bool("no-carry", false, "with -rollback: put the database copy back as it is, without what was revoked since (when the current database cannot be read); "+
		"where the database stays, give no new credentials to the users of devices revoked with -overlap")
	local := fs.String("local", "", "binaries from this directory, not verified: for tests only")
	noHandoff := fs.Bool("no-handoff", false, "update with this rayctl, not the release's own (when the new one cannot run here)")
	request := fs.Bool("request", false, "run the update the node asked for (raycontrol-update.service: spec/node-update-v1.md)")
	requestEnded := fs.Bool("request-ended", false, "mark an update by request whose runner was killed as failed (the unit's ExecStopPost)")
	requestRecover := fs.Bool("request-recover", false, "roll back a relay's update by its exit's word that did not end (raycontrol-relay-recover.service, at boot)")
	noRelays := fs.Bool("no-relays", false, "the relays in front of the node do not follow this update (spec/relay-update-remote-v1.md)")
	if err := fs.Parse(args); err != nil {
		return errUsage
	}
	// -check only says; a rollback changes the host (and takes the lock).
	if *check && *rollback {
		return errUsage
	}
	if fs.NArg() > 0 {
		return c.updatePolicy(ctx, fs.Args())
	}
	installed := installedVersion()
	if err := needRoot(); err != nil {
		return err
	}
	// The request goes whatever this node is (rayd's word is checked
	// there): left in place, the path unit would fire again and again. A
	// relay's runner is its own (update_relay_request.go).
	switch {
	case *requestEnded:
		return hostRequests().ended()
	case *requestRecover:
		return hostRequests().recover()
	case *request:
		return hostRequests().take()
	}
	opts := updateOpts{want: *want, from: *from, local: *local, check: *check, yes: *yes, force: *force, noHandoff: *noHandoff}
	switch host, err := updateHost(deploy.DB, deploy.RelayBundle, relayUnitFile); {
	case err != nil:
		return err
	case host == relayHost:
		// A relay's own update (spec/node-update-v1.md §5): the same
		// release, verification and handoff, the relay's install.
		return c.updateRelay(ctx, opts, *rollback, installed)
	}
	if !*check {
		what := "update"
		if *rollback {
			what = "rollback"
		}
		if err := takeUpdateLock(what, 0); err != nil {
			return err
		}
	}
	if *rollback {
		carry := carryMust
		if *noCarry {
			carry = carrySkip
		}
		to, _ := os.ReadFile(filepath.Join(previousDir, "VERSION")) //nolint:gosec // G304: a fixed path
		if err := c.rollbackUpdate(ctx, *yes, carry); err != nil {
			return err
		}
		noteRollback(nodeupdate.StatusFile, installed, strings.TrimSpace(string(to)))
		return nil
	}
	if os.Getenv(handoffEnv) == "1" {
		fmt.Printf("rayctl %s updates the node, handed over by the rayctl of %s\n", version, installed)
	}
	// For an update by request: how it ended, in the file the runner
	// gave (frozen, docs/RELEASE.md), unless the release's rayctl did it.
	var (
		newVersion      string
		touched, handed bool
	)
	if res := os.Getenv(nodeupdate.ResultEnv); res != "" && !*check {
		defer func() {
			if !handed {
				writeResult(res, err, touched, installed, newVersion)
			}
		}()
	}

	// Services the new version leaves out, before anything changes and
	// before the handoff: the operator's -force is this rayctl's to give,
	// and it passes it on (review of apply-plan-v1). Said with -check.
	handedFrom := ""
	if os.Getenv(handoffEnv) == "1" {
		handedFrom = installed
	}
	misnamedFirst := func(to string) error {
		if !leavesOut(to) {
			return nil
		}
		names := c.misnamed(ctx)
		if *check {
			if len(names) > 0 {
				fmt.Println("warning:", strings.Join(names, ", ")+":", misnamedAdvice)
			}
			return nil
		}
		return misnamedUpdate(os.Stdout, names, *force, os.Getenv(nodeupdate.ResultEnv) != "", handedFrom)
	}

	// An update by hand goes where rayd reads the updates by request's
	// (spec/relay-update-remote-v1.md §11 p. 1): the exit names the release
	// it put in to its relays, unless -no-relays, and one that did not hold
	// is held. The rayctl that did it notes it, as with writeResult; one
	// that hands it over passes -no-relays on.
	if os.Getenv(nodeupdate.ResultEnv) == "" && !*check {
		skip := skipRelays(*noRelays)
		started := time.Now().UTC()
		defer func() {
			if touched && !handed {
				noteUpdate(nodeupdate.StatusFile, err, installed, newVersion, skip, started)
			}
		}()
	}

	// Root's swap setting, which the release's apply would refuse once the
	// binaries changed: said before anything does (a rollback's older
	// rayctl does not read it).
	if !*check {
		if _, err := deploy.ReadDataSwap(memorySettingsFile); err != nil {
			return fmt.Errorf("%w; nothing was changed", err)
		}
	}
	stage, err := newStage()
	if err != nil {
		return err
	}
	defer func() { _ = os.RemoveAll(stage) }()
	s, err := c.stageRelease(ctx, opts, stage, installed, nodeBinaries, misnamedFirst)
	newVersion, handed = s.version, s.handed
	if err != nil || s.done {
		return err
	}
	if !*yes {
		fmt.Printf("Update raycontrol %s to %s? rayd, rayspa and the data plane restart; clients reconnect and send SPA again. Type yes to go on: ",
			installed, newVersion)
		answer, _ := bufio.NewReader(os.Stdin).ReadString('\n')
		if strings.TrimSpace(answer) != "yes" {
			return errors.New("not confirmed")
		}
	}

	// The binaries now in place go aside first: rollback needs no network.
	if err := os.RemoveAll(previousDir); err != nil {
		return err
	}
	if err := os.MkdirAll(previousDir, 0o700); err != nil {
		return err
	}
	for name, dst := range nodeBinaries {
		if b, err := os.ReadFile(dst); err == nil { //nolint:gosec // G304: fixed paths
			if err := os.WriteFile(filepath.Join(previousDir, name), b, 0o600); err != nil { //nolint:gosec // G703: fixed paths; b is what goes in them
				return err
			}
		}
	}
	if err := keepRayspaUnit(previousDir); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(previousDir, "VERSION"), []byte(installed+"\n"), 0o600); err != nil {
		return err
	}
	// The data-plane units that run now: after the update each must run
	// again. Taken before rayd stops: rayd restarts the units whose config
	// changed when it starts, and one the new niko-server refuses would be
	// in auto-restart, not active, by the time the update looked (review).
	before := activeDataPlane()
	// The database too, as it is with rayd stopped: the new version may
	// migrate it, and the old one must not run on the new schema (Q-2). The
	// data plane runs on meanwhile; the perimeter keeps its table.
	touched = true
	since := time.Now().Unix() // what rayd audits from here on is the update's
	// Going back to a rayd before v0.31.0 (-version, -from, -local) renews
	// the users of rotations a revocation with overlap began, which that
	// rayd would never finish (R4-43); one that cannot does not go back.
	renewed, err := localNode.stopForInstall(ctx, newVersion, updateActor(opts, newVersion))
	if err != nil {
		return err
	}
	if len(renewed) > 0 {
		fmt.Print(renewedForOlderText(newVersion, renewed))
	}

	if err := stageRayspaUnit(stage); err != nil {
		return c.failUpdate(ctx, fmt.Errorf("staging rayspa's unit: %w", err), before)
	}
	if err := localNode.install(stage); err != nil {
		return c.failUpdate(ctx, fmt.Errorf("installing: %w", err), before)
	}
	// Restart and rollback each get their own time, whatever the download
	// took.
	rctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), restartTimeout)
	defer cancel()
	if err := c.restartNode(rctx, newVersion, stage, before); err != nil {
		return c.failUpdate(ctx, err, before)
	}
	fmt.Printf("raycontrol %s is running; the previous binaries are kept for rayctl update -rollback\n", newVersion)
	c.belowDefaults(ctx)
	c.renewedAtUpdate(ctx, since)
	return nil
}

// renewedAtUpdate says how many users the new rayd's migration gave new
// credentials, as a revocation now does (R4-36, the step of schema 14):
// its audit lines since the update began. Nothing when there are none,
// or when the audit cannot be read.
func (c *cli) renewedAtUpdate(ctx context.Context, since int64) {
	const limit = 1000 // the most ListAudit gives
	r, err := c.c.ListAudit(ctx, connect.NewRequest(&nodev1.ListAuditRequest{Limit: limit}))
	if err != nil {
		return
	}
	fmt.Print(renewedText(r.Msg.Entries, since, limit))
}

// renewedText counts the user.renew:revoked-before lines at since or
// later in entries (newest first, at most limit of them).
func renewedText(entries []*nodev1.AuditEntry, since int64, limit int) string {
	n := 0
	for _, e := range entries {
		if e.Time < since {
			break
		}
		if e.Action == "user.renew:revoked-before" {
			n++
		}
	}
	if n == 0 {
		return ""
	}
	count := fmt.Sprintf("%d users have", n)
	switch {
	case len(entries) >= limit && entries[len(entries)-1].Time >= since:
		count = fmt.Sprintf("at least %d users have", n) // the update's oldest lines are past the list
	case n == 1:
		count = "1 user has"
	}
	return count + " new credentials: each had a device revoked before v0.27.0 (audit user.renew:revoked-before).\n" +
		"Their other devices reconnect by themselves at their next connection check, within about 10 minutes.\n"
}

// belowDefaults says which services keep modes weaker than a new one of
// their kind gets: an update leaves them as they were (their clients may
// not do more), and only the operator knows when to change them.
func (c *cli) belowDefaults(ctx context.Context) {
	r, err := c.c.ListServices(ctx, connect.NewRequest(&nodev1.ListServicesRequest{}))
	if err != nil {
		return
	}
	for _, s := range r.Msg.Services {
		for _, line := range weakerModes(s.Kind, s.SettingsJson) {
			fmt.Printf("service %s: %s\n", s.Name, line)
		}
	}
}

// weakerModes lists what a DNS tunnel keeps below a new one's modes
// (provision.CreateService): dnstt auth required, both seal optional,
// masterdns auth optional.
func weakerModes(kind, settings string) []string {
	if kind != "dnstt" && kind != "masterdns" {
		return nil
	}
	var st struct {
		Auth string `json:"auth"`
		Seal string `json:"seal"`
	}
	_ = json.Unmarshal([]byte(settings), &st)
	var out []string
	switch {
	case kind == "dnstt" && st.Auth != "required":
		out = append(out, fmt.Sprintf("auth %s, a new dnstt service has required (rayctl service set <name> auth=required once its clients sign)", cmp.Or(st.Auth, "off")))
	case kind == "masterdns" && cmp.Or(st.Auth, "off") == "off":
		out = append(out, "auth off, a new masterdns service has optional (rayctl service set <name> auth=optional)")
	}
	if cmp.Or(st.Seal, "off") == "off" {
		out = append(out, "seal off, a new service has optional (rayctl service set <name> seal=optional)")
	}
	return out
}

// handoff runs the update with the release's own rayctl: the verified
// release goes to the staging directory as published (SHA256SUMS, its
// signature, the archive), rayctl out of the archive beside it, and that
// rayctl updates from there (update -from: it verifies the release again,
// with its own key, and reads the archive with its own code). handed is
// false when the new rayctl did not start at all (a noexec mount, another
// architecture): the caller updates as before. yes and force are the
// operator's, passed on (force: misnamed services, the only thing it
// changes for a newer release).
//
// The child is not bound to this command's context: the time the download
// had must not cut its restart or its rollback. Ctrl-C reaches it as part
// of the terminal's process group and stops it as it would stop this one;
// this one stays to clean up.
func handoff(r release.Release, stage, installed, host string, yes, force bool) (handed bool, err error) {
	// A directory of its own: if the release's rayctl does not run, this
	// one extracts the release into the stage.
	dir := filepath.Join(stage, "handoff")
	if err := os.Mkdir(dir, 0o700); err != nil {
		return false, err
	}
	files := map[string][]byte{"SHA256SUMS": r.Sums, "SHA256SUMS.minisig": r.Sig, release.Archive(runtime.GOARCH): r.Archive}
	for name, b := range files {
		if len(b) == 0 {
			return false, fmt.Errorf("no %s", name)
		}
		if err := os.WriteFile(filepath.Join(dir, name), b, 0o600); err != nil {
			return false, err
		}
	}
	// The second signature when the release has it: its rayctl, or an older
	// one, takes a directory without it for a release without it.
	if r.Second != nil {
		if err := os.WriteFile(filepath.Join(dir, release.SecondSig), r.Second, 0o600); err != nil {
			return false, err
		}
	}
	bin := filepath.Join(dir, "rayctl")
	if err := release.ExtractFile(r.Archive, "rayctl", bin); err != nil {
		return false, err
	}
	args := []string{"update", "-from", dir, "-version", r.Version}
	if yes {
		args = append(args, "-yes")
	}
	if force {
		args = append(args, "-force")
	}
	cmd := exec.Command(bin, args...) //nolint:gosec // G204: the verified release's rayctl
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	cmd.Env = append(os.Environ(), handoffEnv+"=1", updateFromEnv+"="+installed)
	fmt.Printf("release %s verified: its own rayctl updates the %s\n", r.Version, cmp.Or(host, "node"))
	if err := cmd.Start(); err != nil {
		return false, err
	}
	// Ctrl-C stops the child, which started with the signal's default;
	// this one stays to clean up after it.
	signal.Ignore(os.Interrupt)
	defer signal.Reset(os.Interrupt)
	// A relay's update by its exit's word (spec/relay-update-remote-v1.md
	// §4.3): the unit's stop sends SIGTERM to every process of it, and the
	// release's rayctl takes it and puts the relay back; this one waits
	// for that end, or the runner would find it gone with no outcome yet.
	if host == "relay" && os.Getenv(nodeupdate.ResultEnv) != "" {
		_, stop := catchSignals()
		defer stop()
	}
	if err := cmd.Wait(); err != nil {
		return true, fmt.Errorf("the update by the rayctl of %s: %w", r.Version, err)
	}
	return true, nil
}

// installBinaries puts the staged binaries in place: the control plane in
// /usr/local/bin, already in the install journal; the data plane through
// the journal (an older install may not have it yet).
func installBinaries(stage string) error {
	h, err := journaledHost()
	if err != nil {
		return err
	}
	// The data first: rayd reads the AS database when it changes.
	if err := installData(h, stage); err != nil {
		return err
	}
	for name, dst := range nodeBinaries {
		src := filepath.Join(stage, name)
		if _, err := os.Stat(src); err != nil { //nolint:gosec // G703: a stage in the journal's directory (apply checks one from the environment), fixed names
			continue
		}
		// The data plane's (deploy.DataPlaneDir): by the host, with its
		// owner and mode. A new transport's binary is one more entry in
		// nodeBinaries (TestArchiveMembersInstalled).
		if filepath.Dir(dst) == deploy.DataPlaneDir {
			if _, err := h.InstallBinary(src, dst); err != nil {
				return err
			}
			continue
		}
		if err := placeBinary(src, dst); err != nil {
			return err
		}
	}
	// rayspa's unit with its binary: the update stages the new one, the
	// rollback has the one the update replaced. Without it a restart that
	// fails before rayctl apply would leave a rayspa of one version under
	// the unit of another: an old one under Type=notify never says it is
	// ready, is stopped after 30 s and starts again, its first table
	// (empty, in that version) each time taking every grant with it.
	if b, err := os.ReadFile(filepath.Join(stage, rayspaUnitName)); err == nil { //nolint:gosec // G304: our staging directory
		f := deploy.File{Path: rayspaUnitPath, Mode: 0o644, Content: b}
		changed, err := h.WriteFile(f)
		if err != nil {
			return err
		}
		if changed {
			fmt.Println("installed", f.Path)
			if err := run("systemctl", "daemon-reload"); err != nil {
				return err
			}
		}
	}
	return nil
}

// rayspaUnitName is rayspa's unit in a staging directory and in
// previousDir; rayspaUnitPath is where it runs from.
const (
	rayspaUnitName = "rayspa.service"
	rayspaUnitPath = "/etc/systemd/system/rayspa.service"
)

// stageRayspaUnit puts the unit of the rayspa staged into dir, from the
// deployment of this rayctl (the release's), when the node has a rayspa
// (not rayd serve -supervise). keepRayspaUnit keeps the one in place for a
// rollback the same way.
func stageRayspaUnit(dir string) error {
	if _, err := os.Stat(rayspaUnitPath); err != nil {
		return nil
	}
	return os.WriteFile(filepath.Join(dir, rayspaUnitName), deploy.RayspaUnit(deploy.DefaultBinaries).Content, 0o600)
}

func keepRayspaUnit(dir string) error {
	b, err := os.ReadFile(rayspaUnitPath)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, rayspaUnitName), b, 0o600) //nolint:gosec // G703: the stage, a fixed name; b is what goes in it
}

// placeBinary puts the binary src at dst: written next to it, then renamed
// (a running binary is never written over), its SELinux label restored.
func placeBinary(src, dst string) error {
	b, err := os.ReadFile(src) //nolint:gosec // G304: our staging directory
	if err != nil {
		return err
	}
	tmp := dst + ".raycontrol-new"
	if err := os.WriteFile(tmp, b, 0o755); err != nil { //nolint:gosec // G306: executables
		return err
	}
	if err := os.Rename(tmp, dst); err != nil {
		return err
	}
	if _, err := exec.LookPath("restorecon"); err == nil {
		_ = commandApart("restorecon", dst).Run() // apart from the terminal, as a rollback runs it
	}
	fmt.Println("installed", dst)
	return nil
}

// restartNode restarts the control plane, applies the deployment of the
// binaries now installed, restarts the perimeter and the data plane, and
// checks that the node answers with the expected version.
func (c *cli) restartNode(ctx context.Context, want, stage string, before []string) error {
	if err := run("systemctl", "restart", "rayd.service"); err != nil {
		return err
	}
	if err := c.waitRayd(ctx, want); err != nil {
		return err
	}
	// The rayctl now installed applies: its deployment may differ.
	apply := exec.CommandContext(ctx, "/usr/local/bin/rayctl", "apply")
	apply.Stdout, apply.Stderr = os.Stdout, os.Stderr
	apply.Env = applyEnv(stage)
	if err := apply.Run(); err != nil {
		return fmt.Errorf("rayctl apply: %w", err)
	}
	if err := run("systemctl", "restart", "rayspa.service"); err != nil {
		return err
	}
	restarts := map[string]string{} // each data-plane unit's restarts once restarted
	var units []string
	// The deployment's units too: one a new service brings that fails at
	// once is in auto-restart, not active, when listed (review). From the
	// plan as root builds it, not rayd's; after a rollback to a rayd before
	// GetDeployInputs, the units that run are all there is.
	now := activeDataPlane()
	if plan, _, err := c.deployPlan(ctx); err == nil {
		for _, u := range plan.Units {
			if !strings.HasPrefix(u, "niko-") {
				continue
			}
			if st, err := unitState(u)(); err == nil && waitsForFile(st) {
				continue
			}
			now = append(now, u)
		}
	}
	for _, u := range dataPlaneAfter(before, now, unitLoaded) {
		if err := run("systemctl", "try-restart", u); err != nil {
			return err
		}
		st, _ := unitState(u)()
		units, restarts[u] = append(units, u), st["NRestarts"]
	}
	// The new rayspa's own table, with the new rayd's snapshot: rayspa
	// leaves an earlier table in place until its first snapshot (R4-40),
	// so a table in the kernel and a running rayspa are true at once with
	// the old table, frozen, if the new rayspa cannot put its own in.
	if err := waitPerimeter(ctx, func() error {
		return rayspaUpdated(showRayspa, exec.Command("nft", "list", "table", "inet", "raycontrol").Run)
	}, 30, time.Second); err != nil {
		return err
	}
	return waitDataPlane(ctx, units, restarts, unitState, 3*time.Second, 30*time.Second, 500*time.Millisecond)
}

// waitPerimeter waits for check to pass, tries times every so long. A
// rayspa that restarted since the update's restart (errRayspaRestarted)
// fails it at once: one that crashed is not the one to wait for, even
// when it comes back up.
func waitPerimeter(ctx context.Context, check func() error, tries int, every time.Duration) error {
	var err error
	for range tries {
		if err = check(); err == nil {
			return nil
		}
		if errors.Is(err, errRayspaRestarted) {
			return fmt.Errorf("the new rayspa did not hold: %w", err)
		}
		select {
		case <-ctx.Done():
			return errInterrupted
		case <-time.After(every):
		}
	}
	return fmt.Errorf("rayspa did not bring the perimeter back: %w (journalctl -u rayspa)", err)
}

// waitDataPlane waits for each data-plane unit that ran before the update
// to run after it, and still a moment later: a config the new niko-server
// refuses, or a crash at start (a restart, or a unit that stays down),
// fails the update, which then puts the previous binaries back. The units
// of the front carry TCP and UDP 443 and DNS: without this check an update
// could leave the node with none and report success.
func waitDataPlane(ctx context.Context, units []string, restarts map[string]string,
	state func(string) func() (map[string]string, error), settle, limit, every time.Duration) error {
	for _, u := range units {
		if err := waitUnit(ctx, u, state(u), restarts[u], limit, every); err != nil {
			return err
		}
	}
	select {
	case <-ctx.Done():
		return errInterrupted
	case <-time.After(settle):
	}
	for _, u := range units {
		if err := waitUnit(ctx, u, state(u), restarts[u], limit, every); err != nil {
			return err
		}
	}
	return nil
}

// waitRayd waits until rayd answers, with the version wanted ("local" and
// "" take any).
func (c *cli) waitRayd(ctx context.Context, want string) error {
	var last error
	for range 60 {
		st, err := c.c.GetStatus(ctx, connect.NewRequest(&nodev1.GetStatusRequest{}))
		switch {
		case err != nil:
			last = err
		case want != "" && want != "local" && st.Msg.Version != want:
			last = fmt.Errorf("rayd reports %s, not %s", st.Msg.Version, want)
		default:
			return nil
		}
		time.Sleep(500 * time.Millisecond)
	}
	return fmt.Errorf("rayd did not come back: %w (journalctl -u rayd)", last)
}

// restartTimeout bounds a restart of the node, and a rollback, apart from
// the download before it.
const restartTimeout = 5 * time.Minute

// failUpdate puts the previous binaries and database back after a failed
// update.
func (c *cli) failUpdate(ctx context.Context, cause error, before []string) error {
	fmt.Println("update failed:", cause)
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), restartTimeout)
	defer cancel()
	// The copy is minutes old: if the database the failed update left
	// cannot be read, the copy goes back as it is.
	// The units that ran before the update: the one whose failure brought
	// the rollback here is likely in auto-restart by now, not in the
	// rollback's own list (review).
	if err := c.rollback(ctx, updateFailed, true, carryTry, before...); err != nil {
		return fmt.Errorf("%w; rollback failed too: %w", cause, err)
	}
	return rolledBack{cause}
}

// applyEnv is the environment of the apply an update runs: the update's
// own variables stay with the update, and the stage, when there is one,
// goes to the new rayctl.
func applyEnv(stage string) []string {
	env := slices.DeleteFunc(os.Environ(), func(kv string) bool {
		name, _, _ := strings.Cut(kv, "=")
		return name == nodeupdate.ResultEnv || name == handoffEnv || name == updateFromEnv || name == updateStageEnv || name == noRelaysEnv
	})
	if stage != "" {
		env = append(env, updateStageEnv+"="+stage)
	}
	return env
}

// rolledBack is an update that failed and was undone.
type rolledBack struct{ cause error }

func (e rolledBack) Error() string {
	return "update failed, the previous version runs again: " + e.cause.Error()
}
func (e rolledBack) Unwrap() error { return e.cause }

// writeResult tells the runner of an update by request how it ended
// (nodeupdate.ResultEnv): done, rolled back, or failed, and then whether
// the node was touched at all, and the code of where it failed when err
// has one (reasonOf).
func writeResult(path string, err error, touched bool, installed, newVersion string) {
	saveResult(path, resultOf(err, touched, installed, newVersion))
}

// writeRelayResult is writeResult on a relay: its text, which rayd relay
// tells the exit, names no mirror (hideMirrors); the journal does.
func writeRelayResult(path string, err error, touched bool, installed, newVersion string) {
	r := resultOf(err, touched, installed, newVersion)
	r.Error = hideMirrors(r.Error)
	saveResult(path, r)
}

// resultOf is how an update ended (writeResult).
func resultOf(err error, touched bool, installed, newVersion string) nodeupdate.Result {
	r := nodeupdate.Result{State: nodeupdate.Done, Version: installed, Reason: reasonOf(err)}
	if release.IsRelease(newVersion) {
		r.Release = newVersion
	}
	var rb rolledBack
	switch {
	case err == nil && touched:
		r.Version = newVersion
	case errors.As(err, &rb):
		r.State, r.Error = nodeupdate.RolledBack, rb.cause.Error()
	case err != nil:
		r.State, r.Error, r.Untouched = nodeupdate.Failed, err.Error(), !touched
		if touched {
			r.Version = "" // half way: rayd says, once it answers
		}
	}
	return r
}

func saveResult(path string, r nodeupdate.Result) {
	if werr := nodeupdate.WriteResult(path, r); werr != nil {
		fmt.Fprintln(os.Stderr, "rayctl: the update's result:", werr)
	}
}

// noteRollback: a rollback by hand is an update that did not hold; the
// auto update does not ask for the version rolled back from again. On a
// node that runs updates by request only.
func noteRollback(statusFile, from, to string) {
	if _, err := os.Stat(filepath.Dir(statusFile)); err != nil {
		return
	}
	now := time.Now().UTC()
	_ = nodeupdate.WriteStatus(statusFile, nodeupdate.Status{ID: nodeupdate.NewID(), State: nodeupdate.RolledBack, From: from, To: to, Target: from,
		Release: from, By: "root (rayctl update -rollback)", Kind: nodeupdate.Local, Error: "rolled back by hand", Requested: now, Started: now, Ended: now,
		Held: nodeupdate.Hold(nodeupdate.ReadStatus(statusFile).Held, from)})
}

// skipRelays reports whether the relays stay as they are after this update
// by hand: -no-relays here, or from the rayctl that handed it over. Said
// on to the release's rayctl this one hands it to, through its
// environment; never from the environment of a command run by hand.
func skipRelays(flag bool) bool {
	skip := flag || os.Getenv(handoffEnv) == "1" && os.Getenv(noRelaysEnv) == "1"
	if skip {
		_ = os.Setenv(noRelaysEnv, "1")
	} else {
		_ = os.Unsetenv(noRelaysEnv)
	}
	return skip
}

// noteUpdate: an update by hand that changed the node, from installed to
// newVersion, ended with err (rolledBack: undone). Done, it is the release
// the exit names to its relays, unless noRelays; rolled back or broken on
// the way, that release is held, as a runner holds it. The status
// directory is made if it is not there: the relays follow an update by
// hand whether or not the node ever ran one by request.
func noteUpdate(statusFile string, err error, installed, newVersion string, noRelays bool, started time.Time) {
	st := nodeupdate.Status{ID: nodeupdate.NewID(), State: nodeupdate.Done, From: installed, To: newVersion, Target: newVersion,
		By: "rayctl on the node", Kind: nodeupdate.Local, NoRelays: noRelays, Requested: started, Started: started, Ended: time.Now().UTC(),
		Held: nodeupdate.ReadStatus(statusFile).Holding()}
	if release.IsRelease(newVersion) {
		st.Release = newVersion
	}
	var rb rolledBack
	switch {
	case errors.As(err, &rb):
		st.State, st.To, st.Error = nodeupdate.RolledBack, installed, rb.cause.Error()
	case err != nil:
		st.State, st.To, st.Error = nodeupdate.Failed, raydVersion(), err.Error() // half way: what rayd says it runs
	}
	if st.State != nodeupdate.Done {
		st.Held = nodeupdate.Hold(st.Held, st.Release)
	}
	if werr := nodeupdate.WriteStatus(statusFile, st); werr != nil {
		fmt.Fprintln(os.Stderr, "rayctl: the update's status:", werr)
	}
}

// rollbackUpdate installs the binaries the last update kept aside, asked
// for by hand: the database goes back only if the update moved its schema,
// and then only when confirmed, since what changed since is lost.
// carry is what a rollback does with what was revoked since the copy.
type carry int

const (
	carryMust carry = iota // carried, or no rollback
	carryTry               // carried if it can be, else the copy as it is
	carrySkip              // the copy as it is
)

func (c *cli) rollbackUpdate(ctx context.Context, yes bool, carry carry) error {
	saved := filepath.Join(previousDir, "rayd.db")
	fi, err := os.Stat(saved)
	if err != nil {
		// An update by an older rayctl kept no copy.
		fmt.Println("no copy of the database from before the update: it stays as it is")
		return c.rollback(ctx, "asked for", false, carry)
	}
	// rayd's database is read from root's copy: SQLite would follow a link
	// or block on a FIFO planted in rayd's directory.
	current, done, err := rootCopy(localNode.db)
	if err != nil {
		return err
	}
	now, err := store.Schema(ctx, current)
	done()
	if err != nil {
		return err
	}
	then, err := store.Schema(ctx, saved)
	if err != nil {
		return err
	}
	restoreDB := now > then
	if restoreDB {
		kept := "What was taken away since stays taken away: revoked devices, disabled or deleted users and relays,\n" +
			"services taken from users or disabled, replaced certificates, the admin addresses; and where the\n" +
			"previous version has the LAN (v0.23.0 and later), a LAN turned off and the users' LAN keys as they are now.\n" +
			"Credentials stay as they are now, those renewed or rotated since included: no secret a renewal retired\n" +
			"comes back. The users of devices revoked since get new credentials once more: their other devices\n" +
			"reconnect after their next subscription fetch. A user or a service deleted since comes back disabled,\n" +
			"with new credentials: a device made since and gone with the user may know the copy's.\n"
		if carry == carrySkip {
			kept = "-no-carry: what was revoked since comes back too, and the credentials of then, those renewed since included.\n"
		}
		if then < 15 && now >= 15 {
			kept += "DoH: the devices that fetched their subscription since the update have DoH tokens of their own,\n" +
				"which the previous version does not take: they lose the node's resolver until their next subscription fetch.\n"
		}
		fmt.Printf("The update moved the database to schema %d; the previous version runs on %d.\n"+
			"The database goes back to its copy from %s: users, devices and settings added or changed since are lost.\n%s",
			now, then, fi.ModTime().Format(time.DateTime), kept)
		if !yes {
			fmt.Print("Type yes to go on: ")
			answer, _ := bufio.NewReader(os.Stdin).ReadString('\n')
			if strings.TrimSpace(answer) != "yes" {
				return errors.New("not confirmed")
			}
		}
	}
	return c.rollback(ctx, "asked for", restoreDB, carry)
}

// updateFailed is why failUpdate rolls back: the audit's actor of its
// renewal is the automatic rollback's.
const updateFailed = "the update failed"

func (c *cli) rollback(ctx context.Context, why string, restoreDB bool, carry carry, ran ...string) error {
	b, err := os.ReadFile(filepath.Join(previousDir, "VERSION")) //nolint:gosec // G304: a fixed path
	if err != nil {
		return errors.New("no previous binaries: nothing to roll back to")
	}
	prev := strings.TrimSpace(string(b))
	fmt.Printf("rolling back to %s (%s)\n", prev, why)
	before := append(activeDataPlane(), ran...)
	saved := filepath.Join(previousDir, "rayd.db")
	dbBack := false // rayd stopped, the copy of the database back
	if _, err := os.Stat(saved); restoreDB && err == nil {
		if err := localNode.systemctl("stop", "rayd.service"); err != nil {
			return err
		}
		// Revocations since the copy stay (the copy is root's, in
		// previousDir): a rollback must not let a revoked device back in.
		if carry != carrySkip {
			current, done, err := rootCopy(localNode.db)
			if err == nil {
				err = store.CarryRevocations(ctx, saved, current, node.AdminAccessSetting, node.DNSNameSetting, node.RelayNamesSetting)
				done()
			}
			switch {
			case err != nil && carry == carryMust:
				return localNode.startAgain(fmt.Errorf("keeping the revocations made since the update: %w", err),
					"nothing rolled back (rayctl update -rollback -no-carry puts the copy back as it is)")
			case err != nil:
				fmt.Println("the revocations since the update could not be carried, the copy goes back as it is:", err)
			}
		}
		if err := copyDB(saved, localNode.db); err != nil {
			err = fmt.Errorf("putting the database back: %w", err)
			switch {
			case errors.Is(err, errDBUnsynced):
				return fmt.Errorf("%w; rayd is stopped, the copy in place: sync, then rayctl update -rollback -no-carry", err)
			case errors.Is(err, errDBPlaced):
				// A rollback again finds the schemas equal and leaves the
				// database as it is: its WAL goes in by hand.
				return fmt.Errorf("%w; rayd is stopped, the copy in place without its WAL. Put the copy in by hand, then go on:\n%s",
					err, copyByHand(saved, localNode.db))
			}
			// Nothing of the database moved (copyDB).
			return localNode.startAgain(err, "nothing rolled back")
		}
		fmt.Println("database put back from", saved)
		dbBack = true
	}
	// With the copy back, the period the renewal goes by is the copy's,
	// the previous version's own: the revocations made since the copy were
	// carried above (CarryRevocations), which renews their users whatever
	// the period. That carries correctness there; the renewal is for what
	// the copy itself holds.
	// The binaries of prev go in: a rayd before v0.31.0 would never finish
	// a rotation a revocation with overlap began (R4-43). The carry above
	// renewed those of the revocations since the copy; where the database
	// stays (its schema did not move, v0.27.0 to v0.30 run on this one) no
	// carry ran.
	renewStopped := false // rayd stopped for the renewal only
	actor := "rayctl update -rollback"
	if why == updateFailed {
		actor = "rayctl update (automatic rollback)"
	}
	if carry != carrySkip {
		users, stoppedHere, err := localNode.renewForOlder(ctx, prev, dbBack, actor, "rollback")
		renewStopped = stoppedHere
		switch {
		case err != nil && carry == carryMust && dbBack:
			return fmt.Errorf("renewing the users of revocations with overlap: %w; rayd is stopped and the database copy is back, "+
				"the previous binaries are not in place (rayctl update -rollback -no-carry leaves them, and what the revoked devices knew stays accepted)", err)
		case err != nil && carry == carryMust:
			return fmt.Errorf("renewing the users of revocations with overlap: %w; nothing rolled back (rayctl update -rollback -no-carry "+
				"leaves them, and what the revoked devices knew stays accepted)", err)
		case err != nil:
			fmt.Printf("the users with a rotation in flight could not be renewed (%v): what their devices revoked with -overlap knew\n"+
				"stays accepted with %s; rayctl user renew NAME for each of them\n", err, prev)
		case len(users) > 0:
			fmt.Print(renewedForOlderText(prev, users))
		}
	}
	if err := localNode.install(previousDir); err != nil {
		if dbBack {
			return fmt.Errorf("installing the previous binaries: %w; rayd is stopped, the database copy is back, "+
				"some previous binaries may be in place: rayctl update -rollback -no-carry", err)
		}
		if renewStopped {
			// Stopped for the renewal only: the database is this rayd's.
			return localNode.startAgain(fmt.Errorf("installing the previous binaries: %w", err),
				"some may be in place (rayctl update -rollback again)")
		}
		return err
	}
	want := prev
	if want == "dev" {
		want = ""
	}
	return c.restartNode(ctx, want, "", before)
}

// copyDB copies a stopped SQLite database: the file, and its WAL if one is
// left. It runs as root in directories rayd owns, so it follows no link and
// trusts no name there: the source is opened without following a link and
// must be a regular file; each copy is a fresh temporary file (O_EXCL) in
// the destination directory, given the directory's owner through its
// descriptor, then renamed over the target (a rename replaces a planted link,
// it does not follow it). Both copies are written before anything of dst
// moves; then dst's WAL goes aside and the shared memory goes, so a crash
// never leaves the new database next to the old one's WAL, the new file
// goes in, and its WAL; only then does the old WAL go. A failure before
// the new file is in place puts the old WAL back: dst is as it was.
func copyDB(src, dst string) error {
	di, err := os.Lstat(filepath.Dir(dst))
	if err != nil {
		return err
	}
	if !di.IsDir() {
		return fmt.Errorf("%s is not a directory", filepath.Dir(dst))
	}
	main, err := readRegular(src)
	if err != nil {
		return err
	}
	wal, err := readRegular(src + "-wal")
	hasWAL := err == nil
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	newMain, err := stageDB(dst, main)
	if err != nil {
		return err
	}
	newWAL := ""
	if hasWAL {
		if newWAL, err = stageDB(dst+"-wal", wal); err != nil {
			os.Remove(newMain)
			return err
		}
	}
	drop := func() {
		os.Remove(newMain)
		if newWAL != "" {
			os.Remove(newWAL)
		}
	}
	aside, err := setAside(dst + "-wal")
	if err != nil {
		drop()
		return err
	}
	if err := os.Remove(dst + "-shm"); err != nil && !errors.Is(err, os.ErrNotExist) {
		putBack(aside, dst+"-wal")
		drop()
		return err
	}
	if err := renameDBFile(newMain, dst); err != nil {
		putBack(aside, dst+"-wal")
		drop()
		return err
	}
	if newWAL != "" {
		if err := renameDBFile(newWAL, dst+"-wal"); err != nil {
			// The new file is in place: the old WAL must not come back
			// beside it.
			os.Remove(newWAL)
			if aside != "" {
				os.Remove(aside)
			}
			return fmt.Errorf("%w, its WAL not: %w", errDBPlaced, err)
		}
	}
	if aside != "" {
		os.Remove(aside)
	}
	if err := syncDBDir(filepath.Dir(dst)); err != nil {
		return fmt.Errorf("%w: %w", errDBUnsynced, err)
	}
	return nil
}

// errDBUnsynced: copyDB put the new database and its WAL in place, and
// the directory's sync failed: the renames may not outlive a crash.
var errDBUnsynced = errors.New("the new database is in place, its directory not synced")

// syncDBDir syncs copyDB's directory (tests make it fail).
var syncDBDir = syncDir

// copyByHand is what puts the database copy saved, and its WAL, in place
// of db by hand, rayd stopped, and goes on with the rollback.
func copyByHand(saved, db string) string {
	return fmt.Sprintf("  rm -f %[2]s-shm %[2]s-wal\n"+
		"  install -m 0600 -o rayd -g rayd %[1]s %[2]s\n"+
		"  test ! -e %[1]s-wal || install -m 0600 -o rayd -g rayd %[1]s-wal %[2]s-wal\n"+
		"  rayctl update -rollback -no-carry\n", saved, db)
}

// renameDBFile puts copyDB's new files in place (tests make it fail).
var renameDBFile = os.Rename

// errDBPlaced: copyDB put the new database file in place, and failed
// after (its WAL); the destination is no longer as it was.
var errDBPlaced = errors.New("the new database file is in place")

// syncDir makes the renames in dir durable.
func syncDir(dir string) error {
	d, err := os.Open(dir) //nolint:gosec // G304: the database's directory
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

// setAside moves name to a fresh name beside it and returns that name, ""
// when there is no name (a rename moves a link, it does not follow it).
func setAside(name string) (string, error) {
	if _, err := os.Lstat(name); errors.Is(err, os.ErrNotExist) {
		return "", nil
	}
	f, err := os.CreateTemp(filepath.Dir(name), filepath.Base(name)+".*.aside")
	if err != nil {
		return "", err
	}
	aside := f.Name()
	f.Close()
	if err := os.Rename(name, aside); err != nil {
		os.Remove(aside)
		return "", err
	}
	return aside, nil
}

// putBack moves a name setAside gave back to name.
func putBack(aside, name string) {
	if aside != "" {
		_ = os.Rename(aside, name)
	}
}

// placeDB puts b at dst, mode 0600, the owner of dst's directory's: a new
// file there (stageDB), then renamed over dst. The directory may be
// rayd's: a link it put at dst is replaced, never written through or
// given away (copyDB, restore).
func placeDB(dst string, b []byte) error {
	tmp, err := stageDB(dst, b)
	if err != nil {
		return err
	}
	if err := os.Rename(tmp, dst); err != nil { //nolint:gosec // G703: stageDB's new file beside dst, a name of ours
		os.Remove(tmp) //nolint:gosec // G703: as above
		return err
	}
	return nil
}

// stageDB writes b to a new file beside dst (os.CreateTemp: O_EXCL, never
// through a link), mode 0600, the owner of dst's directory's, set through
// its descriptor, synced, and returns its name, for a rename over dst.
func stageDB(dst string, b []byte) (string, error) { return stageOwned(dst, b, 0o600, time.Time{}) }

// stageOwned is stageDB with the file's mode, and its time unless zero.
func stageOwned(dst string, b []byte, mode os.FileMode, mtime time.Time) (string, error) {
	dir := filepath.Dir(dst)
	di, err := os.Lstat(dir)
	if err != nil {
		return "", err
	}
	if !di.IsDir() {
		return "", fmt.Errorf("%s is not a directory", dir)
	}
	owner, _ := di.Sys().(*syscall.Stat_t)
	f, err := os.CreateTemp(dir, filepath.Base(dst)+".*.tmp")
	if err != nil {
		return "", err
	}
	tmp := f.Name()
	werr := func() error {
		if _, err := f.Write(b); err != nil {
			return err
		}
		if owner != nil {
			if err := f.Chown(int(owner.Uid), int(owner.Gid)); err != nil {
				return err
			}
		}
		if err := f.Chmod(mode); err != nil {
			return err
		}
		if !mtime.IsZero() {
			// By the descriptor: rayd could have a link at the name by now.
			tv := syscall.NsecToTimeval(mtime.UnixNano())
			if err := syscall.Futimes(int(f.Fd()), []syscall.Timeval{tv, tv}); err != nil {
				return err
			}
		}
		if err := f.Sync(); err != nil {
			return err
		}
		return f.Close()
	}()
	if werr != nil {
		f.Close()
		os.Remove(tmp)
		return "", werr
	}
	return tmp, nil
}

// rootCopy copies rayd's database (and its WAL) into a directory of root's
// own, with copyDB's checks, for SQLite to read there; done removes it.
func rootCopy(db string) (path string, done func(), err error) {
	dir, err := os.MkdirTemp("", "rayctl-db-")
	if err != nil {
		return "", nil, err
	}
	done = func() { _ = os.RemoveAll(dir) }
	path = filepath.Join(dir, filepath.Base(db))
	if err := copyDB(db, path); err != nil {
		done()
		return "", nil, err
	}
	return path, done, nil
}

// readRegular reads a regular file without following a link to it.
func readRegular(name string) ([]byte, error) { return readRegularMax(name, math.MaxInt64-1) }

// readRegularMax is readRegular of a file of at most limit bytes: a
// service's own directory may hold one as large as its owner likes.
func readRegularMax(name string, limit int64) ([]byte, error) {
	// O_NONBLOCK: a FIFO planted in its place must not hang root here.
	f, err := os.OpenFile(name, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0) //nolint:gosec // G304: rayd's database, opened without following a link
	if err != nil {
		if errors.Is(err, syscall.ELOOP) {
			return nil, fmt.Errorf("%s is a link, not the database", name)
		}
		return nil, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", name)
	}
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err == nil && int64(len(b)) > limit {
		return nil, fmt.Errorf("%s is over %d bytes", name, limit)
	}
	return b, err
}

// mirrors are the URL prefixes tried when github.com does not answer:
// RAYCONTROL_MIRRORS as for bootstrap.sh, or the same defaults.
func mirrors() []string {
	if m, ok := os.LookupEnv("RAYCONTROL_MIRRORS"); ok {
		return strings.Fields(m)
	}
	return release.DefaultMirrors
}

// hideMirrors is text that goes beyond a relay with its mirrors named by
// their place (release.HideMirrors): rayd relay tells the exit what root's
// status of the relay's updates says, and a mirror of the relay's own, a
// private one maybe, is not the exit's to know. The relay's journal (the
// update unit's) names it.
func hideMirrors(text string) string { return release.HideMirrors(text, mirrors()) }

// updatable says why this host cannot be updated by request: no node
// here, or a relay, which has no rayd API for devices (rayd is there too
// since v0.11, as its probe endpoint) and is updated on its host only.
func updatable(db, relayBundle string) error {
	switch host, err := updateHost(db, relayBundle, relayUnitFile); {
	case err != nil:
		return err
	case host == relayHost:
		return errRelayByHand
	}
	return nil
}

// activeDataPlane lists the niko-* units that run now.
func activeDataPlane() []string {
	out, _ := exec.Command("systemctl", "list-units", "niko-*.service", "--state=active", "--plain", "--no-legend").Output()
	var units []string
	for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		if f := strings.Fields(line); len(f) > 0 {
			units = append(units, f[0])
		}
	}
	return units
}

// dataPlaneAfter are the units an update waits for: those that ran before
// it, unless the new deployment removed them, and those that run now.
func dataPlaneAfter(before, now []string, loaded func(string) bool) []string {
	var units []string
	for _, u := range before {
		if loaded(u) && !slices.Contains(units, u) {
			units = append(units, u)
		}
	}
	for _, u := range now {
		if !slices.Contains(units, u) {
			units = append(units, u)
		}
	}
	return units
}

// waitsForFile reports whether systemd skipped a unit for an unmet
// condition, no start queued: a service rendered once its certificate is
// issued (site, naive, reality, ygg) stays so until then, and an update
// does not wait for it.
func waitsForFile(st map[string]string) bool {
	return st["ActiveState"] == "inactive" && st["ConditionResult"] == "no" && (st["Job"] == "" || st["Job"] == "0")
}

// unitLoaded reports whether systemd has a unit file for unit; asked apart
// from the terminal, so that a second Ctrl-C during a relay's rollback does
// not make a unit look unloaded (and its stop skipped).
func unitLoaded(unit string) bool {
	out, err := commandApart("systemctl", "show", "-p", "LoadState", "--value", unit).Output()
	return err == nil && strings.TrimSpace(string(out)) == "loaded"
}
