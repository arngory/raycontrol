package main

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"time"

	"connectrpc.com/connect"

	"github.com/arngory/raycontrol/internal/deploy"
	nodev1 "github.com/arngory/raycontrol/internal/gen/raycontrol/node/v1"
	"github.com/arngory/raycontrol/internal/nodeapply"
	"github.com/arngory/raycontrol/internal/nodeupdate"
)

// applyLockWait is how long a remote apply waits for an update, a
// rollback or an apply by hand to end before it refuses (busy).
const applyLockWait = 2 * time.Minute

// applyRunner is rayctl apply-request (spec/remote-apply-v1.md §3), run
// by raycontrol-apply.service as root when rayd has written a request.
// Its fields are what tests replace.
type applyRunner struct {
	request, status, policy string
	// owner is the policy file's owner: root.
	owner int
	now   func() time.Time
	// node refuses a host that is no node (a relay, nothing installed).
	node func() error
	lock func() error
	// plan is rayctl apply's own: rayd's inputs checked, the plan built
	// and checked by this rayctl (deployPlan).
	plan func(ctx context.Context) (deploy.Plan, []deploy.PortRange, error)
	// misnamed lists rayd's services named as before v0.10.1, an error
	// when rayd does not answer.
	misnamed func(ctx context.Context) ([]string, error)
	host     func() (*deploy.Host, error)
	apply    func(h *deploy.Host, plan deploy.Plan, outside []deploy.PortRange) error
	out      io.Writer
}

func (c *cli) applyRunner() applyRunner {
	return applyRunner{request: nodeapply.RequestFile, status: nodeapply.StatusFile, policy: nodeapply.PolicyFile, owner: 0, now: time.Now,
		node: func() error { return updatable(deploy.DB, deploy.RelayBundle) },
		lock: func() error { return takeUpdateLock("remote apply", applyLockWait) },
		plan: c.deployPlan, misnamed: c.misnamedOr, host: journaledHost,
		apply: func(h *deploy.Host, plan deploy.Plan, outside []deploy.PortRange) error {
			return applyPlan(h, plan, outside)
		},
		out: os.Stdout}
}

// errApplyOff is the runner's word while root's option is off: the unit is
// inert.
var errApplyOff = nodeapply.Refused(nodeapply.ReasonPolicy,
	errors.New("remote apply off: run rayctl apply on the node (root there may allow it: rayctl apply remote on)"))

// run takes the request and applies, as rayctl apply does. rayd is the
// unprivileged side: it chose the moment and nothing else. Root's option
// is read first, from root's own file; then the request, the rate limit,
// the host and the lock, each refusal written to the status before the
// request goes, so that rayd never sees neither. The apply itself refuses
// what would need root on the node (a binary missing, misnamed services)
// before its first change.
func (q applyRunner) run(ctx context.Context) error {
	// Nothing a parent's environment says holds here: the lock is taken,
	// no update's staged files are installed.
	_ = os.Unsetenv(lockEnv)
	_ = os.Unsetenv(updateStageEnv)
	now := q.now()
	r, ok, err := nodeapply.ReadRequest(q.request)
	if !ok {
		fmt.Fprintln(q.out, "no remote apply request")
		return nil
	}
	last := nodeapply.ReadStatus(q.status)
	st := nodeapply.Status{ID: r.ID, By: r.By, Requested: r.At, LastRun: last.LastRun, LastAttempt: last.LastAttempt, Untouched: true}
	if p, perr := nodeapply.ReadRootPolicy(q.policy, q.owner); !p.On() {
		if perr != nil && !errors.Is(perr, os.ErrNotExist) {
			fmt.Fprintln(q.out, "warning: root's option file:", perr)
		}
		err = errApplyOff
	}
	if err == nil {
		err = r.Check(now)
	}
	if next := nodeapply.NextAt(last, now); err == nil && !next.IsZero() {
		err = nodeapply.Refused(nodeapply.ReasonRate, fmt.Errorf("one remote apply a minute, a refused one every %v: not before %s",
			nodeapply.AttemptInterval, next.UTC().Format(time.RFC3339)))
	}
	if err == nil {
		if nerr := q.node(); nerr != nil {
			err = nodeapply.Refused(nodeapply.ReasonHuman, nerr)
		}
	}
	if err == nil {
		if lerr := q.lock(); lerr != nil {
			err = nodeapply.Refused(nodeapply.ReasonBusy, lerr)
		}
	}
	if err != nil {
		st.State, st.Error, st.Reason, st.Ended = nodeapply.Failed, err.Error(), nodeapply.ReasonOf(err), now.UTC()
	} else {
		// From when it holds the lock: the attempt counts from here
		// (AttemptInterval), refused on rayd's answers or not. The minute
		// (LastRun) counts only once the apply begins (applyNow).
		st.State, st.Started = nodeapply.Running, q.now().UTC()
		st.LastAttempt = st.Started
	}
	werr := nodeapply.WriteStatus(q.status, st)
	if rerr := nodeapply.RemoveRequest(q.request); werr == nil {
		werr = rerr
	}
	if errors.Is(err, errApplyOff) {
		fmt.Fprintln(q.out, "remote apply off (rayctl apply remote on)")
		return werr
	}
	if err != nil || werr != nil {
		return errors.Join(err, werr)
	}
	fmt.Fprintf(q.out, "remote apply asked for by %s\n", r.By)

	err = q.applyNow(ctx, &st)
	st.Ended = q.now().UTC()
	if err != nil {
		st.State, st.Error = nodeapply.Failed, err.Error()
		st.Reason = cmp.Or(nodeapply.ReasonOf(err), nodeapply.ReasonApply)
	} else {
		st.State = nodeapply.Done
	}
	if werr := nodeapply.WriteStatus(q.status, st); werr != nil {
		return errors.Join(err, werr)
	}
	return err
}

// applyNow is the apply: the plan as rayctl apply builds it, refused
// before any change where it would need root on the node, then put in
// place. st.Untouched stays true until the first change may have been
// made.
func (q applyRunner) applyNow(ctx context.Context, st *nodeapply.Status) error {
	human := func(err error) error { return nodeapply.Refused(nodeapply.ReasonHuman, err) }
	plan, outside, err := q.plan(ctx)
	if err != nil {
		return human(err)
	}
	names, err := q.misnamed(ctx)
	if err != nil {
		return human(fmt.Errorf("rayd did not say which services it has (%w); nothing was changed", err))
	}
	if len(names) > 0 {
		return human(fmt.Errorf("%s: %s; apply would remove their units, which is root's to decide on the node: rayctl apply there; nothing was changed",
			strings.Join(names, ", "), misnamedAdvice))
	}
	h, err := q.host()
	if err != nil {
		return human(err)
	}
	if missing := h.MissingBinaries(plan); len(missing) > 0 {
		return human(fmt.Errorf("not on the host: %s; put them in place on the node (rayctl update, or the package), then rayctl apply there; nothing was changed",
			strings.Join(missing, ", ")))
	}
	// An account holds a new service's UID and is no stale one of
	// raycontrol's that apply removes (deploy.Host.CheckAccounts).
	if err := h.CheckAccounts(plan); err != nil {
		return human(fmt.Errorf("%w; nothing was changed", err))
	}
	warn := &warningLines{}
	if h.Out == nil {
		h.Out = q.out
	}
	h.Out = io.MultiWriter(h.Out, warn)
	// The run takes the minute from here, written before the first change:
	// a runner killed on the way leaves it too.
	next := *st
	next.Untouched, next.LastRun = false, st.Started
	if err := nodeapply.WriteStatus(q.status, next); err != nil {
		// Untouched, the minute not taken: nothing was changed.
		return human(fmt.Errorf("the status: %w; nothing was changed", err))
	}
	*st = next
	err = q.apply(h, plan, outside)
	st.Warnings = warn.lines()
	if len(outside) > 0 {
		st.Warnings = append(st.Warnings, "a firewall of the provider in front of the host (security group, cloud firewall) must let in: "+outsidePorts(outside))
	}
	return err
}

// warningLines keeps the "warning: …" lines written to it.
type warningLines struct {
	mu   sync.Mutex
	part []byte
	got  []string
}

func (w *warningLines) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.part = append(w.part, p...)
	for {
		i := bytes.IndexByte(w.part, '\n')
		if i < 0 {
			break
		}
		if l, ok := strings.CutPrefix(string(w.part[:i]), "warning: "); ok {
			w.got = append(w.got, l)
		}
		w.part = w.part[i+1:]
	}
	return len(p), nil
}

func (w *warningLines) lines() []string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.got
}

// markApplyInterrupted is the apply unit's ExecStopPost: a run whose
// runner did not get to write how it ended (killed by the unit's
// timeout, a shutdown) failed.
func markApplyInterrupted(statusFile string) error {
	st := nodeapply.ReadStatus(statusFile)
	if st.State != nodeapply.Running {
		return nil
	}
	st.State, st.Reason, st.Ended = nodeapply.Failed, nodeapply.ReasonKilled, time.Now().UTC()
	st.Error = "interrupted (" + cmp.Or(os.Getenv("SERVICE_RESULT"), "killed") + "): journalctl -u " + nodeapply.ServiceUnit
	return nodeapply.WriteStatus(statusFile, st)
}

// applyCmd is rayctl apply: the apply itself (no subcommand, or its
// flags), or the remote apply's remote on|off, status and start.
func (c *cli) applyCmd(ctx context.Context, sub string, rest []string) error {
	switch sub {
	case "remote":
		if len(rest) != 1 || (rest[0] != "on" && rest[0] != "off") {
			return errUsage
		}
		return applyPolicy(rest[0], nodeapply.PolicyFile, "/etc/systemd/system/"+nodeapply.PathUnit,
			func() (hostKind, error) { return updateHost(deploy.DB, deploy.RelayBundle, relayUnitFile) })
	case "status":
		if len(rest) != 0 {
			return errUsage
		}
		return c.applyStatus(ctx)
	case "start":
		if len(rest) != 0 {
			return errUsage
		}
		r, err := c.c.StartApply(ctx, connect.NewRequest(&nodev1.StartApplyRequest{}))
		if err != nil {
			return err
		}
		if c.json {
			return c.print(r.Msg, nil)
		}
		fmt.Printf("remote apply %s (%s): rayctl apply status\n", nodeupdate.Printable(r.Msg.Status.State), nodeupdate.Printable(r.Msg.Status.Id))
		return nil
	}
	if sub != "" && !strings.HasPrefix(sub, "-") {
		return errUsage
	}
	if sub == "" {
		return c.apply(ctx, nil)
	}
	return c.apply(ctx, append([]string{sub}, rest...))
}

// errApplyRelay: a relay has no services of its own to apply.
var errApplyRelay = errors.New("this host is a relay: it has no rayd API for devices and no services of its own to apply " +
	"(its exit's snapshot brings them); the remote apply is a node's")

// applyPolicy is rayctl apply remote on|off: root's file, which rayd reads
// and cannot change; no API sets it.
func applyPolicy(remote, policyFile, unit string, host func() (hostKind, error)) error {
	if err := needRoot(); err != nil {
		return err
	}
	switch h, err := host(); {
	case err != nil:
		return err
	case h == relayHost:
		return errApplyRelay
	}
	if err := nodeapply.WritePolicy(policyFile, nodeapply.Policy{Remote: remote}); err != nil {
		return err
	}
	if remote == "on" {
		fmt.Println("admin devices may now have root run rayctl apply here (StartApply): what rayctl apply does, one run a minute at most " +
			"(rayctl apply remote off)")
		if _, err := os.Stat(unit); err != nil {
			fmt.Println("the remote apply unit is not installed yet: rayctl apply")
		}
	} else {
		fmt.Println("remote apply off: StartApply is refused, a request written anyway is not run")
	}
	return nil
}

func (c *cli) applyStatus(ctx context.Context) error {
	r, err := c.c.GetApplyStatus(ctx, connect.NewRequest(&nodev1.GetApplyStatusRequest{}))
	if err != nil {
		return err
	}
	m := r.Msg
	if c.json {
		return c.print(m, nil)
	}
	p := nodeupdate.Printable
	avail := "StartApply refused"
	if m.Available {
		avail = "StartApply taken"
	}
	fmt.Printf("remote     %s (%s)\n", p(m.Remote), avail)
	if m.NextAt != 0 {
		fmt.Printf("next       not before %s (one a minute, a refused one every %v)\n", time.Unix(m.NextAt, 0).UTC().Format(time.RFC3339),
			nodeapply.AttemptInterval)
	}
	s := m.Status
	if s == nil || s.State == nodeapply.Idle {
		fmt.Println("last       none")
		return nil
	}
	line := fmt.Sprintf("last       %s, by %s", p(s.State), p(s.By))
	switch {
	case s.EndedAt != 0:
		line += ", " + time.Unix(s.EndedAt, 0).UTC().Format(time.RFC3339)
	case s.StartedAt != 0:
		line += ", since " + time.Unix(s.StartedAt, 0).UTC().Format(time.RFC3339)
	case s.RequestedAt != 0:
		line += ", asked " + time.Unix(s.RequestedAt, 0).UTC().Format(time.RFC3339)
	}
	fmt.Println(line)
	if s.Error != "" {
		fmt.Printf("error      %s (%s)\n", p(s.Error), p(s.Reason))
	}
	for _, w := range s.Warnings {
		fmt.Printf("warning    %s\n", p(w))
	}
	return nil
}
