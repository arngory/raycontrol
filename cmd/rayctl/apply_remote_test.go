package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/arngory/raycontrol/internal/deploy"
	"github.com/arngory/raycontrol/internal/nodeapply"
)

// applyBench is a runner on temporary files, with the host, the plan and
// the apply replaced, and what it did.
type applyBench struct {
	q       applyRunner
	root    string
	now     time.Time
	applied int
	locked  int
	out     bytes.Buffer
}

func newApplyBench(t *testing.T) *applyBench {
	t.Helper()
	dir := t.TempDir()
	b := &applyBench{root: filepath.Join(dir, "root"), now: time.Now()}
	plan := deploy.Plan{Units: []string{"niko-x.service"},
		Files: []deploy.File{{Path: "/etc/systemd/system/niko-x.service", Mode: 0o644, Content: []byte("[Service]\nExecStart=/usr/local/bin/x run\n")}}}
	os.MkdirAll(filepath.Join(b.root, "usr/local/bin"), 0o755)
	os.WriteFile(filepath.Join(b.root, "usr/local/bin/x"), nil, 0o755)
	b.q = applyRunner{request: filepath.Join(dir, "apply-request"), status: filepath.Join(dir, "apply", "status.json"),
		policy: filepath.Join(dir, "apply", "policy.json"), owner: os.Getuid(), now: func() time.Time { return b.now },
		node: func() error { return nil },
		lock: func() error { b.locked++; return nil },
		plan: func(context.Context) (deploy.Plan, []deploy.PortRange, error) {
			return plan, []deploy.PortRange{{Proto: "tcp", From: 443, To: 443}}, nil
		},
		misnamed: func(context.Context) ([]string, error) { return nil, nil },
		host: func() (*deploy.Host, error) {
			h := deploy.NewHost(&b.out)
			h.Root = b.root
			return h, nil
		},
		apply: func(h *deploy.Host, _ deploy.Plan, _ []deploy.PortRange) error {
			b.applied++
			// The request is gone and the status says running before the
			// first change.
			if _, err := os.Lstat(b.q.request); !os.IsNotExist(err) {
				t.Errorf("the request is there during the apply: %v", err)
			}
			if s := nodeapply.ReadStatus(b.q.status); s.State != nodeapply.Running || s.Started.IsZero() || !s.LastRun.Equal(s.Started) {
				t.Errorf("status during the apply: %+v", s)
			}
			if os.Getenv(lockEnv) != "" || os.Getenv(updateStageEnv) != "" {
				t.Error("a parent's lock or staged files taken")
			}
			fmt.Fprintln(h.Out, "wrote /etc/systemd/system/niko-x.service")
			fmt.Fprintln(h.Out, "warning: port 53 is taken")
			return nil
		},
		out: &b.out}
	return b
}

func (b *applyBench) on(t *testing.T) {
	t.Helper()
	if err := nodeapply.WritePolicy(b.q.policy, nodeapply.Policy{Remote: "on"}); err != nil {
		t.Fatal(err)
	}
}

func (b *applyBench) ask(t *testing.T) nodeapply.Request {
	t.Helper()
	r := nodeapply.Request{ID: nodeapply.NewID(), By: "ops/phone (remote)", At: b.now}
	os.Remove(b.q.request)
	if err := nodeapply.WriteRequest(b.q.request, r, b.now); err != nil {
		t.Fatal(err)
	}
	return r
}

// refused runs the runner and checks it refused for reason, changing
// nothing, the request gone.
func (b *applyBench) refused(t *testing.T, reason, text string) nodeapply.Status {
	t.Helper()
	applied := b.applied
	err := b.q.run(context.Background())
	s := nodeapply.ReadStatus(b.q.status)
	if s.State != nodeapply.Failed || s.Reason != reason || !strings.Contains(s.Error, text) || !s.Untouched || b.applied != applied {
		t.Fatalf("%s: status %+v, err %v, applied %d", reason, s, err, b.applied-applied)
	}
	if _, err := os.Lstat(b.q.request); !os.IsNotExist(err) {
		t.Fatalf("%s: the request left for the path unit to fire again: %v", reason, err)
	}
	return s
}

// The remote apply's runner (spec/remote-apply-v1.md §3): root's option
// first, then the request, the rate limit, the host, the lock; what needs
// root on the node is refused before the first change.
func TestApplyRunner(t *testing.T) {
	t.Setenv(lockEnv, "held")
	t.Setenv(updateStageEnv, "/tmp/staged")
	b := newApplyBench(t)
	ctx := context.Background()

	if err := b.q.run(ctx); err != nil || !strings.Contains(b.out.String(), "no remote apply request") {
		t.Fatalf("no request: %v %q", err, b.out.String())
	}
	// Off (no file of root's): inert, the request refused and gone; the
	// unit does not fail for it.
	r := b.ask(t)
	if err := b.q.run(ctx); err != nil {
		t.Fatalf("off: %v", err)
	}
	if s := nodeapply.ReadStatus(b.q.status); s.Reason != nodeapply.ReasonPolicy || s.ID != r.ID || !strings.Contains(s.Error, "run rayctl apply on the node") {
		t.Fatalf("off: %+v", s)
	}
	b.ask(t)
	b.refused(t, nodeapply.ReasonPolicy, "remote apply off")
	if b.locked != 0 {
		t.Fatal("off: the lock taken")
	}
	// On, but the file is not root's (here: another owner): off.
	b.on(t)
	b.q.owner = os.Getuid() + 1
	b.ask(t)
	b.refused(t, nodeapply.ReasonPolicy, "remote apply off")
	b.q.owner = os.Getuid()
	// Not well formed, or too old.
	os.WriteFile(b.q.request, []byte(`{"id":"zz","by":"x","at":"2026-01-01T00:00:00Z"}`), 0o640)
	b.refused(t, nodeapply.ReasonRequest, "no id")
	b.ask(t)
	b.now = b.now.Add(nodeapply.RequestStale + time.Second)
	b.refused(t, nodeapply.ReasonStale, "too old")
	// No node here (a relay): root's on the node.
	b.q.node = func() error { return errApplyRelay }
	b.ask(t)
	b.refused(t, nodeapply.ReasonHuman, "relay")
	b.q.node = func() error { return nil }
	// The lock held by an update: busy.
	b.q.lock = func() error { return errors.New("another update is running") }
	b.ask(t)
	b.refused(t, nodeapply.ReasonBusy, "another update")
	b.q.lock = func() error { b.locked++; return nil }

	// Taken: running, then done with apply's warnings.
	r = b.ask(t)
	if err := b.q.run(ctx); err != nil {
		t.Fatal(err)
	}
	s := nodeapply.ReadStatus(b.q.status)
	if s.State != nodeapply.Done || s.ID != r.ID || s.By != r.By || s.Untouched || !s.LastRun.Equal(b.now.UTC()) || b.applied != 1 ||
		len(s.Warnings) != 2 || s.Warnings[0] != "port 53 is taken" || !strings.Contains(s.Warnings[1], "must let in: tcp 443") {
		t.Fatalf("done: %+v, applied %d", s, b.applied)
	}
	if _, err := os.Lstat(b.q.request); !os.IsNotExist(err) {
		t.Fatal("the request stays")
	}
	// One a minute: a request within it (only a rayd that lies writes one)
	// is refused, and does not move the minute.
	last := s.LastRun
	b.now = b.now.Add(30 * time.Second)
	b.ask(t)
	if s := b.refused(t, nodeapply.ReasonRate, "one remote apply a minute"); !s.LastRun.Equal(last) {
		t.Fatalf("a refusal moved the minute: %v", s.LastRun)
	}
	b.now = b.now.Add(30 * time.Second)

	// What would need root on the node: refused before any change. None
	// of these takes the minute (root puts the binary in place, the admin
	// asks again soon), but each took the lock and asked rayd: the next
	// attempt waits AttemptInterval, so that a rayd that lies, or a device
	// that asks again and again, cannot keep root busy.
	step := nodeapply.AttemptInterval
	refusedHuman := func(text string) {
		t.Helper()
		at := b.now.UTC()
		b.ask(t)
		if s := b.refused(t, nodeapply.ReasonHuman, text); !s.LastRun.Equal(last) || !s.LastAttempt.Equal(at) {
			t.Fatalf("%s: last run %v (want %v), last attempt %v (want %v)", text, s.LastRun, last, s.LastAttempt, at)
		}
		// At once again: throttled, and the throttle does not move.
		b.ask(t)
		if s := b.refused(t, nodeapply.ReasonRate, "a refused one every 15s"); !s.LastAttempt.Equal(at) || b.applied != 1 {
			t.Fatalf("%s, again at once: %+v", text, s)
		}
		b.now = b.now.Add(step)
	}
	b.q.misnamed = func(context.Context) ([]string, error) { return []string{`service "x-in" (reality)`}, nil }
	refusedHuman("x-in")
	// rayd does not answer (it restarts): it cannot be told, so refused.
	b.q.misnamed = func(context.Context) ([]string, error) { return nil, errors.New("deadline_exceeded") }
	refusedHuman("rayd did not say")
	b.q.misnamed = func(context.Context) ([]string, error) { return nil, nil }
	os.Remove(filepath.Join(b.root, "usr/local/bin/x"))
	refusedHuman("niko-x.service (/usr/local/bin/x)")
	os.WriteFile(filepath.Join(b.root, "usr/local/bin/x"), nil, 0o755)
	// A new service's UID held by an account that is not a stale one of
	// raycontrol's: root's to free.
	withUser := func(context.Context) (deploy.Plan, []deploy.PortRange, error) {
		p, out, err := newApplyBench(t).q.plan(context.Background())
		p.Users = []deploy.SystemUser{{Name: "niko-x", UID: 9120}}
		return p, out, err
	}
	b.q.plan = withUser
	os.MkdirAll(filepath.Join(b.root, "etc"), 0o755)
	os.WriteFile(filepath.Join(b.root, "etc/passwd"), []byte("postgres:x:9120:9120::/var/lib/postgresql:/bin/sh\n"), 0o644)
	refusedHuman("uid 9120 is held by postgres on this host")
	// A stale one of raycontrol's is apply's to remove: not refused.
	os.WriteFile(filepath.Join(b.root, "etc/passwd"), []byte("niko-old:x:9120:9120::/nonexistent:/usr/sbin/nologin\n"), 0o644)
	os.MkdirAll(filepath.Join(b.root, "proc"), 0o755)
	h, _ := b.q.host()
	if p, _, _ := withUser(ctx); h.CheckAccounts(p) != nil {
		t.Fatalf("a stale account refused: %v", h.CheckAccounts(p))
	}
	os.Remove(filepath.Join(b.root, "etc/passwd"))
	b.q.plan = func(context.Context) (deploy.Plan, []deploy.PortRange, error) { return deploy.Plan{}, nil, errOldRayd }
	refusedHuman("GetDeployInputs")
	b.q.plan = newApplyBench(t).q.plan
	// What root decides alone, before the lock, is free: neither throttled
	// nor throttling, however often.
	attempt := nodeapply.ReadStatus(b.q.status).LastAttempt
	for range 3 {
		os.WriteFile(b.q.request, []byte(`{"id":"zz","by":"x","at":"2026-01-01T00:00:00Z"}`), 0o640)
		if s := b.refused(t, nodeapply.ReasonRequest, "no id"); !s.LastAttempt.Equal(attempt) || !s.LastRun.Equal(last) {
			t.Fatalf("a malformed request moved the throttle: %+v", s)
		}
	}
	nodeapply.WritePolicy(b.q.policy, nodeapply.Policy{Remote: "off"})
	for range 3 {
		b.ask(t)
		if s := b.refused(t, nodeapply.ReasonPolicy, "remote apply off"); !s.LastAttempt.Equal(attempt) {
			t.Fatalf("off moved the throttle: %+v", s)
		}
	}
	b.on(t)
	locked := b.locked

	// An apply that fails on the way, AttemptInterval after the last
	// refused attempt (none of them took a minute): failed, the node may
	// be changed, the minute taken.
	ran := b.now.UTC()
	b.q.apply = func(*deploy.Host, deploy.Plan, []deploy.PortRange) error {
		return errors.New("systemctl daemon-reload: exit 1")
	}
	b.ask(t)
	if err := b.q.run(ctx); err == nil {
		t.Fatal("a failed apply: no error")
	}
	if s := nodeapply.ReadStatus(b.q.status); s.State != nodeapply.Failed || s.Reason != nodeapply.ReasonApply || s.Untouched ||
		!strings.Contains(s.Error, "daemon-reload") || !s.LastRun.Equal(ran) || !s.LastAttempt.Equal(ran) || b.locked != locked+1 {
		t.Fatalf("failed: %+v", s)
	}
}

// The unit's ExecStopPost: a run killed on the way failed; anything else
// stays as it is.
func TestMarkApplyInterrupted(t *testing.T) {
	path := filepath.Join(t.TempDir(), "status.json")
	t.Setenv("SERVICE_RESULT", "timeout")
	nodeapply.WriteStatus(path, nodeapply.Status{ID: "ab", State: nodeapply.Done})
	if err := markApplyInterrupted(path); err != nil || nodeapply.ReadStatus(path).State != nodeapply.Done {
		t.Fatal("a done run marked")
	}
	nodeapply.WriteStatus(path, nodeapply.Status{ID: "ab", State: nodeapply.Running, Started: time.Now()})
	if err := markApplyInterrupted(path); err != nil {
		t.Fatal(err)
	}
	if s := nodeapply.ReadStatus(path); s.State != nodeapply.Failed || s.Reason != nodeapply.ReasonKilled || !strings.Contains(s.Error, "interrupted (timeout)") {
		t.Fatalf("%+v", s)
	}
}

// rayctl apply remote on|off: root's file, never on a relay.
func TestApplyPolicy(t *testing.T) {
	saved := needRoot
	t.Cleanup(func() { needRoot = saved })
	dir := t.TempDir()
	policy, unit := filepath.Join(dir, "apply", "policy.json"), filepath.Join(dir, "raycontrol-apply.path")
	node := func() (hostKind, error) { return nodeHost, nil }
	needRoot = func() error { return errors.New("must run as root") }
	if err := applyPolicy("on", policy, unit, node); err == nil || nodeapply.ReadPolicy(policy).On() {
		t.Fatalf("not root: %v", err)
	}
	needRoot = func() error { return nil }
	if err := applyPolicy("on", policy, unit, func() (hostKind, error) { return relayHost, nil }); !errors.Is(err, errApplyRelay) || nodeapply.ReadPolicy(policy).On() {
		t.Fatalf("a relay: %v", err)
	}
	if err := applyPolicy("on", policy, unit, node); err != nil || !nodeapply.ReadPolicy(policy).On() {
		t.Fatalf("on: %v", err)
	}
	if st, _ := os.Stat(policy); st.Mode().Perm() != 0o644 {
		t.Errorf("mode %v", st.Mode())
	}
	if p, err := nodeapply.ReadRootPolicy(policy, os.Getuid()); err != nil || !p.On() {
		t.Fatalf("as the runner reads it: %v", err)
	}
	if err := applyPolicy("off", policy, unit, node); err != nil || nodeapply.ReadPolicy(policy).On() {
		t.Fatalf("off: %v", err)
	}
}

// TestApplyRequestOwnCommand: the runner is a command of its own, never a
// flag of apply. A rayctl from before v0.37.2, put back by a rollback while
// raycontrol-apply.service stays, would take apply's flags for a whole
// apply; apply-request it refuses as bad usage.
func TestApplyRequestOwnCommand(t *testing.T) {
	c := &cli{}
	for _, args := range [][]string{{"-request"}, {"-request-ended"}} {
		if err := c.apply(context.Background(), args); !errors.Is(err, errUsage) {
			t.Errorf("apply %v: %v, want bad usage", args, err)
		}
	}
	if !slices.Contains(localOnly, "apply-request") || !slices.Contains(localOnly, "apply-request-ended") {
		t.Error("the runner's commands go through -remote")
	}
}
