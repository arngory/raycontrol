package api

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	"golang.org/x/sys/unix"

	nodev1 "github.com/arngory/raycontrol/internal/gen/raycontrol/node/v1"
	"github.com/arngory/raycontrol/internal/nodeapply"
	"github.com/arngory/raycontrol/internal/nodeupdate"
)

// The remote apply (spec/remote-apply-v1.md §3): taken once root has it on
// (root's file, not rayd's database) and the unit is installed; one
// request at a time, joined; one run a minute; refused while an apply or
// an update runs. The request lands where the root unit looks.
func TestStartApply(t *testing.T) {
	srv, sock, _ := startServer(t)
	ctx := context.Background()
	c := NewUnixClient(sock)
	dir := t.TempDir()
	now := time.Now()
	a := &NodeApply{Request: filepath.Join(dir, "apply-request"), Status: filepath.Join(dir, "status.json"),
		Policy: filepath.Join(dir, "policy.json"), Unit: filepath.Join(dir, "raycontrol-apply.path"), Now: func() time.Time { return now }}
	srv.NodeApply = a
	srv.NodeUpdate = &NodeUpdate{Request: filepath.Join(dir, "update-request"), Status: filepath.Join(dir, "update-status.json"),
		Policy: filepath.Join(dir, "update-policy.json"), Now: func() time.Time { return now }}
	start := func() (*nodev1.ApplyStatus, error) {
		r, err := c.StartApply(ctx, connect.NewRequest(&nodev1.StartApplyRequest{}))
		if err != nil {
			return nil, err
		}
		return r.Msg.Status, nil
	}
	want := func(err error, code connect.Code, text string) {
		t.Helper()
		if connect.CodeOf(err) != code || !strings.Contains(err.Error(), text) {
			t.Fatalf("%v, want %v %q", err, code, text)
		}
	}
	status := func() *nodev1.GetApplyStatusResponse {
		t.Helper()
		r, err := c.GetApplyStatus(ctx, connect.NewRequest(&nodev1.GetApplyStatusRequest{}))
		if err != nil {
			t.Fatal(err)
		}
		return r.Msg
	}
	services := func() string {
		t.Helper()
		r, err := c.ListServices(ctx, connect.NewRequest(&nodev1.ListServicesRequest{}))
		if err != nil {
			t.Fatal(err)
		}
		return r.Msg.RemoteApply
	}
	noRequest := func() {
		t.Helper()
		if _, err := os.Lstat(a.Request); !os.IsNotExist(err) {
			t.Fatalf("a request written: %v", err)
		}
	}

	_, err := start()
	want(err, connect.CodeFailedPrecondition, "run rayctl apply on the node")
	noRequest()
	if s := status(); s.Remote != "off" || s.Available || s.Status.State != nodeapply.Idle || services() != "off" {
		t.Fatalf("off: %+v, %q", s, services())
	}
	// rayd's own settings do not turn it on: there is no API that does.
	srv.Store.SetSetting(ctx, "apply_remote", []byte("on"))
	srv.Store.SetSetting(ctx, "remote_apply", []byte("on"))
	_, err = start()
	want(err, connect.CodeFailedPrecondition, "remote apply is off")
	noRequest()
	if err := nodeapply.WritePolicy(a.Policy, nodeapply.Policy{Remote: "on"}); err != nil {
		t.Fatal(err)
	}
	// On the node's socket it is root's: the raycontrol group may not.
	as := func(uid uint32) context.Context {
		return context.WithValue(context.WithValue(ctx, peerKey{}, &unix.Ucred{Uid: uid}), actorKey{}, "test")
	}
	if _, err := srv.StartApply(as(1000), connect.NewRequest(&nodev1.StartApplyRequest{})); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Fatalf("a member of the group: %v", err)
	}
	_, err = start()
	want(err, connect.CodeFailedPrecondition, "no remote apply unit")
	if services() != "off" {
		t.Fatal("no unit: on")
	}
	os.WriteFile(a.Unit, []byte("[Path]\n"), 0o644)
	if s := status(); s.Remote != "on" || !s.Available || services() != "on" {
		t.Fatalf("on: %+v", s)
	}
	noRequest()

	st, err := start()
	if err != nil || st.State != nodeapply.Requested || st.Id == "" || st.RequestedAt != now.Unix() {
		t.Fatalf("start: %+v %v", st, err)
	}
	req, ok := nodeapply.PeekRequest(a.Request)
	if !ok || req.ID != st.Id || req.Check(now) != nil || req.By != st.By {
		t.Fatalf("the request %+v %v", req, ok)
	}
	// Joined: the same request, no second one.
	if again, err := start(); err != nil || again.Id != st.Id || again.State != nodeapply.Requested {
		t.Fatalf("joined: %+v %v", again, err)
	}
	if s := status(); s.Status.State != nodeapply.Requested || s.Status.Id != st.Id {
		t.Fatalf("requested: %+v", s.Status)
	}

	// Root's unit took it and runs it: busy.
	os.Remove(a.Request)
	run := nodeapply.Status{ID: req.ID, State: nodeapply.Running, By: req.By, Requested: req.At, Started: now, LastRun: now}
	nodeapply.WriteStatus(a.Status, run)
	_, err = start()
	want(err, connect.CodeAborted, "running already")
	noRequest()
	// Done 20 s later: one a minute, counted from its start.
	run.State, run.Ended = nodeapply.Done, now.Add(20*time.Second)
	run.Warnings = []string{"a unit left off"}
	nodeapply.WriteStatus(a.Status, run)
	now = now.Add(20 * time.Second)
	_, err = start()
	want(err, connect.CodeResourceExhausted, "again in 40 s")
	noRequest()
	if s := status(); s.Status.State != nodeapply.Done || s.Status.EndedAt == 0 || s.NextAt != run.LastRun.Add(time.Minute).Unix() ||
		len(s.Status.Warnings) != 1 {
		t.Fatalf("done: %+v", s)
	}
	now = now.Add(40 * time.Second)
	if s := status(); s.NextAt != 0 {
		t.Fatalf("a minute after: next %d", s.NextAt)
	}
	// Refused on rayd's answers after the lock (root's word): no minute,
	// but 15 s until the next attempt.
	nodeapply.WriteStatus(a.Status, nodeapply.Status{ID: "r2", State: nodeapply.Failed, Reason: nodeapply.ReasonHuman, Started: now,
		Ended: now, LastRun: run.LastRun, LastAttempt: now})
	now = now.Add(5 * time.Second)
	_, err = start()
	want(err, connect.CodeResourceExhausted, "again in 10 s")
	noRequest()
	if s := status(); s.NextAt != now.Add(10*time.Second).Unix() {
		t.Fatalf("after a refused attempt: next %d, now %d", s.NextAt, now.Unix())
	}
	now = now.Add(10 * time.Second)
	// An update under way applies itself: busy.
	nodeupdate.WriteStatus(srv.NodeUpdate.Status, nodeupdate.Status{ID: "u1", State: nodeupdate.Running, Started: now})
	_, err = start()
	want(err, connect.CodeAborted, "update of the node")
	noRequest()
	nodeupdate.WriteStatus(srv.NodeUpdate.Status, nodeupdate.Status{ID: "u1", State: nodeupdate.Done, Started: now, Ended: now})
	if _, err := start(); err != nil {
		t.Fatalf("after the update: %v", err)
	}
	// A request no unit takes (the path unit stopped): failed after
	// RequestStale, and the next one is taken.
	w, _ := nodeapply.PeekRequest(a.Request)
	now = now.Add(nodeapply.RequestStale)
	if s := status(); s.Status.State != nodeapply.Failed || s.Status.Id != w.ID || s.Status.Reason != nodeapply.ReasonNotTaken {
		t.Fatalf("not taken: %+v", s.Status)
	}
	if st, err := start(); err != nil || st.Id == w.ID {
		t.Fatalf("after a request not taken: %+v %v", st, err)
	}
	// Each call is in the audit, refusals too.
	if n := countAudit(t, srv, "apply.start"); n < 4 {
		t.Errorf("audit: %d apply.start rows", n)
	}
	// root turned it off: refused, and a request already written stays for
	// root's runner, which refuses it too.
	nodeapply.WritePolicy(a.Policy, nodeapply.Policy{Remote: "off"})
	_, err = start()
	want(err, connect.CodeFailedPrecondition, "remote apply is off")
}

// Through the remote API: an admin device's, never billing's or support's.
func TestStartApplyRoles(t *testing.T) {
	srv, sock, _ := startServer(t)
	ctx := context.Background()
	c := NewUnixClient(sock)
	dir := t.TempDir()
	a := &NodeApply{Request: filepath.Join(dir, "apply-request"), Status: filepath.Join(dir, "status.json"),
		Policy: filepath.Join(dir, "policy.json"), Unit: filepath.Join(dir, "raycontrol-apply.path")}
	srv.NodeApply = a
	os.WriteFile(a.Unit, []byte("[Path]\n"), 0o644)
	if _, err := c.CreateService(ctx, connect.NewRequest(&nodev1.CreateServiceRequest{Kind: "api", Name: "api"})); err != nil {
		t.Fatal(err)
	}
	if _, err := c.CreateUser(ctx, connect.NewRequest(&nodev1.CreateUserRequest{Name: "integrations"})); err != nil {
		t.Fatal(err)
	}
	if _, err := c.CreateUser(ctx, connect.NewRequest(&nodev1.CreateUserRequest{Name: "ops"})); err != nil {
		t.Fatal(err)
	}
	addr, pin := startRemote(t, srv)
	minute := time.Now().Unix() / 60
	enroll := func(user, name, role string) remoteDevice {
		t.Helper()
		resp, err := c.CreateInvite(ctx, connect.NewRequest(&nodev1.CreateInviteRequest{User: user, Name: name, Role: role}))
		if err != nil {
			t.Fatalf("%s invite: %v", role, err)
		}
		d := newRemoteDevice(t, addr, pin)
		if _, err := d.register(ctx, resp.Msg.InviteCode, minute); err != nil {
			t.Fatalf("%s register: %v", role, err)
		}
		return d
	}
	admin := enroll("ops", "phone", "admin")
	billing := enroll("integrations", "billing", "billing")
	support := enroll("integrations", "support", "support")
	for name, d := range map[string]remoteDevice{"billing": billing, "support": support} {
		if _, err := d.node.StartApply(ctx, connect.NewRequest(&nodev1.StartApplyRequest{})); connect.CodeOf(err) != connect.CodePermissionDenied {
			t.Errorf("%s StartApply: %v", name, err)
		}
		if _, err := d.node.GetApplyStatus(ctx, connect.NewRequest(&nodev1.GetApplyStatusRequest{})); connect.CodeOf(err) != connect.CodePermissionDenied {
			t.Errorf("%s GetApplyStatus: %v", name, err)
		}
		r, err := d.node.ListServices(ctx, connect.NewRequest(&nodev1.ListServicesRequest{}))
		if err != nil || r.Msg.RemoteApply != "" {
			t.Errorf("%s ListServices: remote_apply %q, %v", name, r.Msg.GetRemoteApply(), err)
		}
	}
	if _, err := os.Lstat(a.Request); !os.IsNotExist(err) {
		t.Fatalf("a request from an integration: %v", err)
	}
	// The admin device: refused while root has it off, taken once on.
	if _, err := admin.node.StartApply(ctx, connect.NewRequest(&nodev1.StartApplyRequest{})); connect.CodeOf(err) != connect.CodeFailedPrecondition {
		t.Fatalf("admin, off: %v", err)
	}
	nodeapply.WritePolicy(a.Policy, nodeapply.Policy{Remote: "on"})
	r, err := admin.node.StartApply(ctx, connect.NewRequest(&nodev1.StartApplyRequest{}))
	if err != nil || r.Msg.Status.By != "ops/phone (remote)" {
		t.Fatalf("admin, on: %+v %v", r, err)
	}
	if w, ok := nodeapply.PeekRequest(a.Request); !ok || w.By != "ops/phone (remote)" || w.ID != r.Msg.Status.Id {
		t.Fatalf("the request %+v", w)
	}
	if l, err := admin.node.ListServices(ctx, connect.NewRequest(&nodev1.ListServicesRequest{})); err != nil || l.Msg.RemoteApply != "on" {
		t.Fatalf("admin ListServices: %v", err)
	}
}
