package api

import (
	"context"
	"errors"
	"fmt"
	"os"
	"time"
	"unicode/utf8"

	"connectrpc.com/connect"

	nodev1 "github.com/arngory/raycontrol/internal/gen/raycontrol/node/v1"
	"github.com/arngory/raycontrol/internal/nodeapply"
	"github.com/arngory/raycontrol/internal/nodeupdate"
)

// NodeApply is where the remote apply lives (spec/remote-apply-v1.md); the
// zero value is the node's.
type NodeApply struct {
	Request, Status, Policy string // nodeapply.RequestFile, StatusFile, PolicyFile
	Unit                    string // the path unit's file: the node runs requests
	Now                     func() time.Time
}

func (a *NodeApply) request() string {
	if a == nil || a.Request == "" {
		return nodeapply.RequestFile
	}
	return a.Request
}

func (a *NodeApply) status() string {
	if a == nil || a.Status == "" {
		return nodeapply.StatusFile
	}
	return a.Status
}

// policy is root's: rayd reads it and cannot change it.
func (a *NodeApply) policy() nodeapply.Policy {
	if a == nil || a.Policy == "" {
		return nodeapply.ReadPolicy(nodeapply.PolicyFile)
	}
	return nodeapply.ReadPolicy(a.Policy)
}

func (a *NodeApply) unit() string {
	if a == nil || a.Unit == "" {
		return "/etc/systemd/system/" + nodeapply.PathUnit
	}
	return a.Unit
}

func (a *NodeApply) now() time.Time {
	if a == nil || a.Now == nil {
		return time.Now()
	}
	return a.Now()
}

// available reports whether StartApply is taken: root's option on and the
// unit that runs it installed.
func (a *NodeApply) available() bool {
	if !a.policy().On() {
		return false
	}
	_, err := os.Stat(a.unit())
	return err == nil
}

// remoteApply is ListServicesResponse.remote_apply.
func (a *NodeApply) remoteApply() string {
	if a.available() {
		return "on"
	}
	return "off"
}

// current is the last status as it stands now, and the request waiting.
// The request first: root writes the status before it removes the
// request, so one of the two shows an apply taken.
func (a *NodeApply) current(now time.Time) (st nodeapply.Status, req nodeapply.Request, waiting bool) {
	req, waiting = nodeapply.PeekRequest(a.request())
	st = nodeapply.Settled(nodeapply.ReadStatus(a.status()), now)
	return st, req, waiting
}

// errApplyOff is StartApply's answer while root has not allowed it: the
// client shows it as it is.
var errApplyOff = errors.New("remote apply is off on this node: run rayctl apply on the node " +
	"(root there may allow it: rayctl apply remote on)")

// StartApply asks root on the node to run rayctl apply
// (spec/remote-apply-v1.md §3): rayd writes the request and nothing else.
func (s *Server) StartApply(ctx context.Context, _ *connect.Request[nodev1.StartApplyRequest]) (*connect.Response[nodev1.StartApplyResponse], error) {
	a := s.NodeApply
	fail := func(code connect.Code, err error) (*connect.Response[nodev1.StartApplyResponse], error) {
		_ = s.Store.Audit(ctx, actorFrom(ctx), "apply.start", "node", "error: "+err.Error())
		return nil, connect.NewError(code, err)
	}
	if isLocal(ctx) && !isOwner(ctx) {
		// On the node it is root's rayctl apply; the group may not.
		return fail(connect.CodePermissionDenied, errors.New("on the node: rayctl apply, as root"))
	}
	if !a.policy().On() {
		return fail(connect.CodeFailedPrecondition, errApplyOff)
	}
	if _, err := os.Stat(a.unit()); err != nil {
		return fail(connect.CodeFailedPrecondition, errors.New("the node has no remote apply unit: run rayctl apply on the node"))
	}
	now := a.now()
	st, w, waiting := a.current(now)
	// Joined: one request runs for all who asked meanwhile.
	if waiting && now.Sub(w.At) < nodeapply.RequestStale {
		if err := s.done(ctx, "apply.start (joined "+w.ID+")", "node", nil); err != nil {
			return nil, err
		}
		return connect.NewResponse(&nodev1.StartApplyResponse{Status: applyRequestedPB(w)}), nil
	}
	if st.State == nodeapply.Running {
		return fail(connect.CodeAborted, fmt.Errorf("a remote apply is running already (since %s): ask again once it ends",
			st.Started.UTC().Format(time.RFC3339)))
	}
	if u, uw, uwaiting := s.NodeUpdate.current(now); nodeupdate.Busy(u, uw, uwaiting, now) {
		return fail(connect.CodeAborted, errors.New("an update of the node is under way: it applies what the services need itself"))
	}
	if next := nodeapply.NextAt(st, now); !next.IsZero() {
		return fail(connect.CodeResourceExhausted, fmt.Errorf("one remote apply a minute, a refused one every %v: again in %d s",
			nodeapply.AttemptInterval, int(next.Sub(now).Round(time.Second)/time.Second)))
	}
	r := nodeapply.Request{ID: nodeapply.NewID(), By: applyActor(ctx), At: now.UTC()}
	switch err := nodeapply.WriteRequest(a.request(), r, now); {
	case errors.Is(err, nodeapply.ErrWaiting):
		// Another call wrote one between the look and the write: joined.
		if w, ok := nodeapply.PeekRequest(a.request()); ok {
			r = w
		}
	case err != nil:
		return nil, s.done(ctx, "apply.start", "node", err)
	}
	if err := s.done(ctx, "apply.start "+r.ID, "node", nil); err != nil {
		return nil, err
	}
	return connect.NewResponse(&nodev1.StartApplyResponse{Status: applyRequestedPB(r)}), nil
}

// applyActor is who asks, as root's runner takes it: printable, 128 bytes
// at most.
func applyActor(ctx context.Context) string {
	by := nodeupdate.Printable(actorFrom(ctx))
	if by == "" {
		by = "unknown"
	}
	for len(by) > 128 {
		_, n := utf8.DecodeLastRuneInString(by)
		by = by[:len(by)-n]
	}
	return by
}

// GetApplyStatus reports the last remote apply, or the one under way, and
// whether StartApply is taken.
func (s *Server) GetApplyStatus(_ context.Context, _ *connect.Request[nodev1.GetApplyStatusRequest]) (*connect.Response[nodev1.GetApplyStatusResponse], error) {
	a := s.NodeApply
	now := a.now()
	st, w, waiting := a.current(now)
	out := &nodev1.GetApplyStatusResponse{Status: applyStatusPB(st), Remote: a.policy().Remote, Available: a.available(),
		NextAt: unixOf(nodeapply.NextAt(st, now))}
	if waiting && w.ID != st.ID {
		out.Status = applyRequestedPB(w)
		if now.Sub(w.At) >= nodeapply.RequestStale {
			out.Status.State, out.Status.Reason, out.Status.Untouched = nodeapply.Failed, nodeapply.ReasonNotTaken, true
			out.Status.Error = "not taken within " + nodeapply.RequestStale.String() +
				": the remote apply unit does not run (systemctl status " + nodeapply.PathUnit + ")"
		}
	}
	return connect.NewResponse(out), nil
}

func applyRequestedPB(r nodeapply.Request) *nodev1.ApplyStatus {
	return &nodev1.ApplyStatus{Id: r.ID, State: nodeapply.Requested, By: r.By, RequestedAt: unixOf(r.At)}
}

func applyStatusPB(st nodeapply.Status) *nodev1.ApplyStatus {
	return &nodev1.ApplyStatus{Id: st.ID, State: st.State, By: st.By, Error: st.Error, Reason: st.Reason, Warnings: st.Warnings,
		Untouched: st.Untouched, RequestedAt: unixOf(st.Requested), StartedAt: unixOf(st.Started), EndedAt: unixOf(st.Ended)}
}
