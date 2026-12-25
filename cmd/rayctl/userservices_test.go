package main

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"text/tabwriter"

	"connectrpc.com/connect"

	nodev1 "github.com/arngory/raycontrol/internal/gen/raycontrol/node/v1"
	"github.com/arngory/raycontrol/internal/gen/raycontrol/node/v1/nodev1connect"
)

// changeNode keeps the calls about users' services it got.
type changeNode struct {
	nodev1connect.NodeServiceClient
	set     []*nodev1.SetUserServicesRequest
	changed []*nodev1.ChangeUserServicesRequest
	created []string
	err     error
}

func (n *changeNode) SetUserServices(_ context.Context, r *connect.Request[nodev1.SetUserServicesRequest]) (*connect.Response[nodev1.SetUserServicesResponse], error) {
	n.set = append(n.set, r.Msg)
	return connect.NewResponse(&nodev1.SetUserServicesResponse{}), nil
}

func (n *changeNode) ChangeUserServices(_ context.Context, r *connect.Request[nodev1.ChangeUserServicesRequest]) (*connect.Response[nodev1.ChangeUserServicesResponse], error) {
	n.changed = append(n.changed, r.Msg)
	if n.err != nil {
		return nil, n.err
	}
	return connect.NewResponse(&nodev1.ChangeUserServicesResponse{}), nil
}

func (n *changeNode) CreateService(_ context.Context, r *connect.Request[nodev1.CreateServiceRequest]) (*connect.Response[nodev1.CreateServiceResponse], error) {
	n.created = append(n.created, r.Msg.Name)
	return connect.NewResponse(&nodev1.CreateServiceResponse{Service: &nodev1.Service{Kind: r.Msg.Kind, Name: r.Msg.Name}}), nil
}

// rayctl user services (user-services-v1 §4): a list without signs is the
// whole list, one with them a change; half of each, or a whole list for
// all users, never reaches the node.
func TestUserServices(t *testing.T) {
	ctx := context.Background()
	for _, tt := range []struct {
		args string
		want *nodev1.ChangeUserServicesRequest // nil: no change
		set  []string                          // the whole list; nil: none set
		fail bool
	}{
		{args: "alice a,b", set: []string{"a", "b"}},
		{args: "alice +a,-b", want: &nodev1.ChangeUserServicesRequest{Names: []string{"alice"}, Add: []string{"a"}, Remove: []string{"b"}}},
		{args: "alice -b", want: &nodev1.ChangeUserServicesRequest{Names: []string{"alice"}, Remove: []string{"b"}}},
		{args: "alice +a -n", want: &nodev1.ChangeUserServicesRequest{Names: []string{"alice"}, Add: []string{"a"}, DryRun: true}},
		{args: "-all-users +a,-b", want: &nodev1.ChangeUserServicesRequest{AllUsers: true, Add: []string{"a"}, Remove: []string{"b"}}},
		{args: "-all-users -n -b", want: &nodev1.ChangeUserServicesRequest{AllUsers: true, Remove: []string{"b"}, DryRun: true}},
		{args: "+a -all-users", want: &nodev1.ChangeUserServicesRequest{AllUsers: true, Add: []string{"a"}}},
		{args: "alice a,-b", fail: true},
		{args: "alice +a,b", fail: true},
		{args: "alice +", fail: true},
		{args: "alice a,b -n", fail: true},
		{args: "alice -n", fail: true},
		{args: "+a,-b", fail: true},
		{args: "+a -b", fail: true},
		{args: "alice bob +a", fail: true},
		{args: "alice", fail: true},
		{args: "-all-users a,b", fail: true},
		{args: "-all-users alice +a", fail: true},
		{args: "-all-users -n", fail: true},
		{args: "-all-users", fail: true},
	} {
		n := &changeNode{}
		err := (&cli{c: n}).user(ctx, "services", strings.Fields(tt.args))
		if (err != nil) != tt.fail {
			t.Errorf("%s: %v", tt.args, err)
			continue
		}
		if tt.fail {
			if len(n.set)+len(n.changed) != 0 {
				t.Errorf("%s: refused, yet the node was asked", tt.args)
			}
			continue
		}
		if tt.want == nil {
			if len(n.changed) != 0 || len(n.set) != 1 || n.set[0].Name != "alice" || !slices.Equal(n.set[0].Services, tt.set) {
				t.Errorf("%s: set %v, changed %v", tt.args, n.set, n.changed)
			}
			continue
		}
		if len(n.set) != 0 || len(n.changed) != 1 || n.changed[0].String() != tt.want.String() {
			t.Errorf("%s: set %v, changed %v", tt.args, n.set, n.changed)
		}
	}
	old := &changeNode{err: connect.NewError(connect.CodeUnimplemented, errors.New("404"))}
	if err := (&cli{c: old}).user(ctx, "services", []string{"alice", "+a"}); err == nil || !strings.Contains(err.Error(), "older than v0.39.0") {
		t.Errorf("an old node: %v", err)
	}
}

// rayctl service add … -all-users: the service, then everyone; a second
// call that fails says what does the rest, and a kind that is not for
// everyone makes no service.
func TestServiceAddAllUsers(t *testing.T) {
	ctx := context.Background()
	n := &changeNode{}
	c := &cli{c: n}
	if err := c.service(ctx, "add", []string{"doh", "d2"}); err != nil || len(n.changed) != 0 {
		t.Fatalf("without the flag: %v %v", err, n.changed)
	}
	if err := c.service(ctx, "add", []string{"doh", "d3", "-settings", "{}", "-all-users"}); err != nil ||
		len(n.changed) != 1 || !n.changed[0].AllUsers || !slices.Equal(n.changed[0].Add, []string{"d3"}) || len(n.changed[0].Remove) != 0 {
		t.Fatalf("with it: %v %v", err, n.changed)
	}
	if err := c.service(ctx, "add", []string{"ssh", "ssh2", "-all-users"}); err == nil || slices.Contains(n.created, "ssh2") {
		t.Fatalf("ssh to all: %v, created %v", err, n.created)
	}
	n.err = connect.NewError(connect.CodeUnavailable, errors.New(strings.Repeat("x", 2*maxErrorText)))
	if err := c.service(ctx, "add", []string{"doh", "d4", "-all-users"}); err == nil ||
		!strings.Contains(printableError(err), "rayctl user services -all-users +d4") || !slices.Contains(n.created, "d4") {
		t.Fatalf("the second call failed: %v, created %v", err, n.created)
	}
}

func TestPrintServicesChange(t *testing.T) {
	var many []string
	for range maxNamesShown + 2 {
		many = append(many, "u")
	}
	text := func(r *nodev1.ChangeUserServicesResponse, dry bool) string {
		var b bytes.Buffer
		w := tabwriter.NewWriter(&b, 0, 4, 2, ' ', 0)
		printServicesChange(w, r, dry)
		w.Flush()
		return b.String()
	}
	got := text(&nodev1.ChangeUserServicesResponse{Changed: []string{"alice", "bob"}, Unchanged: 3, LeftWithout: []string{"bob"},
		Skipped:  []*nodev1.SkippedUser{{Name: "cut", Reason: "no data service"}, {Name: "bot", Reason: "other"}, {Name: "root", Reason: "no data service"}},
		Warnings: []string{"service x waits"}}, false)
	want := `changed: 2 (alice, bob)
so already: 3
passed over, no data service: 2 (cut, root)
passed over, other: 1 (bot)
to give it to one of them all the same: rayctl user services NAME +SERVICE
WARNING no service left: 1 (bob)
WARNING service x waits
`
	if got != want {
		t.Errorf("%s\nwant\n%s", got, want)
	}
	if got := text(&nodev1.ChangeUserServicesResponse{Changed: many}, true); !strings.HasPrefix(got, "would change: 22 (") ||
		!strings.Contains(got, "and 2 more") || !strings.Contains(got, "nothing is written") {
		t.Errorf("%s", got)
	}
}
