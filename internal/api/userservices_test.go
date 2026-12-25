package api

import (
	"context"
	"slices"
	"strings"
	"testing"

	"connectrpc.com/connect"

	nodev1 "github.com/arngory/raycontrol/internal/gen/raycontrol/node/v1"
	"github.com/arngory/raycontrol/internal/render"
)

// ChangeUserServices through the API (user-services-v1 §2): one audit
// line a call and none for a dry run or a malformed request, one wake of
// the data plane, the credentials SetUserServices would have led to, and
// a warning of a service that waits for rayctl apply.
func TestChangeUserServicesAPI(t *testing.T) {
	srv, sock, changes := startServer(t)
	srv.Deployed = func(name string) bool { return name != "nv" }
	ctx := context.Background()
	c := NewUnixClient(sock)
	for _, s := range [][3]string{{"reality", "r"}, {"naive", "nv"}, {"doh", "dd"}, {"ssh", "ssh"}} {
		if _, err := c.CreateService(ctx, connect.NewRequest(&nodev1.CreateServiceRequest{Kind: s[0], Name: s[1]})); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := c.SetServiceEnabled(ctx, connect.NewRequest(&nodev1.SetServiceEnabledRequest{Name: "dd"})); err != nil {
		t.Fatal(err)
	}
	for name, services := range map[string][]string{"alice": {"r"}, "bob": {"r"}, "root": {"ssh"}, "cut": nil} {
		if _, err := c.CreateUser(ctx, connect.NewRequest(&nodev1.CreateUserRequest{Name: name, Services: services})); err != nil {
			t.Fatal(err)
		}
	}
	audit := func() []string {
		t.Helper()
		entries, err := srv.Store.ListAudit(ctx, 100)
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, e := range entries { // the newest first
			if strings.HasPrefix(e.Action, "user.services") {
				out = append(out, e.Action+" | "+e.Target+" | "+e.Result)
			}
		}
		return out
	}
	call := func(req *nodev1.ChangeUserServicesRequest) (*nodev1.ChangeUserServicesResponse, error) {
		r, err := c.ChangeUserServices(ctx, connect.NewRequest(req))
		if err != nil {
			return nil, err
		}
		return r.Msg, nil
	}

	woke := changes.Load()
	dry, err := call(&nodev1.ChangeUserServicesRequest{AllUsers: true, Add: []string{"nv", "dd"}, DryRun: true})
	if err != nil || !slices.Equal(dry.Changed, []string{"alice", "bob"}) || len(dry.Skipped) != 2 || len(dry.Warnings) != 2 ||
		!strings.Contains(dry.Warnings[0], "service nv (naive) waits for rayctl apply") || !strings.Contains(dry.Warnings[1], "rayctl service enable dd") {
		t.Fatalf("dry run: %v %v", dry, err)
	}
	for _, bad := range []*nodev1.ChangeUserServicesRequest{
		{Add: []string{"nv"}},
		{AllUsers: true, Names: []string{"alice"}, Add: []string{"nv"}},
		{AllUsers: true},
		{Names: []string{"alice\nroot"}, Add: []string{"nv"}},
		{AllUsers: true, Add: []string{"nv"}, Remove: []string{"nv"}},
		{AllUsers: true, Add: []string{"ssh"}, DryRun: true},
	} {
		if _, err := call(bad); connect.CodeOf(err) != connect.CodeInvalidArgument {
			t.Errorf("%v: %v", bad, err)
		}
	}
	if a := audit(); len(a) != 0 || changes.Load() != woke {
		t.Fatalf("audit %q, %d wakes", a, changes.Load()-woke)
	}

	if r, err := call(&nodev1.ChangeUserServicesRequest{AllUsers: true, Add: []string{"nv"}}); err != nil || len(r.Changed) != 2 || len(r.Warnings) != 1 {
		t.Fatalf("%v %v", r, err)
	}
	if changes.Load() != woke+1 {
		t.Errorf("%d wakes for a change", changes.Load()-woke)
	}
	if r, err := call(&nodev1.ChangeUserServicesRequest{Names: []string{"bob", "cut"}, Add: []string{"dd"}, Remove: []string{"r", "nv"}}); err != nil ||
		len(r.Changed) != 2 || len(r.LeftWithout) != 0 {
		t.Fatalf("%v %v", r, err)
	}
	if _, err := call(&nodev1.ChangeUserServicesRequest{AllUsers: true, Remove: []string{"ssh"}}); connect.CodeOf(err) != connect.CodeInvalidArgument {
		t.Errorf("ssh taken from all: %v", err)
	}
	if _, err := call(&nodev1.ChangeUserServicesRequest{Names: []string{"alice", "nobody"}, Add: []string{"dd"}}); connect.CodeOf(err) != connect.CodeNotFound {
		t.Errorf("an unknown user: %v", err)
	}
	a := audit()
	want := []string{
		`user.services +dd | alice,nobody | error: user "nobody": `,
		"user.services -ssh | all | error: ",
		"user.services +dd,-r,-nv | bob,cut | ok",
		"user.services +nv | all: 2 changed | ok",
	}
	if len(a) != len(want) {
		t.Fatalf("audit %q", a)
	}
	for i := range want {
		if !strings.HasPrefix(a[i], want[i]) {
			t.Errorf("audit %q, want %q", a[i], want[i])
		}
	}
	// The credentials come with the next collect, as after
	// SetUserServices: alice's of naive, none of bob's.
	m, err := render.Collect(ctx, srv.Store)
	if err != nil {
		t.Fatal(err)
	}
	nv, _ := srv.Store.ServiceByName(ctx, "nv")
	alice, _ := srv.Store.UserByName(ctx, "alice")
	if creds := m.Creds[nv.ID]; len(creds) != 1 || creds[alice.ID] == "" {
		t.Errorf("naive's credentials: %d", len(creds))
	}
}
