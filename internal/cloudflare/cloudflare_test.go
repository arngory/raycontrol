package cloudflare_test

import (
	"context"
	"slices"
	"strings"
	"testing"

	"github.com/arngory/raycontrol/internal/cloudflare"
	"github.com/arngory/raycontrol/internal/cloudflare/cftest"
	"github.com/arngory/raycontrol/internal/roots"
	"github.com/arngory/raycontrol/internal/roots/rootstest"
)

// TestRoots: the API is reached through the node's roots only: a root not
// among them is refused, with no fallback to the system store (the token
// goes with every request); the extra file lets it through.
func TestRoots(t *testing.T) {
	ctx := context.Background()
	_, c, root := cftest.NewTLS(t)
	tr := rootstest.Use(t, roots.Settings{}, root)
	if err := c.Verify(ctx); err == nil || !roots.Verification(err) || tr.Status().Refused == 0 {
		t.Fatalf("a root not in the list: %v", err)
	}
	rootstest.Use(t, roots.Settings{File: rootstest.File(t, root)})
	if err := c.Verify(ctx); err != nil {
		t.Fatalf("with the extra file: %v", err)
	}
}

func TestVerifyAndZone(t *testing.T) {
	ctx := context.Background()
	_, c := cftest.New(t)
	if err := c.Verify(ctx); err != nil {
		t.Fatal(err)
	}
	if z, err := c.ZoneFor(ctx, "node.example.com"); err != nil || z.ID != "z1" {
		t.Fatalf("zone %+v %v", z, err)
	}
	if _, err := c.ZoneFor(ctx, "example.org"); err == nil {
		t.Fatal("a zone the token cannot see")
	}
	bad := *c
	bad.Token = "bad"
	if err := bad.Verify(ctx); err == nil || !strings.Contains(err.Error(), "Invalid API Token") || !strings.Contains(err.Error(), "not its ID") {
		t.Fatalf("bad token: %v", err)
	}
}

// A token of an account is unknown to /user/tokens/verify (1000 Invalid API
// Token): it is checked under the account of the zones it reads.
func TestVerifyAccountToken(t *testing.T) {
	ctx := context.Background()
	f, c := cftest.New(t)
	f.AccountToken = "acct"
	c.Token = "acct"
	if err := c.Verify(ctx); err != nil {
		t.Fatal(err)
	}
	if z, err := c.ZoneFor(ctx, "node.example.com"); err != nil || z.ID != "z1" {
		t.Fatalf("zone %+v %v", z, err)
	}
	// An account token that sees no zone is reported as the API says.
	f.Zones = nil
	if err := c.Verify(ctx); err == nil || !strings.Contains(err.Error(), "1000 Invalid API Token") {
		t.Fatalf("no zones: %v", err)
	}
}

func TestSync(t *testing.T) {
	ctx := context.Background()
	f, c := cftest.New(t)
	f.Add(cloudflare.Record{Type: "MX", Name: "example.com", Content: "mail.example.com"}) // the owner's own records stay
	desired := []cloudflare.Record{
		{Type: "A", Name: "*.example.com", Content: "203.0.113.7"},
		{Type: "A", Name: "k3f.example.com", Content: "203.0.113.7"},
		{Type: "NS", Name: "t1.example.com", Content: "k3f.example.com"},
	}
	changes, conflicts, err := cloudflare.Sync(ctx, c, "z1", desired)
	if err != nil || len(changes) != 3 || len(conflicts) != 0 {
		t.Fatalf("first sync: %v %v %v", changes, conflicts, err)
	}
	want := []string{
		"A *.example.com 203.0.113.7 proxied=false ours=true",
		"A k3f.example.com 203.0.113.7 proxied=false ours=true",
		"MX example.com mail.example.com proxied=false ours=false",
		"NS t1.example.com k3f.example.com proxied=false ours=true",
	}
	if got := f.List(); !slices.Equal(got, want) {
		t.Fatalf("records:\n%s", strings.Join(got, "\n"))
	}
	if changes, _, _ := cloudflare.Sync(ctx, c, "z1", desired); len(changes) != 0 {
		t.Fatalf("second sync changed %v", changes)
	}

	// The node moved; a tunnel zone is gone.
	desired = []cloudflare.Record{{Type: "A", Name: "*.example.com", Content: "198.51.100.9"}, {Type: "A", Name: "k3f.example.com", Content: "198.51.100.9"}}
	changes, _, err = cloudflare.Sync(ctx, c, "z1", desired)
	if err != nil || !slices.Equal(changes, []string{"updated A *.example.com", "updated A k3f.example.com", "removed NS t1.example.com"}) {
		t.Fatalf("move: %v %v", changes, err)
	}

	if removed, err := cloudflare.RemoveOwn(ctx, c, "z1"); err != nil || len(removed) != 2 {
		t.Fatalf("remove: %v %v", removed, err)
	}
	if got := f.List(); !slices.Equal(got, []string{"MX example.com mail.example.com proxied=false ours=false"}) {
		t.Fatalf("after remove: %v", got)
	}
}

// A record that asks to be proxied (a CDN's name) is made and kept so, the
// others beside it DNS only; one of ours turned grey or orange by hand is
// put back.
func TestSyncProxied(t *testing.T) {
	ctx := context.Background()
	f, c := cftest.New(t)
	on, off := true, false
	desired := []cloudflare.Record{
		{Type: "A", Name: "*.example.com", Content: "203.0.113.7"},
		{Type: "A", Name: "cdn1.example.com", Content: "203.0.113.7", Proxied: &on},
	}
	want := []string{
		"A *.example.com 203.0.113.7 proxied=false ours=true",
		"A cdn1.example.com 203.0.113.7 proxied=true ours=true",
	}
	for _, step := range []string{"made", "kept", "put back"} {
		if step == "put back" {
			for _, r := range []struct {
				name    string
				proxied *bool
			}{{"*.example.com", &on}, {"cdn1.example.com", &off}} {
				rs, err := c.Records(ctx, "z1", r.name, "", "")
				if err != nil || len(rs) != 1 {
					t.Fatal(rs, err)
				}
				rs[0].Proxied = r.proxied
				if _, err := c.Update(ctx, "z1", rs[0]); err != nil {
					t.Fatal(err)
				}
			}
		}
		changes, conflicts, err := cloudflare.Sync(ctx, c, "z1", desired)
		if n := map[string]int{"made": 2, "kept": 0, "put back": 2}[step]; err != nil || len(changes) != n || len(conflicts) != 0 {
			t.Fatalf("%s: %v %v %v", step, changes, conflicts, err)
		}
		if got := f.List(); !slices.Equal(got, want) {
			t.Fatalf("%s:\n%s", step, strings.Join(got, "\n"))
		}
	}
}

func TestSyncConflicts(t *testing.T) {
	ctx := context.Background()
	f, c := cftest.New(t)
	on := true
	f.Add(cloudflare.Record{Type: "A", Name: "*.example.com", Content: "104.16.0.1", Proxied: &on})
	f.Add(cloudflare.Record{Type: "A", Name: "k3f.example.com", Content: "203.0.113.7"}) // already right: serves
	f.Add(cloudflare.Record{Type: "CNAME", Name: "t1.example.com", Content: "elsewhere.example.net"})
	changes, conflicts, err := cloudflare.Sync(ctx, c, "z1", []cloudflare.Record{
		{Type: "A", Name: "*.example.com", Content: "203.0.113.7"},
		{Type: "A", Name: "k3f.example.com", Content: "203.0.113.7"},
		{Type: "NS", Name: "t1.example.com", Content: "k3f.example.com"},
	})
	if err != nil || len(changes) != 0 || len(conflicts) != 2 || !strings.Contains(conflicts[0], "proxied") {
		t.Fatalf("changes %v conflicts %v err %v", changes, conflicts, err)
	}
	if len(f.List()) != 3 {
		t.Fatalf("records touched: %v", f.List())
	}
}

func TestSolver(t *testing.T) {
	ctx := context.Background()
	f, c := cftest.New(t)
	s := &cloudflare.Solver{Client: c, Zone: cloudflare.Zone{ID: "z1"}, Poll: 1, LookupTXT: func(_ context.Context, fqdn string) ([]string, error) {
		var out []string
		for _, r := range f.Snapshot() {
			if r.Type == "TXT" && r.Name == fqdn {
				out = append(out, r.Content)
			}
		}
		return out, nil
	}}
	if err := s.Present(ctx, "_acme-challenge.example.com", "v1"); err != nil {
		t.Fatal(err)
	}
	if got := f.List(); !slices.Equal(got, []string{"TXT _acme-challenge.example.com v1 proxied=false ours=true"}) {
		t.Fatalf("records %v", got)
	}
	if err := s.CleanUp(ctx, "_acme-challenge.example.com", "v1"); err != nil || len(f.List()) != 0 {
		t.Fatalf("cleanup: %v %v", err, f.List())
	}
}
