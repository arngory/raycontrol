package store

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"
)

// changeNode is a store with a service of each sort and users for every
// row of user-services-v1 §3.
func changeNode(t *testing.T) (*Store, func() map[string]string) {
	t.Helper()
	ctx := context.Background()
	s := openTest(t)
	ids, names := map[string]int64{}, map[int64]string{}
	for _, v := range [][2]string{{"reality", "r1"}, {"naive", "n1"}, {"hy2-obfs", "off"}, {"ssh", "ssh"}, {"api", "api"}, {"subscription", "sub"}, {"site", "site"}} {
		svc, err := s.CreateService(ctx, Service{Kind: v[0], Name: v[1], Enabled: v[1] != "off", Settings: "{}"})
		if err != nil {
			t.Fatal(err)
		}
		ids[v[1]], names[svc.ID] = svc.ID, v[1]
	}
	user := func(name string, services ...string) {
		t.Helper()
		var l []int64
		for _, n := range services {
			l = append(l, ids[n])
		}
		if _, err := s.CreateUser(ctx, User{Name: name, Enabled: true, Services: l}); err != nil {
			t.Fatal(err)
		}
	}
	user("alice", "r1")
	user("bob", "r1", "n1", "ssh")
	user("cut")              // an empty list: taken off everything
	user("cut-other", "off") // the same by another name (integrations-v1 §2.4)
	user("emergency", "ssh")
	user("reader", "sub", "site", "api")
	user("bot")
	user("bot-invited")
	user("expired", "r1")
	user("disabled", "r1")
	past := time.Unix(1, 0)
	if _, err := s.SetUserExpiry(ctx, "expired", &past); err != nil {
		t.Fatal(err)
	}
	if err := s.SetUserEnabled(ctx, "disabled", false); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"bot", "bot-invited"} {
		inv, _, err := s.CreateInvite(ctx, name, "x", "billing", time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		if name == "bot" {
			if _, _, err := s.UseInvite(ctx, inv.ID, "pin"); err != nil {
				t.Fatal(err)
			}
		}
	}
	return s, func() map[string]string {
		t.Helper()
		users, err := s.ListUsers(ctx)
		if err != nil {
			t.Fatal(err)
		}
		out := map[string]string{}
		for _, u := range users {
			var l []string
			for _, id := range u.Services {
				l = append(l, names[id])
			}
			slices.Sort(l)
			out[u.Name] = strings.Join(l, ",")
		}
		return out
	}
}

func dataKind(kind string) bool { return kind == "reality" || kind == "naive" || kind == "hy2-obfs" }

// All gives a service to those who have an enabled data service and to
// nobody else, and changes nothing but that service (§3); again, nothing.
func TestChangeUserServicesAll(t *testing.T) {
	ctx := context.Background()
	s, lists := changeNode(t)
	before := lists()
	c := ServicesChange{All: true, Add: []string{"n1"}, Data: dataKind}

	c.DryRun = true
	dry, err := s.ChangeUserServices(ctx, c)
	if err != nil {
		t.Fatal(err)
	}
	if !maps.Equal(lists(), before) {
		t.Fatalf("a dry run wrote: %v", lists())
	}
	c.DryRun = false
	got, err := s.ChangeUserServices(ctx, c)
	if err != nil {
		t.Fatal(err)
	}
	if fmt.Sprintf("%+v", got) != fmt.Sprintf("%+v", dry) {
		t.Errorf("done %+v, the dry run said %+v", got, dry)
	}
	want := maps.Clone(before)
	want["alice"], want["expired"], want["disabled"] = "n1,r1", "n1,r1", "n1,r1"
	if after := lists(); !maps.Equal(after, want) {
		t.Errorf("lists %v\nwant  %v", after, want)
	}
	if !slices.Equal(got.Changed, []string{"alice", "disabled", "expired"}) || got.Unchanged != 1 || len(got.LeftWithout) != 0 ||
		len(got.Added) != 1 || got.Added[0].Name != "n1" || !got.Added[0].Enabled {
		t.Errorf("%+v", got)
	}
	if fmt.Sprint(got.Skipped) != fmt.Sprint([]SkippedUser{{"bot", skipIntegration}, {"bot-invited", skipIntegration}, {"cut", skipNoData},
		{"cut-other", skipDisabled}, {"emergency", skipNoData}, {"reader", skipNoData}}) {
		t.Errorf("skipped %v", got.Skipped)
	}
	// Enabled or expired as before.
	if u, _ := s.UserByName(ctx, "disabled"); u.Enabled {
		t.Error("a disabled user came on")
	}
	again, err := s.ChangeUserServices(ctx, c)
	if err != nil || len(again.Changed) != 0 || again.Unchanged != 4 || !maps.Equal(lists(), want) {
		t.Errorf("again: %+v %v", again, err)
	}

	// One for another: whoever is passed over keeps what they had; those
	// left with nothing are named.
	if got, err = s.ChangeUserServices(ctx, ServicesChange{All: true, Add: []string{"n1"}, Remove: []string{"off"}, Data: dataKind}); err != nil ||
		len(got.Changed) != 0 || lists()["cut-other"] != "off" {
		t.Errorf("a swap for a user passed over: %+v %v", got, err)
	}
	got, err = s.ChangeUserServices(ctx, ServicesChange{All: true, Remove: []string{"r1", "n1", "off"}, Data: dataKind})
	if err != nil || len(got.Skipped) != 0 || !slices.Equal(got.LeftWithout, []string{"alice", "cut-other", "disabled", "expired"}) ||
		!slices.Contains(got.Changed, "bob") || lists()["bob"] != "ssh" || lists()["emergency"] != "ssh" {
		t.Errorf("taken from all: %+v %v %v", got, err, lists())
	}
}

// All names data services only: SSH, the API, a site and the subscription
// are neither given to everyone nor taken from everyone.
func TestChangeUserServicesAllDataOnly(t *testing.T) {
	ctx := context.Background()
	s, lists := changeNode(t)
	before := lists()
	for _, n := range []string{"ssh", "api", "sub", "site"} {
		for _, c := range []ServicesChange{
			{Add: []string{"n1", n}}, {Remove: []string{n}}, {Add: []string{"n1"}, Remove: []string{n}}, {Add: []string{n}, DryRun: true},
		} {
			c.All, c.Data = true, dataKind
			if _, err := s.ChangeUserServices(ctx, c); !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), "not a data service") {
				t.Errorf("%+v: %v", c, err)
			}
		}
	}
	// Nobody said which kinds are data: none is.
	if _, err := s.ChangeUserServices(ctx, ServicesChange{All: true, Add: []string{"n1"}}); !errors.Is(err, ErrInvalid) {
		t.Errorf("no kinds: %v", err)
	}
	if !maps.Equal(lists(), before) {
		t.Errorf("lists %v", lists())
	}
}

// By name the rules are SetUserServices': any service to any user but an
// integration's; and every user or none.
func TestChangeUserServicesByName(t *testing.T) {
	ctx := context.Background()
	s, lists := changeNode(t)
	got, err := s.ChangeUserServices(ctx, ServicesChange{Names: []string{"cut", "alice", "alice", "bob"}, Add: []string{"ssh", "ssh"}, Remove: []string{"r1"}})
	if err != nil || !slices.Equal(got.Changed, []string{"alice", "bob", "cut"}) || len(got.Skipped) != 0 || len(got.Added) != 1 {
		t.Fatalf("%+v %v", got, err)
	}
	if l := lists(); l["cut"] != "ssh" || l["alice"] != "ssh" || l["bob"] != "n1,ssh" || l["expired"] != "r1" {
		t.Fatalf("lists %v", l)
	}
	before := lists()
	for _, c := range []struct {
		change ServicesChange
		want   error
	}{
		{ServicesChange{Names: []string{"alice", "nobody"}, Add: []string{"n1"}}, ErrNotFound},
		{ServicesChange{Names: []string{"alice"}, Add: []string{"n1", "nothing"}}, ErrNotFound},
		{ServicesChange{Names: []string{"alice"}, Add: []string{"n1"}, Remove: []string{"nothing"}}, ErrNotFound},
		// alice comes before bot: written, then undone with the rest.
		{ServicesChange{Names: []string{"alice", "bot"}, Add: []string{"n1"}}, ErrIntegrationUser},
		{ServicesChange{Names: []string{"alice", "bot-invited"}, Add: []string{"n1"}}, ErrIntegrationUser},
	} {
		if got, err := s.ChangeUserServices(ctx, c.change); !errors.Is(err, c.want) || len(got.Changed) != 0 {
			t.Errorf("%+v: %+v %v", c.change, got, err)
		}
	}
	if !maps.Equal(lists(), before) {
		t.Errorf("a refused change left %v", lists())
	}
	if got, err := s.ChangeUserServices(ctx, ServicesChange{Names: []string{"bot"}, Remove: []string{"n1"}}); err != nil || got.Unchanged != 1 {
		t.Errorf("nothing taken from an integration's: %+v %v", got, err)
	}
	// A caller that sees regular users only finds no others.
	if _, err := s.ChangeUserServices(RegularOnly(ctx), ServicesChange{Names: []string{"emergency"}, Remove: []string{"ssh"}}); !errors.Is(err, ErrNotFound) {
		t.Errorf("a service user to an integration: %v", err)
	}
}

func TestServicesChangeCheck(t *testing.T) {
	many := make([]string, MaxChangeUsers+1)
	for i := range many {
		many[i] = fmt.Sprintf("u%d", i)
	}
	for _, c := range []struct {
		change ServicesChange
		ok     bool
	}{
		{ServicesChange{Names: many[:MaxChangeUsers], Add: []string{"a"}}, true},
		{ServicesChange{All: true, Remove: []string{"a"}}, true},
		{ServicesChange{Names: many, Add: []string{"a"}}, false},
		{ServicesChange{Add: []string{"a"}}, false},
		{ServicesChange{Names: []string{"x"}, All: true, Add: []string{"a"}}, false},
		{ServicesChange{Names: []string{"x"}}, false},
		{ServicesChange{Names: []string{"x"}, Add: []string{"a", "b"}, Remove: []string{"b"}}, false},
		{ServicesChange{Names: []string{"x\ny"}, Add: []string{"a"}}, false},
		{ServicesChange{Names: []string{"x"}, Add: []string{"A B"}}, false},
		{ServicesChange{Names: []string{"x"}, Add: many[:maxChangeServices+1]}, false},
	} {
		if err := c.change.Check(); (err == nil) != c.ok || err != nil && !errors.Is(err, ErrInvalid) {
			t.Errorf("%.80v: %v", c.change, err)
		}
	}
}
