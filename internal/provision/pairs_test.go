package provision

import (
	"errors"
	"strings"
	"testing"

	"github.com/arngory/raycontrol/internal/store"
)

// What a second service of a kind is refused for as it is made, not at
// rayctl apply (user-services-v1 §5): a kind the node has one of, a site
// it has not, a server name the front leads to another service.
func TestSecondServiceRefused(t *testing.T) {
	ctx, st := rotationNode(t)
	create := func(kind, name, settings string, enabled bool) (store.Service, error) {
		return CreateService(ctx, st, store.Service{Kind: kind, Name: name, Enabled: enabled, Settings: settings})
	}
	must := func(kind, name, settings string) store.Service {
		t.Helper()
		svc, err := create(kind, name, settings, true)
		if err != nil {
			t.Fatalf("%s %s %s: %v", kind, name, settings, err)
		}
		return svc
	}
	refused := func(want, kind, name, settings string) {
		t.Helper()
		if _, err := create(kind, name, settings, true); !errors.Is(err, store.ErrInvalid) || !strings.Contains(err.Error(), want) {
			t.Errorf("%s %s %s: %v, want %q", kind, name, settings, err, want)
		}
		if _, err := st.ServiceByName(ctx, name); !errors.Is(err, store.ErrNotFound) {
			t.Errorf("%s is there: %v", name, err)
		}
	}

	r := must("reality", "r", "")
	must("yggdrasil", "ygg", "")
	refused("its inner stage already, one a node: inner", "inner", "inner2", "")
	if err := st.SetServiceEnabled(ctx, "ygg", false); err != nil {
		t.Fatal(err)
	}
	if err := st.SetServiceEnabled(ctx, "inner", false); err != nil {
		t.Fatal(err)
	}
	refused("which is disabled: rayctl service enable inner", "inner", "inner2", "")
	if err := st.SetServiceEnabled(ctx, "inner", true); err != nil {
		t.Fatal(err)
	}
	refused("its subscription endpoint already", "subscription", "sub2", "")

	for _, kind := range []string{"reality", "hy2-masq"} {
		refused("no such site", kind, "nosite", `{"site":"other"}`)
	}
	refused("add reality first", "doh", "nosite", `{"site":"other"}`)

	// One name, one service, in each table of the front apart.
	must("reality", "f1", `{"target":"www.example.org:443"}`)
	refused("server name www.example.org of f2 is f1's already", "reality", "f2", `{"target":"www.example.org:443"}`)
	must("reality", "f2", `{"target":"www.example.org:443","sni":"example.org"}`)
	name := SiteName(r)
	refused("is r's already", "naive", "n", `{"sni":"`+strings.ToUpper(name)+`."}`)
	n := must("naive", "n", "")
	refused("is n's already", "yggdrasil", "y2", `{"sni":"`+ParseNaiveState(n).SNINext+`"}`)
	refused("is n's already", "hy2-masq", "h", `{"sni":"`+SiteName(n)+`"}`)
	must("hy2-masq", "h", `{"sni":"`+name+`"}`) // UDP 443, where REALITY is not

	// Made disabled, or its name taken while it was: refused as it is
	// turned on.
	if _, err := create("reality", "f3", `{"target":"www.example.org:443"}`, false); err != nil {
		t.Fatal(err)
	}
	if err := CheckRequirements(ctx, st, "f3"); err == nil || !strings.Contains(err.Error(), "of f3 is f1's already") {
		t.Errorf("f3 on beside f1: %v", err)
	}
	if err := st.SetServiceEnabled(ctx, "f1", false); err != nil {
		t.Fatal(err)
	}
	if err := CheckRequirements(ctx, st, "f3"); err != nil {
		t.Errorf("f3 on without f1: %v", err)
	}
	if err := CheckRequirements(ctx, st, "r"); err != nil {
		t.Errorf("r on beside the others: %v", err)
	}
}

// A REALITY added after the first one moved on from the site's name gets a
// name of its own: the first one's clients still come by the old name,
// with its previous keys. Turned off and on, the first keeps its place.
func TestSecondRealityAfterSwitch(t *testing.T) {
	ctx, st := rotationNode(t)
	r, err := CreateService(ctx, st, store.Service{Kind: "reality", Name: "r", Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	old := SiteName(r)
	moved, err := setFields(r.Settings, map[string]any{"sni": "moved.example.com", "sni_prev": old})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.UpdateService(ctx, r.ID, store.ServiceUpdate{Settings: moved}); err != nil {
		t.Fatal(err)
	}
	r2, err := CreateService(ctx, st, store.Service{Kind: "reality", Name: "r2", Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	if n := SiteName(r2); n == old || n == "moved.example.com" {
		t.Errorf("the second REALITY took %s", n)
	}
	for _, name := range []string{"r", "r2"} {
		if err := CheckRequirements(ctx, st, name); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}
