package main

import (
	"context"
	"errors"
	"strings"
	"testing"

	"connectrpc.com/connect"

	nodev1 "github.com/arngory/raycontrol/internal/gen/raycontrol/node/v1"
)

// entryNode is a node for rayctl relay set -entry: it takes the switch
// when taking is set (an older rayd ignores the field), and has the
// attest mode given.
type entryNode struct {
	relaysNode
	taking bool
	mode   string
	last   *nodev1.SetRelayAccessRequest
}

func (n *entryNode) SetRelayAccess(_ context.Context, req *connect.Request[nodev1.SetRelayAccessRequest]) (*connect.Response[nodev1.SetRelayAccessResponse], error) {
	if n.taking {
		if req.Msg.Entry != "" {
			n.relays[0].Entry = req.Msg.Entry == "on"
		}
		if cc := req.Msg.EntryCountry; cc != nil {
			n.relays[0].EntryCountry = *cc
		}
		if a := req.Msg.EntryAttested; a != "" {
			n.relays[0].EntryAttestedFiltered = a == "filtered"
		}
		if a := req.Msg.EntryNames; a != "" {
			n.relays[0].EntryNames = a == "on"
		}
	}
	n.last = req.Msg
	return connect.NewResponse(&nodev1.SetRelayAccessResponse{}), nil
}

func (n *entryNode) ListRelays(ctx context.Context, req *connect.Request[nodev1.ListRelaysRequest]) (*connect.Response[nodev1.ListRelaysResponse], error) {
	return n.relaysNode.ListRelays(ctx, req)
}

func (n *entryNode) GetAttest(context.Context, *connect.Request[nodev1.GetAttestRequest]) (*connect.Response[nodev1.GetAttestResponse], error) {
	return connect.NewResponse(&nodev1.GetAttestResponse{Mode: n.mode}), nil
}

// rayctl relay set -entry on: with app-attest off it warns (relay-entry-v1
// §17.2), with it on not; a rayd that did not take the switch is an error,
// not a success.
func TestRelaySetEntryCLI(t *testing.T) {
	ctx := context.Background()
	for _, c := range []struct {
		mode     string
		taking   bool
		warn, ok bool
	}{{"off", true, true, true}, {"consider", true, false, true}, {"off", false, false, false}} {
		n := &entryNode{relaysNode: relaysNode{relays: []*nodev1.Relay{{Name: "msk", Address: "198.51.100.20"}}}, taking: c.taking, mode: c.mode}
		out, err := captureStdout(t, func() error { return (&cli{c: n}).relay(ctx, "set", []string{"-entry", "on", "msk"}) })
		if (err == nil) != c.ok || strings.Contains(out, "warning: app attestation is off") != c.warn {
			t.Errorf("mode %s, taken %v: %v\n%s", c.mode, c.taking, err, out)
		}
	}
	if err := (&cli{c: &entryNode{}}).relay(ctx, "set", []string{"-entry", "yes", "msk"}); !errors.Is(err, errUsage) {
		t.Fatalf("-entry yes: %v", err)
	}
}

// rayctl relay set -entry-attested: the two words only; a rayd that did not
// take it is an error, and a relay whose entry is too old for it is said.
func TestRelaySetAttestedCLI(t *testing.T) {
	ctx := context.Background()
	for _, c := range []struct {
		word        string
		taking, new bool
		ok, warn    bool
	}{{"filtered", true, true, true, false}, {"filtered", true, false, true, true}, {"whole", true, false, true, false}, {"filtered", false, true, false, false}} {
		r := &nodev1.Relay{Name: "msk", Entry: true, EntryStatus: &nodev1.RelayEntryStatus{State: "on", Country: "zz", Unattested: c.new}}
		n := &entryNode{relaysNode: relaysNode{relays: []*nodev1.Relay{r}}, taking: c.taking}
		out, err := captureStdout(t, func() error { return (&cli{c: n}).relay(ctx, "set", []string{"-entry-attested", c.word, "msk"}) })
		if (err == nil) != c.ok || strings.Contains(out, "warning: the relay's last report") != c.warn || n.last.EntryAttested != c.word {
			t.Errorf("%+v: %v\n%s", c, err, out)
		}
		if got := strings.HasSuffix(entryColumn(r), ", attested filtered"); got != (c.ok && c.word == "filtered") {
			t.Errorf("%+v: the list says %q", c, entryColumn(r))
		}
	}
	if err := (&cli{c: &entryNode{}}).relay(ctx, "set", []string{"-entry-attested", "on", "msk"}); !errors.Is(err, errUsage) {
		t.Fatalf("-entry-attested on: %v", err)
	}
}

// rayctl relay set -entry-names: on says its price; a rayd that did not
// take it is an error.
func TestRelaySetNamesCLI(t *testing.T) {
	ctx := context.Background()
	for _, c := range []struct {
		word       string
		taking, ok bool
	}{{"on", true, true}, {"off", true, true}, {"on", false, false}} {
		r := &nodev1.Relay{Name: "msk", Entry: true}
		n := &entryNode{relaysNode: relaysNode{relays: []*nodev1.Relay{r}}, taking: c.taking}
		out, err := captureStdout(t, func() error { return (&cli{c: n}).relay(ctx, "set", []string{"-entry-names", c.word, "msk"}) })
		on := c.ok && c.word == "on"
		if (err == nil) != c.ok || strings.Contains(out, "the price:") != on || n.last.EntryNames != c.word || strings.HasSuffix(entryColumn(r), ", names on") != on {
			t.Errorf("%+v: %v\n%s", c, err, out)
		}
	}
	if err := (&cli{c: &entryNode{}}).relay(ctx, "set", []string{"-entry-names", "yes", "msk"}); !errors.Is(err, errUsage) {
		t.Fatalf("-entry-names yes: %v", err)
	}
}

// rayctl relay set -country (relay-entry-v1 §7.3): two letters, any case;
// "none" clears it; anything else is a usage error and reaches no node;
// without -country the field stays absent; a rayd that did not take it is
// an error.
func TestRelaySetCountryCLI(t *testing.T) {
	ctx := context.Background()
	newNode := func(taking bool) *entryNode {
		return &entryNode{relaysNode: relaysNode{relays: []*nodev1.Relay{{Name: "msk", Address: "198.51.100.20", EntryCountry: "zz"}}}, taking: taking}
	}
	for _, c := range []struct {
		arg, want string
	}{{"RU", "ru"}, {"none", ""}} {
		n := newNode(true)
		if _, err := captureStdout(t, func() error { return (&cli{c: n}).relay(ctx, "set", []string{"-country", c.arg, "msk"}) }); err != nil ||
			n.last.EntryCountry == nil || *n.last.EntryCountry != c.want || n.relays[0].EntryCountry != c.want {
			t.Fatalf("-country %s: %v, sent %v", c.arg, err, n.last)
		}
	}
	for _, bad := range []string{"", "r", "rus", "r1", "ру"} {
		n := newNode(true)
		if err := (&cli{c: n}).relay(ctx, "set", []string{"-country", bad, "msk"}); !errors.Is(err, errUsage) || n.last != nil {
			t.Fatalf("-country %q: %v, sent %v", bad, err, n.last)
		}
	}
	n := newNode(true)
	if _, err := captureStdout(t, func() error { return (&cli{c: n}).relay(ctx, "set", []string{"-ssh-port", "2222", "msk"}) }); err != nil ||
		n.last.EntryCountry != nil || n.relays[0].EntryCountry != "zz" {
		t.Fatalf("without -country: %v, sent %v", err, n.last)
	}
	if _, err := captureStdout(t, func() error { return (&cli{c: newNode(false)}).relay(ctx, "set", []string{"-country", "ru", "msk"}) }); err == nil {
		t.Fatal("an older rayd that ignores -country: no error")
	}
}

// rayctl relay list's ENTRY (relay-entry-v1 §17.2): the exit's consent
// first, then the relay's last report, silent without a fresh one.
func TestEntryColumn(t *testing.T) {
	for _, c := range []struct {
		r    *nodev1.Relay
		want string
	}{
		{&nodev1.Relay{EntryStatus: &nodev1.RelayEntryStatus{State: "on"}}, "off"},
		{&nodev1.Relay{Entry: true}, "silent"},
		{&nodev1.Relay{Entry: true, EntryStatus: &nodev1.RelayEntryStatus{State: "on", Silent: true}}, "silent"},
		{&nodev1.Relay{Entry: true, EntryStatus: &nodev1.RelayEntryStatus{State: "off"}}, "relay off"},
		{&nodev1.Relay{Entry: true, EntryStatus: &nodev1.RelayEntryStatus{State: "waiting", Reason: "no lists accepted"}}, "waiting (no lists accepted)"},
		{&nodev1.Relay{Entry: true, EntryStatus: &nodev1.RelayEntryStatus{State: "on", Country: "yy", ListsVersion: 1042}}, "on yy lists 1042"},
		{&nodev1.Relay{Entry: true, EntryStatus: &nodev1.RelayEntryStatus{State: "on"}}, "on lists 0"},
		{&nodev1.Relay{Entry: true, EntryStatus: &nodev1.RelayEntryStatus{State: "later"}}, "later"}, // a newer relay's
		// The country the exit expects, said while the relay is not in it.
		{&nodev1.Relay{Entry: true, EntryCountry: "yy", EntryStatus: &nodev1.RelayEntryStatus{State: "on", Country: "yy", ListsVersion: 7}}, "on yy lists 7"},
		{&nodev1.Relay{Entry: true, EntryCountry: "xx", EntryStatus: &nodev1.RelayEntryStatus{State: "waiting",
			Reason: "the exit says xx, the relay's address is in yy", Country: "yy"}},
			"waiting (the exit says xx, the relay's address is in yy), the exit expects xx"},
		{&nodev1.Relay{Entry: true, EntryCountry: "xx"}, "silent, the exit expects xx"},
		{&nodev1.Relay{EntryCountry: "xx"}, "off"},
	} {
		if got := entryColumn(c.r); got != c.want {
			t.Errorf("%v: %q, want %q", c.r, got, c.want)
		}
	}
}
