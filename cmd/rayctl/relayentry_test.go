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
}

func (n *entryNode) SetRelayAccess(_ context.Context, req *connect.Request[nodev1.SetRelayAccessRequest]) (*connect.Response[nodev1.SetRelayAccessResponse], error) {
	if n.taking {
		n.relays[0].Entry = req.Msg.Entry == "on"
	}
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
	} {
		if got := entryColumn(c.r); got != c.want {
			t.Errorf("%v: %q, want %q", c.r, got, c.want)
		}
	}
}
