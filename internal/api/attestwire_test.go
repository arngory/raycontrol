package api

import (
	"context"
	"slices"
	"strings"
	"testing"

	"connectrpc.com/connect"

	"github.com/arngory/raycontrol/internal/appattest"
	nodev1 "github.com/arngory/raycontrol/internal/gen/raycontrol/node/v1"
	"github.com/arngory/raycontrol/internal/naive"
	"github.com/arngory/raycontrol/internal/store"
)

// With the mode on, rayctl attest and rayctl status name each naive
// process that does not enforce the node's settings, and why: one whose
// unit is older (no mode on its socket), one whose mode is not the node's
// yet, one that keeps the settings read before; one that enforces them is
// not named. The naive processes' counters reach the metrics, summed.
func TestAttestNotEnforced(t *testing.T) {
	srv, sock, _ := startServer(t)
	ctx := context.Background()
	c := NewUnixClient(sock)
	srv.Attest = &appattest.Service{Store: srv.Store}
	if err := srv.Attest.Load(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := c.CreateService(ctx, connect.NewRequest(&nodev1.CreateServiceRequest{Kind: "reality", Name: "reality"})); err != nil {
		t.Fatal(err)
	}
	// The node's site gets pins: the naive services go under it, and no
	// line of a naive without them is among these.
	site, err := srv.Store.ServiceByName(ctx, "site")
	if err != nil {
		t.Fatal(err)
	}
	_, secrets := siteSecrets(t, "site", "pinned")
	if err := srv.Store.UpdateService(ctx, site.ID, store.ServiceUpdate{Set: secrets}); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"good", "old", "late", "stale"} {
		if _, err := c.CreateService(ctx, connect.NewRequest(&nodev1.CreateServiceRequest{Kind: "naive", Name: name})); err != nil {
			t.Fatal(name, err)
		}
	}
	stats := map[string]*naive.AttestStats{
		"good": {Mode: "consider", Connections: map[string]int64{"attested": 2, "unattested": 1}, Tagged: map[string]map[string]int64{"ru-banks": {"pass": 3}}},
		"old":  nil,
		"late": {Mode: "off"},
		"stale": {Mode: "consider", Problem: "the file of the node's settings is over 32 MiB; the settings read before stay",
			Connections: map[string]int64{"attested": 5}, Tagged: map[string]map[string]int64{"ru-banks": {"refused": 1}}, ListsMismatch: 4},
	}
	srv.NaiveStats = func(_ context.Context, service string) (*naive.UDPStats, *naive.MemoryStats, *naive.AttestStats, error) {
		return nil, nil, stats[service], nil
	}
	a := attestCaller{t, c, ctx}
	if g := a.get(); len(g.NotEnforced) != 0 {
		t.Fatalf("off: %q", g.NotEnforced)
	}
	if _, err := a.set(mode("consider"), false); err != nil {
		t.Fatal(err)
	}
	want := []string{
		"naive late enforces off, not consider: the change has not reached it yet",
		"naive old runs without the node's settings: its unit is older than this release (rayctl apply)",
		"naive stale enforces consider: the file of the node's settings is over 32 MiB; the settings read before stay",
	}
	got := slices.Sorted(slices.Values(a.get().NotEnforced))
	if !slices.Equal(got, want) {
		t.Fatalf("not enforced %q", got)
	}
	st, err := c.GetStatus(ctx, connect.NewRequest(&nodev1.GetStatusRequest{}))
	if err != nil {
		t.Fatal(err)
	}
	for _, w := range want {
		if !slices.Contains(st.Msg.Warnings, "attest: not enforced: "+w) {
			t.Errorf("status lacks %q: %q", w, st.Msg.Warnings)
		}
	}
	if slices.ContainsFunc(st.Msg.Warnings, func(w string) bool { return strings.Contains(w, "naive good") }) {
		t.Error("a process that enforces the settings named")
	}
	m, err := c.GetMetrics(ctx, connect.NewRequest(&nodev1.GetMetricsRequest{}))
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range []string{
		`raycontrol_attest_connections_total{state="attested"} 7`,
		`raycontrol_attest_connections_total{state="unattested"} 1`,
		`raycontrol_attest_connections_total{state="failed"} 0`,
		`raycontrol_attest_tagged_total{set="ru-banks",action="pass"} 3`,
		`raycontrol_attest_tagged_total{set="ru-banks",action="refused"} 1`,
		`raycontrol_attest_lists_mismatch_total 4`,
	} {
		if !strings.Contains(m.Msg.Text, line+"\n") {
			t.Errorf("metrics lack %s", line)
		}
	}
}

// A rayd with the naive processes' counters and no service of its own
// (attest makes one for the call) answers GetAttest with the mode on, and
// names a naive whose unit is older, as one with the service does.
func TestAttestNotEnforcedWithoutService(t *testing.T) {
	srv, sock, _ := startServer(t)
	ctx := context.Background()
	c := NewUnixClient(sock)
	addSite(t, srv.Store, "pinned", "pinned")
	addNaive(t, srv.Store, "old", "pinned")
	srv.NaiveStats = func(context.Context, string) (*naive.UDPStats, *naive.MemoryStats, *naive.AttestStats, error) {
		return nil, nil, nil, nil
	}
	a := attestCaller{t, c, ctx}
	if _, err := a.set(mode("consider"), false); err != nil {
		t.Fatal(err)
	}
	want := []string{"naive old runs without the node's settings: its unit is older than this release (rayctl apply)"}
	if got := a.get().NotEnforced; !slices.Equal(got, want) {
		t.Fatalf("not enforced %q", got)
	}
}
