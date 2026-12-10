package main

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"
	"text/tabwriter"

	"connectrpc.com/connect"

	nodev1 "github.com/arngory/raycontrol/internal/gen/raycontrol/node/v1"
	"github.com/arngory/raycontrol/internal/gen/raycontrol/node/v1/nodev1connect"
)

// attestNode answers GetAttest with state and records the requests of
// SetAttest.
type attestNode struct {
	nodev1connect.NodeServiceClient
	state *nodev1.GetAttestResponse
	sets  *[]*nodev1.SetAttestRequest
}

func (n attestNode) GetAttest(context.Context, *connect.Request[nodev1.GetAttestRequest]) (*connect.Response[nodev1.GetAttestResponse], error) {
	return connect.NewResponse(n.state), nil
}

func (n attestNode) SetAttest(_ context.Context, req *connect.Request[nodev1.SetAttestRequest]) (*connect.Response[nodev1.SetAttestResponse], error) {
	*n.sets = append(*n.sets, req.Msg)
	return connect.NewResponse(&nodev1.SetAttestResponse{Attest: n.state}), nil
}

func prof(user, svc, kind string) *nodev1.AttestProfile {
	return &nodev1.AttestProfile{User: user, Service: svc, Kind: kind}
}

func runAttest(t *testing.T, state *nodev1.GetAttestResponse, sub string, args ...string) ([]*nodev1.SetAttestRequest, string, error) {
	t.Helper()
	// No terminal to ask on, whatever runs the test.
	pr, pw, perr := os.Pipe()
	if perr != nil {
		t.Fatal(perr)
	}
	_ = pw.Close()
	saved := os.Stdin
	os.Stdin = pr
	t.Cleanup(func() { os.Stdin = saved; _ = pr.Close() })
	var sets []*nodev1.SetAttestRequest
	c := &cli{c: attestNode{state: state, sets: &sets}}
	var err error
	_, errOut, _ := captureBoth(t, func() error {
		err = c.attestCmd(context.Background(), sub, args)
		return nil
	})
	return sets, errOut, err
}

func TestAttestArgs(t *testing.T) {
	pos, yes, name, err := attestArgs([]string{"add", "AB", "-name", "Pixel 9", "-yes"})
	if err != nil || !yes || name != "Pixel 9" || len(pos) != 2 || pos[1] != "AB" {
		t.Fatalf("%v %v %q %v", pos, yes, name, err)
	}
	if _, _, name, _ = attestArgs([]string{"-name=x", "a"}); name != "x" {
		t.Fatalf("%q", name)
	}
	for _, bad := range [][]string{{"-name"}, {"-frob"}} {
		if _, _, _, err := attestArgs(bad); !errors.Is(err, errUsage) {
			t.Errorf("%v: %v", bad, err)
		}
	}
}

func TestAttestUsage(t *testing.T) {
	c := &cli{} // no client: refused before any call
	for _, args := range [][]string{
		{"mode"}, {"mode", "loud"}, {"mode", "off", "extra"}, {"allow"}, {"unattested"}, {"unattested", "maybe"}, {"rkp-only", "x"},
		{"patch-age"}, {"patch-age", "x"}, {"boot-key", "add"}, {"boot-key", "frob", "x"}, {"exempt"}, {"exempt", "add"}, {"exempt", "frob", "u"},
		{"devices", "a", "b"}, {"frob"},
	} {
		if err := c.attestCmd(context.Background(), args[0], args[1:]); !errors.Is(err, errUsage) {
			t.Errorf("%v: %v", args, err)
		}
	}
	if err := c.attestCmd(context.Background(), "allow", []string{"-yes", "t"}); !errors.Is(err, errUsage) {
		t.Errorf("-yes where it means nothing: %v", err)
	}
	if err := c.attestCmd(context.Background(), "mode", []string{"off", "-name", "x"}); !errors.Is(err, errUsage) {
		t.Errorf("-name where it means nothing: %v", err)
	}
}

// strict and unattested deny act on naive only: they ask nothing, send no
// yes, and when the node has profiles of other kinds, one line says they stay
// (spec §11). -yes of old scripts is accepted and ignored.
func TestAttestModeReminder(t *testing.T) {
	others := []*nodev1.AttestProfile{prof("bob", "rl", "reality"), prof("carol", "hy", "hy2-masq"), prof("dave", "rl2", "reality")}
	state := func(mode string, deny bool, ps ...*nodev1.AttestProfile) *nodev1.GetAttestResponse {
		return &nodev1.GetAttestResponse{Mode: mode, UnattestedDeny: deny, PatchAge: 12, OtherProfiles: ps}
	}
	for _, c := range []struct {
		sub  string
		args []string
		st   *nodev1.GetAttestResponse
		want bool
	}{
		{"mode", []string{"strict"}, state("strict", false, others...), true},
		{"mode", []string{"strict", "-yes"}, state("strict", false, others...), true},
		{"unattested", []string{"deny"}, state("consider", true, others...), true},
		{"mode", []string{"strict"}, state("strict", false), false},
		{"mode", []string{"consider"}, state("consider", false, others...), false},
		{"unattested", []string{"allow"}, state("consider", false, others...), false},
		{"unattested", []string{"deny"}, state("off", true, others...), false},
		{"mode", []string{"consider"}, state("consider", true, others...), true},
		{"mode", []string{"off"}, state("off", true, others...), false},
		{"exempt", []string{"remove", "bob"}, state("strict", false, others...), false},
	} {
		sets, errOut, err := runAttest(t, c.st, c.sub, c.args...)
		if err != nil || len(sets) != 1 || sets[0].Yes {
			t.Fatalf("%s %v: %v %v", c.sub, c.args, err, sets)
		}
		if got := strings.Count(errOut, "note:"); c.want && (got != 1 || !strings.Contains(errOut, "3 profiles") || !strings.Contains(errOut, "hy2-masq, reality")) ||
			!c.want && strings.Contains(errOut, "note:") {
			t.Errorf("%s %v: reminder %q", c.sub, c.args, errOut)
		}
		if strings.Count(errOut, "\n") > 1 && c.sub != "exempt" {
			t.Errorf("%s %v: more than one line: %q", c.sub, c.args, errOut)
		}
	}
}

// exempt (spec §2.1): add says what the exemption opens; neither asks for
// anything.
func TestAttestExempt(t *testing.T) {
	st := func(mode string, deny bool) *nodev1.GetAttestResponse {
		return &nodev1.GetAttestResponse{Mode: mode, UnattestedDeny: deny, PatchAge: 12, Exempt: []string{"alice"},
			OtherProfiles: []*nodev1.AttestProfile{prof("alice", "hy", "hy2-masq")}}
	}
	for _, s := range []*nodev1.GetAttestResponse{st("strict", false), st("consider", true), st("off", false)} {
		sets, errOut, err := runAttest(t, s, "exempt", "remove", "alice")
		if err != nil || len(sets) != 1 || sets[0].Yes || sets[0].GetExemptRemove().Users[0] != "alice" || errOut != "" {
			t.Errorf("%s remove: %v %v %q", s.Mode, err, sets, errOut)
		}
		sets, errOut, err = runAttest(t, s, "exempt", "add", "bob")
		if err != nil || len(sets) != 1 || sets[0].Yes || !strings.Contains(errOut, "any of their devices") || strings.Contains(errOut, "come back") {
			t.Errorf("%s add: %v %q", s.Mode, err, errOut)
		}
	}
}

func TestPrintAttest(t *testing.T) {
	var b strings.Builder
	w := tabwriter.NewWriter(&b, 0, 0, 2, ' ', 0)
	printAttest(w, &nodev1.GetAttestResponse{Mode: "consider", PatchAge: 12, Exempt: []string{"alice", "bob"}, Allow: []string{"x"},
		NotEnforced: []string{"naive nv enforces off, not consider: the change has not reached it yet"}})
	_ = w.Flush()
	for _, want := range []string{"mode", "consider", "exempt users", "alice, bob", "allowed tags", "revocation list", "none yet",
		"not enforced     naive nv enforces off, not consider"} {
		if !strings.Contains(b.String(), want) {
			t.Errorf("no %q in\n%s", want, b.String())
		}
	}
	b.Reset()
	printAttest(w, &nodev1.GetAttestResponse{Mode: "off", PatchAge: 12})
	_ = w.Flush()
	if strings.Contains(b.String(), "revocation") || strings.Contains(b.String(), "devices") {
		t.Errorf("lines of the list and the devices with the mode off:\n%s", b.String())
	}
}
