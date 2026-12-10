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

// strict and unattested deny list what they take and need -yes with no
// terminal; elsewhere they ask nothing; the list leaves the exempt out
// (the node sends it so).
func TestAttestModeConfirm(t *testing.T) {
	closes := []*nodev1.AttestProfile{prof("bob", "rl", "reality")}
	state := func(mode string, deny bool) *nodev1.GetAttestResponse {
		return &nodev1.GetAttestResponse{Mode: mode, UnattestedDeny: deny, PatchAge: 12, Closes: closes}
	}
	// strict from consider: listed, refused without -yes.
	sets, errOut, err := runAttest(t, state("consider", false), "mode", "strict")
	if err == nil || !strings.Contains(err.Error(), "-yes") || len(sets) != 0 || !strings.Contains(errOut, "bob: rl (reality)") {
		t.Fatalf("strict: %v %v %q", err, sets, errOut)
	}
	sets, _, err = runAttest(t, state("consider", false), "mode", "strict", "-yes")
	if err != nil || len(sets) != 1 || !sets[0].Yes || sets[0].GetMode().Mode != "strict" {
		t.Fatalf("strict -yes: %v %v", err, sets)
	}
	// Not closing: no list and no yes.
	for _, c := range []struct {
		sub  string
		args []string
		st   *nodev1.GetAttestResponse
	}{
		{"mode", []string{"consider"}, state("off", false)},
		{"mode", []string{"off"}, state("strict", false)},
		{"mode", []string{"strict"}, state("strict", false)}, // already
		{"unattested", []string{"deny"}, state("off", false)},
		{"unattested", []string{"allow"}, state("consider", true)},
	} {
		sets, errOut, err := runAttest(t, c.st, c.sub, c.args...)
		if err != nil || len(sets) != 1 || sets[0].Yes || errOut != "" {
			t.Errorf("%s %v: %v %v %q", c.sub, c.args, err, sets, errOut)
		}
	}
	// Turning the mode on with deny already set closes.
	if _, _, err := runAttest(t, state("off", true), "mode", "consider"); err == nil {
		t.Error("consider with deny set: no confirmation")
	}
	if _, _, err := runAttest(t, state("consider", false), "unattested", "deny"); err == nil {
		t.Error("deny under consider: no confirmation")
	}
	// Nothing to take: no confirmation.
	empty := state("consider", false)
	empty.Closes = nil
	if sets, _, err := runAttest(t, empty, "mode", "strict"); err != nil || len(sets) != 1 || sets[0].Yes {
		t.Errorf("strict with nothing to close: %v %v", err, sets)
	}
}

// exempt (spec §2.1): under strict or deny, remove lists the user's
// profiles and needs -yes, add lists what comes back; elsewhere neither
// asks. add says what the exemption opens.
func TestAttestExempt(t *testing.T) {
	st := func(mode string, deny bool) *nodev1.GetAttestResponse {
		return &nodev1.GetAttestResponse{Mode: mode, UnattestedDeny: deny, PatchAge: 12, Exempt: []string{"alice"},
			Closes: []*nodev1.AttestProfile{prof("bob", "rl", "reality")}, ExemptProfiles: []*nodev1.AttestProfile{prof("alice", "hy", "hy2-masq")}}
	}
	for _, closing := range []*nodev1.GetAttestResponse{st("strict", false), st("consider", true)} {
		sets, errOut, err := runAttest(t, closing, "exempt", "remove", "alice")
		if err == nil || !strings.Contains(err.Error(), "-yes") || len(sets) != 0 || !strings.Contains(errOut, "alice: hy (hy2-masq)") || strings.Contains(errOut, "bob") {
			t.Fatalf("%s remove: %v %v %q", closing.Mode, err, sets, errOut)
		}
		sets, _, err = runAttest(t, closing, "exempt", "remove", "alice", "-yes")
		if err != nil || len(sets) != 1 || !sets[0].Yes || sets[0].GetExemptRemove().Users[0] != "alice" {
			t.Fatalf("remove -yes: %v %v", err, sets)
		}
		// A user not on the list loses nothing.
		if sets, _, err = runAttest(t, closing, "exempt", "remove", "carol"); err != nil || len(sets) != 1 || sets[0].Yes {
			t.Fatalf("remove of carol: %v %v", err, sets)
		}
	}
	// add: what comes back, no -yes, and what the exemption opens.
	closing := st("strict", false)
	closing.Closes = append(closing.Closes, prof("carol", "dt", "dnstt"))
	sets, errOut, err := runAttest(t, closing, "exempt", "add", "carol")
	if err != nil || len(sets) != 1 || sets[0].Yes || sets[0].GetExemptAdd().Users[0] != "carol" ||
		!strings.Contains(errOut, "carol: dt (dnstt)") || strings.Contains(errOut, "bob") || !strings.Contains(errOut, "any of their devices") {
		t.Fatalf("add: %v %v %q", err, sets, errOut)
	}
	// Not closing: no list, no -yes; add still says what it opens.
	for _, open := range []*nodev1.GetAttestResponse{st("off", true), st("consider", false), st("off", false)} {
		sets, errOut, err = runAttest(t, open, "exempt", "remove", "alice")
		if err != nil || len(sets) != 1 || sets[0].Yes || errOut != "" {
			t.Errorf("%s remove: %v %v %q", open.Mode, err, sets, errOut)
		}
		sets, errOut, err = runAttest(t, open, "exempt", "add", "bob")
		if err != nil || len(sets) != 1 || strings.Contains(errOut, "come back") || !strings.Contains(errOut, "any of their devices") {
			t.Errorf("%s add: %v %q", open.Mode, err, errOut)
		}
	}
}

func TestPrintAttest(t *testing.T) {
	var b strings.Builder
	w := tabwriter.NewWriter(&b, 0, 0, 2, ' ', 0)
	printAttest(w, &nodev1.GetAttestResponse{Mode: "consider", PatchAge: 12, Exempt: []string{"alice", "bob"}, Allow: []string{"x"}})
	_ = w.Flush()
	for _, want := range []string{"mode", "consider", "exempt users", "alice, bob", "allowed tags", "revocation list", "none yet"} {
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
