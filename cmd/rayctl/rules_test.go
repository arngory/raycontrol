package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"text/tabwriter"

	nodev1 "github.com/arngory/raycontrol/internal/gen/raycontrol/node/v1"
	"github.com/arngory/raycontrol/internal/rules"
)

// -at is checked before it becomes a uint32: 4294967297 is not 1, which
// would put the rule first.
func TestEnforceAddAt(t *testing.T) {
	c := &cli{} // no client: refused before any call
	for _, at := range []string{"4294967297", "257"} {
		err := c.enforceCmd(context.Background(), []string{"add", "-at", at, "-action", "block", "ads"})
		if err == nil || !strings.Contains(err.Error(), "at most 256 rules") {
			t.Errorf("-at %s: %v", at, err)
		}
	}
}

// A relay rule names its relay, and no other rule does; the list says what
// a published one waits for.
func TestEnforceRelayCLI(t *testing.T) {
	c := &cli{} // no client: refused before any call
	for _, args := range [][]string{{"-action", "relay", "x"}, {"-action", "block", "-relay", "r1", "x"}, {"-action", "block", "-fallback", "node", "x"}, {"-action", "block", "-adaptive", "x"}} {
		if err := c.enforceCmd(context.Background(), append([]string{"add"}, args...)); err == nil || !strings.Contains(err.Error(), "-relay NAME") {
			t.Errorf("%v: %v", args, err)
		}
	}
	var b strings.Builder
	w := tabwriter.NewWriter(&b, 0, 0, 1, ' ', 0)
	printEnforce(w, []*nodev1.EnforceRule{
		{Set: "zz-inside-only", Action: "relay", Relay: "r1", Fallback: "none", Adaptive: true, Waits: "its entry is silent"},
		{Set: "ads", Action: "block"},
	})
	_ = w.Flush()
	for _, want := range []string{"relay zz-inside-only via r1, else none, adaptive", "published, on its fallback: its entry is silent", "block ads "} {
		if !strings.Contains(b.String(), want) {
			t.Errorf("no %q in:\n%s", want, b.String())
		}
	}
}

func TestOwnTag(t *testing.T) {
	for in, want := range map[string]string{"office": "own:office", "own:office": "own:office", "bad:0123456789abcdef": "bad:0123456789abcdef"} {
		if got := ownTag(in); got != want {
			t.Errorf("ownTag(%q) = %q", in, got)
		}
	}
}

// An own set's file is read to its bound and no further: a file past it is
// refused without being held, and so is anything that is not a plain file.
func TestReadOwnFile(t *testing.T) {
	dir := t.TempDir()
	ok := filepath.Join(dir, "ok.txt")
	if err := os.WriteFile(ok, []byte("suffix:a.example\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if b, err := readOwnFile(ok); err != nil || string(b) != "suffix:a.example\n" {
		t.Fatalf("ok: %q %v", b, err)
	}
	big := filepath.Join(dir, "big.txt")
	if err := os.WriteFile(big, make([]byte, rules.MaxOwnSize+1), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := readOwnFile(big); err == nil || !strings.Contains(err.Error(), "the most an own set holds") {
		t.Fatalf("big: %v", err)
	}
	if err := os.WriteFile(big, make([]byte, rules.MaxOwnSize), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := readOwnFile(big); err != nil {
		t.Fatalf("exactly the bound: %v", err)
	}
	if _, err := readOwnFile(dir); err == nil {
		t.Fatal("a directory read")
	}
	if _, err := readOwnFile("/dev/zero"); err == nil {
		t.Fatal("/dev/zero read")
	}
}

func TestOwnUsage(t *testing.T) {
	c := &cli{}
	for _, args := range [][]string{{"add"}, {"add", "x"}, {"remove"}, {"remove", "a", "b"}, {"frob"}} {
		if err := c.ownCmd(context.Background(), args); !errors.Is(err, errUsage) {
			t.Errorf("%v: %v", args, err)
		}
	}
}
