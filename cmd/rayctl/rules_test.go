package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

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
