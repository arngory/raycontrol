package entryhelper

import (
	"crypto/sha256"
	"net"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/arngory/raycontrol/internal/entryattest"
	"github.com/arngory/raycontrol/internal/statuslist"
)

// writeInput writes rayd relay's files for env's key: the input with the
// relay's node_id and the entry's set, and an empty revocation list.
func (e *env) writeInput(dir string, keys ...entryattest.Key) {
	e.t.Helper()
	in := &entryattest.Input{Mode: "consider", NodeID: e.node[:], CertSets: [][][]byte{{[]byte("entry cert")}},
		Chains: []entryattest.InputChain{{Digest: e.chain.Digest[:], Chain: e.chain.Chain, Context: e.chain.Context}}}
	for _, k := range keys {
		in.Keys = append(in.Keys, entryattest.InputKey{ID: k.ID[:], User: k.User, Registered: k.Registered.Unix(),
			Until: k.Until.Unix(), Digest: k.Digest[:]})
	}
	if err := entryattest.WriteInput(filepath.Join(dir, InputFile), in); err != nil {
		e.t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, statuslist.FileName), []byte(`{"entries":{}}`), 0o640); err != nil {
		e.t.Fatal(err)
	}
}

// The helper takes its keys, node_id and bindings from rayd relay's files
// and checks the chains itself; a key gone from the file ends its
// sessions; no file, no proof; first sights outlive a restart.
func TestInputLook(t *testing.T) {
	e := newEnv(t)
	dir, state := t.TempDir(), t.TempDir()
	// A helper of its own, with nothing but what the files say.
	v := &entryattest.Verifier{Roots: e.v.Roots, Now: e.clk.now}
	h := &Helper{Verifier: v, Now: e.clk.now}
	e.h = h
	in := &Input{Helper: h, Dir: dir, State: state}
	in.Start()
	var none [HandleSize]byte
	in.Look(e.clk.t)
	if _, code := e.prove(e.proof(e.dev, 5, none, e.node, e.binding)); code != RefUnknownKey {
		t.Fatalf("no files: %v", code)
	}
	e.writeInput(dir, e.key)
	in.Look(e.clk.t)
	handle, code := e.prove(e.proof(e.dev, 5, none, e.node, e.binding))
	if code != OK {
		t.Fatalf("a key from the files: %v", code)
	}
	done, _ := h.Open(handle, false)
	fi, err := os.Stat(filepath.Join(state, SeenFile))
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("first sights not kept: %v %v", fi, err)
	}

	// The exit drops the key: its session ends at the next look.
	e.clk.t = e.clk.t.Add(time.Second)
	e.writeInput(dir)
	in.Look(e.clk.t)
	select {
	case <-done:
	default:
		t.Fatal("the key left the file and its session stayed")
	}

	// A restart a day on: the key's first sight is the one kept, not now.
	e.writeInput(dir, e.key)
	e.clk.t = e.clk.t.Add(24 * time.Hour)
	v2 := &entryattest.Verifier{Roots: e.v.Roots, Now: e.clk.now}
	h2 := &Helper{Verifier: v2, Now: e.clk.now}
	in2 := &Input{Helper: h2, Dir: dir, State: state}
	in2.Start()
	in2.Look(e.clk.t)
	first, ok := v2.Seen()[e.dev.ID]
	if !ok || !first.Before(e.clk.t.Add(-23*time.Hour)) {
		t.Fatalf("first sight after a restart: %v %v", first, ok)
	}

	// The file gone: no key, no target.
	e.h = h2
	if err := os.Remove(filepath.Join(dir, InputFile)); err != nil {
		t.Fatal(err)
	}
	in2.Look(e.clk.t)
	if _, code := e.prove(e.proof(e.dev, 5, none, e.node, e.binding)); code == OK {
		t.Fatal("a proof passed with no input")
	}
}

// Serve's end ends Run, whatever the caller's context: the process exits
// and its unit restarts it, never alive with its socket gone.
func TestRunEndsWithServe(t *testing.T) {
	e := newEnv(t)
	dir := t.TempDir()
	ln, err := net.ListenUnix("unixpacket", &net.UnixAddr{Name: filepath.Join(dir, "ctl"), Net: "unixpacket"})
	if err != nil {
		t.Fatal(err)
	}
	tcp, err := net.ListenUnix("unix", &net.UnixAddr{Name: filepath.Join(dir, "tcp"), Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	_ = tcp.Close() // accept fails at once, not for want of descriptors
	in := &Input{Helper: e.h, Dir: t.TempDir(), State: t.TempDir()}
	done := make(chan error, 1)
	go func() { done <- in.Run(t.Context(), ln, tcp, 0) }()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("Run ended without Serve's error")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Run lingers after Serve ended")
	}
	if !transient(syscall.EMFILE) || transient(net.ErrClosed) {
		t.Fatal("transient")
	}
}

// A certificate root took back (rotate-key -now): no proof bound to a set
// with it passes, though rayd relay's file still has the set; another
// taken back changes nothing.
func TestInputRevoked(t *testing.T) {
	e := newEnv(t)
	dir := t.TempDir()
	e.writeInput(dir, e.key)
	var none [HandleSize]byte
	for _, c := range []struct {
		revoked string
		passes  bool
	}{{"another cert", true}, {"entry cert", false}} {
		e.h = &Helper{Verifier: &entryattest.Verifier{Roots: e.v.Roots, Now: e.clk.now}, Now: e.clk.now}
		in := &Input{Helper: e.h, Dir: dir, State: t.TempDir(), Revoked: [][32]byte{sha256.Sum256([]byte(c.revoked))}}
		in.Start()
		in.Look(e.clk.t)
		_, code := e.prove(e.proof(e.dev, 5, none, e.node, e.binding))
		if (code == OK) != c.passes {
			t.Fatalf("%q taken back: %v", c.revoked, code)
		}
	}
}
