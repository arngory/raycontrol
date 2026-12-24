package entryhelper

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/arngory/raycontrol/internal/attest"
	"github.com/arngory/raycontrol/internal/naive"
)

// The entry's Prover through a real helper on its socket: a nonce, a
// proof that passes and its session, an extension with the same handle,
// and each refusal as the client's status byte (§9.3's table); a helper
// down gives no answer.
func TestClient(t *testing.T) {
	e := newEnv(t)
	path := filepath.Join(t.TempDir(), "ctl")
	ln, err := net.ListenUnix("unixpacket", &net.UnixAddr{Name: path, Net: "unixpacket"})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	served := make(chan struct{})
	go func() {
		defer close(served)
		_ = e.h.Serve(ctx, ln, uint32(os.Getuid()), nil) //nolint:gosec // G115: a UID
	}()
	c := &Client{Path: path}
	frame := func(nonce [32]byte) attest.Frame {
		f, err := attest.ParseFrame(e.dev.Frame(nonce, e.node, e.binding))
		if err != nil {
			t.Fatal(err)
		}
		return f
	}

	nonce, ref, ok := c.Nonce(5)
	if !ok {
		t.Fatal("no nonce")
	}
	f := frame(nonce)
	status, conf, ok := c.Prove(5, nonce, ref, f, naive.Confirmation{})
	if !ok || status != attest.StatusOK || conf.Key != e.dev.ID || !c.Alive(5, conf) {
		t.Fatalf("a good proof: %v %#x %+v", ok, status, conf)
	}
	if status, _, _ := c.Prove(5, nonce, ref, f, naive.Confirmation{}); status != attest.StatusBadSig {
		t.Fatalf("the nonce again: %#x", status)
	}
	nonce, ref, _ = c.Nonce(5)
	if status, again, _ := c.Prove(5, nonce, ref, frame(nonce), conf); status != attest.StatusOK || again.Handle != conf.Handle {
		t.Fatalf("an extension: %#x, handle %x for %x", status, again.Handle, conf.Handle)
	}
	nonce, ref, _ = c.Nonce(6)
	if status, _, _ := c.Prove(6, nonce, ref, frame(nonce), naive.Confirmation{}); status != attest.StatusUnknownKey {
		t.Fatalf("user 5's key for user 6: %#x", status)
	}
	nonce, ref, _ = c.Nonce(5)
	bad := frame(nonce)
	bad.Sig = append([]byte(nil), bad.Sig...)
	bad.Sig[len(bad.Sig)-1] ^= 1
	if status, _, _ := c.Prove(5, nonce, ref, bad, naive.Confirmation{}); status != attest.StatusBadSig {
		t.Fatalf("a signature changed: %#x", status)
	}
	if c.Alive(5, naive.Confirmation{Key: e.dev.ID}) {
		t.Fatal("alive with no session")
	}

	cancel()
	<-served
	c.Timeout = 200 * time.Millisecond
	if _, _, ok := c.Nonce(5); ok {
		t.Fatal("a nonce with the helper down")
	}
	if _, _, ok := c.Prove(5, nonce, ref, frame(nonce), naive.Confirmation{}); ok {
		t.Fatal("an answer with the helper down")
	}
}
