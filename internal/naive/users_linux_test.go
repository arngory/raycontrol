package naive

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// A reload reads the file with Users.mu given up: a stream's admit does
// not wait for it (a file of 10,000 users takes tens of milliseconds;
// here a FIFO no one writes yet, forever). A stream let in meanwhile with
// a password the new file does not have is cut when its table is taken,
// and the next one is refused.
func TestAdmitWhileReloadReads(t *testing.T) {
	path := filepath.Join(t.TempDir(), "users.json")
	writeNamed(t, path, map[string]string{"cur": "u1-aaaaaaaaaaaaaaaa", "bob": "u2-cccccccccccccccc"})
	u := &Users{Path: path, every: time.Hour}
	if !u.Accepts("cur") {
		t.Fatal("not loaded")
	}
	fifo := path + ".fifo"
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Skipf("no FIFO: %v", err)
	}
	if err := os.Rename(fifo, path); err != nil {
		t.Fatal(err)
	}
	reloaded := make(chan struct{})
	go func() { // as Watch does
		defer close(reloaded)
		u.mu.Lock()
		u.reload()
		u.mu.Unlock()
	}()
	// The reload waits in the FIFO's open: a writer comes only below.
	time.Sleep(50 * time.Millisecond)
	got := make(chan admitted, 1)
	go func() {
		a, ok := u.admit(t.Context(), "bob")
		if !ok {
			t.Error("refused")
		}
		got <- a
	}()
	var a admitted
	select {
	case a = <-got:
	case <-time.After(5 * time.Second):
		t.Fatal("admit waited for the reload's read")
	}
	defer a.leave()
	w, err := os.OpenFile(path, os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(map[string]string{HashPassword("cur"): "u1-aaaaaaaaaaaaaaaa"})
	if _, err := w.Write(b); err != nil {
		t.Fatal(err)
	}
	_ = w.Close()
	<-reloaded
	select {
	case <-a.ctx.Done():
		if !errors.Is(context.Cause(a.ctx), errRevoked) {
			t.Fatalf("cut by %v", context.Cause(a.ctx))
		}
	case <-time.After(5 * time.Second):
		t.Fatal("a stream of a password gone from the file not cut")
	}
	if _, ok := u.admit(t.Context(), "bob"); ok {
		t.Fatal("a password gone from the file admitted")
	}
	if !u.Accepts("cur") {
		t.Fatal("a password in the file refused")
	}
}
