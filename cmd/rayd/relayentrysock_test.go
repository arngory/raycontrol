package main

import (
	"net"
	"os"
	"path/filepath"
	"testing"
)

// The control socket replaces one a previous run left, never another
// kind of file.
func TestListenControl(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "ctl")
	ln, err := listenControl("unixpacket", path)
	if err != nil {
		t.Fatal(err)
	}
	_ = ln.Close()
	if fi, err := os.Lstat(path); err != nil || fi.Mode().Perm() != 0o666 {
		t.Fatalf("socket left: %v %v", fi, err)
	}
	ln, err = listenControl("unixpacket", path)
	if err != nil {
		t.Fatalf("a stale socket not replaced: %v", err)
	}
	c, err := net.Dial("unixpacket", path)
	if err != nil {
		t.Fatal(err)
	}
	_ = c.Close()
	_ = ln.Close()
	plain := filepath.Join(dir, "plain")
	if err := os.WriteFile(plain, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := listenControl("unixpacket", plain); err == nil {
		t.Fatal("a plain file taken away for the socket")
	}
	if b, err := os.ReadFile(plain); err != nil || string(b) != "x" {
		t.Fatal("the plain file was touched")
	}
	// A directory others may write: anyone could put a link at the path.
	open := filepath.Join(dir, "open")
	if err := os.Mkdir(open, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(open, 0o770); err != nil {
		t.Fatal(err)
	}
	if _, err := listenControl("unixpacket", filepath.Join(open, "ctl")); err == nil {
		t.Fatal("a socket in a directory its group may write")
	}
	if _, err := os.Lstat(filepath.Join(open, "ctl")); err == nil {
		t.Fatal("a socket made there all the same")
	}
}
