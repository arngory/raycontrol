package entryhelper

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/arngory/raycontrol/internal/naive"
)

// DialTCP: an attested connection through the helper carries bytes both
// ways and half-closes; each refusal reads as naive reads the kernel's.
func TestClientDialTCP(t *testing.T) {
	d := newDataEnv(t)
	echo := echoTCP(t)
	c := &Client{Path: d.ctl, TCPPath: d.tcp}
	conf := naive.Confirmation{Handle: d.handle}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()

	conn, err := c.DialTCP(ctx, conf, echo)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	if err := conn.(*net.UnixConn).CloseWrite(); err != nil {
		t.Fatal(err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	if b, err := io.ReadAll(conn); err != nil || string(b) != "ping" {
		t.Fatalf("through the helper: %q %v", b, err)
	}
	_ = conn.Close()

	closed := netip.AddrPortFrom(echo.Addr(), 1)
	for name, cs := range map[string]struct {
		conf naive.Confirmation
		dest netip.AddrPort
		want error
	}{
		"refused":    {conf, closed, syscall.ECONNREFUSED},
		"not public": {conf, netip.MustParseAddrPort("192.0.2.1:443"), syscall.EACCES},
		"port 0":     {conf, netip.AddrPortFrom(echo.Addr(), 0), syscall.EACCES},
		"no session": {naive.Confirmation{Handle: [HandleSize]byte{9}}, echo, naive.ErrSessionEnded},
	} {
		if conn, err := c.DialTCP(ctx, cs.conf, cs.dest); !errors.Is(err, cs.want) {
			if conn != nil {
				conn.Close()
			}
			t.Errorf("%s: %v, want %v", name, err, cs.want)
		}
	}
	d.silent.Store(true)
	if _, err := c.DialTCP(ctx, conf, echo); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Errorf("a silent destination: %v, want a timeout", err)
	}
	d.silent.Store(false)

	// The helper restarting: no socket, one nobody listens on, one that
	// closes with no answer. None of it is the destination's word.
	dir := t.TempDir()
	dead := filepath.Join(dir, "dead")
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: dead, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	ln.SetUnlinkOnClose(false)
	ln.Close()
	mute, err := net.Listen("unix", filepath.Join(dir, "mute"))
	if err != nil {
		t.Fatal(err)
	}
	defer mute.Close()
	go func() {
		for {
			c, err := mute.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	for _, path := range []string{filepath.Join(dir, "none"), dead, mute.Addr().String()} {
		_, err := (&Client{TCPPath: path}).DialTCP(ctx, conf, echo)
		if !errors.Is(err, naive.ErrNoHelper) || errors.Is(err, syscall.ECONNREFUSED) {
			t.Errorf("%s: %v, want ErrNoHelper alone", filepath.Base(path), err)
		}
	}
}

// A helper that takes request 3 and does not answer: the caller's
// deadline ends the wait, or its going away, and the connection is closed.
func TestClientDialTCPDeadline(t *testing.T) {
	t.Run("deadline", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(t.Context(), 200*time.Millisecond)
		defer cancel()
		silentHelper(t, ctx, context.DeadlineExceeded)
	})
	t.Run("cancel", func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		time.AfterFunc(200*time.Millisecond, cancel)
		silentHelper(t, ctx, context.Canceled)
	})
}

func silentHelper(t *testing.T, ctx context.Context, want error) { //nolint:revive // t first, as the other helpers
	t.Helper()
	path := filepath.Join(t.TempDir(), "tcp")
	ln, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	closed := make(chan struct{})
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		_, _ = io.Copy(io.Discard, c) // until the client closes
		close(closed)
		c.Close()
	}()
	start := time.Now()
	_, err = (&Client{TCPPath: path}).DialTCP(ctx, naive.Confirmation{}, netip.MustParseAddrPort("192.0.2.1:443"))
	if !errors.Is(err, want) || time.Since(start) > 2*time.Second {
		t.Fatalf("%v after %v; want the caller's deadline", err, time.Since(start))
	}
	select {
	case <-closed:
	case <-time.After(5 * time.Second):
		t.Fatal("the connection to the helper stays open")
	}
}
