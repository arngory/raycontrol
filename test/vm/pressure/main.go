// Command pressure is the host side of test/vm/pressure.sh: load on a
// throwaway node of the VM bench (test/vm/README.md) for the memory
// budgets of docs/spec/memory-v1.md §5, over the bench bridge alone.
//
//	pressure sink  -listen 203.0.113.1:PORT -mode hold|send
//	pressure naive -addr 203.0.113.N:443 -links F1,F2 -proto h2|h3 ...
//	pressure doh   -addr 203.0.113.N:443 -link F -mode h2idle|h2slow|h3idle|hs|promoted|initials ...
//
// sink is the tunnels' destination: it accepts and never reads (hold), or
// writes without an end (send). naive opens CONNECT tunnels of naive's
// users (their links in files, never on the command line) and uploads into
// them, or reads nothing of what they bring. doh holds DoH connections
// without a token, or with one. Every socket is bound to the bench bridge
// (SO_BINDTODEVICE) and every peer must be in 203.0.113.0/24: the load
// goes nowhere else. Each prints a status line every few seconds and a
// JSON summary at its end; it prints no password and no token.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// bench is the bench's network: no peer outside it.
var bench = netip.MustParsePrefix("203.0.113.0/24")

// device is the bench bridge, set by -device.
var device = "rcbr0"

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: pressure sink|naive|doh [flags]")
		os.Exit(2)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	var err error
	switch os.Args[1] {
	case "sink":
		err = runSink(ctx, os.Args[2:])
	case "naive":
		err = runNaive(ctx, os.Args[2:])
	case "doh":
		err = runDoH(ctx, os.Args[2:])
	default:
		err = fmt.Errorf("no command %q", os.Args[1])
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "pressure:", err)
		os.Exit(1)
	}
}

// inBench checks that addr (host:port) is an address of the bench.
func inBench(addr string) error {
	ap, err := netip.ParseAddrPort(addr)
	if err != nil {
		return err
	}
	if !bench.Contains(ap.Addr()) {
		return fmt.Errorf("%s is not on the bench network %s", addr, bench)
	}
	return nil
}

// control binds a socket to the bench bridge and sets its buffers (0:
// the kernel's).
func control(rcvbuf, sndbuf int) func(_, _ string, c syscall.RawConn) error {
	return func(_, _ string, c syscall.RawConn) error {
		var serr error
		err := c.Control(func(fd uintptr) {
			if serr = unix.SetsockoptString(int(fd), unix.SOL_SOCKET, unix.SO_BINDTODEVICE, device); serr != nil {
				return
			}
			if rcvbuf > 0 {
				if serr = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_RCVBUF, rcvbuf); serr != nil {
					return
				}
			}
			if sndbuf > 0 {
				serr = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_SNDBUF, sndbuf)
			}
		})
		if err != nil {
			return err
		}
		return serr
	}
}

// dialer reaches the bench only, from the bridge.
func dialer(rcvbuf, sndbuf int) *net.Dialer {
	return &net.Dialer{Timeout: 10 * time.Second, Control: control(rcvbuf, sndbuf)}
}

// udpSocket is a UDP socket on the bridge.
func udpSocket(ctx context.Context) (*net.UDPConn, error) {
	lc := net.ListenConfig{Control: control(0, 0)}
	pc, err := lc.ListenPacket(ctx, "udp4", "203.0.113.1:0")
	if err != nil {
		return nil, err
	}
	return pc.(*net.UDPConn), nil
}

// summary prints v as one JSON line on stdout.
func summary(v any) {
	b, _ := json.Marshal(v)
	fmt.Println(string(b))
}

// every runs f every d until ctx ends.
func every(ctx context.Context, d time.Duration, f func()) {
	t := time.NewTicker(d)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			f()
		}
	}
}

// readSecret reads one line of a 0600 file of the caller's.
func readSecret(path string) (string, error) {
	st, err := os.Stat(path)
	if err != nil {
		return "", err
	}
	if st.Mode().Perm()&0o077 != 0 {
		return "", fmt.Errorf("%s is readable by others: want 0600", path)
	}
	b, err := os.ReadFile(path) //nolint:gosec // G304: the operator's file
	if err != nil {
		return "", err
	}
	for len(b) > 0 && (b[len(b)-1] == '\n' || b[len(b)-1] == '\r') {
		b = b[:len(b)-1]
	}
	if len(b) == 0 {
		return "", errors.New(path + " is empty")
	}
	return string(b), nil
}

func elapsed(t0 time.Time) string { return fmt.Sprintf("%5.1fs", time.Since(t0).Seconds()) }
