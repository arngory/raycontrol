package main

import (
	"context"
	"errors"
	"flag"
	"io/fs"
	"log/slog"
	"net"
	"os"
	"os/signal"
	"syscall"

	"github.com/arngory/raycontrol/internal/entryattest"
	"github.com/arngory/raycontrol/internal/entryhelper"
	"github.com/arngory/raycontrol/internal/logx"
)

// cmdRelayEntrySock serves the entry's socket helper (relay-entry-v1
// §9.3): nonces and proofs over a unix socket, for the entry's UID only,
// against the keys whose chains it verifies itself from the files rayd
// relay writes (rayd relay -entry-attest). No network listener; no key
// of the relay's bundle.
func cmdRelayEntrySock(args []string) error {
	fs := flag.NewFlagSet("relay-entry-sock", flag.ExitOnError)
	input := fs.String("input", "", "the directory rayd relay -entry-attest writes: the keys, chains and revocation list")
	state := fs.String("state", "", "the helper's own directory: the keys' first sights, kept over restarts")
	socket := fs.String("socket", "", "the control socket (SOCK_SEQPACKET), in a directory only the entry reaches")
	uid := fs.Int("entry-uid", -1, "the entry's UID: the only peer answered (SO_PEERCRED)")
	fs.Parse(args)
	if *input == "" || *state == "" || *socket == "" || *uid < 0 || *uid > 1<<31-1 || fs.NArg() != 0 {
		return errors.New("relay-entry-sock needs -input, -state, -socket and -entry-uid")
	}
	log := logx.New(os.Stderr, slog.LevelInfo)
	ln, err := listenControl(*socket)
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	h := &entryhelper.Helper{Verifier: &entryattest.Verifier{}}
	in := &entryhelper.Input{Helper: h, Dir: *input, State: *state, Log: log}
	log.Info("serving the relay entry's socket helper", "socket", *socket, "entry_uid", *uid)
	err = in.Run(ctx, ln, uint32(*uid)) //nolint:gosec // G115: 0 to 2^31-1, checked above
	_ = os.Remove(*socket)
	return err
}

// listenControl listens at path, after taking away a socket a previous
// run left there (never another kind of file). The socket is writable by
// all: the directory it lies in admits only the entry, and every peer is
// checked by SO_PEERCRED.
func listenControl(path string) (*net.UnixListener, error) {
	if fi, err := os.Lstat(path); err == nil {
		if fi.Mode()&fs.ModeSocket == 0 {
			return nil, errors.New("the control socket's path holds something not a socket")
		}
		if err := os.Remove(path); err != nil {
			return nil, err
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	ln, err := net.ListenUnix("unixpacket", &net.UnixAddr{Name: path, Net: "unixpacket"})
	if err != nil {
		return nil, err
	}
	ln.SetUnlinkOnClose(false)
	if err := os.Chmod(path, 0o666); err != nil { //nolint:gosec // G302: the directory admits only the entry; SO_PEERCRED checks each peer
		_ = ln.Close()
		return nil, err
	}
	return ln, nil
}
