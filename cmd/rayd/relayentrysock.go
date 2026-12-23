package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"log/slog"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"

	"github.com/arngory/raycontrol/internal/entryattest"
	"github.com/arngory/raycontrol/internal/entryhelper"
	"github.com/arngory/raycontrol/internal/logx"
	"github.com/arngory/raycontrol/internal/relayentry"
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
	socket := fs.String("socket", "", "the control socket (SOCK_SEQPACKET: nonces, proofs, UDP), in a directory only the entry reaches")
	tcpSocket := fs.String("tcp-socket", "", "the TCP connections' socket (SOCK_STREAM), beside the control socket")
	conf := fs.String("conf", "", "root's settings of the entry (rayctl relay entry): the relay's own cap on the patch levels' age and "+
		"the verified-boot keys it lets through, the entry's certificates taken back; empty: 12 months and none")
	uid := fs.Int("entry-uid", -1, "the entry's UID: the only peer answered (SO_PEERCRED)")
	fs.Parse(args)
	if *input == "" || *state == "" || *socket == "" || *tcpSocket == "" || *uid < 0 || *uid > 1<<31-1 || fs.NArg() != 0 {
		return errors.New("relay-entry-sock needs -input, -state, -socket, -tcp-socket and -entry-uid")
	}
	var settings entryattest.Settings
	var revoked [][32]byte
	if *conf != "" {
		c, err := relayentry.ReadConf(*conf)
		if err != nil {
			return fmt.Errorf("relay-entry-sock: -conf: %w", err)
		}
		settings = entryattest.Settings{PatchAgeMonths: c.PatchAge, BootKeys: c.AttestBootKeys()}
		for _, d := range c.Revoked {
			revoked = append(revoked, d)
		}
	}
	log := logx.New(os.Stderr, slog.LevelInfo)
	ln, err := listenControl("unixpacket", *socket)
	if err != nil {
		return err
	}
	tcp, err := listenControl("unix", *tcpSocket)
	if err != nil {
		_ = ln.Close()
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	h := &entryhelper.Helper{Verifier: &entryattest.Verifier{Settings: settings}}
	in := &entryhelper.Input{Helper: h, Dir: *input, State: *state, Log: log, Revoked: revoked}
	log.Info("serving the relay entry's socket helper", "socket", *socket, "entry_uid", *uid)
	err = in.Run(ctx, ln, tcp, uint32(*uid)) //nolint:gosec // G115: 0 to 2^31-1, checked above
	_ = os.Remove(*socket)
	_ = os.Remove(*tcpSocket)
	return err
}

// listenControl listens at path, after taking away a socket a previous
// run left there (never another kind of file). Its directory must be the
// helper's or root's and writable by no one else: then nobody else can
// put a link or a file of theirs at the path. The socket is made writable
// by all as it is bound (umask), never chmod by path: the directory
// admits only the entry (its mode and group, B6), and every peer is
// checked by SO_PEERCRED.
func listenControl(network, path string) (*net.UnixListener, error) {
	dir, err := os.Lstat(filepath.Dir(path))
	if err != nil {
		return nil, err
	}
	st, ok := dir.Sys().(*syscall.Stat_t)
	if !dir.IsDir() || !ok || st.Uid != 0 && int(st.Uid) != os.Geteuid() || dir.Mode().Perm()&0o022 != 0 {
		return nil, errors.New("the control socket's directory must be the helper's or root's, writable by no one else")
	}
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
	old := syscall.Umask(0o111) // the socket 0666 as bound; at the start, before any other file
	ln, err := net.ListenUnix(network, &net.UnixAddr{Name: path, Net: network})
	syscall.Umask(old)
	if err != nil {
		return nil, err
	}
	ln.SetUnlinkOnClose(false)
	return ln, nil
}
