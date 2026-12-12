package entryhelper

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// Serve answers the control connections on ln (SOCK_SEQPACKET, one
// message a request) until ctx ends: only from uid, the entry's, by
// SO_PEERCRED; another peer is closed at once. It ends the sessions past
// their time, and those of keys gone, every second.
func (h *Helper) Serve(ctx context.Context, ln *net.UnixListener, uid uint32, log *slog.Logger) error {
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	var wg sync.WaitGroup
	defer wg.Wait()
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	go func() {
		<-ctx.Done()
		_ = ln.Close()
	}()
	wg.Add(1)
	go func() {
		defer wg.Done()
		t := time.NewTicker(time.Second)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				h.Prune()
			}
		}
	}()
	var delay time.Duration
	for {
		c, err := ln.AcceptUnix()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				continue
			}
			if !transient(err) {
				return err
			}
			// Out of descriptors or memory for a while: wait and take the
			// next, as net/http does; the listener stays.
			delay = min(max(2*delay, 5*time.Millisecond), time.Second)
			log.Warn("relay entry helper: accept failed; trying again", "err", err, "in", delay)
			select {
			case <-ctx.Done():
				return nil
			case <-time.After(delay):
			}
			continue
		}
		delay = 0
		if got, err := peerUID(c); err != nil || got != uid {
			log.Warn("relay entry helper: a peer not the entry's closed", "uid", got, "err", err)
			_ = c.Close()
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			h.serveConn(ctx, c)
		}()
	}
}

// peerUID is the UID of the process at the other end (SO_PEERCRED: the
// credentials it had when it connected).
func peerUID(c *net.UnixConn) (uint32, error) {
	rc, err := c.SyscallConn()
	if err != nil {
		return 0, err
	}
	var cred *unix.Ucred
	var cerr error
	if err := rc.Control(func(fd uintptr) {
		cred, cerr = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
	}); err != nil {
		return 0, err
	}
	if cerr != nil {
		return 0, cerr
	}
	return cred.Uid, nil
}

// serveConn answers one control connection: a message that does not read
// closes it without an answer.
func (h *Helper) serveConn(ctx context.Context, c *net.UnixConn) {
	stop := context.AfterFunc(ctx, func() { _ = c.Close() })
	defer stop()
	defer func() { _ = c.Close() }()
	buf := make([]byte, MaxRequest+1)
	for {
		n, err := c.Read(buf)
		if err != nil || n > MaxRequest {
			return
		}
		a := h.Handle(buf[:n])
		if a == nil {
			return
		}
		if _, err := c.Write(a); err != nil {
			return
		}
	}
}

// transient reports an accept error that passes by itself: descriptors,
// buffers or memory run short.
func transient(err error) bool {
	return errors.Is(err, syscall.EMFILE) || errors.Is(err, syscall.ENFILE) ||
		errors.Is(err, syscall.ENOBUFS) || errors.Is(err, syscall.ENOMEM)
}
