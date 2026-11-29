package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/netip"
	"os"
	"sync"
	"sync/atomic"
	"time"
)

// runSink accepts the tunnels' connections from the node and holds them:
// hold reads nothing (the upload stays unread: the node's write blocks),
// send writes without an end (what the client does not read piles up in
// the node). Small buffers keep the host's own share of it small.
func runSink(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("sink", flag.ExitOnError)
	listen := fs.String("listen", "", "address:port on the bench bridge")
	mode := fs.String("mode", "hold", "hold: read nothing; send: write without an end")
	buf := fs.Int("buf", 4096, "SO_RCVBUF (hold) or SO_SNDBUF (send) of each connection")
	maxConns := fs.Int("max", 4096, "connections at once at most")
	_ = fs.Parse(args)
	if err := inBench(*listen); err != nil {
		return err
	}
	if *mode != "hold" && *mode != "send" {
		return fmt.Errorf("-mode hold or send, not %q", *mode)
	}
	rcv, snd := *buf, 0
	if *mode == "send" {
		rcv, snd = 0, *buf
	}
	lc := net.ListenConfig{Control: control(rcv, snd)}
	ln, err := lc.Listen(ctx, "tcp4", *listen)
	if err != nil {
		return err
	}
	var mu sync.Mutex
	conns := map[net.Conn]bool{}
	var accepted, refused, written atomic.Int64
	go func() {
		<-ctx.Done()
		_ = ln.Close()
	}()
	t0 := time.Now()
	go every(ctx, 5*time.Second, func() {
		mu.Lock()
		n := len(conns)
		mu.Unlock()
		fmt.Fprintf(os.Stderr, "sink %s: %d held, %d accepted, %d refused, %d MiB written\n", elapsed(t0), n, accepted.Load(), refused.Load(), written.Load()>>20)
	})
	chunk := make([]byte, 32<<10)
	for {
		c, err := ln.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) || ctx.Err() != nil {
				break
			}
			return err
		}
		ap, _ := netip.ParseAddrPort(c.RemoteAddr().String())
		mu.Lock()
		over := len(conns) >= *maxConns
		mu.Unlock()
		if !bench.Contains(ap.Addr().Unmap()) || over {
			refused.Add(1)
			_ = c.Close()
			continue
		}
		accepted.Add(1)
		mu.Lock()
		conns[c] = true
		mu.Unlock()
		if *mode == "send" {
			go func() {
				for {
					n, err := c.Write(chunk)
					written.Add(int64(n))
					if err != nil {
						mu.Lock()
						delete(conns, c)
						mu.Unlock()
						_ = c.Close()
						return
					}
				}
			}()
		} else {
			// Read nothing; notice the end only (a reset or a FIN shows
			// as an error of a zero-length peek through the kernel's
			// queue: here, a one-shot read after the end would consume
			// data, so poll the socket's state instead).
			go func() {
				tc := c.(*net.TCPConn)
				raw, _ := tc.SyscallConn()
				for ctx.Err() == nil {
					time.Sleep(2 * time.Second)
					gone := false
					_ = raw.Control(func(fd uintptr) { gone = peerGone(int(fd)) })
					if gone {
						mu.Lock()
						delete(conns, c)
						mu.Unlock()
						_ = c.Close()
						return
					}
				}
			}()
		}
	}
	mu.Lock()
	n := len(conns)
	for c := range conns {
		_ = c.Close()
	}
	mu.Unlock()
	summary(map[string]any{"sink": *mode, "held_at_end": n, "accepted": accepted.Load(), "refused": refused.Load(), "written_mib": written.Load() >> 20})
	return nil
}
