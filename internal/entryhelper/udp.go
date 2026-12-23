package entryhelper

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync"
	"syscall"

	"golang.org/x/sys/unix"

	"github.com/arngory/raycontrol/internal/naive"
)

// A UDP socket of a session (§9.3): one unconnected socket of the
// helper's for one connect-udp request, that is, one socket of the app's,
// so that the app has one port at every destination, as through a node.
// After the answer each message of the SOCK_SEQPACKET connection is one
// datagram, both ways: the address (type 4 or 6, the address, the port)
// it goes to or came from, then its data. The head makes no message
// empty, so an empty one is always the connection's end.
const (
	// maxPayload is the longest datagram of UDP over IPv4 (naive's
	// uotMaxPayload).
	maxPayload = 65507
	// maxMessage is the longest message of the entry's, and one byte: a
	// longer one does not read.
	maxMessage = destHead + maxPayload + 1
)

// messages hold a message of the entry's while it is sent on: a socket
// that waits holds none.
var messages = sync.Pool{New: func() any { return new([maxMessage]byte) }}

// passes reports whether a datagram of n bytes from from goes on to the
// entry: not one longer than naive passes on, nor one from port 0, which
// UDP allows a sender to write and no address of a frame has.
func passes(n int, from netip.AddrPort) bool { return n <= naive.MaxUDPAnswer && from.Port() != 0 }

// serveUDP carries one UDP socket of a session, its request 3 already
// read, until the entry closes, a message of its does not read, the
// session ends, or the helper stops. The exit's policy is checked on each
// datagram: one to an address it does not let out is dropped.
func (h *Helper) serveUDP(ctx context.Context, c *net.UnixConn, req *Connect) {
	done, code := h.Open(req.Handle, true)
	if code != OK {
		_, _ = c.Write([]byte{code})
		return
	}
	defer h.Close(req.Handle, true)
	listen := h.ListenUDP
	if listen == nil {
		listen = naive.ListenUDP
	}
	out, err := listen(ctx)
	if err != nil {
		_, _ = c.Write([]byte{RefRefused}) // no socket: 0x08 for UDP (§9.3)
		return
	}
	defer func() { _ = out.Close() }()
	rc, err := c.SyscallConn()
	if err != nil {
		return
	}
	if _, err := c.Write([]byte{OK}); err != nil {
		return
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	stop := context.AfterFunc(ctx, func() {
		// out first: c's Close waits for the message being sent on.
		_ = out.Close()
		_ = c.Close()
	})
	defer stop()
	go func() {
		select {
		case <-done:
		case <-ctx.Done():
		}
		cancel()
	}()
	var answers sync.WaitGroup
	defer answers.Wait()
	defer cancel() // before the wait: it ends them
	answers.Go(func() {
		defer cancel()
		passAnswers(c, out)
	})
	for {
		err := nextMessage(rc, func(b []byte) error {
			dest, data, ok := parseDest(b)
			if !ok {
				return errFrame
			}
			if !h.public(dest.Addr()) {
				return nil
			}
			// Any error but the socket's end is this datagram's, which is
			// lost, as on any path: no route, the kernel's egress rules,
			// too long, an IPv6 address on a host without IPv6 (Go's own
			// error, not the kernel's).
			if _, err := out.WriteToUDPAddrPort(data, dest); errors.Is(err, net.ErrClosed) {
				return err
			}
			return nil
		})
		if err != nil {
			return
		}
	}
}

// passAnswers passes the socket's datagrams to the entry, each with its
// source, until either ends.
func passAnswers(c net.Conn, out *net.UDPConn) {
	buf := make([]byte, destHead+naive.MaxUDPAnswer+1)
	var head [destHead]byte
	for {
		n, from, err := out.ReadFromUDPAddrPort(buf[destHead:])
		var errno syscall.Errno
		switch {
		case errors.As(err, &errno):
			continue // an ICMP error of a datagram before
		case err != nil:
			return
		case !passes(n, from):
			continue
		}
		h := appendDest(head[:0], from)
		start := destHead - len(h)
		copy(buf[start:], h)
		if _, err := c.Write(buf[start : destHead+n]); err != nil {
			return
		}
	}
}

// nextMessage waits for the next message on rc, a SOCK_SEQPACKET socket,
// and hands it to f: its error, io.EOF at the connection's end, errFrame
// for a message too long.
func nextMessage(rc syscall.RawConn, f func([]byte) error) error {
	var res error
	err := rc.Read(func(fd uintptr) bool {
		buf := messages.Get().(*[maxMessage]byte)
		defer messages.Put(buf)
		var n int
		for {
			n, res = unix.Read(int(fd), buf[:])
			if !errors.Is(res, unix.EINTR) {
				break
			}
		}
		switch {
		case errors.Is(res, unix.EAGAIN):
			return false
		case res != nil:
		case n == 0:
			res = io.EOF
		case n == maxMessage:
			res = errFrame
		default:
			res = f(buf[:n])
		}
		return true
	})
	if err != nil {
		return err
	}
	return res
}

// clientSocket is the entry's end of a UDP socket of the helper's.
type clientSocket struct {
	c net.Conn
	// in is the message being read: one reader, as naive's.
	in [destHead + naive.MaxUDPAnswer + 1]byte
}

var _ naive.UDPSocket = (*clientSocket)(nil)

// ListenUDP opens a UDP socket of conf's session at the helper (§9.3,
// request 3) for one connect-udp request. The helper ends it when the
// session ends: a read's error then is ErrSessionEnded.
func (c *Client) ListenUDP(ctx context.Context, conf naive.Confirmation) (naive.UDPSocket, error) {
	conn, err := c.connect(ctx, "unixpacket", c.Path, &Connect{Handle: conf.Handle, UDP: true}, clientTimeout)
	if err != nil {
		return nil, err
	}
	return &clientSocket{c: conn}, nil
}

func (s *clientSocket) ReadFromUDPAddrPort(b []byte) (int, netip.AddrPort, error) {
	n, err := s.c.Read(s.in[:])
	if err != nil {
		// Never an errno as it is: those are a datagram's to naive, and
		// here every error is the socket's.
		if errors.Is(err, net.ErrClosed) {
			return 0, netip.AddrPort{}, net.ErrClosed
		}
		return 0, netip.AddrPort{}, naive.ErrSessionEnded
	}
	from, data, ok := parseDest(s.in[:n])
	if !ok {
		return 0, netip.AddrPort{}, errFrame
	}
	return copy(b, data), from, nil
}

func (s *clientSocket) WriteToUDPAddrPort(b []byte, to netip.AddrPort) (int, error) {
	if len(b) > maxPayload {
		return 0, syscall.EMSGSIZE
	}
	buf := messages.Get().(*[maxMessage]byte)
	defer messages.Put(buf)
	m := append(appendDest(buf[:0], to), b...)
	if _, err := s.c.Write(m); err != nil {
		return 0, err
	}
	return len(b), nil
}

func (s *clientSocket) Close() error { return s.c.Close() }
