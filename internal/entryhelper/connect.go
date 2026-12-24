package entryhelper

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"syscall"
	"time"

	"github.com/arngory/raycontrol/internal/naive"
)

const (
	// connectHead is a connection request up to its address: type,
	// handle, ack, protocol, address type.
	connectHead = 1 + HandleSize + 1 + 1 + 1
	// DialTimeout is the longest a destination may stay silent (0x0a).
	DialTimeout = 10 * time.Second
	// frameWait is the longest the entry may take to send request 3 on a
	// new connection.
	frameWait = 10 * time.Second
)

// Connect is a connection request (type 3): under which session, TCP or
// UDP; for TCP the destination by address (names never: the entry resolves
// them, §10) and whether the answer waits for the dial (ack). A UDP
// socket is an app's, which sends where it will: its request names no
// destination, each message after it does (udp.go).
type Connect struct {
	Handle [HandleSize]byte
	Ack    bool
	UDP    bool
	Dest   netip.AddrPort
}

// AppendConnect is a connection request's bytes: the entry's side.
func AppendConnect(b []byte, c *Connect) []byte {
	b = append(b, TypeConnect)
	b = append(b, c.Handle[:]...)
	ack := byte(0)
	if c.Ack {
		ack = 1
	}
	if c.UDP {
		return append(b, ack, 17, 0)
	}
	return appendDest(append(b, ack, 6), c.Dest)
}

// destHead is the longest address in a frame: type, IPv6 address, port.
const destHead = 1 + 16 + 2

// appendDest is an address and port in a frame: type 4 or 6, 4 or 16
// bytes, the port.
func appendDest(b []byte, ap netip.AddrPort) []byte {
	a := ap.Addr().Unmap()
	if a.Is4() {
		v := a.As4()
		b = append(append(b, 4), v[:]...)
	} else {
		v := a.As16()
		b = append(append(b, 6), v[:]...)
	}
	return binary.BigEndian.AppendUint16(b, ap.Port())
}

// parseDest reads an address and port at the front of b, strictly: a
// known type, an IPv4 address as type 4 only (one form for each), a port
// not 0. rest is what follows.
func parseDest(b []byte) (ap netip.AddrPort, rest []byte, ok bool) {
	if len(b) == 0 {
		return ap, nil, false
	}
	n := destSize(b[0])
	if n == 0 || len(b) < 1+n+2 {
		return ap, nil, false
	}
	a, _ := netip.AddrFromSlice(b[1 : 1+n])
	port := binary.BigEndian.Uint16(b[1+n:])
	if port == 0 || a.Is4In6() {
		return ap, nil, false
	}
	return netip.AddrPortFrom(a, port), b[1+n+2:], true
}

// destSize is the length of an address of the type, 0 for none.
func destSize(typ byte) int {
	switch typ {
	case 4:
		return 4
	case 6:
		return 16
	}
	return 0
}

// ParseConnect reads a connection request strictly: ack 0 or 1, protocol
// 6 with an address (parseDest) and nothing more, or 17 with ack 0,
// address type 0 and nothing more.
func ParseConnect(b []byte) (*Connect, error) {
	if len(b) < connectHead || b[0] != TypeConnect {
		return nil, errFrame
	}
	c := &Connect{}
	copy(c.Handle[:], b[1:1+HandleSize])
	ack, proto, typ := b[1+HandleSize], b[2+HandleSize], b[3+HandleSize]
	switch {
	case proto == 17 && ack == 0 && typ == 0 && len(b) == connectHead:
		c.UDP = true
		return c, nil
	case proto != 6 || ack > 1:
		return nil, errFrame
	}
	dest, rest, ok := parseDest(b[connectHead-1:])
	if !ok || len(rest) != 0 {
		return nil, errFrame
	}
	c.Ack, c.Dest = ack == 1, dest
	return c, nil
}

// readConnect reads TCP's request 3 from the first bytes of a stream: fixed
// length by its address type.
func readConnect(r io.Reader) (*Connect, error) {
	head := make([]byte, connectHead, connectHead+16+2)
	if _, err := io.ReadFull(r, head); err != nil {
		return nil, err
	}
	n := destSize(head[connectHead-1])
	if head[0] != TypeConnect || n == 0 {
		return nil, errFrame
	}
	b := head[:connectHead+n+2]
	if _, err := io.ReadFull(r, b[connectHead:]); err != nil {
		return nil, err
	}
	return ParseConnect(b)
}

func (h *Helper) public(a netip.Addr) bool {
	if h.Public != nil {
		return h.Public(a)
	}
	return naive.Public(a)
}

func (h *Helper) dial(ctx context.Context, dest netip.AddrPort) (net.Conn, error) {
	d := net.Dialer{Timeout: DialTimeout}
	if h.Dial != nil {
		return h.Dial(ctx, "tcp", dest.String())
	}
	return d.DialContext(ctx, "tcp", dest.String())
}

// open takes a TCP connection of a session for req: the session live and in
// its limits (0x05, 0x06), the destination public (0x07, the exit's
// policy; the kernel's entry_egress holds the rest).
func (h *Helper) open(req *Connect) (<-chan struct{}, byte) {
	done, code := h.Open(req.Handle, false)
	if code != OK {
		return nil, code
	}
	if !h.public(req.Dest.Addr()) {
		h.Close(req.Handle, false)
		return nil, RefPolicy
	}
	return done, OK
}

// dialCode is a dial's failure as the entry is told it.
func dialCode(err error) byte {
	var ne net.Error
	switch {
	case errors.Is(err, syscall.ECONNREFUSED):
		return RefRefused
	case errors.Is(err, context.DeadlineExceeded), errors.As(err, &ne) && ne.Timeout():
		return RefDialTimeout
	}
	return RefUnreachable
}

// serveTCP carries one TCP connection of a session: request 3 first, then
// the bytes both ways, until either end closes, the session ends (done),
// or the helper stops.
func (h *Helper) serveTCP(ctx context.Context, c *net.UnixConn) {
	defer func() { _ = c.Close() }()
	_ = c.SetReadDeadline(time.Now().Add(frameWait))
	req, err := readConnect(c)
	if err != nil || req.UDP {
		return
	}
	_ = c.SetReadDeadline(time.Time{})
	done, code := h.open(req)
	if code != OK {
		_, _ = c.Write([]byte{code})
		return
	}
	defer h.Close(req.Handle, false)
	if !req.Ack {
		// Before the dial: the entry answers the CONNECT at once
		// (app-attest-v1 §5); a dial that fails closes this connection.
		if _, err := c.Write([]byte{OK}); err != nil {
			return
		}
	}
	dctx, cancel := context.WithCancel(ctx)
	defer cancel()
	go func() {
		// The session's end ends the dial and the connection.
		select {
		case <-done:
		case <-dctx.Done():
		}
		cancel()
	}()
	// With ack 1 the entry writes nothing until it has the answer: a read
	// that returns meanwhile is the entry gone (naive gave up on this
	// address and tries the next, or its client left), and the dial ends
	// with it, its place in the session given back. With ack 0 the
	// client's bytes may come at once, and are the destination's.
	gone := make(chan bool, 1)
	if req.Ack {
		go func() {
			var b [1]byte
			_, err := c.Read(b[:])
			left := !errors.Is(err, os.ErrDeadlineExceeded)
			if left {
				cancel()
			}
			gone <- left
		}()
	}
	out, err := h.dial(dctx, req.Dest)
	if req.Ack {
		_ = c.SetReadDeadline(time.Now())
		left := <-gone
		_ = c.SetReadDeadline(time.Time{})
		if left {
			if out != nil {
				_ = out.Close()
			}
			return
		}
	}
	if err != nil {
		// The helper stops: no answer, which the entry reads as such
		// (naive.ErrNoHelper), not as the destination's.
		if req.Ack && ctx.Err() == nil {
			code := dialCode(err)
			select {
			case <-done:
				code = RefNoSession // the session ended under the dial: not the destination's
			default:
			}
			_, _ = c.Write([]byte{code})
		}
		return
	}
	defer func() { _ = out.Close() }()
	if req.Ack {
		if _, err := c.Write([]byte{OK}); err != nil {
			return
		}
	}
	pipe(dctx, c, out)
}

// pipe copies both ways until both are done or ctx ends: a side's end
// half-closes the other's write.
func pipe(ctx context.Context, a, b net.Conn) {
	stop := context.AfterFunc(ctx, func() { _ = a.Close(); _ = b.Close() })
	defer stop()
	half := func(dst, src net.Conn, end chan<- struct{}) {
		_, _ = io.Copy(dst, src)
		if cw, ok := dst.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		} else {
			_ = dst.Close()
		}
		end <- struct{}{}
	}
	end := make(chan struct{}, 2)
	go half(b, a, end)
	go half(a, b, end)
	<-end
	<-end
}
