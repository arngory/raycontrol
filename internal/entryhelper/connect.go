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
	// maxDatagram is the longest UDP datagram carried.
	maxDatagram = 65535
)

// Connect is a connection request (type 3): under which session, the
// destination by address (names never: the entry resolves them, §10),
// TCP or UDP, and for TCP whether the answer waits for the dial (ack).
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
	ack, proto, typ := byte(0), byte(6), byte(4)
	if c.Ack {
		ack = 1
	}
	if c.UDP {
		proto = 17
	}
	a := c.Dest.Addr().Unmap()
	if a.Is6() {
		typ = 6
	}
	b = append(b, ack, proto, typ)
	b = append(b, a.AsSlice()...)
	return binary.BigEndian.AppendUint16(b, c.Dest.Port())
}

// ParseConnect reads a connection request strictly: ack 0 or 1 (always 0
// for UDP), protocol 6 or 17, address type 4 or 6 with its length (an
// IPv4 address as type 4 only), port not 0, nothing more.
func ParseConnect(b []byte) (*Connect, error) {
	if len(b) < connectHead || b[0] != TypeConnect {
		return nil, errFrame
	}
	c := &Connect{}
	copy(c.Handle[:], b[1:1+HandleSize])
	ack, proto, typ := b[1+HandleSize], b[2+HandleSize], b[3+HandleSize]
	n := map[byte]int{4: 4, 6: 16}[typ]
	if ack > 1 || proto != 6 && proto != 17 || n == 0 || len(b) != connectHead+n+2 {
		return nil, errFrame
	}
	c.Ack, c.UDP = ack == 1, proto == 17
	if c.UDP && c.Ack {
		return nil, errFrame
	}
	a, _ := netip.AddrFromSlice(b[connectHead : connectHead+n])
	port := binary.BigEndian.Uint16(b[connectHead+n:])
	if port == 0 || a.Is4In6() {
		// An IPv4 address comes as type 4 only: one form for each.
		return nil, errFrame
	}
	c.Dest = netip.AddrPortFrom(a, port)
	return c, nil
}

// readConnect reads request 3 from the first bytes of a stream: fixed
// length by its address type.
func readConnect(r io.Reader) (*Connect, error) {
	head := make([]byte, connectHead, connectHead+16+2)
	if _, err := io.ReadFull(r, head); err != nil {
		return nil, err
	}
	n := map[byte]int{4: 4, 6: 16}[head[connectHead-1]]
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

func (h *Helper) dial(ctx context.Context, network string, dest netip.AddrPort) (net.Conn, error) {
	d := net.Dialer{Timeout: DialTimeout}
	if h.Dial != nil {
		return h.Dial(ctx, network, dest.String())
	}
	return d.DialContext(ctx, network, dest.String())
}

// open takes a connection of a session for req: the session live and in
// its limits (0x05, 0x06), the destination public (0x07, the exit's
// policy; the kernel's entry_egress holds the rest).
func (h *Helper) open(req *Connect) (<-chan struct{}, byte) {
	done, code := h.Open(req.Handle, req.UDP)
	if code != OK {
		return nil, code
	}
	if !h.public(req.Dest.Addr()) {
		h.Close(req.Handle, req.UDP)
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
	out, err := h.dial(dctx, "tcp", req.Dest)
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
		if req.Ack {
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

// serveUDP carries one UDP socket of a session, its request 3 already
// read on a SOCK_SEQPACKET connection: a datagram a message both ways,
// until the entry closes, the session ends, or the helper stops.
func (h *Helper) serveUDP(ctx context.Context, c *net.UnixConn, req *Connect) {
	done, code := h.open(req)
	if code != OK {
		_, _ = c.Write([]byte{code})
		return
	}
	defer h.Close(req.Handle, true)
	out, err := h.dial(ctx, "udp", req.Dest)
	if err != nil {
		_, _ = c.Write([]byte{RefRefused}) // no socket: 0x08 for UDP (§9.3)
		return
	}
	defer func() { _ = out.Close() }()
	if _, err := c.Write([]byte{OK}); err != nil {
		return
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	stop := context.AfterFunc(ctx, func() { _ = c.Close(); _ = out.Close() })
	defer stop()
	go func() {
		select {
		case <-done:
		case <-ctx.Done():
		}
		cancel()
	}()
	from, err := newDatagrams(out)
	if err != nil {
		return
	}
	to, err := newDatagrams(c)
	if err != nil {
		return
	}
	go func() {
		defer cancel()
		for {
			err := from.next(func(b []byte) error {
				if len(b) == 0 {
					// An empty message is the end of the entry's
					// connection to it: an empty datagram is not carried.
					return nil
				}
				_, err := c.Write(b)
				return err
			})
			if err != nil && !isTransientUDP(err) {
				return
			}
		}
	}()
	for {
		err := to.next(func(b []byte) error {
			if _, err := out.Write(b); err != nil && !isTransientUDP(err) {
				return err
			}
			return nil
		})
		if err != nil {
			return
		}
	}
}

// isTransientUDP: an ICMP error of a datagram before ends nothing, as
// with a socket of the phone's own: a port closed, a path's MTU smaller
// (fragmentation needed, packet too big: QUIC's path MTU probes meet it),
// a host or network unreachable. On a connected socket the kernel keeps
// the error for the next call, once.
func isTransientUDP(err error) bool {
	return errors.Is(err, syscall.ECONNREFUSED) || errors.Is(err, syscall.EMSGSIZE) ||
		errors.Is(err, syscall.EHOSTUNREACH) || errors.Is(err, syscall.ENETUNREACH)
}
