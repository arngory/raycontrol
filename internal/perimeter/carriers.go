package perimeter

import (
	"context"
	"encoding/binary"
	"errors"
	"github.com/arngory/raycontrol/internal/spa"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	nflog "github.com/florianl/go-nflog/v2"
)

// Handler checks one SPA packet from src, which came to dst: the node's
// address it was sent to (spa-v3 §4).
type Handler func(src, dst netip.Addr, pkt []byte)

// parseUDP extracts the source and destination addresses and the UDP
// payload from an IPv4 or IPv6 packet as NFLOG delivers it. IPv6 extension
// headers are not followed: a SPA packet never carries them.
func parseUDP(pkt []byte) (src, dst netip.Addr, payload []byte, ok bool) {
	if len(pkt) < 1 {
		return src, dst, nil, false
	}
	var rest []byte
	switch pkt[0] >> 4 {
	case 4:
		ihl := int(pkt[0]&0x0f) * 4
		if ihl < 20 || len(pkt) < ihl+8 || pkt[9] != 17 {
			return src, dst, nil, false
		}
		src, dst = netip.AddrFrom4([4]byte(pkt[12:16])), netip.AddrFrom4([4]byte(pkt[16:20]))
		rest = pkt[ihl:]
	case 6:
		if len(pkt) < 40+8 || pkt[6] != 17 {
			return src, dst, nil, false
		}
		src, dst = netip.AddrFrom16([16]byte(pkt[8:24])), netip.AddrFrom16([16]byte(pkt[24:40]))
		rest = pkt[40:]
	default:
		return src, dst, nil, false
	}
	ulen := int(binary.BigEndian.Uint16(rest[4:6]))
	if ulen < 8 || ulen > len(rest) {
		return src, dst, nil, false
	}
	return src, dst, rest[8:ulen], true
}

// ReadNFLOG delivers SPA packets logged by the firewall to group until ctx
// ends. The kernel has already dropped them, so no socket is ever bound on
// the UDP slot ports.
func ReadNFLOG(ctx context.Context, group uint16, h Handler, log *slog.Logger) error {
	// QThresh 1 pushes every packet at once: by default the kernel batches for
	// up to a second, longer than a client waits before connecting.
	nf, err := nflog.Open(&nflog.Config{Group: group, Copymode: nflog.CopyPacket, Bufsize: 2048, QThresh: 1})
	if err != nil {
		return err
	}
	defer nf.Close()
	var lastWarn time.Time
	unsaid := 0
	err = nf.RegisterWithErrorFunc(ctx, func(a nflog.Attribute) int {
		if a.Payload == nil {
			return 0
		}
		if src, dst, payload, ok := parseUDP(*a.Payload); ok {
			h(src, dst, payload)
		}
		return 0
	}, func(err error) int {
		// A flood overflows the socket: once a minute, with how many.
		if ctx.Err() == nil {
			if now := time.Now(); now.Sub(lastWarn) >= time.Minute {
				log.Warn("nflog read", "err", err, "more", unsaid)
				lastWarn, unsaid = now, 0
			} else {
				unsaid++
			}
		}
		return 0
	})
	if err != nil {
		return err
	}
	<-ctx.Done()
	return nil
}

// TCPCarrier accepts SPA v2 sent as the first data of a TCP connection on
// the slot ports (for networks that drop unknown UDP). It reads the packet
// up to EOF, hands it over and resets the connection without answering.
type TCPCarrier struct {
	Handler Handler
	LenMax  func() int
	Log     *slog.Logger
	// ReadTimeout bounds how long one connection may take to send;
	// shortReadTimeout with the shared pool more than half full.
	ReadTimeout time.Duration
	// Known says whether a source holds a grant, and for which device
	// (Gate.Known): asked at accept when the shared pool has no room for a
	// stranger. Nil: none does.
	Known func(netip.Addr) (device uint64, ok bool)

	mu        sync.Mutex
	listeners map[uint16]net.Listener
	// failing are the ports whose listen failed, since when: Reconcile
	// runs each second, and says so once per streak.
	failing map[uint16]time.Time
	// inFlight bounds the connections being read at once (carrierpool.go).
	inFlight admission
	// What admission did since Warn last said it.
	bySource, byPrefix, sharedFull, reservedUsed, reservedFull atomic.Uint64
}

// Reconcile listens on exactly the given ports.
func (c *TCPCarrier) Reconcile(ports []uint16) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.listeners == nil {
		c.listeners = map[uint16]net.Listener{}
		c.failing = map[uint16]time.Time{}
	}
	want := map[uint16]bool{}
	for _, p := range ports {
		want[p] = true
		if c.listeners[p] != nil {
			continue
		}
		ln, err := carrierListen.Listen(context.Background(), "tcp", ":"+strconv.Itoa(int(p)))
		if err != nil {
			// Once per port and streak, then at debug: an outgoing
			// connection that holds the port (where it is not reserved,
			// rayctl apply) may keep it a while.
			if _, ok := c.failing[p]; ok {
				c.Log.Debug("spa tcp listen", "port", p, "err", err)
			} else {
				c.failing[p] = time.Now()
				c.Log.Warn("spa tcp listen", "port", p, "err", err, "next", "retried each second, said again at debug")
			}
			continue
		}
		if since, ok := c.failing[p]; ok {
			c.Log.Info("spa tcp listen", "port", p, "after", time.Since(since).Round(time.Second))
			delete(c.failing, p)
		}
		c.listeners[p] = ln
		go c.serve(ln)
	}
	for p, ln := range c.listeners {
		if !want[p] {
			ln.Close()
			delete(c.listeners, p)
		}
	}
	for p := range c.failing {
		if !want[p] {
			delete(c.failing, p)
		}
	}
}

// Close stops all listeners.
func (c *TCPCarrier) Close() { c.Reconcile(nil) }

// Warn says, through warn (once a minute), how many connections the caps
// refused since it last did, and how many took the reserved pool: counts
// only.
func (c *TCPCarrier) Warn(warn func(what string) bool) {
	if c.bySource.Load()+c.byPrefix.Load()+c.sharedFull.Load()+c.reservedUsed.Load()+c.reservedFull.Load() == 0 || !warn("spa tcp") {
		return
	}
	c.Log.Warn("spa tcp carrier: connections refused at accept, or on the reserve for sources with grants: a flood?",
		"source_cap", c.bySource.Swap(0), "prefix_cap", c.byPrefix.Swap(0), "shared_full", c.sharedFull.Swap(0),
		"reserved_used", c.reservedUsed.Swap(0), "reserved_full", c.reservedFull.Swap(0))
}

func (c *TCPCarrier) serve(ln net.Listener) {
	timeout := c.ReadTimeout
	if timeout <= 0 {
		timeout = 3 * time.Second
	}
	short := min(timeout, shortReadTimeout)
	for {
		conn, err := ln.Accept()
		if err != nil {
			if !errors.Is(err, net.ErrClosed) {
				c.Log.Warn("spa tcp accept", "err", err)
			}
			return
		}
		addr := remoteAddr(conn)
		if !addr.IsValid() {
			conn.Close()
			continue
		}
		s, why := c.inFlight.admit(addr, c.Known)
		switch why {
		case refusedSource:
			c.bySource.Add(1)
		case refusedPrefix:
			c.byPrefix.Add(1)
		case refusedShared:
			c.sharedFull.Add(1)
		case refusedReserved:
			c.reservedFull.Add(1)
		}
		if why != admitted {
			reset(conn)
			continue
		}
		if s.pool == poolReserved {
			c.reservedUsed.Add(1)
		}
		// The deadline is the accept's: one taken before the pool passed
		// half keeps its own.
		d := timeout
		if s.short {
			d = short
		}
		go func() {
			defer c.inFlight.release(s)
			c.handle(conn, addr.Unmap(), d)
		}()
	}
}

// remoteAddr is conn's peer; IPv4 comes mapped on a dual-stack listener.
func remoteAddr(conn net.Conn) netip.Addr {
	if ta, ok := conn.RemoteAddr().(*net.TCPAddr); ok {
		return ta.AddrPort().Addr()
	}
	ap, err := netip.ParseAddrPort(conn.RemoteAddr().String())
	if err != nil {
		return netip.Addr{}
	}
	return ap.Addr()
}

// reset closes conn with a reset, never a graceful close: refused or
// handled, the same, and no socket lingers.
func reset(conn net.Conn) {
	if tc, ok := conn.(*net.TCPConn); ok {
		_ = tc.SetLinger(0)
	}
	conn.Close()
}

// carrierRcvBuf is the receive buffer the carrier's listeners ask for, and
// their connections inherit (Linux doubles it, 16 KiB): the window they
// advertise is a few KiB, and what a peer can make the kernel hold
// unread, in order or not (a gap at the first byte), is bounded by it.
// A ClientHello (spa.TLSCarrierMax) still fits in one window.
const carrierRcvBuf = 8 << 10

var carrierListen = net.ListenConfig{Control: func(_, _ string, rc syscall.RawConn) error {
	var err error
	if cerr := rc.Control(func(fd uintptr) {
		err = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_RCVBUF, carrierRcvBuf)
	}); cerr != nil {
		return cerr
	}
	return err
}}

func (c *TCPCarrier) handle(conn net.Conn, from netip.Addr, timeout time.Duration) {
	defer reset(conn)
	_ = conn.SetReadDeadline(time.Now().Add(timeout))
	// The node's address the connection came to; unset if unknown.
	var to netip.Addr
	if local, err := netip.ParseAddrPort(conn.LocalAddr().String()); err == nil {
		to = local.Addr().Unmap().WithZone("")
	}
	var hdr [5]byte
	n, err := io.ReadFull(conn, hdr[:])
	if n == 0 {
		return
	}
	if n == len(hdr) && spa.IsTLSCarrier(hdr[:]) {
		// A ClientHello carrier (spa-v2.md §10.1) says its length: read
		// exactly the record and answer at once. A client that sent a
		// ClientHello waits for the server's answer instead of closing,
		// and must not hold a slot until the timeout.
		rec := int(binary.BigEndian.Uint16(hdr[3:5]))
		if len(hdr)+rec > spa.TLSCarrierMax {
			return
		}
		data := make([]byte, len(hdr)+rec)
		copy(data, hdr[:])
		if _, err := io.ReadFull(conn, data[len(hdr):]); err != nil {
			return
		}
		if data, err = spa.FromTLSCarrier(data); err == nil {
			c.Handler(from, to, data)
		}
		return
	}
	// A bare packet ends where the connection does. One byte more than the
	// maximum shows an oversized packet.
	data := hdr[:n]
	if err == nil {
		var rest []byte
		rest, err = io.ReadAll(io.LimitReader(conn, int64(c.LenMax()+1-n)))
		data = append(data, rest...)
	}
	if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) && !isTimeout(err) {
		return
	}
	c.Handler(from, to, data)
}

func isTimeout(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}
