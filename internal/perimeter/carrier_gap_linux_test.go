//go:build linux

package perimeter

import (
	"errors"
	"net"
	"net/netip"
	"os"
	"strconv"
	"testing"
	"time"
	"unsafe"

	"github.com/arngory/raycontrol/internal/spa"
	"golang.org/x/sys/unix"
)

const (
	tcpRecvQueue = 1 // TCP_RECV_QUEUE
	tcpSendQueue = 2 // TCP_SEND_QUEUE

	tcpiOptTimestamps = 1
	tcpiOptSACK       = 2
	tcpiOptWscale     = 4
)

var errNoRepair = errors.New("TCP_REPAIR not permitted (CAP_NET_ADMIN)")

// gapConn connects from src to 127.0.0.1:port and makes the connection
// one whose first byte never comes: what it writes lands in the peer's
// out-of-order queue, never readable, until the peer gives up on it. The
// handshake is the kernel's; then TCP_REPAIR (CAP_NET_ADMIN) puts the same
// connection, on the same ports, in a socket whose send sequence is one
// byte ahead. It returns the socket, nonblocking.
func gapConn(src string, port uint16) (int, error) {
	c, err := unix.Socket(unix.AF_INET, unix.SOCK_STREAM, 0)
	if err != nil {
		return -1, err
	}
	local := &unix.SockaddrInet4{Addr: netip.MustParseAddr(src).As4()}
	peer := &unix.SockaddrInet4{Addr: [4]byte{127, 0, 0, 1}, Port: int(port)}
	if err := unix.Bind(c, local); err != nil {
		unix.Close(c)
		return -1, err
	}
	if err := unix.Connect(c, peer); err != nil {
		unix.Close(c)
		return -1, err
	}
	sa, err := unix.Getsockname(c)
	if err != nil {
		unix.Close(c)
		return -1, err
	}
	local.Port = sa.(*unix.SockaddrInet4).Port
	info, err := unix.GetsockoptTCPInfo(c, unix.IPPROTO_TCP, unix.TCP_INFO)
	if err != nil {
		unix.Close(c)
		return -1, err
	}
	// tcpi_snd_wscale:4, tcpi_rcv_wscale:4 follow tcpi_options.
	wscale := (*[8]byte)(unsafe.Pointer(info))[6]
	if err := unix.SetsockoptInt(c, unix.IPPROTO_TCP, unix.TCP_REPAIR, 1); err != nil {
		unix.Close(c)
		if errors.Is(err, unix.EPERM) {
			return -1, errNoRepair
		}
		return -1, err
	}
	seq := func(fd, queue int) (int, error) {
		if err := unix.SetsockoptInt(fd, unix.IPPROTO_TCP, unix.TCP_REPAIR_QUEUE, queue); err != nil {
			return 0, err
		}
		return unix.GetsockoptInt(fd, unix.IPPROTO_TCP, unix.TCP_QUEUE_SEQ)
	}
	snd, err1 := seq(c, tcpSendQueue)
	rcv, err2 := seq(c, tcpRecvQueue)
	ts, err3 := unix.GetsockoptInt(c, unix.IPPROTO_TCP, unix.TCP_TIMESTAMP)
	var window [5]uint32 // struct tcp_repair_window
	err4 := sockopt(c, unix.TCP_REPAIR_WINDOW, unsafe.Pointer(&window), unsafe.Sizeof(window), false)
	unix.Close(c) // under repair: nothing is sent
	if err := errors.Join(err1, err2, err3, err4); err != nil {
		return -1, err
	}

	d, err := unix.Socket(unix.AF_INET, unix.SOCK_STREAM, 0)
	if err != nil {
		return -1, err
	}
	fail := func(err error) (int, error) {
		unix.Close(d)
		return -1, err
	}
	if err := unix.SetsockoptInt(d, unix.IPPROTO_TCP, unix.TCP_REPAIR, 1); err != nil {
		return fail(err)
	}
	if err := unix.SetsockoptInt(d, unix.SOL_SOCKET, unix.SO_REUSEADDR, 1); err != nil {
		return fail(err)
	}
	if err := unix.Bind(d, local); err != nil {
		return fail(err)
	}
	setSeq := func(queue, v int) error {
		if err := unix.SetsockoptInt(d, unix.IPPROTO_TCP, unix.TCP_REPAIR_QUEUE, queue); err != nil {
			return err
		}
		return unix.SetsockoptInt(d, unix.IPPROTO_TCP, unix.TCP_QUEUE_SEQ, int(int32(uint32(v))))
	}
	if err := errors.Join(setSeq(tcpSendQueue, snd+1), setSeq(tcpRecvQueue, rcv)); err != nil {
		return fail(err)
	}
	// The connection's segment size, which connect takes under repair.
	if err := unix.SetsockoptInt(d, unix.IPPROTO_TCP, unix.TCP_MAXSEG, int(info.Snd_mss)); err != nil {
		return fail(err)
	}
	if err := unix.Connect(d, peer); err != nil { // under repair: no handshake
		return fail(err)
	}
	opts := []unix.TCPRepairOpt{{Code: unix.TCPOPT_MAXSEG, Val: info.Snd_mss}}
	if info.Options&tcpiOptWscale != 0 {
		opts = append(opts, unix.TCPRepairOpt{Code: unix.TCPOPT_WINDOW, Val: uint32(wscale&0x0f) | uint32(wscale>>4)<<16})
	}
	if info.Options&tcpiOptSACK != 0 {
		opts = append(opts, unix.TCPRepairOpt{Code: unix.TCPOPT_SACK_PERMITTED})
	}
	if info.Options&tcpiOptTimestamps != 0 {
		opts = append(opts, unix.TCPRepairOpt{Code: unix.TCPOPT_TIMESTAMP})
		if err := unix.SetsockoptInt(d, unix.IPPROTO_TCP, unix.TCP_TIMESTAMP, ts); err != nil {
			return fail(err)
		}
	}
	if err := sockopt(d, unix.TCP_REPAIR_OPTIONS, unsafe.Pointer(&opts[0]), uintptr(len(opts))*unsafe.Sizeof(opts[0]), true); err != nil {
		return fail(err)
	}
	if err := sockopt(d, unix.TCP_REPAIR_WINDOW, unsafe.Pointer(&window), unsafe.Sizeof(window), true); err != nil {
		return fail(err)
	}
	if err := unix.SetsockoptInt(d, unix.IPPROTO_TCP, unix.TCP_REPAIR, unix.TCP_REPAIR_OFF); err != nil {
		return fail(err)
	}
	if err := unix.SetNonblock(d, true); err != nil {
		return fail(err)
	}
	return d, nil
}

// closeGap closes a gapConn under repair: nothing is sent, no orphan
// retransmits; the peer's end waits for its deadline.
func closeGap(fd int) {
	_ = unix.SetsockoptInt(fd, unix.IPPROTO_TCP, unix.TCP_REPAIR, 1)
	unix.Close(fd)
}

// sockopt gets or sets an IPPROTO_TCP option of any shape.
func sockopt(fd, opt int, p unsafe.Pointer, size uintptr, set bool) error {
	n := uint32(size)
	call := uintptr(unix.SYS_GETSOCKOPT)
	arg := uintptr(unsafe.Pointer(&n))
	if set {
		call, arg = unix.SYS_SETSOCKOPT, size
	}
	if _, _, errno := unix.Syscall6(call, uintptr(fd), unix.IPPROTO_TCP, uintptr(opt), uintptr(p), arg, 0); errno != 0 {
		return errno
	}
	return nil
}

// serverBuffers sums SO_MEMINFO over this process's connected sockets on
// port: the kernel buffers of the carrier's connections (received and not
// read, out of order or not, forward allocated, queued to send, options).
func serverBuffers(t *testing.T, port uint16) (total int64, socks int) {
	t.Helper()
	ents, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range ents {
		fd, err := strconv.Atoi(e.Name())
		if err != nil {
			continue
		}
		sa, err := unix.Getsockname(fd)
		if err != nil {
			continue
		}
		var on int
		switch sa := sa.(type) {
		case *unix.SockaddrInet4:
			on = sa.Port
		case *unix.SockaddrInet6:
			on = sa.Port
		}
		if on != int(port) {
			continue
		}
		if _, err := unix.Getpeername(fd); err != nil {
			continue // the listener
		}
		total += meminfo(t, fd)
		socks++
	}
	return total, socks
}

func meminfo(t *testing.T, fd int) int64 {
	t.Helper()
	var info [unix.SK_MEMINFO_VARS]uint32
	size := uint32(unsafe.Sizeof(info))
	if _, _, errno := unix.Syscall6(unix.SYS_GETSOCKOPT, uintptr(fd), unix.SOL_SOCKET, unix.SO_MEMINFO,
		uintptr(unsafe.Pointer(&info[0])), uintptr(unsafe.Pointer(&size)), 0); errno != 0 {
		t.Fatal(errno)
	}
	return int64(info[unix.SK_MEMINFO_RMEM_ALLOC]) + int64(info[unix.SK_MEMINFO_FWD_ALLOC]) +
		int64(info[unix.SK_MEMINFO_WMEM_QUEUED]) + int64(info[unix.SK_MEMINFO_OPTMEM])
}

// rcvbuf is a TCP connection's effective SO_RCVBUF.
func rcvbuf(t *testing.T, conn net.Conn) int {
	t.Helper()
	raw, err := conn.(*net.TCPConn).SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	var n int
	var gerr error
	if err := raw.Control(func(fd uintptr) { n, gerr = unix.GetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_RCVBUF) }); err != nil {
		t.Fatal(err)
	}
	if gerr != nil {
		t.Fatal(gerr)
	}
	return n
}

// A peer that leaves a gap at the first byte fills the out-of-order queue
// as far as the receive buffer lets it: a lot on a default listener, the
// carrier's buffer on the carrier's.
func TestTCPCarrierGap(t *testing.T) {
	for _, tc := range []struct {
		name string
		lc   net.ListenConfig
	}{{"default", net.ListenConfig{}}, {"carrier", carrierListen}} {
		t.Run(tc.name, func(t *testing.T) {
			ln, err := tc.lc.Listen(t.Context(), "tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()
			port := uint16(ln.Addr().(*net.TCPAddr).Port)
			fd, err := gapConn("127.0.0.3", port)
			if errors.Is(err, errNoRepair) {
				t.Skip(err)
			}
			if err != nil {
				t.Fatal(err)
			}
			defer closeGap(fd)
			server, err := ln.Accept()
			if err != nil {
				t.Fatal(err)
			}
			defer server.Close()
			sent := 0
			for range 64 {
				n, err := unix.Write(fd, make([]byte, 64<<10))
				if err != nil {
					break
				}
				sent += n
			}
			time.Sleep(300 * time.Millisecond) // all sent that the window takes
			held, _ := serverBuffers(t, port)
			raw, err := server.(*net.TCPConn).SyscallConn()
			if err != nil {
				t.Fatal(err)
			}
			var si *unix.TCPInfo
			raw.Control(func(f uintptr) { si, err = unix.GetsockoptTCPInfo(int(f), unix.IPPROTO_TCP, unix.TCP_INFO) })
			if err != nil {
				t.Fatal(err)
			}
			if si.Bytes_received != 0 || si.Rcv_ooopack == 0 {
				t.Fatalf("not a gap: %d bytes in order, %d segments out of order", si.Bytes_received, si.Rcv_ooopack)
			}
			t.Logf("rcvbuf %d, window %d: the peer wrote %d bytes past the gap, %d segments out of order; the server holds %d",
				rcvbuf(t, server), si.Rcv_wnd, sent, si.Rcv_ooopack, held)
			if tc.name == "carrier" {
				if rb := rcvbuf(t, server); rb < 2*spa.TLSCarrierMax || held > int64(rb)+8<<10 {
					t.Errorf("rcvbuf %d, held %d", rb, held)
				}
			}
		})
	}
}
