package entryhelper

import (
	"errors"
	"net"
	"sync"
	"syscall"

	"golang.org/x/sys/unix"
)

// smallDatagram covers the datagrams of a path's MTU (QUIC, most DNS): a
// socket holds this much for each way while it waits; a larger datagram
// takes a pooled buffer for its read and write only.
const smallDatagram = 2048

var bigDatagrams = sync.Pool{New: func() any { return new([maxDatagram]byte) }}

// datagrams reads one way of a UDP socket's datagrams: from the
// destination's UDP socket, or from the entry's SOCK_SEQPACKET connection.
type datagrams struct {
	conn  net.Conn
	rc    syscall.RawConn
	small [smallDatagram]byte
}

func newDatagrams(c net.Conn) (*datagrams, error) {
	sc, ok := c.(syscall.Conn)
	if !ok {
		return nil, errors.New("entryhelper: a datagram socket without its descriptor")
	}
	rc, err := sc.SyscallConn()
	if err != nil {
		return nil, err
	}
	return &datagrams{conn: c, rc: rc}, nil
}

// size waits for the next datagram and gives its length, not taking it.
func (d *datagrams) size() (int, error) {
	var n int
	var serr error
	err := d.rc.Read(func(fd uintptr) bool {
		r, _, e := unix.Syscall6(unix.SYS_RECVFROM, fd, 0, 0, unix.MSG_PEEK|unix.MSG_TRUNC|unix.MSG_DONTWAIT, 0, 0)
		if e == unix.EAGAIN {
			return false
		}
		n, serr = int(r), nil
		if e != 0 {
			serr = e
		}
		return true
	})
	if err != nil {
		return 0, err
	}
	return n, serr
}

// next reads the next datagram and hands it to f; a datagram over
// maxDatagram is dropped.
func (d *datagrams) next(f func([]byte) error) error {
	n, err := d.size()
	if err != nil {
		return err
	}
	buf := d.small[:]
	var big *[maxDatagram]byte
	if n > smallDatagram {
		big = bigDatagrams.Get().(*[maxDatagram]byte)
		defer bigDatagrams.Put(big)
		buf = big[:]
	}
	m, err := d.conn.Read(buf)
	if err != nil {
		return err
	}
	if n > maxDatagram || m != n {
		return nil // too long, or not what was peeked: dropped
	}
	return f(buf[:m])
}
