package naive

import (
	"errors"
	"io"
	"os"
	"syscall"

	"golang.org/x/sys/unix"
)

// rentedReader reads a socket into buf, a buffer of copyBufs taken once
// the socket has bytes to read and given back once it has none: the wait
// for more holds no buffer (the runtime's poller waits, as for a Read).
// The reads are the size a Read's would be.
type rentedReader struct {
	rc  syscall.RawConn
	buf *[copyBufSize]byte
	n   int
	err error
	try func(fd uintptr) bool // r.tryRead, made once
}

const rentedReads = true

func newRentedReader(rc syscall.RawConn) *rentedReader {
	r := &rentedReader{rc: rc}
	r.try = r.tryRead
	return r
}

// tryRead is a read of the socket, false when it has nothing for now.
func (r *rentedReader) tryRead(fd uintptr) bool {
	if r.buf == nil {
		r.buf = copyBufs.Get().(*[copyBufSize]byte)
	}
	for {
		r.n, r.err = unix.Read(int(fd), r.buf[:])
		if !errors.Is(r.err, unix.EINTR) {
			break
		}
	}
	if errors.Is(r.err, unix.EAGAIN) {
		copyBufs.Put(r.buf)
		r.buf = nil
		return false
	}
	return true
}

// read reads what the socket has into r.buf[:n].
func (r *rentedReader) read() (int, error) {
	if err := r.rc.Read(r.try); err != nil {
		return 0, err
	}
	switch {
	case r.err != nil:
		return 0, os.NewSyscallError("read", r.err)
	case r.n == 0:
		return 0, io.EOF
	}
	return r.n, nil
}
