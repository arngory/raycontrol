package naive

import (
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
)

// copyBufSize is a tunnel copy's buffer: io.Copy's.
const copyBufSize = 32 << 10

// copyBufs are the tunnels' copy buffers: a copy's own, allocated anew,
// was garbage at its end, 32 KiB each way of every tunnel. A buffer goes
// back only once its last write succeeded, as framePool's do: HTTP/2's
// ResponseWriter may still be writing from it after an error.
var copyBufs = sync.Pool{New: func() any { return new([copyBufSize]byte) }}

// copyPooled is io.Copy from src to dst with a buffer of copyBufs (src
// and dst are the tunnel's own wrappers: neither is a WriterTo or a
// ReaderFrom, io.Copy used its buffer too).
func copyPooled(dst io.Writer, src io.Reader) {
	buf := copyBufs.Get().(*[copyBufSize]byte)
	for {
		n, rerr := src.Read(buf[:])
		if n > 0 {
			if w, werr := dst.Write(buf[:n]); werr != nil || w != n {
				return
			}
		}
		if rerr != nil {
			copyBufs.Put(buf)
			return
		}
	}
}

// copyDown is the download's copy, from the destination (src) to the
// client (dst), what it reads counted in n. From a TCP socket its buffer
// is taken only while the destination's bytes come (rentedReader): a
// tunnel whose destination is silent, as an idle one's is, holds none, and
// its buffer is another's meanwhile. It says how src ended: nil for its
// end, or when dst failed; src's error when it broke off (brokenReader's).
func copyDown(dst io.Writer, src net.Conn, n *atomic.Int64) error {
	tc, ok := src.(*net.TCPConn)
	if !ok || !rentedReads {
		from := &brokenReader{r: countReader{src, n}}
		copyPooled(dst, from)
		return from.err
	}
	rc, err := tc.SyscallConn()
	if err != nil {
		return err
	}
	r := newRentedReader(rc)
	for {
		nr, err := r.read()
		if nr > 0 {
			if n != nil {
				n.Add(int64(nr))
			}
			if w, werr := dst.Write(r.buf[:nr]); werr != nil || w != nr {
				return nil // its buffer stays out of the pool (copyBufs)
			}
		}
		if err != nil {
			if r.buf != nil {
				copyBufs.Put(r.buf)
			}
			if errors.Is(err, io.EOF) {
				return nil
			}
			return err
		}
	}
}
