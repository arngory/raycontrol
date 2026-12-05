package naive

import (
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"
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
// ReaderFrom, io.Copy used its buffer too). It says how src ended: its
// error, io.EOF at its end; nil when dst failed.
func copyPooled(dst io.Writer, src io.Reader) error {
	buf := copyBufs.Get().(*[copyBufSize]byte)
	for {
		n, rerr := src.Read(buf[:])
		if n > 0 {
			if w, werr := dst.Write(buf[:n]); werr != nil || w != n {
				return nil
			}
		}
		if rerr != nil {
			copyBufs.Put(buf)
			return rerr
		}
	}
}

// halfCloseIdle bounds a half-closed tunnel's silence (spec/naive-uot-v1.md
// §4.2): once the client ended its upload, the destination has this long
// to send a byte, each byte restarting it. Linux conntrack's
// nf_conntrack_tcp_timeout_fin_wait: what a NAT on the path gives such a
// connection anyway. Niko 1.69.2 keeps the same on its side.
const halfCloseIdle = 120 * time.Second

// h2EndGrace is how long the end of an upload over HTTP/2 waits for its
// stream's reset before it is the client's end (Server.tunnel): cronet's
// reset is an empty padded END_STREAM and RST_STREAM in one write, the
// cancel microseconds behind the end (TestH2PaddedEndThenReset: 0-17 µs
// measured, under -race up to 0.2 ms). Every genuine half-close over
// HTTP/2 delays the destination's FIN by this much.
const h2EndGrace = 20 * time.Millisecond

// idleBound is a read of the destination's socket, bounded once the
// client ended its upload (ended): each read starts idle anew, so
// the clock runs only while the download waits for the destination, never
// while it waits to write to a client that reads slowly. Before that it
// is a plain read, nothing set.
type idleBound struct {
	c     net.Conn
	ended *atomic.Bool
	idle  time.Duration // Server.halfCloseIdle's
}

// wait sets the read's deadline, once the client ended.
func (b idleBound) wait() {
	if b.ended != nil && b.ended.Load() {
		_ = b.c.SetReadDeadline(time.Now().Add(b.idle))
	}
}

func (b idleBound) Read(p []byte) (int, error) {
	b.wait()
	return b.c.Read(p)
}

// copyDown is the download's copy, from the destination (src) to the
// client (dst), what it reads counted in n. From a TCP socket its buffer
// is taken only while the destination's bytes come (rentedReader): a
// tunnel whose destination is silent, as an idle one's is, holds none, and
// its buffer is another's meanwhile. Once ended (the client's end of its
// upload), its reads wait idle at most (idleBound). It says how
// src ended: nil for its end, or when dst failed; src's error when it
// broke off (brokenReader's), os.ErrDeadlineExceeded when it was silent
// too long.
func copyDown(dst io.Writer, src net.Conn, n *atomic.Int64, ended *atomic.Bool, idle time.Duration) error {
	bound := idleBound{src, ended, idle}
	tc, ok := src.(*net.TCPConn)
	if !ok || !rentedReads {
		from := &brokenReader{r: countReader{bound, n}}
		_ = copyPooled(dst, from) // from.err says how src broke off
		return from.err
	}
	rc, err := tc.SyscallConn()
	if err != nil {
		return err
	}
	r := newRentedReader(rc)
	for {
		bound.wait()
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
