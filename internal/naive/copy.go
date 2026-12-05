package naive

import (
	"io"
	"sync"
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
