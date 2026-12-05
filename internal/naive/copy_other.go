//go:build !linux

package naive

import (
	"errors"
	"syscall"
)

// rentedReader: a node is Linux; elsewhere the download's copy holds its
// buffer as io.Copy does (rentedReads).
type rentedReader struct{ buf *[copyBufSize]byte }

const rentedReads = false

func newRentedReader(syscall.RawConn) *rentedReader { return &rentedReader{} }

func (*rentedReader) read() (int, error) {
	return 0, errors.New("naive: rented reads are a Linux node's")
}
