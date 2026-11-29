package main

import "golang.org/x/sys/unix"

// peerGone reports whether the peer of a TCP socket has closed or reset
// it, without reading: the socket is no more ESTABLISHED.
func peerGone(fd int) bool {
	ti, err := unix.GetsockoptTCPInfo(fd, unix.IPPROTO_TCP, unix.TCP_INFO)
	if err != nil {
		return true
	}
	return ti.State != unix.BPF_TCP_ESTABLISHED
}
