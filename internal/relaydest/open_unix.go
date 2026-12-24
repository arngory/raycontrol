//go:build unix

package relaydest

import "syscall"

// openFlags: no link at the path's end, no wait for a pipe's writer.
const openFlags = syscall.O_NOFOLLOW | syscall.O_NONBLOCK
