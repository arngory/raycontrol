package main

import (
	"net"
	"testing"
	"time"
)

// waitUnix waits until the socket at path takes a connection: the file
// is there from bind(2) on, a moment before listen(2), and a dial in
// between is refused.
func waitUnix(t *testing.T, path string) {
	t.Helper()
	for i := 0; ; i++ {
		c, err := net.Dial("unix", path)
		if err == nil {
			c.Close()
			return
		}
		if i == 500 {
			t.Fatalf("%s: %v", path, err)
		}
		time.Sleep(10 * time.Millisecond)
	}
}
