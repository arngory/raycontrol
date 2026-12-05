package naive

import (
	"bytes"
	"strings"
	"testing"
)

// A copy's buffer whose last write failed may still be in use by its
// writer (HTTP/2's ResponseWriter at a stream's reset): it is never
// another copy's. One that ended at its reader's end goes back.
func TestCopyPooledFailedWrite(t *testing.T) {
	kept := &keepWriter{}
	copyPooled(kept, strings.NewReader("secret"))
	if string(kept.p) != "secret" {
		t.Fatalf("wrote %q", kept.p)
	}
	for range 8 {
		var at addrWriter
		copyPooled(&at, strings.NewReader("other"))
		if at.p == &kept.p[0] {
			t.Fatal("a copy's buffer still being written was another's")
		}
	}
	var out bytes.Buffer
	in := bytes.Repeat([]byte("0123456789abcdef"), 10000)
	copyPooled(&out, bytes.NewReader(in))
	if !bytes.Equal(out.Bytes(), in) {
		t.Fatalf("copied %d bytes of %d", out.Len(), len(in))
	}
}
