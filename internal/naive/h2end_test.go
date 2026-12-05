package naive

import (
	"bytes"
	"errors"
	"io"
	"log/slog"
	"net"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/net/http2"

	"github.com/arngory/raycontrol/internal/site"
)

// h2EndPeer is a bare HTTP/2 client with a tunnel open on stream 1 to a
// destination that has read "part" of it and then reads what comes until
// its end: how many bytes and the error it ended with (nil for a FIN)
// come on ended.
func h2EndPeer(t *testing.T) (p *h2Peer, up io.Writer, ended <-chan destEnd) {
	t.Helper()
	users := filepath.Join(t.TempDir(), "users.json")
	writeUsersNamed(t, users, map[string]string{"pw": "u5-ab12"})
	answer, _ := site.Responder(site.Answer404, "")
	var d net.Dialer
	h := &Server{Users: &Users{Path: users}, Answer: answer, Dial: d.DialContext, Log: slog.New(slog.DiscardHandler)}
	end, got := make(chan destEnd, 1), make(chan struct{})
	addr, _ := destination(t, func(c *net.TCPConn) {
		b := make([]byte, 4)
		if _, err := io.ReadFull(c, b); err != nil || string(b) != "part" {
			end <- destEnd{0, errors.New("no upload")}
			return
		}
		close(got)
		n, err := io.Copy(io.Discard, c)
		end <- destEnd{n, err}
	})
	p = newH2Peer(t, serveNaive(t, h))
	p.connect(t, 1, addr, "pw")
	eventually(t, "no answer to the CONNECT", func() bool { return p.statusOf(1) != "" })
	if s := p.statusOf(1); s != "200" {
		t.Fatalf("CONNECT: %s", s)
	}
	up = &paddedStream{w: &h2Data{p: p, stream: 1, room: site.StreamWindow}}
	if _, err := up.Write([]byte("part")); err != nil {
		t.Fatal(err)
	}
	select {
	case <-got:
	case e := <-end:
		t.Fatal(e.err)
	case <-time.After(5 * time.Second):
		t.Fatal("the destination did not get the upload")
	}
	return p, up, end
}

// destEnd is how a destination's read of the upload ended: the bytes
// after the first and the error, nil for the client's end (FIN).
type destEnd struct {
	n   int64
	err error
}

// write sends frames in one write of the connection: one TCP segment.
func (p *h2Peer) write(t *testing.T, frames func(fr *http2.Framer)) {
	t.Helper()
	var buf bytes.Buffer
	frames(http2.NewFramer(&buf, nil))
	p.wr.Lock()
	defer p.wr.Unlock()
	if _, err := p.c.Write(buf.Bytes()); err != nil {
		t.Fatal(err)
	}
}

// Niko up to 1.69.1 ends every upload over HTTP/2, the app's FIN after
// it as well as a reset, the same way (cronet's Cancel, naiveproxy's
// padded RST_STREAM): all its DATA, then in one write an empty padded DATA
// that ends the stream and RST_STREAM CANCEL. The node cannot tell its
// close from its reset, and takes it as the client's end: the destination
// reads all the upload, then its end (FIN), never a reset.
func TestH2CancelIsClientsEnd(t *testing.T) {
	p, up, ended := h2EndPeer(t)
	const n = 512 << 10
	if _, err := up.Write(make([]byte, n)); err != nil {
		t.Fatal(err)
	}
	p.write(t, func(fr *http2.Framer) {
		_ = fr.WriteDataPadded(1, true, nil, make([]byte, 38))
		_ = fr.WriteRSTStream(1, http2.ErrCodeCancel)
	})
	select {
	case e := <-ended:
		if e.err != nil || e.n != n {
			t.Fatalf("the destination read %d bytes of %d and %v, not all of them and the client's end", e.n, n, e.err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the destination's socket stayed open")
	}
}

// A genuine end of the upload over HTTP/2, with its last bytes or alone,
// padded or not, half-closes the tunnel: the destination reads its end.
func TestH2EndHalfCloses(t *testing.T) {
	for name, end := range map[string]func(fr *http2.Framer){
		"with data": func(fr *http2.Framer) { _ = fr.WriteData(1, true, []byte{0, 1, 0, 'x'}) },
		"empty":     func(fr *http2.Framer) { _ = fr.WriteData(1, true, nil) },
		"padded":    func(fr *http2.Framer) { _ = fr.WriteDataPadded(1, true, nil, make([]byte, 38)) },
	} {
		t.Run(name, func(t *testing.T) {
			p, _, ended := h2EndPeer(t)
			p.write(t, end)
			select {
			case e := <-ended:
				if e.err != nil {
					t.Fatalf("the destination read %v, not the client's end", e.err)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("the destination did not get the client's end")
			}
		})
	}
}
