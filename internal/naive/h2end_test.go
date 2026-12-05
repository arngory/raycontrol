package naive

import (
	"bytes"
	"errors"
	"io"
	"log/slog"
	"net"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"golang.org/x/net/http2"

	"github.com/arngory/raycontrol/internal/site"
)

// h2EndPeer is a bare HTTP/2 client with a tunnel open on stream 1 to a
// destination that has read "part" of it and then reads what comes until
// its end: the error it ended with (nil for a FIN) comes on ended.
func h2EndPeer(t *testing.T) (p *h2Peer, ended <-chan error) {
	t.Helper()
	users := filepath.Join(t.TempDir(), "users.json")
	writeUsersNamed(t, users, map[string]string{"pw": "u5-ab12"})
	answer, _ := site.Responder(site.Answer404, "")
	var d net.Dialer
	h := &Server{Users: &Users{Path: users}, Answer: answer, Dial: d.DialContext, Log: slog.New(slog.DiscardHandler)}
	end, got := make(chan error, 1), make(chan struct{})
	addr, _ := destination(t, func(c *net.TCPConn) {
		b := make([]byte, 4)
		if _, err := io.ReadFull(c, b); err != nil || string(b) != "part" {
			end <- errors.New("no upload")
			return
		}
		close(got)
		_, err := io.ReadAll(c)
		end <- err
	})
	p = newH2Peer(t, serveNaive(t, h))
	p.connect(t, 1, addr, "pw")
	eventually(t, "no answer to the CONNECT", func() bool { return p.statusOf(1) != "" })
	if s := p.statusOf(1); s != "200" {
		t.Fatalf("CONNECT: %s", s)
	}
	up := &paddedStream{w: &h2Data{p: p, stream: 1, room: 1 << 20}}
	if _, err := up.Write([]byte("part")); err != nil {
		t.Fatal(err)
	}
	select {
	case <-got:
	case err := <-end:
		t.Fatal(err)
	case <-time.After(5 * time.Second):
		t.Fatal("the destination did not get the upload")
	}
	return p, end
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

// cronet's reset of a tunnel over HTTP/2 (naiveproxy's padded RST_STREAM):
// an empty padded DATA with END_STREAM, then RST_STREAM CANCEL, in one
// write. The END_STREAM reaches the handler first, as the upload's end;
// it is the stream's reset all the same: the destination reads a reset,
// never an end that would make what came of the upload all of it.
func TestH2PaddedEndThenReset(t *testing.T) {
	p, ended := h2EndPeer(t)
	p.write(t, func(fr *http2.Framer) {
		_ = fr.WriteDataPadded(1, true, nil, make([]byte, 38))
		_ = fr.WriteRSTStream(1, http2.ErrCodeCancel)
	})
	select {
	case err := <-ended:
		if !errors.Is(err, syscall.ECONNRESET) {
			t.Fatalf("the destination read %v, not a reset", err)
		}
	case <-time.After(5 * time.Second):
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
			p, ended := h2EndPeer(t)
			p.write(t, end)
			select {
			case err := <-ended:
				if err != nil {
					t.Fatalf("the destination read %v, not the client's end", err)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("the destination did not get the client's end")
			}
		})
	}
}
