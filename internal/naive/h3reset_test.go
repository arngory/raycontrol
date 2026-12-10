package naive

import (
	"context"
	"encoding/base64"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"github.com/quic-go/quic-go/qlogwriter"

	"github.com/arngory/raycontrol/internal/site"
)

// h3Server is a naive server over HTTP/3, its destinations dialed.
func h3Server(t *testing.T) *Server {
	t.Helper()
	users := filepath.Join(t.TempDir(), "users.json")
	writeUsers(t, users, "secret-one")
	answer, _ := site.Responder(site.Answer404, "")
	var d net.Dialer
	return &Server{Users: &Users{Path: users}, Answer: answer, Dial: d.DialContext, Log: slog.New(slog.DiscardHandler)}
}

// h3Connect serves h over HTTP/3 and opens a tunnel to addr with a bare
// HTTP/3 client: its request stream, past the 200, to read and write
// and cancel each way as a client may.
func h3Connect(t *testing.T, h *Server, addr string) *http3.RequestStream {
	t.Helper()
	_, rs := h3Dial(t, h, addr, nil)
	return rs
}

// h3Dial is h3Connect with the client's connection, traced by trace
// when not nil.
func h3Dial(t *testing.T, h *Server, addr string, trace qlogwriter.Trace) (*quic.Conn, *http3.RequestStream) {
	t.Helper()
	_, rt := serveOver(t, h)
	tr := rt.(*http3.Transport)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	tlsConf := tr.TLSClientConfig.Clone()
	tlsConf.NextProtos = []string{http3.NextProtoH3}
	conf := tr.QUICConfig
	if trace != nil {
		conf = conf.Clone()
		conf.Tracer = func(context.Context, bool, quic.ConnectionID) qlogwriter.Trace { return trace }
	}
	qc, err := tr.Dial(ctx, "", tlsConf, conf)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = qc.CloseWithError(0, "") })
	rs, err := tr.NewClientConn(qc).OpenRequestStream(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	req, _ := http.NewRequest(http.MethodConnect, "https://naive.test", nil)
	req.Host = addr
	req.Header.Set("Padding", paddingHeader())
	req.Header.Set("Proxy-Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte("niko:secret-one")))
	if err := rs.SendRequestHeader(req); err != nil {
		t.Fatal(err)
	}
	if resp, err := rs.ReadResponse(); err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("CONNECT: %v %v", resp, err)
	}
	return qc, rs
}

// When the node resets an HTTP/3 stream on purpose, it resets both ways:
// RESET_STREAM of its side and STOP_SENDING of the client's, so that a
// client whose sending side is still open sees the reset on its read
// (cronet's read waits for STOP_SENDING too) and stops writing. Every such
// reset of a TCP tunnel is a handler aborted (http.ErrAbortHandler),
// which quic-go's server answers with CancelRead and CancelWrite: here a
// destination that resets and a tunnel evicted under pressure, the
// client's request stream open and its sending side never ended.
func TestH3ResetBothWays(t *testing.T) {
	for name, reset := range map[string]func(h *Server, end func()){
		"destination reset": func(_ *Server, end func()) { end() },
		"evicted": func(h *Server, _ func()) {
			h.mem.mu.Lock()
			var all []*tunnelMem
			for tm := range h.mem.all {
				all = append(all, tm)
			}
			h.mem.mu.Unlock()
			h.mem.evict(all)
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Run("h3", func(t *testing.T) {
				h := h3Server(t)
				addr, end := endingDestination(t, true)
				rs := h3Connect(t, h, addr)
				s := ClientStream(rs, rs)
				got := make([]byte, 5)
				if _, err := io.ReadFull(s, got); err != nil || string(got) != "hello" {
					t.Fatalf("read %q %v", got, err)
				}
				reset(h, end)

				// The read sees the node's RESET_STREAM.
				start := time.Now()
				_, err := io.ReadAll(s)
				var se *quic.StreamError
				if !errors.As(err, &se) || !se.Remote || se.ErrorCode != quic.StreamErrorCode(http3.ErrCodeInternalError) {
					t.Fatalf("the read ended with %v, not the node's reset", err)
				}
				if waited := time.Since(start); waited > 2*time.Second {
					t.Fatalf("the reset came %v late", waited)
				}
				// The writes see its STOP_SENDING: the sending side was never
				// ended, and the node asked for it to stop.
				for deadline := time.Now().Add(2 * time.Second); ; {
					_, err := rs.Write([]byte("x"))
					if errors.As(err, &se) {
						if !se.Remote || se.ErrorCode != quic.StreamErrorCode(http3.ErrCodeInternalError) {
							t.Fatalf("the write ended with %v, not the node's STOP_SENDING", err)
						}
						break
					}
					if err != nil {
						t.Fatalf("the write ended with %v", err)
					}
					if time.Now().After(deadline) {
						t.Fatal("no STOP_SENDING: the client's sending side was left open")
					}
					time.Sleep(10 * time.Millisecond)
				}
			})
		})
	}
}

// countingDestination counts what it reads of the upload into got, until
// its end: then how it ended comes on ended, and it sends late and
// closes.
func countingDestination(t *testing.T, got *atomic.Int64, late string) (addr string, ended <-chan destEnd) {
	t.Helper()
	end := make(chan destEnd, 1)
	addr, _ = destination(t, func(c *net.TCPConn) {
		n, err := io.Copy(countingWriter{got}, c)
		end <- destEnd{n, err}
		_, _ = c.Write([]byte(late))
	})
	return addr, end
}

type countingWriter struct{ n *atomic.Int64 }

func (w countingWriter) Write(b []byte) (int, error) {
	w.n.Add(int64(len(b)))
	return len(b), nil
}

// h3UploadCancelled is the code Niko up to 1.69.1 resets its streams with
// (cronet's Cancel: H3_REQUEST_CANCELLED).
const h3UploadCancelled = quic.StreamErrorCode(http3.ErrCodeRequestCanceled)

// Niko up to 1.69.1 ends every upload over HTTP/3, the app's FIN after it
// as well as a reset, the same way (cronet's Cancel): all its STREAM
// frames without a FIN, then STOP_SENDING and RESET_STREAM (0x10c, the
// final size all it sent). The node cannot tell its close from its reset,
// and takes it as the client's end: the destination reads all the upload,
// then its end (FIN), never a reset. quic-go's client queues the two
// frames back to back.
func TestH3CancelIsClientsEnd(t *testing.T) {
	t.Run("h3", func(t *testing.T) {
		h := h3Server(t)
		var got atomic.Int64
		addr, ended := countingDestination(t, &got, "")
		rs := h3Connect(t, h, addr)
		s := ClientStream(rs, rs)
		const n = 256 << 10
		if _, err := s.Write(make([]byte, n)); err != nil {
			t.Fatal(err)
		}
		eventually(t, "the destination did not get the upload", func() bool { return got.Load() == n })
		rs.CancelRead(h3UploadCancelled)
		rs.CancelWrite(h3UploadCancelled)
		select {
		case e := <-ended:
			if e.err != nil || e.n != n {
				t.Fatalf("the destination read %d bytes of %d and %v, not all of them and the client's end", e.n, n, e.err)
			}
		case <-time.After(10 * time.Second):
			t.Fatal("the destination's socket stayed open")
		}
	})
}

// A client that resets only its sending side over HTTP/3 (RESET_STREAM,
// no STOP_SENDING) ended its upload, as one that sends a FIN does: the
// destination reads the end (FIN), not a reset, and what it sends after
// still reaches the client, which reads the destination's end cleanly.
func TestH3ResetUploadIsClientsEnd(t *testing.T) {
	t.Run("h3", func(t *testing.T) {
		h := h3Server(t)
		var got atomic.Int64
		addr, ended := countingDestination(t, &got, "late")
		rs := h3Connect(t, h, addr)
		s := ClientStream(rs, rs)
		if _, err := s.Write([]byte("part")); err != nil {
			t.Fatal(err)
		}
		eventually(t, "the destination did not get the upload", func() bool { return got.Load() == 4 })
		rs.CancelWrite(h3UploadCancelled)
		select {
		case e := <-ended:
			if e.err != nil || e.n != 4 {
				t.Fatalf("the destination read %d bytes and %v, not the client's end", e.n, e.err)
			}
		case <-time.After(10 * time.Second):
			t.Fatal("the destination did not get the client's end")
		}
		rest, err := io.ReadAll(s)
		if err != nil || string(rest) != "late" {
			t.Fatalf("the client read %q and %v, not the destination's answer and its end", rest, err)
		}
	})
}
