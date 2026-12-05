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
	"testing"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"

	"github.com/arngory/raycontrol/internal/site"
)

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
				users := filepath.Join(t.TempDir(), "users.json")
				writeUsers(t, users, "secret-one")
				answer, _ := site.Responder(site.Answer404, "")
				var d net.Dialer
				h := &Server{Users: &Users{Path: users}, Answer: answer, Dial: d.DialContext, Log: slog.New(slog.DiscardHandler)}
				_, rt := serveOver(t, h)
				tr := rt.(*http3.Transport)
				addr, end := endingDestination(t, true)

				ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
				defer cancel()
				tlsConf := tr.TLSClientConfig.Clone()
				tlsConf.NextProtos = []string{http3.NextProtoH3}
				qc, err := tr.Dial(ctx, "", tlsConf, tr.QUICConfig)
				if err != nil {
					t.Fatal(err)
				}
				defer qc.CloseWithError(0, "")
				rs, err := tr.NewClientConn(qc).OpenRequestStream(ctx)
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
				s := ClientStream(rs, rs)
				got := make([]byte, 5)
				if _, err := io.ReadFull(s, got); err != nil || string(got) != "hello" {
					t.Fatalf("read %q %v", got, err)
				}
				reset(h, end)

				// The read sees the node's RESET_STREAM.
				start := time.Now()
				_, err = io.ReadAll(s)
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
