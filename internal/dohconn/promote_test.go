package dohconn

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"

	"github.com/arngory/raycontrol/internal/doh"
)

const testToken = "00000001-0000-4000-8000-000000000000"

// holdID is the ID of a DNS message the upstream holds until released.
const holdID = 0xbeef

// dohUpstream is an upstream resolver that answers a query with itself,
// and holds one of holdID until release is closed.
func dohUpstream(t *testing.T) (url string, client *http.Client, release func()) {
	t.Helper()
	gate := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		if len(b) >= 2 && int(b[0])<<8|int(b[1]) == holdID {
			<-gate
		}
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(b)
	}))
	var once sync.Once
	release = func() { once.Do(func() { close(gate) }) }
	t.Cleanup(func() {
		release()
		srv.Close()
	})
	return srv.URL, srv.Client(), release
}

// dohHandler is a DoH handler that accepts testToken, its connections'
// promotion p's.
func dohHandler(t *testing.T, p *Pool) (*doh.Handler, func()) {
	t.Helper()
	url, client, release := dohUpstream(t)
	h := &doh.Handler{Tokens: func(context.Context) (map[string]bool, error) { return map[string]bool{testToken: true}, nil },
		Upstreams: []string{url}, HTTP: client, Accepted: p.Accepted}
	return h, release
}

// query is a DNS query of id over rt, with testToken (token) or without;
// it gives the status.
func query(rt http.RoundTripper, base string, id int, token bool) (int, error) {
	msg := []byte{byte(id >> 8), byte(id), 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 1}
	path := "/"
	if token {
		path = "/dns-query/" + testToken
	}
	req, _ := http.NewRequest(http.MethodPost, base+path, bytes.NewReader(msg))
	req.Header.Set("Content-Type", "application/dns-message")
	resp, err := rt.RoundTrip(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	if resp.StatusCode == http.StatusOK && !bytes.Equal(b, msg) {
		return 0, errors.New("not the upstream's answer")
	}
	return resp.StatusCode, nil
}

// h2Client is an HTTP/2 client: one connection, its requests on it.
func h2Client(t *testing.T) *http.Transport {
	tr := &http.Transport{ForceAttemptHTTP2: true, TLSClientConfig: clientTLS("h2")}
	t.Cleanup(tr.CloseIdleConnections)
	return tr
}

func h3Client(t *testing.T, addr string) *http3.Transport {
	tr := &http3.Transport{TLSClientConfig: clientTLS("h3"), QUICConfig: &quic.Config{MaxIdleTimeout: 30 * time.Second},
		Dial: func(ctx context.Context, _ string, tlsConf *tls.Config, conf *quic.Config) (*quic.Conn, error) {
			return quic.DialAddrEarly(ctx, addr, tlsConf, conf)
		}}
	t.Cleanup(func() { _ = tr.Close() })
	return tr
}

// A connection stays a stranger through requests without a token, and is
// promoted at its first accepted query, over HTTP/2 with several queries
// on it at once and over HTTP/3.
func TestPromotion(t *testing.T) {
	for _, proto := range []string{"h2", "h3"} {
		t.Run(proto, func(t *testing.T) {
			p := New(Sizes{Budget: 1 << 30, Handshakes: 100, Promoted: 100}, nil)
			h, _ := dohHandler(t, p)
			var rt http.RoundTripper
			var base string
			if proto == "h2" {
				base, rt = "https://"+serveH2(t, p, h), h2Client(t)
			} else {
				addr := serveH3(t, p, h)
				base, rt = "https://doh.test", h3Client(t, addr)
			}
			for range 3 {
				if code, err := query(rt, base, 1, false); err != nil || code != http.StatusNotFound {
					t.Fatalf("a stranger's request: %d %v", code, err)
				}
			}
			if st := p.Stats(); st.Strangers != 1 || st.Promoted != 0 {
				t.Fatalf("after requests without a token: %+v", st)
			}
			var wg sync.WaitGroup
			for i := range 8 {
				wg.Go(func() {
					if code, err := query(rt, base, i+2, true); err != nil || code != http.StatusOK {
						t.Errorf("a query: %d %v", code, err)
					}
				})
			}
			wg.Wait()
			if st := p.Stats(); st.Strangers != 0 || st.Promoted != 1 || st.Handshakes != 0 {
				t.Fatalf("after queries: %+v", st)
			}
			// Promoted for good: a stranger's request on it changes nothing.
			if code, err := query(rt, base, 1, false); err != nil || code != http.StatusNotFound {
				t.Fatalf("a request without a token: %d %v", code, err)
			}
			if st := p.Stats(); st.Strangers != 0 || st.Promoted != 1 {
				t.Fatalf("%+v", st)
			}
		})
	}
}

// Past Sizes.Promoted a connection with an accepted query in flight is not
// closed: its query is answered. Once it is idle and the oldest, the next
// promotion closes it.
func TestPromotedInFlight(t *testing.T) {
	p := New(Sizes{Budget: 1 << 30, Handshakes: 100, Promoted: 1}, nil)
	h, release := dohHandler(t, p)
	addr := serveH2(t, p, h)
	base := "https://" + addr
	a := h2Client(t)
	held := make(chan error, 1)
	go func() {
		code, err := query(a, base, holdID, true)
		if err == nil && code != http.StatusOK {
			err = errors.New(http.StatusText(code))
		}
		held <- err
	}()
	eventually(t, "a promoted", func() bool { return p.Stats().Promoted == 1 })
	if code, err := query(h2Client(t), base, 2, true); err != nil || code != http.StatusOK {
		t.Fatalf("b: %d %v", code, err)
	}
	if st := p.Stats(); st.Promoted != 2 || st.Closed != 0 {
		t.Fatalf("a busy: %+v", st)
	}
	release()
	if err := <-held; err != nil {
		t.Fatalf("a's query in flight: %v", err)
	}
	// a idle now, and the oldest: c's promotion closes it.
	if code, err := query(h2Client(t), base, 3, true); err != nil || code != http.StatusOK {
		t.Fatalf("c: %d %v", code, err)
	}
	eventually(t, "a closed", func() bool { st := p.Stats(); return st.Closed == 1 && st.Promoted == 2 })
}

// A stranger that goes for a newcomer is closed: over HTTP/2 its socket,
// over HTTP/3 as an idle connection is closed.
func TestEvictionCloses(t *testing.T) {
	t.Run("h2", func(t *testing.T) {
		p := New(Sizes{Budget: ConnHold, Handshakes: 100, Promoted: 100}, nil)
		p.young = 0
		addr := serveH2(t, p, http.NotFoundHandler())
		first, err := tls.Dial("tcp", addr, clientTLS("h2"))
		if err != nil {
			t.Fatal(err)
		}
		defer first.Close()
		eventually(t, "a stranger", func() bool { return p.Stats().Strangers == 1 })
		second, err := tls.Dial("tcp", addr, clientTLS("h2"))
		if err != nil {
			t.Fatal(err)
		}
		defer second.Close()
		_ = first.SetReadDeadline(time.Now().Add(10 * time.Second))
		_, _ = io.Copy(io.Discard, first) // the server's frames, then its close
		var ne net.Error
		if _, err := first.Read(make([]byte, 1)); errors.As(err, &ne) && ne.Timeout() {
			t.Fatal("the first stranger is not closed")
		}
		if st := p.Stats(); st.Strangers != 1 || st.Evicted != 1 {
			t.Errorf("%+v", st)
		}
	})
	t.Run("h3", func(t *testing.T) {
		p := New(Sizes{Budget: H3Hold, Handshakes: 100, Promoted: 100}, nil)
		p.young = 0
		addr := serveH3(t, p, http.NotFoundHandler())
		dial := func() *quic.Conn {
			c, err := quic.DialAddr(context.Background(), addr, clientTLS("h3"), &quic.Config{MaxIdleTimeout: 30 * time.Second})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = c.CloseWithError(0, "") })
			return c
		}
		first := dial()
		eventually(t, "a stranger", func() bool { return p.Stats().Strangers == 1 })
		dial()
		select {
		case <-first.Context().Done():
		case <-time.After(10 * time.Second):
			t.Fatal("the first stranger is not closed")
		}
		var app *quic.ApplicationError
		if cause := context.Cause(first.Context()); !errors.As(cause, &app) || !app.Remote ||
			app.ErrorCode != quic.ApplicationErrorCode(http3.ErrCodeNoError) || app.ErrorMessage != "idle timeout" {
			t.Errorf("closed with %v, want an idle close", cause)
		}
		eventually(t, "one stranger", func() bool { st := p.Stats(); return st.Strangers == 1 && st.Evicted == 1 })
	})
}
