package dohconn

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"

	"github.com/arngory/raycontrol/internal/doh"
	"github.com/arngory/raycontrol/internal/site"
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

// dohHandler is a DoH handler that accepts testToken until set changes
// the tokens, its connections' promotion and revocation p's.
func dohHandler(t *testing.T, p *Pool) (h *doh.Handler, release func(), set func(tokens ...string)) {
	t.Helper()
	url, client, release := dohUpstream(t)
	var mu sync.Mutex
	tokens := map[string]bool{testToken: true}
	h = &doh.Handler{Tokens: func(context.Context) (map[string]bool, error) {
		mu.Lock()
		defer mu.Unlock()
		return tokens, nil
	}, Upstreams: []string{url}, HTTP: client, Accepted: p.Accepted, Revoked: p.Revoked}
	set = func(ts ...string) {
		m := map[string]bool{}
		for _, t := range ts {
			m[t] = true
		}
		mu.Lock()
		tokens = m
		mu.Unlock()
		h.Forget()
	}
	return h, release, set
}

// query is a DNS query of id over rt, with testToken (token) or without;
// it gives the status.
func query(rt http.RoundTripper, base string, id int, token bool) (int, error) {
	tok := ""
	if token {
		tok = testToken
	}
	return queryAs(rt, base, id, tok)
}

// tokenN is a token of the node's shape, numbered.
func tokenN(n int) string { return fmt.Sprintf("%08x-0000-4000-8000-000000000000", n) }

// queryAs is query with token ("" for none).
func queryAs(rt http.RoundTripper, base string, id int, token string) (int, error) {
	msg := []byte{byte(id >> 8), byte(id), 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 1}
	path := "/"
	if token != "" {
		path = "/dns-query/" + token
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
func h2Client(t testing.TB) *http.Transport {
	tr := &http.Transport{ForceAttemptHTTP2: true, TLSClientConfig: clientTLS("h2"), MaxConnsPerHost: 1}
	t.Cleanup(tr.CloseIdleConnections)
	return tr
}

func h3Client(t testing.TB, addr string) *http3.Transport {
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
			p := New(Sizes{Initials: 1000, Held: 1 << 30, Budget: 1 << 30, Handshakes: 100, Queue: 100, Promoted: 100}, nil)
			h, _, _ := dohHandler(t, p)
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
			// Its handshake's end is seen apart from the requests.
			eventually(t, "a stranger after requests without a token", func() bool {
				st := p.Stats()
				return st.Strangers == 1 && st.Promoted == 0 && st.Handshakes == 0
			})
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
	p := New(Sizes{Initials: 1000, Held: 1 << 30, Budget: 1 << 30, Handshakes: 100, Queue: 100, Promoted: 1}, nil)
	h, release, _ := dohHandler(t, p)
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
		p := New(Sizes{Initials: 1000, Held: 1 << 30, Budget: ConnHold, Handshakes: 100, Queue: 100, Promoted: 100}, nil)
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
			t.Fatalf("second: %v %+v", err, p.Stats())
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
		p := New(Sizes{Initials: 1000, Held: 1 << 30, Budget: H3Hold, Handshakes: 100, Queue: 100, Promoted: 100}, nil)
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
		// The idle close is an application close. Until the server has the
		// client's Finished, quic-go sends it in the Handshake space as well,
		// where RFC 9000 §10.2.3 turns it into a transport APPLICATION_ERROR
		// without its code and reason; the client may read that one first.
		var app *quic.ApplicationError
		var tr *quic.TransportError
		cause := context.Cause(first.Context())
		idle := errors.As(cause, &app) && app.Remote &&
			app.ErrorCode == quic.ApplicationErrorCode(http3.ErrCodeNoError) && app.ErrorMessage == "idle timeout"
		early := errors.As(cause, &tr) && tr.Remote && tr.ErrorCode == quic.ApplicationErrorErrorCode
		if !idle && !early {
			t.Errorf("closed with %v, want an idle close", cause)
		}
		eventually(t, "one stranger", func() bool { st := p.Stats(); return st.Strangers == 1 && st.Evicted == 1 })
	})
}

// readEnd waits for c's end, as its peer closes it: how long it took.
func readEnd(t *testing.T, c net.Conn, within time.Duration) time.Duration {
	t.Helper()
	start := time.Now()
	_ = c.SetReadDeadline(start.Add(within))
	_, _ = io.Copy(io.Discard, c)
	d := time.Since(start)
	if d >= within {
		t.Fatalf("not closed in %v", within)
	}
	return d
}

// placed is how many of p's connections have their place (fitLocked).
func placed(p *Pool) int {
	p.mu.Lock()
	defer p.mu.Unlock()
	n := 0
	for s := range p.chargedOf {
		if s.placed {
			n++
		}
	}
	return n
}

// Over TCP a newcomer without room waits to be accepted, its handshake not
// begun, and is accepted once a stranger is old enough to go; Sizes.Queue
// wait at most, each the pool's wait at most, and only past those is one
// closed.
func TestWaitQueue(t *testing.T) {
	const young = 300 * time.Millisecond
	t.Run("accepted when room comes", func(t *testing.T) {
		p := New(Sizes{Initials: 1000, Held: 1 << 30, Budget: ConnHold, Handshakes: 4, Queue: 4, Promoted: 10}, nil)
		p.young, p.queue = young, young
		addr := serveH2(t, p, http.NotFoundHandler())
		first, err := tls.Dial("tcp", addr, clientTLS("h2"))
		if err != nil {
			t.Fatal(err)
		}
		defer first.Close()
		// Placed, not only a stranger: its age counts from its place, a
		// step after it is counted, so a second queued in between waits
		// out its Young before the first is old enough to go.
		eventually(t, "a stranger placed", func() bool { return p.Stats().Strangers == 1 && placed(p) == 1 })
		start := time.Now()
		second, err := tls.Dial("tcp", addr, clientTLS("h2"))
		if err != nil {
			t.Fatalf("the second waited, then: %v", err)
		}
		defer second.Close()
		if d := time.Since(start); d < young/2 {
			t.Errorf("accepted after %v, with the first younger than %v", d, young)
		}
		readEnd(t, first, 5*time.Second)
		if st := p.Stats(); st.Strangers != 1 || st.Evicted != 1 || st.Refused != 0 {
			t.Errorf("%+v", st)
		}
	})
	t.Run("bounds", func(t *testing.T) {
		p := New(Sizes{Initials: 1000, Held: 1 << 30, Budget: 10 * ConnHold, Handshakes: 1, Queue: 2, Promoted: 10}, nil)
		p.young, p.queue = young, young
		addr := serveH2(t, p, http.NotFoundHandler())
		stalled := silentConn(t, addr) // the one handshake's place
		defer stalled.Close()
		eventually(t, "a handshake", func() bool { return p.Stats().Handshakes == 1 })
		var waiting []net.Conn
		start := time.Now()
		for range 2 {
			waiting = append(waiting, silentConn(t, addr))
		}
		eventually(t, "two waiting", func() bool { return p.Stats().Queued == 2 })
		over := silentConn(t, addr)
		if d := readEnd(t, over, 5*time.Second); d > young/2 {
			t.Errorf("past the queue closed after %v", d)
		}
		for _, c := range waiting {
			readEnd(t, c, 5*time.Second)
			if d := time.Since(start); d < young*2/3 {
				t.Errorf("one waiting closed after %v, before its time", d)
			}
		}
		if st := p.Stats(); st.Handshakes != 1 || st.Queued != 0 || st.Refused != 3 {
			t.Errorf("%+v", st)
		}
	})
}

// Past PerToken a token's oldest idle connection is closed; a token taken
// away closes its connections, at once those idle, one with a query in
// flight once it is answered.
func TestTokenConnections(t *testing.T) {
	p := New(Sizes{Initials: 1000, Held: 1 << 30, Budget: 1 << 30, Handshakes: 100, Queue: 100, Promoted: 100}, nil)
	h, release, set := dohHandler(t, p)
	base := "https://" + serveH2(t, p, h)
	busy := make(chan error, 1)
	go func() {
		code, err := query(h2Client(t), base, holdID, true)
		if err == nil && code != http.StatusOK {
			err = errors.New(http.StatusText(code))
		}
		busy <- err
	}()
	eventually(t, "the busy one promoted", func() bool { return p.Stats().Promoted == 1 })
	for i := range PerToken {
		if code, err := query(h2Client(t), base, i+2, true); err != nil || code != http.StatusOK {
			t.Fatalf("query %d: %d %v", i, code, err)
		}
		time.Sleep(10 * time.Millisecond)
	}
	if st := p.Stats(); st.Promoted != PerToken || st.Closed != 1 {
		t.Fatalf("past the token's cap: %+v", st)
	}
	set() // the token revoked
	eventually(t, "its idle ones closed", func() bool { st := p.Stats(); return st.Promoted == 1 && st.Closed == PerToken })
	release()
	if err := <-busy; err != nil {
		t.Fatalf("the query in flight: %v", err)
	}
	eventually(t, "the busy one closed", func() bool { st := p.Stats(); return st.Promoted == 0 && st.Closed == PerToken+1 })
}

// bigRequest is a GET with a header of n bytes (a cookie), on ctx.
func bigRequest(ctx context.Context, base string, n int) *http.Request {
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, base+"/dns-query/"+testToken+"?dns=AAABAAABAAAAAAAAA3d3dwdleGFtcGxlA2NvbQAAAQAB", nil)
	req.Header.Set("Cookie", strings.Repeat("c", n))
	return req
}

// Requests held on connections not promoted are priced: in the site's
// silent answer, and in doh's wait for its tokens. Requests of a few
// hundred bytes all stay held (the site's own bound is theirs); requests
// of 600 KiB of header each fit in D by the dozen, and those past it are
// aborted.
func TestHeldRequests(t *testing.T) {
	const budget = 16 << 20
	silent, err := site.Responder(site.AnswerSilent, "")
	if err != nil {
		t.Fatal(err)
	}
	gate := make(chan struct{})
	var once sync.Once
	t.Cleanup(func() { once.Do(func() { close(gate) }) })
	loaded := false
	var mu sync.Mutex
	waiting := &doh.Handler{ReloadTimeout: time.Minute, Tokens: func(ctx context.Context) (map[string]bool, error) {
		mu.Lock()
		first := !loaded
		loaded = true
		mu.Unlock()
		if !first {
			select {
			case <-gate:
			case <-ctx.Done():
			}
		}
		return map[string]bool{}, nil
	}}
	for name, inner := range map[string]http.Handler{"silent": silent, "await": waiting} {
		t.Run(name, func(t *testing.T) {
			p := New(Sizes{Initials: 1000, Held: budget, Budget: 1 << 30, Handshakes: 100, Queue: 100, Promoted: 100}, nil)
			var entered atomic.Int64 // big requests past the pool
			h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if len(r.Header.Get("Cookie")) > 1<<10 {
					entered.Add(1)
				}
				inner.ServeHTTP(w, r)
			})
			base := "https://" + serveH2(t, p, h)
			if name == "await" {
				// Loaded once, then forgotten: a token-shaped request waits.
				if code, err := query(h2Client(t), base, 1, true); err != nil || code != http.StatusNotFound {
					t.Fatalf("the first load: %d %v", code, err)
				}
				waiting.Forget()
			}
			ctx, cancel := context.WithCancel(context.Background())
			var wg sync.WaitGroup
			defer wg.Wait()
			defer cancel()
			send := func(tr http.RoundTripper, n, size int) {
				for range n {
					wg.Go(func() {
						if resp, err := tr.RoundTrip(bigRequest(ctx, base, size)); err == nil {
							resp.Body.Close()
						}
					})
				}
			}
			const small = 200
			send(h2Client(t), small, 100)
			eventually(t, "the small ones held", func() bool { return p.Stats().Held == small*RequestFloor })
			if st := p.Stats(); st.Aborted != 0 {
				t.Fatalf("small requests aborted: %+v", st)
			}
			const big, size = 20, 600 << 10
			fit := (budget - small*RequestFloor) / (2 * size)
			send(h2Client(t), big, size)
			eventually(t, "the big ones held or aborted", func() bool {
				return p.Stats().Aborted+entered.Load() == big && entered.Load() >= int64(fit)-1
			})
			if st := p.Stats(); st.Held > budget || st.Aborted < int64(big-fit-1) || st.Aborted > int64(big-fit+1) {
				t.Errorf("%+v, %d of the big ones held, %d fit", st, entered.Load(), fit)
			}
			cancel()
			wg.Wait()
			eventually(t, "nothing held", func() bool { return p.Stats().Held == 0 })
		})
	}
}

// Once its servers close, the pool holds nothing: HTTP/2 after Close,
// with a promoted connection, a stranger and a handshake in it; HTTP/3
// after its context ends, with a promoted connection and a stranger.
func TestStatsZero(t *testing.T) {
	zero := func(st Stats) bool {
		return st.Handshakes == 0 && st.Strangers == 0 && st.Promoted == 0 && st.Queued == 0 && st.Held == 0
	}
	t.Run("h2", func(t *testing.T) {
		p := New(Sizes{Initials: 1000, Held: 1 << 30, Budget: 1 << 30, Handshakes: 100, Queue: 100, Promoted: 100}, nil)
		h, _, _ := dohHandler(t, p)
		addr, stop := serveH2Stop(t, p, h)
		if code, err := query(h2Client(t), "https://"+addr, 1, true); err != nil || code != http.StatusOK {
			t.Fatal(code, err)
		}
		c, err := tls.Dial("tcp", addr, clientTLS("h2"))
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		s := silentConn(t, addr)
		defer s.Close()
		eventually(t, "all three", func() bool { st := p.Stats(); return st.Promoted == 1 && st.Strangers == 1 && st.Handshakes == 1 })
		stop()
		eventually(t, "nothing", func() bool { return zero(p.Stats()) })
	})
	t.Run("h3", func(t *testing.T) {
		p := New(Sizes{Initials: 1000, Held: 1 << 30, Budget: 1 << 30, Handshakes: 100, Queue: 100, Promoted: 100}, nil)
		h, _, _ := dohHandler(t, p)
		addr, stop := serveH3Stop(t, p, h)
		if code, err := query(h3Client(t, addr), "https://doh.test", 1, true); err != nil || code != http.StatusOK {
			t.Fatal(code, err)
		}
		c, err := quic.DialAddr(context.Background(), addr, clientTLS("h3"), &quic.Config{MaxIdleTimeout: 30 * time.Second})
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = c.CloseWithError(0, "") }()
		eventually(t, "both", func() bool { st := p.Stats(); return st.Promoted == 1 && st.Strangers == 1 })
		stop()
		eventually(t, "nothing", func() bool { return zero(p.Stats()) })
	})
}

// silentDoH is a DoH handler that accepts testToken and gives strangers the
// site's silent answer, its connections p's.
func silentDoH(t *testing.T, p *Pool) *doh.Handler {
	t.Helper()
	h, _, _ := dohHandler(t, p)
	silent, err := site.Responder(site.AnswerSilent, "")
	if err != nil {
		t.Fatal(err)
	}
	h.Answer = silent
	return h
}

// A request that declares trailers is priced at TrailersPrice, whatever
// its header's own bytes: the trailers' names, substrings of that header,
// keep it alive.
func TestTrailersPriced(t *testing.T) {
	const fit = 3
	p := New(Sizes{Initials: 1000, Held: fit * TrailersPrice, Budget: 1 << 30, Handshakes: 100, Queue: 100, Promoted: 100}, nil)
	base := "https://" + serveH2(t, p, silentDoH(t, p))
	tr := h2Client(t)
	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	defer wg.Wait()
	defer cancel()
	for range fit + 2 {
		wg.Go(func() {
			pr, pw := io.Pipe()
			defer pw.Close()
			req, _ := http.NewRequestWithContext(ctx, http.MethodPost, base+"/", pr)
			req.Trailer = http.Header{}
			for i := range 64 {
				req.Trailer.Set("X"+strings.Repeat("a", 2<<10)+fmt.Sprint(i), "")
			}
			if resp, err := tr.RoundTrip(req); err == nil {
				resp.Body.Close()
			}
		})
	}
	eventually(t, "three held, two aborted", func() bool {
		st := p.Stats()
		return st.Held == fit*TrailersPrice && st.Aborted == 2
	})
}

// A promoted connection's requests that are not accepted queries are
// priced as any: one valid token does not let MiB-headed requests to the
// silent answer through unpriced.
func TestPromotedRequestsPriced(t *testing.T) {
	const budget = 8 << 20
	p := New(Sizes{Initials: 1000, Held: budget, Budget: 1 << 30, Handshakes: 100, Queue: 100, Promoted: 100}, nil)
	base := "https://" + serveH2(t, p, silentDoH(t, p))
	tr := h2Client(t)
	if code, err := query(tr, base, 1, true); err != nil || code != http.StatusOK {
		t.Fatal(code, err)
	}
	if st := p.Stats(); st.Promoted != 1 || st.Held != 0 {
		t.Fatalf("after an accepted query: %+v", st)
	}
	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	defer wg.Wait()
	defer cancel()
	const size = 600 << 10
	for range 10 {
		wg.Go(func() {
			req, _ := http.NewRequestWithContext(ctx, http.MethodGet, base+"/dns-query/"+tokenN(99)+"?dns=AAAB", nil)
			req.Header.Set("Cookie", strings.Repeat("c", size))
			if resp, err := tr.RoundTrip(req); err == nil {
				resp.Body.Close()
			}
		})
	}
	eventually(t, "held to the budget, the rest aborted", func() bool {
		st := p.Stats()
		return st.Aborted > 0 && st.Held > budget-2*size-RequestFloor && st.Held <= budget
	})
}

// h3Dial connects over QUIC to addr, its connection closed at the test's
// end; nil when the dial fails.
func h3Dial(t *testing.T, addr string) *quic.Conn {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	c, err := quic.DialAddr(ctx, addr, clientTLS("h3"), &quic.Config{MaxIdleTimeout: 30 * time.Second})
	if err != nil {
		return nil
	}
	t.Cleanup(func() { _ = c.CloseWithError(0, "") })
	return c
}

// closedSoon reports whether c ends within d.
func closedSoon(c *quic.Conn, d time.Duration) bool {
	if c == nil {
		return true
	}
	select {
	case <-c.Context().Done():
		return true
	case <-time.After(d):
		return false
	}
}

// DoH3 with its strangers full: a newcomer takes the place of the oldest
// stranger Young old with no request in flight, one with a request in
// flight passed over; with none, the newcomer is closed at once. A
// promoted connection takes no stranger's place.
func TestH3PoolFull(t *testing.T) {
	p := New(Sizes{Initials: 1000, Held: 1 << 30, Budget: 2 * H3Hold, Handshakes: 100, Queue: 100, Promoted: 100}, nil)
	p.young = 300 * time.Millisecond
	h, _, _ := dohHandler(t, p)
	release := make(chan struct{})
	var once sync.Once
	free := func() { once.Do(func() { close(release) }) }
	defer free()
	addr, stop := serveH3Stop(t, p, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/hold" {
			<-release
			return
		}
		h.ServeHTTP(w, r)
	}))
	// a and b, through transports of their own (a holds a request).
	ta, tb := h3Client(t, addr), h3Client(t, addr)
	if code, err := query(ta, "https://doh.test", 1, false); err != nil || code != http.StatusNotFound {
		t.Fatal(code, err)
	}
	if code, err := query(tb, "https://doh.test", 1, false); err != nil || code != http.StatusNotFound {
		t.Fatal(code, err)
	}
	if st := p.Stats(); st.Strangers != 2 || st.Charge != 2*H3Hold {
		t.Fatalf("%+v", st)
	}
	// Both young: the newcomer is closed at once.
	if c := h3Dial(t, addr); !closedSoon(c, 5*time.Second) {
		t.Fatal("a newcomer with all strangers young is not closed")
	}
	eventually(t, "refused", func() bool { return p.Stats().Refused == 1 })
	// a with a request in flight, both old: b goes.
	go func() {
		req, _ := http.NewRequest(http.MethodGet, "https://doh.test/hold", nil)
		if resp, err := ta.RoundTrip(req); err == nil {
			resp.Body.Close()
		}
	}()
	time.Sleep(2 * p.young)
	c := h3Dial(t, addr)
	if c == nil || closedSoon(c, 200*time.Millisecond) {
		t.Fatal("no place for a newcomer with an old idle stranger")
	}
	eventually(t, "b closed for it, a (its request in flight) not", func() bool { st := p.Stats(); return st.Evicted == 1 && st.Strangers == 2 && st.Held > 0 })
	if code, err := query(tb, "https://doh.test", 2, false); err == nil && code == http.StatusNotFound {
		// b's transport dials anew: a place of its own, or refused.
		t.Log("b's transport connected again")
	}
	// c promoted: out of the strangers, room for one more.
	tc := h3Client(t, addr)
	time.Sleep(2 * p.young)
	if code, err := query(tc, "https://doh.test", 3, true); err != nil || code != http.StatusOK {
		t.Fatal(code, err)
	}
	eventually(t, "a promoted one", func() bool { return p.Stats().Promoted == 1 })
	// N dials with room for two: never more than two strangers, nor their price past D.
	for range 10 {
		h3Dial(t, addr)
		if st := p.Stats(); st.Strangers > 2 || st.Charge > 2*H3Hold {
			t.Fatalf("%+v", st)
		}
	}
	free()
	stop()
	eventually(t, "nothing", func() bool {
		st := p.Stats()
		return st.Strangers == 0 && st.Promoted == 0 && st.Charge == 0 && st.Held == 0
	})
}

// On a 512 MiB host's sizes two HTTP/2 strangers and one HTTP/3 one fit in
// D together: a device that opens DoH over both at a time, with an HTTP/2
// stranger younger than Young there, has its DoH3 connection.
func TestMixedStrangers(t *testing.T) {
	p := New(SizesOf(raydLimits(512<<20)), nil)
	h2addr := serveH2(t, p, http.NotFoundHandler())
	h3addr := serveH3(t, p, http.NotFoundHandler())
	for range 2 {
		c, err := tls.Dial("tcp", h2addr, clientTLS("h2"))
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
	}
	eventually(t, "two HTTP/2 strangers", func() bool { return p.Stats().Strangers == 2 })
	if c := h3Dial(t, h3addr); c == nil || closedSoon(c, 300*time.Millisecond) {
		t.Fatalf("DoH3 refused beside two young HTTP/2 strangers: %+v", p.Stats())
	}
	if st := p.Stats(); st.Strangers != 3 || st.Refused != 0 || st.Evicted != 0 {
		t.Errorf("%+v", st)
	}
}

// A DoH3 newcomer takes the place of busy strangers too, once none is
// idle: two HTTP/2 strangers that each hold a request in the silent answer
// do not keep D from it.
func TestH3EvictsBusy(t *testing.T) {
	p := New(Sizes{Initials: 1000, Held: 1 << 30, Budget: 2 * ConnHold, Handshakes: 100, Queue: 100, Promoted: 100}, nil)
	p.young = 200 * time.Millisecond
	silent, err := site.Responder(site.AnswerSilent, "")
	if err != nil {
		t.Fatal(err)
	}
	h2addr := serveH2(t, p, silent)
	h3addr := serveH3(t, p, http.NotFoundHandler())
	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	defer wg.Wait()
	defer cancel()
	for i := range 2 {
		tr := h2Client(t)
		wg.Go(func() {
			req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+h2addr+"/"+fmt.Sprint(i), nil)
			if resp, err := tr.RoundTrip(req); err == nil {
				resp.Body.Close()
			}
		})
	}
	eventually(t, "two busy strangers", func() bool { st := p.Stats(); return st.Strangers == 2 && st.Held == 2*RequestFloor })
	time.Sleep(2 * p.young)
	if c := h3Dial(t, h3addr); c == nil || closedSoon(c, 300*time.Millisecond) {
		t.Fatalf("DoH3 refused with only busy strangers old enough: %+v", p.Stats())
	}
	if st := p.Stats(); st.Evicted == 0 || st.Refused != 0 {
		t.Errorf("%+v", st)
	}
}

// packetList is a PacketConn that reads its packets in turn.
type packetList struct {
	net.PacketConn
	pkts [][]byte
}

func (l *packetList) ReadFrom(b []byte) (int, net.Addr, error) {
	if len(l.pkts) == 0 {
		return 0, nil, net.ErrClosed
	}
	n := copy(b, l.pkts[0])
	l.pkts = l.pkts[1:]
	return n, &net.UDPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 443}, nil
}

// packet is a datagram of n bytes beginning with head.
func packet(n int, head ...byte) []byte {
	b := make([]byte, n)
	copy(b, head)
	return b
}

// Past its tokens Initials drops only Initials of 1200 bytes and more, v1
// and v2; a shorter Initial, a Handshake packet, a short header and any
// other version go in.
func TestInitialsBucket(t *testing.T) {
	p := New(Sizes{Initials: 2}, nil)
	v1 := []byte{0xc0, 0, 0, 0, 1}
	v2 := []byte{0xd0, 0x6b, 0x33, 0x43, 0xcf}
	in := [][]byte{
		packet(1250, v1...), packet(1250, v2...), // the two tokens
		packet(1250, v1...),                  // dropped
		packet(1300, 0x40),                   // a short header
		packet(1300, 0xe0, 0, 0, 0, 1),       // a Handshake packet
		packet(1100, v1...),                  // a short Initial
		packet(1250, 0xd0, 0, 0, 0, 1),       // v1's 0-RTT
		packet(1250, v2...),                  // dropped
		packet(1250, 0xc0, 0xfa, 0xce, 0, 1), // another version
	}
	c := p.Initials(&packetList{pkts: in})
	var got []int
	buf := make([]byte, 2048)
	for {
		n, _, err := c.ReadFrom(buf)
		if err != nil {
			break
		}
		got = append(got, n<<8|int(buf[0]))
	}
	want := []int{1250<<8 | 0xc0, 1250<<8 | 0xd0, 1300<<8 | 0x40, 1300<<8 | 0xe0, 1100<<8 | 0xc0, 1250<<8 | 0xd0, 1250<<8 | 0xc0}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("read %x, want %x", got, want)
	}
	if st := p.Stats(); st.Dropped != 2 {
		t.Errorf("%+v", st)
	}
}

// A flood of first Initials from one socket: past Sizes.Initials and what
// comes back of them in the window they are dropped, and the connections
// quic-go makes before its accept stay within them. A client then
// connects through the bucket by sending its Initials again once tokens
// come back.
func TestInitialsFlood(t *testing.T) {
	const tokens, flood = 10, 60
	p := New(Sizes{Initials: tokens, Held: 1 << 30, Budget: 1 << 30, Handshakes: 100, Queue: 100, Promoted: 100}, nil)
	addr := serveH3(t, p, http.NotFoundHandler())
	raddr, _ := net.ResolveUDPAddr("udp", addr)
	hellos := firstInitials(t, flood)
	from, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer from.Close()
	start := time.Now()
	for _, h := range hellos {
		if _, err := from.WriteTo(h, raddr); err != nil {
			t.Fatal(err)
		}
	}
	eventually(t, "the flood read", func() bool { return p.Stats().Dropped > 0 })
	time.Sleep(100 * time.Millisecond)
	back := int(time.Since(start).Seconds()*tokens/initialWindow.Seconds()) + 1
	if st := p.Stats(); int(flood-st.Dropped) > tokens+back {
		t.Fatalf("%d Initials let in of %d, more than %d tokens and %d come back: %+v", flood-st.Dropped, flood, tokens, back, st)
	}
	before := p.Stats().Dropped
	if c := h3Dial(t, addr); c == nil {
		t.Fatalf("no connection through the bucket: %+v", p.Stats())
	}
	if st := p.Stats(); st.Dropped == before {
		t.Errorf("the client's Initials were not dropped: the bucket was not empty (%+v)", st)
	}
}
