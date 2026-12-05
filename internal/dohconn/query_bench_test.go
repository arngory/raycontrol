package dohconn

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/arngory/raycontrol/internal/doh"
)

// echoUpstream is an upstream resolver in the process: it answers a query
// with itself, no network in between.
type echoUpstream struct{}

func (echoUpstream) RoundTrip(r *http.Request) (*http.Response, error) {
	b, err := io.ReadAll(r.Body)
	if err != nil {
		return nil, err
	}
	return &http.Response{StatusCode: http.StatusOK, Status: "200 OK", Header: http.Header{"Content-Type": {"application/dns-message"}},
		Body: io.NopCloser(bytes.NewReader(b)), ContentLength: int64(len(b)), Request: r}, nil
}

// benchSizes leave room for everything: the benchmarks measure the way,
// not the bounds.
var benchSizes = Sizes{Initials: 1 << 20, Held: 1 << 40, Budget: 1 << 40, Handshakes: 1000, Queue: 1000, Promoted: 1000}

// A query on a promoted connection, over loopback, HTTP/2 and HTTP/3, as
// rayd serves them (the pool's Handler around doh.Handler, Accepted and
// Revoked the pool's), the upstream in the process: one at a time, and
// GOMAXPROCS at once on the one connection (go test -cpu 1,4,8).
func BenchmarkPromotedQuery(b *testing.B) {
	for _, proto := range []string{"h2", "h3"} {
		p := New(benchSizes, nil)
		h := &doh.Handler{Tokens: func(context.Context) (map[string]bool, error) { return map[string]bool{testToken: true}, nil },
			Upstreams: []string{"https://upstream.test/dns-query"}, HTTP: &http.Client{Transport: echoUpstream{}},
			Accepted: p.Accepted, Revoked: p.Revoked}
		var rt http.RoundTripper
		var base string
		if proto == "h2" {
			base, rt = "https://"+serveH2(b, p, h), h2Client(b)
		} else {
			base, rt = "https://doh.test", h3Client(b, serveH3(b, p, h))
		}
		if code, err := query(rt, base, 1, true); err != nil || code != http.StatusOK {
			b.Fatalf("%s: %d %v", proto, code, err)
		}
		if st := p.Stats(); st.Promoted != 1 {
			b.Fatalf("%s: %+v", proto, st)
		}
		b.Run(proto+"/serial", func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				if code, err := query(rt, base, 2, true); err != nil || code != http.StatusOK {
					b.Fatalf("%d %v", code, err)
				}
			}
		})
		b.Run(proto+"/parallel", func(b *testing.B) {
			b.ReportAllocs()
			b.RunParallel(func(pb *testing.PB) {
				for pb.Next() {
					if code, err := query(rt, base, 2, true); err != nil || code != http.StatusOK {
						b.Errorf("%d %v", code, err)
						return
					}
				}
			})
		})
	}
}

// What the pool's Handler adds to a query on a promoted HTTP/2 connection,
// the query accepted (Accepted) and its answer written, no connection
// under it: serial and from GOMAXPROCS goroutines at once (one
// connection, its streams).
func BenchmarkPoolHandler(b *testing.B) {
	p := New(benchSizes, nil)
	c := &entry{p: p, price: ConnHold, class: handshaking, close: func() {}}
	p.mu.Lock()
	p.handshakes++
	p.mu.Unlock()
	if !c.handshaken() {
		b.Fatal("no place")
	}
	key := doh.Key(testToken)
	c.promote(key)
	h := p.Handler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p.Accepted(r, key)
		w.WriteHeader(http.StatusOK)
	}))
	r := httptest.NewRequest(http.MethodPost, "/dns-query/"+testToken, nil)
	r = r.WithContext(context.WithValue(r.Context(), connKey{}, c))
	b.Run("serial", func(b *testing.B) {
		w := httptest.NewRecorder()
		b.ReportAllocs()
		for b.Loop() {
			h.ServeHTTP(w, r)
		}
	})
	b.Run("parallel", func(b *testing.B) {
		b.ReportAllocs()
		b.RunParallel(func(pb *testing.PB) {
			w := httptest.NewRecorder()
			for pb.Next() {
				h.ServeHTTP(w, r)
			}
		})
	})
	if st := p.Stats(); st.Held != 0 || st.Promoted != 1 {
		b.Fatalf("%+v", st)
	}
}

// A connection's promotion at its first accepted query, its token new,
// with promoted connections of other tokens already: a 4 GiB host's 258
// (SizesOf), all but one place taken, and its end.
func BenchmarkPromote(b *testing.B) {
	sizes := benchSizes
	sizes.Promoted = 258
	p := New(sizes, nil)
	newConn := func() *entry {
		c := &entry{p: p, price: ConnHold, class: handshaking, close: func() {}}
		p.mu.Lock()
		p.handshakes++
		p.mu.Unlock()
		if !c.handshaken() {
			b.Fatal("no place")
		}
		return c
	}
	for i := range sizes.Promoted - 1 {
		newConn().promote(doh.Key(tokenN(i)))
	}
	key := doh.Key(tokenN(1 << 20))
	b.ReportAllocs()
	for b.Loop() {
		c := newConn()
		c.promote(key)
		c.gone()
	}
	if st := p.Stats(); st.Promoted != sizes.Promoted-1 || st.Closed != 0 {
		b.Fatalf("%+v", st)
	}
}
