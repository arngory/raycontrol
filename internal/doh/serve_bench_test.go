package doh

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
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

// discard is a ResponseWriter that keeps nothing but its header.
type discard struct {
	h    http.Header
	code int
}

func (d *discard) Header() http.Header         { return d.h }
func (d *discard) Write(b []byte) (int, error) { return len(b), nil }
func (d *discard) WriteHeader(code int)        { d.code = code }

// What the handler itself costs a query (the upstream answers in the
// process, at once), with 30,000 tokens: an accepted one by POST and by
// GET, a stranger's request (no token: the site's answer), and one with a
// token of the node's shape that is no token. Accepted is set, as rayd's
// pool sets it.
func BenchmarkServe(b *testing.B) {
	tokens := map[string]bool{}
	for i := range 30000 {
		tokens[tok(i)] = true
	}
	var accepted [16]byte
	h := &Handler{Tokens: func(context.Context) (map[string]bool, error) { return tokens, nil }, CacheFor: time.Hour,
		Upstreams: []string{"https://upstream.test/dns-query"}, HTTP: &http.Client{Transport: echoUpstream{}},
		Answer:   http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { notFound(w) }),
		Accepted: func(_ *http.Request, key [16]byte) { accepted = key }}
	msg := []byte{0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 1}
	pq := &tls.ConnectionState{CurveID: tls.X25519MLKEM768}
	good := tok(0x1234)
	for _, c := range []struct {
		name, method, path string
		code               int
	}{
		{"post", http.MethodPost, "/dns-query/" + good, http.StatusOK},
		{"get", http.MethodGet, "/dns-query/" + good + "?dns=" + base64.RawURLEncoding.EncodeToString(msg), http.StatusOK},
		{"stranger", http.MethodGet, "/", http.StatusNotFound},
		{"unknown", http.MethodPost, "/dns-query/" + tok(99999), http.StatusNotFound},
	} {
		b.Run(c.name, func(b *testing.B) {
			body := bytes.NewReader(msg)
			r := httptest.NewRequest(c.method, c.path, body)
			r.TLS = pq
			r.Header.Set("Content-Type", "application/dns-message")
			w := &discard{h: http.Header{}}
			h.ServeHTTP(w, r)
			code := w.code
			if code == 0 { // nothing written but the body: a 200
				code = http.StatusOK
			}
			if code != c.code {
				b.Fatalf("status %d, want %d", code, c.code)
			}
			b.ReportAllocs()
			for b.Loop() {
				body.Reset(msg)
				clear(w.h)
				h.ServeHTTP(w, r)
			}
		})
	}
	_ = accepted
}
