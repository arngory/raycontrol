package httpx

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"sync"
	"testing"
	"time"
)

func TestHTTPS(t *testing.T) {
	for _, c := range []struct{ hostport, path, want string }{
		{"[fe80::1%eth0]:8443", "/sub/v1", "https://[fe80::1%25eth0]:8443/sub/v1"},
		{"[fe80::1%25]:443", "", "https://[fe80::1%2525]:443"}, // a zone named "25"
		{"192.0.2.1:8443", "/sub/v1", "https://192.0.2.1:8443/sub/v1"},
		{"[2001:db8::1]:8443", "/sub/v1", "https://[2001:db8::1]:8443/sub/v1"},
		{"node.example:443", "", "https://node.example:443"},
	} {
		got := HTTPS(c.hostport, c.path)
		if got != c.want {
			t.Errorf("HTTPS(%q, %q) = %q, want %q", c.hostport, c.path, got, c.want)
		}
		u, err := url.Parse(got)
		if err != nil || u.Host != c.hostport || u.Path != c.path {
			t.Errorf("%q parses to host %q path %q, %v; want %q", got, u.Host, u.Path, err, c.hostport)
		}
	}
}

func TestWithoutZone(t *testing.T) {
	for in, want := range map[string]string{
		"[fe80::1%eth0]:443": "[fe80::1]:443",
		"[fe80::1%eth0]":     "[fe80::1]",
		"[2001:db8::1]:443":  "[2001:db8::1]:443",
		"192.0.2.1:443":      "192.0.2.1:443",
		"node.example:443":   "node.example:443",
		"node%2eexample:443": "node%2eexample:443",
		"":                   "",
		"[fe80::1%eth0:443":  "[fe80::1%eth0:443",
	} {
		if got := withoutZone(in); got != want {
			t.Errorf("withoutZone(%q) = %q, want %q", in, got, want)
		}
	}
}

// pipeListener hands the server the far ends of the client's pipes: no
// socket, so the zoned address is only ever a string.
type pipeListener struct {
	conns chan net.Conn
	done  chan struct{}
	once  sync.Once
}

func (l *pipeListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.conns:
		return c, nil
	case <-l.done:
		return nil, net.ErrClosed
	}
}

func (l *pipeListener) Close() error   { l.once.Do(func() { close(l.done) }); return nil }
func (l *pipeListener) Addr() net.Addr { return &net.TCPAddr{} }

type seen struct {
	mu                     sync.Mutex
	dial, sni, host, proto string
}

// TestZonedRequest: a request to a zoned address dials it with the zone,
// sends no SNI and no zone in the Host header, over HTTP/1.1 and HTTP/2,
// built with StripZone or sent through Zoneless as connect-go's are (Host
// set to the URL's). An address without a zone and a name go as before.
func TestZonedRequest(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	var s seen
	ln := &pipeListener{conns: make(chan net.Conn), done: make(chan struct{})}
	srv := &http.Server{
		Handler: http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
			s.mu.Lock()
			s.host, s.proto = r.Host, r.Proto
			s.mu.Unlock()
		}),
		TLSConfig: &tls.Config{
			MinVersion:   tls.VersionTLS13,
			Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}},
			GetConfigForClient: func(h *tls.ClientHelloInfo) (*tls.Config, error) {
				s.mu.Lock()
				s.sni = h.ServerName
				s.mu.Unlock()
				return nil, nil
			},
		},
		ReadHeaderTimeout: 5 * time.Second,
	}
	go func() { _ = srv.ServeTLS(ln, "", "") }()
	t.Cleanup(func() { _ = srv.Close() })

	client := func(h2 bool) *http.Client {
		return &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{
			TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS13, InsecureSkipVerify: true}, //nolint:gosec // G402: a test server
			DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
				s.mu.Lock()
				s.dial = addr
				s.mu.Unlock()
				c, far := net.Pipe()
				select {
				case ln.conns <- far:
					return c, nil
				case <-ctx.Done():
					return nil, errors.Join(ctx.Err(), c.Close(), far.Close())
				}
			},
			ForceAttemptHTTP2: h2,
		}}
	}
	for _, c := range []struct{ hostport, host, sni string }{
		{"[fe80::1%eth0]:8443", "[fe80::1]:8443", ""},
		{"192.0.2.1:8443", "192.0.2.1:8443", ""},
		{"[2001:db8::1]:8443", "[2001:db8::1]:8443", ""},
		{"node.example:8443", "node.example:8443", "node.example"},
	} {
		for _, h2 := range []bool{false, true} {
			for _, connectLike := range []bool{false, true} {
				hc := client(h2)
				req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, HTTPS(c.hostport, "/x"), nil)
				if err != nil {
					t.Fatalf("%s: %v", c.hostport, err)
				}
				var resp *http.Response
				if connectLike {
					req.Host = req.URL.Host
					resp, err = Zoneless{Doer: hc}.Do(req)
				} else {
					StripZone(req)
					resp, err = hc.Do(req)
				}
				if err != nil {
					t.Fatalf("%s h2 %v: %v", c.hostport, h2, err)
				}
				_ = resp.Body.Close()
				hc.CloseIdleConnections()
				wantProto := map[bool]string{false: "HTTP/1.1", true: "HTTP/2.0"}[h2]
				s.mu.Lock()
				if s.dial != c.hostport || s.host != c.host || s.sni != c.sni || s.proto != wantProto {
					t.Errorf("%s h2 %v connect %v: dialled %q, Host %q, SNI %q, %s; want %q, %q, %q, %s", c.hostport, h2, connectLike,
						s.dial, s.host, s.sni, s.proto, c.hostport, c.host, c.sni, wantProto)
				}
				s.mu.Unlock()
			}
		}
	}
}
