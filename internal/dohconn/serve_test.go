package dohconn

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/quic-go/quic-go"

	"github.com/arngory/raycontrol/internal/h3serve"
	"github.com/arngory/raycontrol/internal/site"
)

var testCertOnce = sync.OnceValues(func() (tls.Certificate, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "doh.test"}, DNSNames: []string{"doh.test"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, nil
})

func testCert(t *testing.T) tls.Certificate {
	t.Helper()
	c, err := testCertOnce()
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// clientTLS is a DoH client's handshake: X25519MLKEM768, as doh.Handler
// answers queries over it only.
func clientTLS(alpn ...string) *tls.Config {
	return &tls.Config{InsecureSkipVerify: true, //nolint:gosec // G402: the test's own server
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768}, NextProtos: alpn, ServerName: "doh.test"}
}

// serveH2 serves h over TLS as rayd serves DoH (cmd/rayd dohPooled): the
// site's HTTP server and TLS, the connections in p. It gives the address.
func serveH2(t *testing.T, p *Pool, h http.Handler) string {
	addr, _ := serveH2Stop(t, p, h)
	return addr
}

// serveH2Stop is serveH2 with the server's Close.
func serveH2Stop(t *testing.T, p *Pool, h http.Handler) (string, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	cert := testCert(t)
	srv := site.HTTPServer(p.Handler(h), site.IdleTimeout)
	srv.TLSConfig = site.TLSConfigFor(func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return &cert, nil })
	srv.ErrorLog = slog.NewLogLogger(slog.DiscardHandler, slog.LevelDebug)
	srv.ConnContext = p.ConnContext
	srv.TLSConfig = p.TLSConfig(srv.TLSConfig)
	done := make(chan error, 1)
	go func() { done <- srv.ServeTLS(p.Listener(ln), "", "") }()
	var once sync.Once
	stop := func() {
		once.Do(func() {
			_ = srv.Close()
			if err := <-done; !errors.Is(err, http.ErrServerClosed) {
				t.Errorf("ServeTLS: %v", err)
			}
		})
	}
	t.Cleanup(stop)
	return ln.Addr().String(), stop
}

// serveH3 serves h over HTTP/3 as rayd serves DoH3: the connections in p,
// its Initials too, windows that do not grow. It gives the address; stop
// ends the server (the test's end does too).
func serveH3(t *testing.T, p *Pool, h http.Handler) string {
	addr, _ := serveH3Stop(t, p, h)
	return addr
}

func serveH3Stop(t *testing.T, p *Pool, h http.Handler) (addr string, stop func()) {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	cert := testCert(t)
	o := h3serve.Options{Idle: time.Minute, MaxStreams: 100, PendingStreams: 16, MaxHeaderBytes: 16 << 10, Accept: p.AcceptH3,
		Ready: p.ReadyH3, ConnIDs: p.ConnIDs(nil),
		Window: func(*quic.Conn, <-chan struct{}, uint64) bool { return false }}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- h3serve.Serve(ctx, p.Packets(pc), func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return &cert, nil }, p.Handler(h), o)
	}()
	var once sync.Once
	stop = func() {
		once.Do(func() {
			cancel()
			if err := <-done; err != nil {
				t.Errorf("h3serve.Serve: %v", err)
			}
		})
	}
	t.Cleanup(stop)
	return pc.LocalAddr().String(), stop
}

// eventually waits up to 10 s for ok.
func eventually(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for end := time.Now().Add(10 * time.Second); !ok(); time.Sleep(5 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("%s: not in 10 s", what)
		}
	}
}
