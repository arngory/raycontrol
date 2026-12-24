package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/quic-go/quic-go"

	"github.com/arngory/raycontrol/internal/certfile"
	"github.com/arngory/raycontrol/internal/doh"
	"github.com/arngory/raycontrol/internal/dohconn"
	"github.com/arngory/raycontrol/internal/dohlink"
	"github.com/arngory/raycontrol/internal/logx"
	"github.com/arngory/raycontrol/internal/memlimit"
	"github.com/arngory/raycontrol/internal/nikoipc"
	"github.com/arngory/raycontrol/internal/render"
	"github.com/arngory/raycontrol/internal/roots"
	"github.com/arngory/raycontrol/internal/site"
)

// cmdDoH serves a DoH service (docs/spec/memory-v1.md §5): DoH and DoH3 on
// the connections and datagrams the front passes, with what rayd gives it
// over the control socket (internal/dohlink). It has no file: nothing is
// served until rayd has connected, and it goes on while rayd is away.
func cmdDoH(args []string) error {
	fs := flag.NewFlagSet("doh", flag.ExitOnError)
	var o dohOptions
	fs.StringVar(&o.socket, "socket", "", "SOCK_SEQPACKET socket the front passes connections to (niko-server IPC, mode fd)")
	fs.StringVar(&o.quicSocket, "quic-socket", "", "SOCK_SEQPACKET socket the front sends QUIC datagrams to (DoH3; IPC mode packet)")
	fs.StringVar(&o.control, "control", "", "unix socket where rayd says what to serve with, and which tokens are accepted")
	fs.IntVar(&o.frontUID, "front-uid", render.FrontUID, "UID of the niko-server front, the only peer accepted on its sockets")
	fs.IntVar(&o.raydUID, "rayd-uid", render.RaydUID, "UID of rayd, the only peer accepted on the control socket")
	fs.Parse(args)
	if o.socket == "" || o.quicSocket == "" || o.control == "" || fs.NArg() != 0 {
		return errors.New("doh needs -socket, -quic-socket and -control")
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return runDoH(ctx, o, logx.New(os.Stderr, slog.LevelInfo))
}

// dohOptions are a DoH process's sockets and their peers.
type dohOptions struct {
	socket, quicSocket, control string
	frontUID, raydUID           int
}

// runDoH is the DoH process until ctx ends.
func runDoH(ctx context.Context, o dohOptions, log *slog.Logger) error {
	// What DoH may hold of the process (spec/memory-v1.md §5, DoH). The
	// limits as memlimit.Start read them; read here when it did not run
	// (tests).
	limits := procMemory
	if limits == (memlimit.Limits{}) {
		limits = memlimit.Read(memlimit.System)
	}
	d := &dohServer{ctx: ctx, o: o, log: log, pool: dohconn.New(dohconn.SizesOf(limits), log), upstream: &rootedTransport{log: log}}
	link := &dohlink.Server{UID: o.raydUID, Apply: d.apply, Log: log}
	d.h = &doh.Handler{Tokens: link.Tokens, Answer: &d.answer, Log: log, HTTP: &http.Client{Timeout: 5 * time.Second, Transport: d.upstream},
		Accepted: d.pool.Accepted, Revoked: d.pool.Revoked}
	link.Forget = d.h.Forget
	defer func() { _ = d.apply(nil) }()

	// The control socket last: rayd's word is what starts the rest.
	if err := os.Remove(o.control); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: o.control, Net: "unix"})
	if err != nil {
		return err
	}
	if err := os.Chmod(o.control, 0o660); err != nil { //nolint:gosec // G302: rayd connects through the directory's group; the peer's UID is checked
		return errors.Join(err, ln.Close())
	}
	go func() {
		<-ctx.Done()
		_ = ln.Close()
	}()
	log.Info("doh waits for rayd", "control", o.control)
	return link.Serve(ln)
}

// dohServer is what a DoH process serves, as rayd last said.
type dohServer struct {
	ctx      context.Context
	o        dohOptions
	log      *slog.Logger
	pool     *dohconn.Pool
	h        *doh.Handler // forgets its tokens at every change
	upstream *rootedTransport
	answer   swapHandler // what strangers get, in mode

	mu   sync.Mutex
	mode string
	// certs is what the handshakes answer with, TCP and QUIC: cert's.
	certs       certfile.Holder
	chain, key  []byte
	srv         *http.Server       // nil: not serving
	h3          context.CancelFunc // nil: no DoH3
	reset, lkey []byte
	label       int
}

// apply serves with c as it runs: new handshakes get a new certificate, the
// open connections go on (spec/cert-pin-v1.md §6). A certificate that does
// not parse leaves the one in use, and is an error. nil: serve nothing.
func (d *dohServer) apply(c *dohlink.Config) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if c == nil {
		if d.srv != nil {
			_ = d.srv.Close()
			d.srv = nil
			d.log.Info("doh stopped")
		}
		d.stopH3()
		return nil
	}
	if err := d.upstream.trust(c.Roots); err != nil {
		return err
	}
	if c.Answer != d.mode {
		h, err := site.Responder(c.Answer, "")
		if err != nil {
			return err
		}
		// The connections that are open take it at their next request.
		d.answer.set(h)
		if d.mode != "" {
			d.log.Info("doh answer changed", "answer", c.Answer)
		}
		d.mode = c.Answer
	}
	if !bytes.Equal(c.Chain, d.chain) || !bytes.Equal(c.Key, d.key) {
		cert, err := tls.X509KeyPair(c.Chain, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: c.Key}))
		if err != nil {
			return fmt.Errorf("certificate: %w", err)
		}
		d.certs.Set(cert)
		d.chain, d.key = c.Chain, c.Key
		if d.srv != nil {
			d.log.Info("doh certificate reloaded")
		}
	}
	if d.srv == nil {
		// The front passes the sockets of the DoH name here (R2-15).
		ln, err := nikoipc.ListenFD(d.o.socket, d.o.frontUID, d.log)
		if err != nil {
			return err
		}
		srv := dohPooled(d.pool, d.h, d.certs.GetCertificate, d.log)
		go func() { _ = srv.ServeTLS(d.pool.Listener(ln), "", "") }()
		d.srv = srv
		d.log.Info("doh serving")
	}
	if d.h3 != nil && (!bytes.Equal(c.ResetKey, d.reset) || !bytes.Equal(c.LabelKey, d.lkey) || c.Label != d.label) {
		d.stopH3() // a database restored with other keys
	}
	if d.h3 == nil {
		if err := d.serveH3(c); err != nil {
			return err
		}
		d.reset, d.label, d.lkey = c.ResetKey, c.Label, c.LabelKey
	}
	return nil
}

// serveH3 serves DoH3: the same handler over QUIC, datagrams from the front
// (R3-5).
func (d *dohServer) serveH3(c *dohlink.Config) error {
	pc, err := nikoipc.ListenPacket(d.o.quicSocket, d.o.frontUID, d.log)
	if err != nil {
		return err
	}
	o := doh3Options(d.pool)
	if len(c.ResetKey) == len(quic.StatelessResetKey{}) {
		o.resetKey = (*quic.StatelessResetKey)(c.ResetKey)
	}
	if c.Label != 0 {
		if o.connIDs, err = connIDs(c.LabelKey, c.Label); err != nil {
			d.log.Warn("doh3: connection IDs without a label", "err", err)
		}
	}
	ctx, stop := context.WithCancel(d.ctx)
	d.h3 = stop
	go func() {
		if err := serveHTTP3(ctx, pc, d.certs.GetCertificate, d.pool.Handler(d.h), o); err != nil {
			d.log.Error("doh3", "err", err)
		}
	}()
	return nil
}

func (d *dohServer) stopH3() {
	if d.h3 != nil {
		d.h3()
		d.h3 = nil
	}
}

// rootedTransport asks the upstreams through the node's roots, as rayd gave
// them: the queries are the users', a root planted in the image's store must
// not read them.
type rootedTransport struct {
	log *slog.Logger
	mu  sync.Mutex
	pem []byte
	cur atomic.Pointer[http.Transport]
	// said is when a certificate was last said to be refused.
	said atomic.Int64
}

func (t *rootedTransport) trust(bundle []byte) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.cur.Load() != nil && bytes.Equal(bundle, t.pem) {
		return nil
	}
	certs, err := roots.ParsePEM(bundle)
	if err != nil {
		return fmt.Errorf("the node's roots: %w", err)
	}
	pool := x509.NewCertPool()
	for _, c := range certs {
		pool.AddCert(c)
	}
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: pool}
	if old := t.cur.Swap(tr); old != nil {
		old.CloseIdleConnections()
	}
	t.pem = bundle
	return nil
}

func (t *rootedTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	tr := t.cur.Load()
	if tr == nil {
		return nil, errors.New("no roots yet")
	}
	resp, err := tr.RoundTrip(r)
	if err != nil && roots.Verification(err) {
		// The upstream's name, never the query; once a minute.
		if now, last := time.Now().Unix(), t.said.Load(); now-last >= 60 && t.said.CompareAndSwap(last, now) {
			t.log.Warn("doh: the node's roots do not accept an upstream's certificate", "upstream", r.URL.Host, "err", err)
		}
	}
	return resp, err
}

// swapHandler serves with the handler it was last given.
type swapHandler struct{ h atomic.Pointer[http.Handler] }

func (s *swapHandler) set(h http.Handler) { s.h.Store(&h) }

func (s *swapHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	(*s.h.Load()).ServeHTTP(w, r)
}

// dohAnswer is what DoH answers whoever has no token, from its site's
// settings: the site's answer, as naive has it (internal/deploy), but an
// empty 404 for a site of pages, whose files are the site's own. Without
// it a site that answered 403 or nothing had a DoH name beside it that
// answered 404: told from the site, and from naive, without a token.
func dohAnswer(siteSettings string) (string, http.Handler) {
	var st struct {
		Answer string `json:"answer"`
	}
	_ = json.Unmarshal([]byte(siteSettings), &st)
	mode := st.Answer
	if mode == "" || mode == site.AnswerPages {
		mode = site.Answer404
	}
	h, err := site.Responder(mode, "")
	if err != nil {
		mode = site.Answer404
		h, _ = site.Responder(mode, "")
	}
	return mode, h
}

// dohHTTPServer is the HTTP/2 side of a DoH service: the site's TLS
// (site.TLSConfigFor: TLS 1.2 and 1.3, Go's groups, X25519MLKEM768 first)
// and the HTTP server every name of the node's address has
// (site.HTTPServer). Before v0.36.1 it took TLS 1.3 with X25519MLKEM768
// only, and a probe without ML-KEM told the name from the site's by the
// refusal; now the handler answers a query only over X25519MLKEM768
// (doh.Handler, site.PostQuantum), anything else as the site does.
func dohHTTPServer(h http.Handler, cert func(*tls.ClientHelloInfo) (*tls.Certificate, error), log *slog.Logger) *http.Server {
	srv := site.HTTPServer(h, site.IdleTimeout)
	srv.ErrorLog = slog.NewLogLogger(log.Handler(), slog.LevelDebug)
	srv.TLSConfig = site.TLSConfigFor(cert)
	return srv
}

// dohPooled is dohHTTPServer of h with its connections in pool: served
// on pool.Listener, each a stranger from its handshake (its place decided
// in it: pool.TLSConfig) until a query of its is accepted
// (doh.Handler.Accepted), its requests in flight known and priced.
func dohPooled(pool *dohconn.Pool, h http.Handler, cert func(*tls.ClientHelloInfo) (*tls.Certificate, error), log *slog.Logger) *http.Server {
	srv := dohHTTPServer(pool.Handler(h), cert, log)
	srv.ConnContext = pool.ConnContext
	srv.TLSConfig = pool.TLSConfig(srv.TLSConfig)
	return srv
}
