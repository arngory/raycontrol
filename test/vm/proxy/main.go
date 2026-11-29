// Command proxy is the forward proxy of the local VM bench (test/vm): the
// VMs on the isolated bench network, which has no route out, fetch their
// packages through it. It listens on an address of the bench bridge alone,
// bound to the bridge (SO_BINDTODEVICE), takes clients from the bench
// network alone and goes to the hosts of its allowlist alone, at public
// addresses: CONNECT to port 443, GET and HEAD to port 80. It logs the
// method and host:port of each request, never a path.
//
//	proxy -listen 203.0.113.1:3128 -device rcbr0 -sources 203.0.113.0/24 \
//		-allow deb.debian.org,security.debian.org
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"
)

func main() {
	listen := flag.String("listen", "", "address:port to listen on: an address of the bench bridge, never a wildcard")
	device := flag.String("device", "", "interface the listener is bound to (SO_BINDTODEVICE)")
	sources := flag.String("sources", "", "comma-separated networks clients may come from")
	allow := flag.String("allow", "", "comma-separated host names the proxy goes to")
	maxConns := flag.Int("max-conns", 64, "client connections at once")
	flag.Parse()
	pol, err := newPolicy(*sources, *allow)
	if err != nil {
		log.Fatalf("proxy: %v", err)
	}
	if err := run(*listen, *device, pol, *maxConns); err != nil {
		log.Fatalf("proxy: %v", err)
	}
}

func run(listen, device string, pol *policy, maxConns int) error {
	ap, err := netip.ParseAddrPort(listen)
	if err != nil {
		return fmt.Errorf("-listen: %w", err)
	}
	if ap.Addr().IsUnspecified() {
		return errors.New("-listen: an address of the bench bridge, not a wildcard")
	}
	if device == "" {
		return errors.New("-device is required")
	}
	if maxConns < 1 {
		return errors.New("-max-conns must be at least 1")
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	ln, err := listenOn(ctx, listen, device)
	if err != nil {
		return fmt.Errorf("listen on %s (%s): %w", listen, device, err)
	}
	srv := &http.Server{
		Handler:           newProxy(pol, publicDialer(net.DefaultResolver)),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       60 * time.Second,
		// The server's own messages may carry request lines.
		ErrorLog: log.New(io.Discard, "", 0),
	}
	go func() {
		<-ctx.Done()
		sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(sctx)
	}()
	log.Printf("listening on %s (%s), %d allowed hosts", listen, device, len(pol.hosts))
	err = srv.Serve(newSourceListener(ln, pol, maxConns))
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

// sourceListener drops clients from outside the source networks, and those
// beyond maxConns, before a byte is read from them.
type sourceListener struct {
	net.Listener
	pol *policy
	sem chan struct{}
}

func newSourceListener(ln net.Listener, pol *policy, maxConns int) *sourceListener {
	return &sourceListener{Listener: ln, pol: pol, sem: make(chan struct{}, maxConns)}
}

func (l *sourceListener) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		if !l.pol.sourceOK(c.RemoteAddr().String()) {
			log.Printf("refused a client from outside the source networks")
			c.Close()
			continue
		}
		select {
		case l.sem <- struct{}{}:
		default:
			log.Printf("refused a client: %d connections already", cap(l.sem))
			c.Close()
			continue
		}
		return &countedConn{Conn: c, release: func() { <-l.sem }}, nil
	}
}

type countedConn struct {
	net.Conn
	once    sync.Once
	release func()
}

func (c *countedConn) Close() error {
	err := c.Conn.Close()
	c.once.Do(c.release)
	return err
}

func (c *countedConn) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return c.Conn.Close()
}

type dialFunc func(ctx context.Context, hostport string) (net.Conn, error)

// publicDialer resolves the host and dials its first public address that
// answers.
func publicDialer(r *net.Resolver) dialFunc {
	d := &net.Dialer{Timeout: 15 * time.Second, KeepAlive: 30 * time.Second}
	return func(ctx context.Context, hostport string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(hostport)
		if err != nil {
			return nil, err
		}
		addrs, err := r.LookupNetIP(ctx, "ip", host)
		if err != nil {
			return nil, err
		}
		last := errors.New("no public address")
		for _, a := range addrs {
			if !publicAddr(a) {
				continue
			}
			c, err := d.DialContext(ctx, "tcp", net.JoinHostPort(a.Unmap().String(), port))
			if err == nil {
				return c, nil
			}
			last = err
		}
		return nil, last
	}
}

type proxy struct {
	pol  *policy
	dial dialFunc
	rp   *httputil.ReverseProxy
}

func newProxy(pol *policy, dial dialFunc) *proxy {
	p := &proxy{pol: pol, dial: dial}
	p.rp = &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			u := *pr.In.URL
			pr.Out.URL = &u
			pr.Out.Host = ""
		},
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
				return p.dial(ctx, addr)
			},
			MaxIdleConns:          16,
			IdleConnTimeout:       30 * time.Second,
			ResponseHeaderTimeout: 60 * time.Second,
			DisableCompression:    true,
		},
		ErrorLog: log.New(io.Discard, "", 0),
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, _ error) {
			// The error names the URL, path and all: host:port alone.
			record("fail", r.Method, r.URL.Host, "upstream")
			w.WriteHeader(http.StatusBadGateway)
		},
	}
	return p
}

// record logs a request by its method and host:port, both quoted, and
// the verdict.
func record(verdict, method, target, why string) {
	if why != "" {
		why = ": " + why
	}
	log.Printf("%-5s %q %q%s", verdict, method, target, why) //nolint:gosec // G706: the client's values are quoted (%q)
}

func deny(w http.ResponseWriter, method, target, why string, code int) {
	record("deny", method, target, why)
	http.Error(w, why, code)
}

func (p *proxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodConnect:
		p.connect(w, r)
	case http.MethodGet, http.MethodHead:
		if r.URL.Scheme != "http" || r.URL.Host == "" {
			deny(w, r.Method, r.URL.Host, "absolute http:// URLs only", http.StatusBadRequest)
			return
		}
		target, err := p.pol.target(r.URL.Host, "80")
		if err != nil {
			deny(w, r.Method, r.URL.Host, err.Error(), http.StatusForbidden)
			return
		}
		r.URL.Host = target
		record("allow", r.Method, target, "")
		p.rp.ServeHTTP(w, r)
	default:
		deny(w, r.Method, r.URL.Host, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (p *proxy) connect(w http.ResponseWriter, r *http.Request) {
	target, err := p.pol.target(r.Host, "443")
	if err != nil {
		deny(w, r.Method, r.Host, err.Error(), http.StatusForbidden)
		return
	}
	hj, ok := w.(http.Hijacker)
	if !ok {
		deny(w, r.Method, target, "cannot tunnel", http.StatusInternalServerError)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	up, err := p.dial(ctx, target)
	cancel()
	if err != nil {
		record("fail", r.Method, target, "upstream")
		http.Error(w, "upstream", http.StatusBadGateway)
		return
	}
	c, brw, err := hj.Hijack()
	if err != nil {
		up.Close()
		return
	}
	// The header deadline of the server stays on a hijacked connection.
	_ = c.SetDeadline(time.Time{})
	record("allow", r.Method, target, "")
	if _, err := io.WriteString(c, "HTTP/1.1 200 Connection established\r\n\r\n"); err != nil {
		c.Close()
		up.Close()
		return
	}
	// What the client sent after the request line, before our answer.
	if n := brw.Reader.Buffered(); n > 0 {
		b, _ := brw.Peek(n)
		if _, err := up.Write(b); err != nil {
			c.Close()
			up.Close()
			return
		}
	}
	pipe(c, up)
}

// pipe copies both ways until both are done, or until 30 s after the first
// one is.
func pipe(a, b net.Conn) {
	done := make(chan struct{}, 2)
	cp := func(dst, src net.Conn) {
		_, _ = io.Copy(dst, src)
		if cw, ok := dst.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
		done <- struct{}{}
	}
	go cp(a, b)
	go cp(b, a)
	<-done
	select {
	case <-done:
	case <-time.After(30 * time.Second):
	}
	a.Close()
	b.Close()
}
