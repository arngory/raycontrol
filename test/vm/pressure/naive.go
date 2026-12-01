package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"

	"github.com/arngory/raycontrol/internal/naive"
)

// naiveUser is one user's naive link, parsed: its password and server name.
type naiveUser struct{ password, sni string }

func parseNaiveLink(path string) (naiveUser, error) {
	s, err := readSecret(path)
	if err != nil {
		return naiveUser{}, err
	}
	u, err := url.Parse(s)
	if err != nil || u.Scheme != "naive+https" || u.User == nil {
		return naiveUser{}, fmt.Errorf("%s holds no naive+https link", path)
	}
	pw, _ := u.User.Password()
	sni := u.Query().Get("sni")
	if sni == "" {
		sni = u.Hostname()
	}
	if pw == "" || sni == "" {
		return naiveUser{}, fmt.Errorf("%s: a link without a password or a name", path)
	}
	return naiveUser{password: pw, sni: sni}, nil
}

// roots is the bench node's throwaway CA (-ca): the site's chain is
// checked against it.
var roots *x509.CertPool

func loadCA(path string) error {
	b, err := os.ReadFile(path) //nolint:gosec // G304: the operator's file
	if err != nil {
		return err
	}
	roots = x509.NewCertPool()
	if !roots.AppendCertsFromPEM(b) {
		return fmt.Errorf("%s holds no certificate", path)
	}
	return nil
}

func clientTLS(sni string, alpn ...string) *tls.Config {
	return &tls.Config{
		ServerName:       sni,
		RootCAs:          roots,
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768},
		NextProtos:       alpn,
	}
}

// naiveConn is one connection to naive: a transport that holds one.
type naiveConn struct {
	rt    http.RoundTripper
	close func()
}

func newNaiveConn(proto, addr, sni string, window, streams, rcvbuf int) naiveConn {
	if proto == "h3" {
		qc := &quic.Config{MaxIdleTimeout: 5 * time.Minute, KeepAlivePeriod: 20 * time.Second, MaxIncomingStreams: -1}
		if window > 0 {
			w, c := uint64(window), uint64(window*streams+(64<<10)) //nolint:gosec // G115: small numbers of the test
			qc.InitialStreamReceiveWindow, qc.MaxStreamReceiveWindow = w, w
			qc.InitialConnectionReceiveWindow, qc.MaxConnectionReceiveWindow = c, c
		}
		var qt *quic.Transport
		var mu sync.Mutex
		tr := &http3.Transport{TLSClientConfig: clientTLS(sni), QUICConfig: qc,
			Dial: func(ctx context.Context, _ string, tlsConf *tls.Config, conf *quic.Config) (*quic.Conn, error) {
				mu.Lock()
				defer mu.Unlock()
				if qt == nil {
					pc, err := udpSocket(ctx)
					if err != nil {
						return nil, err
					}
					qt = &quic.Transport{Conn: pc}
				}
				ua, err := net.ResolveUDPAddr("udp4", addr)
				if err != nil {
					return nil, err
				}
				return qt.DialEarly(ctx, ua, tlsConf, conf)
			}}
		return naiveConn{rt: tr, close: func() {
			_ = tr.Close()
			mu.Lock()
			if qt != nil {
				_ = qt.Close()
				_ = qt.Conn.Close()
			}
			mu.Unlock()
		}}
	}
	tr := &http.Transport{
		ForceAttemptHTTP2: true,
		MaxConnsPerHost:   1,
		DialTLSContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			c, err := dialer(rcvbuf, 0).DialContext(ctx, "tcp4", addr)
			if err != nil {
				return nil, err
			}
			tc := tls.Client(c, clientTLS(sni, "h2"))
			if err := tc.HandshakeContext(ctx); err != nil {
				_ = c.Close()
				return nil, err
			}
			return tc, nil
		},
	}
	if window > 0 {
		tr.HTTP2 = &http.HTTP2Config{MaxReceiveBufferPerStream: window, MaxReceiveBufferPerConnection: window * streams}
	}
	return naiveConn{rt: tr, close: tr.CloseIdleConnections}
}

// tally counts outcomes by a short name.
type tally struct {
	mu sync.Mutex
	m  map[string]int
}

func (t *tally) add(k string) {
	t.mu.Lock()
	if t.m == nil {
		t.m = map[string]int{}
	}
	t.m[k]++
	t.mu.Unlock()
}

func (t *tally) snapshot() map[string]int {
	t.mu.Lock()
	defer t.mu.Unlock()
	out := make(map[string]int, len(t.m))
	for k, v := range t.m {
		out[k] = v
	}
	return out
}

func (t *tally) String() string {
	s := t.snapshot()
	keys := make([]string, 0, len(s))
	for k := range s {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var b strings.Builder
	for _, k := range keys {
		fmt.Fprintf(&b, " %s=%d", k, s[k])
	}
	return b.String()
}

// errKind is a short name of an error of a tunnel, nothing of the
// request in it.
func errKind(err error) string {
	var h3err *http3.Error
	var se *quic.StreamError
	var ae *quic.ApplicationError
	var ie *quic.IdleTimeoutError
	switch s := err.Error(); {
	case errors.As(err, &h3err):
		return fmt.Sprintf("h3-%#x-remote=%v", uint64(h3err.ErrorCode), h3err.Remote)
	case errors.As(err, &se):
		return fmt.Sprintf("quic-stream-%#x-remote=%v", uint64(se.ErrorCode), se.Remote)
	case errors.As(err, &ae):
		return fmt.Sprintf("quic-app-%#x-remote=%v", uint64(ae.ErrorCode), ae.Remote)
	case errors.As(err, &ie):
		return "quic-idle"
	case strings.Contains(s, "INTERNAL_ERROR"):
		return "h2-rst-internal"
	case strings.Contains(s, "stream error"):
		return "h2-stream-error"
	case errors.Is(err, io.ErrClosedPipe):
		return "closed-pipe"
	case errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF):
		return "eof"
	case errors.Is(err, context.Canceled):
		return "canceled"
	case errors.Is(err, context.DeadlineExceeded), strings.Contains(s, "timeout"):
		return "timeout"
	case strings.Contains(s, "connection reset"):
		return "conn-reset"
	case strings.Contains(s, "GOAWAY"):
		return "goaway"
	}
	s := err.Error()
	if len(s) > 48 {
		s = s[:48]
	}
	return "other:" + strings.ReplaceAll(s, " ", "_")
}

type tunnel struct {
	body io.ReadCloser
	pw   *io.PipeWriter
}

func runNaive(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("naive", flag.ExitOnError)
	addr := fs.String("addr", "", "the node's address:443")
	links := fs.String("links", "", "comma-separated files, one naive+https link each (one user each)")
	proto := fs.String("proto", "h2", "h2 or h3")
	conns := fs.Int("conns", 4, "connections per user")
	streams := fs.Int("streams", 4, "tunnels per connection")
	target := fs.String("target", "", "the tunnels' destination, host:port on the bench")
	mode := fs.String("mode", "up", "up: upload without an end (the destination reads nothing); down: read nothing; read: read the download as fast as it comes")
	uot := fs.Bool("uot", false, "open a UoT stream first on each connection, held without a request (h2: the node's TCP_NOTSENT_LOWAT while it is there)")
	rate := fs.Float64("rate", 20, "new tunnels a second, per user")
	hold := fs.Duration("hold", 30*time.Second, "how long the tunnels stay after the last one opened")
	window := fs.Int("window", 0, "the client's receive window of a stream (down; 0: the library's)")
	after := fs.Bool("upload-after", false, "up: upload only once every CONNECT has its answer (HTTP/3: an upload fills the connection's window, and the next CONNECT's HEADERS wait behind it)")
	rcvbuf := fs.Int("rcvbuf", 0, "SO_RCVBUF of the client's TCP sockets (0: the kernel's)")
	ca := fs.String("ca", "", "the node's CA certificate (PEM)")
	_ = fs.Parse(args)
	if err := loadCA(*ca); err != nil {
		return err
	}
	if err := inBench(*addr); err != nil {
		return err
	}
	if err := inBench(*target); err != nil {
		return err
	}
	if *proto != "h2" && *proto != "h3" {
		return fmt.Errorf("-proto h2 or h3, not %q", *proto)
	}
	var users []naiveUser
	for _, f := range strings.Split(*links, ",") {
		u, err := parseNaiveLink(f)
		if err != nil {
			return err
		}
		users = append(users, u)
	}
	t0 := time.Now()
	var tried, ok, refused, upEnded, readBytes, uotOK atomic.Int64
	var readEnds tally
	var rates []float64
	var status, reqErr, upErr tally
	var mu sync.Mutex
	var open []tunnel
	var all []naiveConn
	defer func() {
		for _, c := range all {
			c.close()
		}
	}()
	line := func(phase string) {
		fmt.Fprintf(os.Stderr, "naive %s %s %s: tried %d, 200 %d, 429 %d, upload ended %d; status%s; errors%s; upload%s\n",
			*proto, elapsed(t0), phase, tried.Load(), ok.Load(), refused.Load(), upEnded.Load(), status.String(), reqErr.String(), upErr.String())
	}
	lctx, lstop := context.WithCancel(ctx)
	defer lstop()
	go every(lctx, 2*time.Second, func() { line("open") })
	if *mode == "read" {
		// The speed curve: Mbit/s of what the tunnels' readers took, a
		// second each.
		var last int64
		go every(lctx, time.Second, func() {
			n := readBytes.Load()
			mu.Lock()
			rates = append(rates, float64(n-last)*8/1e6)
			mu.Unlock()
			last = n
		})
	}

	var wg, asked sync.WaitGroup
	go1 := make(chan struct{})
	if !*after {
		close(go1)
	}
	chunk := make([]byte, 16<<10)
	var answered atomic.Int64
	open1 := func(u naiveUser, c naiveConn) {
		defer wg.Done()
		tried.Add(1)
		defer asked.Done()
		pr, pw := io.Pipe()
		req, _ := http.NewRequestWithContext(ctx, http.MethodConnect, "https://"+u.sni, pr)
		req.Host = *target
		req.Header.Set("Padding", naive.PaddingHeader())
		req.Header.Set("Proxy-Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte("niko:"+u.password)))
		resp, err := c.rt.RoundTrip(req)
		answered.Add(1)
		if err != nil {
			reqErr.add(errKind(err))
			_ = pw.Close()
			return
		}
		status.add(fmt.Sprint(resp.StatusCode))
		switch resp.StatusCode {
		case http.StatusOK:
			ok.Add(1)
		case http.StatusTooManyRequests:
			refused.Add(1)
			_ = resp.Body.Close()
			_ = pw.Close()
			return
		default:
			_ = resp.Body.Close()
			_ = pw.Close()
			return
		}
		mu.Lock()
		open = append(open, tunnel{body: resp.Body, pw: pw})
		mu.Unlock()
		if *mode == "read" {
			wg.Add(1)
			go func() {
				defer wg.Done()
				ps := naive.ClientStream(resp.Body, pw)
				buf := make([]byte, 64<<10)
				for {
					n, err := ps.Read(buf)
					readBytes.Add(int64(n))
					if err != nil {
						if ctx.Err() == nil && lctx.Err() == nil {
							readEnds.add(errKind(err))
						}
						return
					}
				}
			}()
		}
		if *mode == "up" {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-go1
				ps := naive.ClientStream(resp.Body, pw)
				for {
					if _, err := ps.Write(chunk); err != nil {
						if ctx.Err() == nil && lctx.Err() == nil {
							upEnded.Add(1)
							upErr.add(errKind(err))
						}
						return
					}
				}
			}()
		}
	}
	// Each user's tunnels in turn over its connections (round robin), at
	// rate a second, the users side by side.
	var uw sync.WaitGroup
	for _, u := range users {
		cs := make([]naiveConn, *conns)
		for i := range cs {
			cs[i] = newNaiveConn(*proto, *addr, u.sni, *window, *streams, *rcvbuf)
		}
		mu.Lock()
		all = append(all, cs...)
		mu.Unlock()
		if *uot {
			for _, c := range cs {
				pr, pw := io.Pipe()
				req, _ := http.NewRequestWithContext(ctx, http.MethodConnect, "https://"+u.sni, pr)
				req.Host = naive.UoTName + ":0"
				req.Header.Set("Padding", naive.PaddingHeader())
				req.Header.Set("Proxy-Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte("niko:"+u.password)))
				resp, err := c.rt.RoundTrip(req)
				if err != nil {
					reqErr.add("uot-" + errKind(err))
					continue
				}
				if resp.StatusCode == http.StatusOK {
					uotOK.Add(1)
				}
				mu.Lock()
				open = append(open, tunnel{body: resp.Body, pw: pw})
				mu.Unlock()
			}
		}
		uw.Add(1)
		go func() {
			defer uw.Done()
			tick := time.NewTicker(time.Duration(float64(time.Second) / *rate))
			defer tick.Stop()
			for s := 0; s < *streams; s++ {
				for _, c := range cs {
					select {
					case <-ctx.Done():
						return
					case <-tick.C:
					}
					wg.Add(1)
					asked.Add(1)
					go open1(u, c)
				}
			}
		}()
	}
	uw.Wait()
	line("all asked")
	if *after {
		done := make(chan struct{})
		go func() { asked.Wait(); close(done) }()
		select {
		case <-done:
		case <-time.After(30 * time.Second):
		}
		close(go1)
		line("uploads start")
	}
	select {
	case <-ctx.Done():
	case <-time.After(*hold):
	}
	line("held")
	lstop()
	// What is left: a read of each tunnel for 3 s says whether it is
	// still there (a timeout) or was reset.
	var alive, gone atomic.Int64
	var ends tally
	if *mode == "down" {
		mu.Lock()
		ts := append([]tunnel(nil), open...)
		mu.Unlock()
		var pg sync.WaitGroup
		for _, t := range ts {
			pg.Add(1)
			go func() {
				defer pg.Done()
				done := make(chan error, 1)
				go func() {
					buf := make([]byte, 64<<10)
					for {
						if _, err := t.body.Read(buf); err != nil {
							done <- err
							return
						}
					}
				}()
				select {
				case err := <-done:
					gone.Add(1)
					ends.add(errKind(err))
				case <-time.After(3 * time.Second):
					alive.Add(1)
				}
			}()
		}
		pg.Wait()
	}
	line("end")
	mu.Lock()
	curve := append([]float64(nil), rates...)
	mu.Unlock()
	summary(map[string]any{
		"naive": *proto, "mode": *mode, "users": len(users), "conns": *conns, "streams": *streams,
		"tried": tried.Load(), "unanswered": tried.Load() - answered.Load(), "ok": ok.Load(), "refused429": refused.Load(), "status": status.snapshot(),
		"request_errors": reqErr.snapshot(), "upload_ended": upEnded.Load(), "upload_errors": upErr.snapshot(),
		"down_alive_at_end": alive.Load(), "down_gone_at_end": gone.Load(), "down_ends": ends.snapshot(),
		"uot_ok": uotOK.Load(), "read_mib": readBytes.Load() >> 20, "read_ends": readEnds.snapshot(), "mbit_per_s": curve,
		"seconds": time.Since(t0).Seconds(),
	})
	mu.Lock()
	for _, t := range open {
		_ = t.pw.Close()
		_ = t.body.Close()
	}
	mu.Unlock()
	return nil
}
