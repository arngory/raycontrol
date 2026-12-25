package main

import (
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/arngory/raycontrol/internal/logx"
	"github.com/arngory/raycontrol/internal/site"
	"github.com/arngory/raycontrol/internal/xhttpb"
)

// cmdXHTTP serves XHTTP form B (docs/spec/xhttp-b-v1.md): a CDN's requests
// on a port of its own, taken apart into streams for the inner stage.
func cmdXHTTP(args []string) error {
	fs := flag.NewFlagSet("xhttp", flag.ExitOnError)
	answer := fs.String("answer", site.Answer404, "what requests without a token get: 404, 403 or silent")
	users := fs.String("users", "", "JSON object of the tokens' SHA-256 hashes and their users, read again when it changes")
	chain := fs.String("chain", "", "certificate chain (PEM, leaf first)")
	key := fs.String("key", "", "private key (PEM)")
	listen := fs.String("listen", "", "TCP address the CDN comes to")
	edge := fs.String("edge", "", "JSON of the CDN's timeout and key hashes, read again when it changes; until it is there only strangers are answered")
	inner := fs.String("inner", "", "unix socket of the inner stage (VLESS)")
	fs.Parse(args)
	if *users == "" || *chain == "" || *key == "" || *listen == "" || *inner == "" {
		return errors.New("xhttp needs -users, -chain, -key, -listen and -inner")
	}
	if *answer == site.AnswerPages {
		return errors.New("xhttp answers 404, 403 or silent: the pages are the site's")
	}
	strangers, err := site.Responder(*answer, "")
	if err != nil {
		return err
	}
	log := logx.New(os.Stderr, slog.LevelInfo)
	certs, err := loadCertificate(*chain, *key, nil, log)
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go certs.Watch(ctx)
	u := &xhttpb.Users{Path: *users, Log: log}
	if err := u.Load(); err != nil {
		return err
	}
	go u.Watch(ctx)
	ln, err := (&net.ListenConfig{}).Listen(ctx, "tcp", *listen)
	if err != nil {
		return err
	}
	var d net.Dialer
	x := &xhttpb.Server{User: u.User, Answer: strangers, Log: log, Limits: cdnLimits(procMemory.High),
		Dial: func(ctx context.Context, _ string) (net.Conn, error) { return d.DialContext(ctx, "unix", *inner) }}
	handler := u.Handler(x)
	if *edge != "" {
		e := &xhttpb.Edge{Path: *edge, Log: log}
		if err := e.Load(); err != nil {
			log.Warn("no request is let in until the CDN's file is read", "err", err)
		}
		go e.Watch(ctx)
		handler = withEdge(x, e, handler)
	}
	srv := &http.Server{
		Handler:           handler,
		HTTP2:             xhttpb.HTTP2(),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       10 * time.Minute,
		MaxHeaderBytes:    16 << 10,
		ErrorLog:          slog.NewLogLogger(log.Handler(), slog.LevelDebug),
		// A CDN's TLS, not a client's: ML-KEM when it has it (Cloudflare
		// does); what must be secret from the CDN is under VLESS Encryption.
		TLSConfig: &tls.Config{GetCertificate: certs.GetCertificate, MinVersion: tls.VersionTLS12},
	}
	go func() {
		<-ctx.Done()
		_ = srv.Close()
	}()
	log.Info("serving XHTTP for a CDN", "listen", *listen, "answer", *answer)
	if err := srv.ServeTLS(ln, "", ""); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

// withEdge is next, x's handler, under the CDN's key, with x's waits the
// CDN's and a check's token let in to an echo (spec/xhttp-b-v1.md §14).
func withEdge(x *xhttpb.Server, e *xhttpb.Edge, next http.Handler) http.Handler {
	user, dial := x.User, x.Dial
	x.Waits = e.Waits
	x.User = func(token string) string {
		if e.Checks(token) {
			return xhttpb.CheckUser
		}
		return user(token)
	}
	x.Dial = func(ctx context.Context, name string) (net.Conn, error) {
		if name == xhttpb.CheckUser {
			return xhttpb.Echo()
		}
		return dial(ctx, name)
	}
	return e.Handler(next, x.Answer)
}

// cdnLimits are form B's limits for a unit of high bytes (its MemoryHigh; 0:
// not known): the uploads held take an eighth of it at most, the default
// 32 MiB when that is less.
func cdnLimits(high int64) xhttpb.Limits {
	l := xhttpb.DefaultLimits
	if high > 0 {
		l.Bytes = max(min(l.Bytes, int(high/8)), 4*l.Post)
	}
	return l
}
