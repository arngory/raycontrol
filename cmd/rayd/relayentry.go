package main

import (
	"context"
	"errors"
	"flag"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"syscall"
	"time"

	"github.com/arngory/raycontrol/internal/h3serve"
	"github.com/arngory/raycontrol/internal/logx"
	"github.com/arngory/raycontrol/internal/memlimit"
	"github.com/arngory/raycontrol/internal/naive"
	"github.com/arngory/raycontrol/internal/site"
)

// entryMaxAge is how long the entry takes the users rayd relay last wrote
// (relay-entry-v1 §6): no fresh snapshot of the exit for a day, and it
// takes nobody until one comes.
const entryMaxAge = 24 * time.Hour

// entryGate decides the entry's streams. Until its attested class is
// wired (relay-entry-v1 §7.1, item 1; app-attest-v1 §7.2) it lets nothing
// out: every authenticated stream is refused by policy, and the client
// goes by its fallback. An entry that lets anything out before that would
// be an open proxy at the relay's address.
func entryGate(*http.Request, string) string { return "policy" }

// cmdRelayEntry serves the relay's entry (relay-entry-v1 §4): naive over
// HTTP/2 and HTTP/3 on one port of its own, under the exact certificate
// root on the relay made (§4.2), to the users of the file rayd relay
// writes (§5), fail-closed when that file is a day old (§6). It holds no
// key of the relay's bundle: the exit's feed is rayd relay's.
func cmdRelayEntry(args []string) error {
	fs := flag.NewFlagSet("relay-entry", flag.ExitOnError)
	users := fs.String("users", "", "the entry's users file, which rayd relay writes (relay-entry-v1 §5): JSON object of the passwords' "+
		"SHA-256 hashes and their names, read again when it changes; older than a day: nobody")
	chain := fs.String("chain", "", "the entry's certificate (PEM), which clients trust exactly (relay-entry-v1 §4.2)")
	key := fs.String("key", "", "its private key (PEM)")
	port := fs.Int("port", 0, "the entry's port, TCP and UDP (relay-entry-v1 §4.1)")
	statsSocket := fs.String("stats-socket", "", "unix socket where the line \"traffic\" gets each name's bytes, for rayd relay")
	fs.Parse(args)
	if *users == "" || *chain == "" || *key == "" || *port < 1 || *port > 65535 || fs.NArg() != 0 {
		return errors.New("relay-entry needs -users, -chain, -key and -port")
	}
	log := logx.New(os.Stderr, slog.LevelInfo)
	certs, err := loadCertificate(*chain, *key, nil, log)
	if err != nil {
		return err
	}
	answer, err := site.Responder(site.Answer404, "")
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	// A key rotation (relay-entry-v1 §4.2) replaces the files: taken
	// without a restart.
	go certs.Watch(ctx)
	addr := ":" + strconv.Itoa(*port)
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	pc, err := net.ListenPacket("udp", addr)
	if err != nil {
		_ = ln.Close()
		return err
	}
	naive.SetResolverLog(log)
	nu := &naive.Users{Path: *users, MaxAge: entryMaxAge}
	go nu.Watch(ctx)
	go watchExpired(ctx, nu, log)
	ns := &naive.Server{Users: nu, Answer: answer, Log: log, H3Conn: naiveH3Conn, H3Whole: h3serve.Whole, Gate: entryGate}
	if procMemory != (memlimit.Limits{}) {
		ns.Memory = &procMemory
	}
	go ns.WatchMemory(ctx)
	nu.SetRefused(ns.Refused)
	nu.SetMemory(ns.MemoryStats)
	if *statsSocket != "" {
		if err := nu.ServeStats(ctx, *statsSocket, log); err != nil {
			_ = ln.Close()
			_ = pc.Close()
			return err
		}
	}
	go func() {
		if err := serveHTTP3(ctx, pc, certs.GetCertificate, ns, naiveQUIC(ns, false)); err != nil {
			log.Error("relay entry: HTTP/3", "err", err)
		}
	}()
	srv := naiveHTTPServer(ns, certs.GetCertificate, log)
	go func() {
		<-ctx.Done()
		_ = srv.Close()
	}()
	log.Info("serving the relay's entry", "port", *port, "max_age", entryMaxAge)
	if err := srv.ServeTLS(ln, "", ""); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

// watchExpired says when the entry stops taking anybody for want of a
// fresh snapshot (relay-entry-v1 §6), and when it takes them again.
func watchExpired(ctx context.Context, u *naive.Users, log *slog.Logger) {
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	was := false
	for {
		if now := u.Expired(); now != was {
			if now {
				log.Warn("relay entry: no fresh snapshot of the exit for a day; taking nobody until one comes", "max_age", entryMaxAge)
			} else {
				log.Info("relay entry: a fresh snapshot of the exit; taking its users again")
			}
			was = now
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}
