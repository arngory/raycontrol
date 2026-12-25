package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"strconv"
	"syscall"
	"time"

	"github.com/arngory/raycontrol/internal/entryhelper"
	"github.com/arngory/raycontrol/internal/h3serve"
	"github.com/arngory/raycontrol/internal/logx"
	"github.com/arngory/raycontrol/internal/memlimit"
	"github.com/arngory/raycontrol/internal/naive"
	"github.com/arngory/raycontrol/internal/relaydest"
	"github.com/arngory/raycontrol/internal/relayentry"
	"github.com/arngory/raycontrol/internal/relayprobe"
	"github.com/arngory/raycontrol/internal/rules"
	"github.com/arngory/raycontrol/internal/site"
)

// entryMaxAge is how long the entry takes the users rayd relay last wrote
// (relay-entry-v1 §6): no fresh snapshot of the exit for a day, and it
// takes nobody until one comes.
const entryMaxAge = 24 * time.Hour

// entryGate decides the entry's streams without a policy (-policy
// empty): it lets nothing out, every authenticated stream refused by
// policy, and the client goes by its fallback. An entry that let anything
// out without the exit's settings, the lists and the helper would be an
// open proxy at the relay's address.
func entryGate(*http.Request, string, bool) (string, *relaydest.Destinations) {
	return naive.RefusedPolicy, nil
}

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
	port := fs.Int("port", 0, "the entry's port, TCP and UDP (relay-entry-v1 §4.1); or -conf")
	conf := fs.String("conf", "", "root's settings of the entry (rayctl relay entry): its port in place of -port, and the certificate it is to serve")
	statsSocket := fs.String("stats-socket", "", "unix socket where the line \"traffic\" gets each name's bytes, for rayd relay")
	policy := fs.String("policy", "", "the entry's policy file, which rayd relay -entry-policy writes (relay-entry-v1 §7.1): with -helper "+
		"and -helper-tcp, the entry carries class 1 through its socket helper; empty: it lets nothing out")
	dest := fs.String("destinations", "", "with -policy: what the unattested class may reach, which rayd relay -entry-destinations writes "+
		"(relay-entry-v1 §7.1, item 2); empty: that class is refused")
	helper := fs.String("helper", "", "the socket helper's control socket (rayd relay-entry-sock -socket): nonces and proofs")
	helperTCP := fs.String("helper-tcp", "", "its TCP socket (rayd relay-entry-sock -tcp-socket): the connections it dials")
	fs.Parse(args)
	var c *relayentry.Conf
	if *conf != "" {
		var err error
		if c, err = relayentry.ReadConf(*conf); err != nil {
			return fmt.Errorf("relay-entry: -conf: %w", err)
		}
		if !c.On {
			return errors.New("relay-entry: root's settings say the entry is off (rayctl relay entry on)")
		}
		if *port == 0 {
			*port = int(c.Port)
		}
	}
	if *users == "" || *chain == "" || *key == "" || *port < 1 || *port > 65535 || fs.NArg() != 0 {
		return errors.New("relay-entry needs -users, -chain, -key and -port or -conf")
	}
	if (*policy == "") != (*helper == "") || (*helper == "") != (*helperTCP == "") {
		return errors.New("relay-entry: -policy, -helper and -helper-tcp go together")
	}
	if *dest != "" && *policy == "" {
		return errors.New("relay-entry: -destinations needs -policy")
	}
	log := logx.New(os.Stderr, slog.LevelInfo)
	certs, err := loadCertificate(*chain, *key, nil, log)
	if err != nil {
		return err
	}
	if c != nil {
		crt, err := certs.GetCertificate(nil)
		if err == nil {
			err = checkCurrent(c, crt)
		}
		if err != nil {
			return err
		}
	}
	answer, err := site.Responder(site.Answer404, "")
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	// Another certificate for the same key is taken as it comes; a key
	// rotation (relay-entry-v1 §4.2) restarts the process with the new key.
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
	// Names through the host's resolver (§10): the relay's kernel lets the
	// entry reach that one only.
	ns := &naive.Server{Users: nu, Answer: answer, Log: log, H3Conn: naiveH3Conn, H3Whole: h3serve.Whole, Gate: entryGate,
		ResolveChain: relayentry.HostChain}
	if *policy != "" {
		// Both classes (§7.1), under what rayd relay writes.
		pf := &relayentry.PolicyFile{Path: *policy, Dest: *dest, Log: log}
		pf.Load()
		go pf.Watch(ctx)
		pf.Carry(ns, &entryhelper.Client{Path: *helper, TCPPath: *helperTCP})
	}
	// connect-udp with class 1 only (§7.5): without the policy there is
	// nobody to carry it for.
	quic := naiveQUIC(ns, *policy != "")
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
		if err := serveHTTP3(ctx, pc, certs.GetCertificate, ns, quic); err != nil {
			log.Error("relay entry: HTTP/3", "err", err)
		}
	}()
	srv := naiveHTTPServer(ns, certs.GetCertificate, log)
	go func() {
		<-ctx.Done()
		_ = srv.Close()
	}()
	log.Info("serving the relay's entry", "port", *port, "max_age", entryMaxAge, "class1", *policy != "")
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

// relayLists are the lists of the relay's entry in dir, or why there are
// none, in a fixed text for the entry's report. That is the entry's loss
// alone: the relay's probe endpoint and its updates by the exit's word
// run in this process, and a second address on the host's interfaces must
// not take them down.
func relayLists(ctx context.Context, dir, named string, addrs func() ([]net.Addr, error), log *slog.Logger) (*rules.RelayLists, string) {
	addr, err := relayPublicAddr(named, addrs)
	if err != nil {
		log.Error("relay entry: no lists: the relay's public address is not known; its entry waits", "err", err)
		return nil, "the relay's public address is not known (rayctl relay entry on -public-addr IP)"
	}
	l := rules.NewRelayLists(dir, addr, log)
	if err := l.Prepare(ctx); err != nil {
		log.Error("relay entry: the lists' directory; its entry waits", "err", err)
		return nil, "the relay's directory of the lists does not work (journalctl -u rayd-relay)"
	}
	return l, ""
}

// checkCurrent: the certificate the entry was given is the current one of
// root's settings. Another is a key change cut short (a power cut between
// the settings and the key files, §4.2): perhaps the leaked key, and one
// no subscription names, so the entry does not serve it.
func checkCurrent(c *relayentry.Conf, crt *tls.Certificate) error {
	if len(crt.Certificate) == 0 || !bytes.Equal(crt.Certificate[0], c.Certs[0].DER) {
		return errors.New("relay-entry: its key is not the current one of root's settings (a key change cut short?): rayctl relay entry on finishes it")
	}
	return nil
}

// relayPublicAddr is relayentry.PublicAddr with the host's interfaces.
func relayPublicAddr(named string, addrs func() ([]net.Addr, error)) (netip.Addr, error) {
	if named != "" {
		return relayentry.PublicAddr(named, nil)
	}
	list, err := addrs()
	if err != nil {
		return netip.Addr{}, err
	}
	var on []netip.Prefix
	for _, x := range list {
		if p, err := netip.ParsePrefix(x.String()); err == nil {
			on = append(on, p)
		}
	}
	return relayentry.PublicAddr("", on)
}

// watchCountry says the relay's country when it is found, changes or is
// lost (relay-entry-v1 §7.3), checked every minute.
func watchCountry(ctx context.Context, l *rules.RelayLists, log *slog.Logger) {
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	was, wasWhy := "", ""
	for {
		cc, why := l.Country()
		if cc != was || cc == "" && why != wasWhy {
			if cc != "" {
				log.Info("relay entry: the relay's country by the lists", "country", cc, "addr", l.Addr)
			} else {
				log.Warn("relay entry: no country for the relay; its entry waits", "why", why)
			}
			was, wasWhy = cc, why
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// entryLists is what the relay's lists say for the entry's report
// (relay-entry-v1 §11.3): the manifest and timestamp.json accepted, the
// relay's country in them, when the source was last reached.
func entryLists(l *rules.RelayLists) func(context.Context) relayprobe.EntryLists {
	return func(ctx context.Context) relayprobe.EntryLists {
		st := l.Mirror.Status(ctx)
		var out relayprobe.EntryLists
		if st.Manifest != nil {
			out.Version = st.Manifest.Version
		}
		if st.Timestamp != nil {
			out.TimestampSigned, out.TimestampExpires = st.Timestamp.Signed, st.Timestamp.Expires
		}
		// Whichever source verified last: GitHub, or the exit (§8).
		last := st.Fetched
		if st.ExitFetched.After(last) {
			last = st.ExitFetched
		}
		if !last.IsZero() {
			out.Fetched = last.Unix()
		}
		out.Country, _ = l.Country()
		return out
	}
}
