package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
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
	"sync"
	"sync/atomic"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
)

// dohLink is a DoH link's name and path (its token in the path).
type dohLink struct{ name, path string }

func parseDoHLink(path string) (dohLink, error) {
	s, err := readSecret(path)
	if err != nil {
		return dohLink{}, err
	}
	u, err := url.Parse(s)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || len(u.Path) < len("/dns-query/x") {
		return dohLink{}, fmt.Errorf("%s holds no DoH link", path)
	}
	return dohLink{name: u.Hostname(), path: u.Path}, nil
}

// dohConn is one connection of the DoH load and what became of it.
type dohConn struct {
	start, ready, closed time.Time
	err                  string
}

type dohTrack struct {
	mu    sync.Mutex
	conns []*dohConn
}

func (t *dohTrack) add() *dohConn {
	c := &dohConn{start: time.Now()}
	t.mu.Lock()
	t.conns = append(t.conns, c)
	t.mu.Unlock()
	return c
}

func (t *dohTrack) set(f func()) {
	t.mu.Lock()
	f()
	t.mu.Unlock()
}

// counts: started, ready (handshake done), open now (ready, not closed),
// pending (not ready, not closed), closed.
func (t *dohTrack) counts() (started, ready, open, pending, closed int) {
	t.mu.Lock()
	defer t.mu.Unlock()
	for _, c := range t.conns {
		started++
		if !c.ready.IsZero() {
			ready++
		}
		switch {
		case !c.closed.IsZero():
			closed++
		case !c.ready.IsZero():
			open++
		default:
			pending++
		}
	}
	return
}

func (t *dohTrack) report() map[string]any {
	t.mu.Lock()
	defer t.mu.Unlock()
	var waits, lives []float64
	errs := map[string]int{}
	for _, c := range t.conns {
		if !c.ready.IsZero() {
			waits = append(waits, c.ready.Sub(c.start).Seconds())
		}
		if !c.closed.IsZero() {
			from := c.ready
			if from.IsZero() {
				from = c.start
			}
			lives = append(lives, c.closed.Sub(from).Seconds())
			errs[c.err]++
		}
	}
	// The most connections admitted at once ([ready, closed) overlapping),
	// and of those that stayed at least Young (2 s).
	type ev struct {
		at time.Time
		d  int
	}
	peak := func(minLife time.Duration) int {
		var evs []ev
		for _, c := range t.conns {
			if c.ready.IsZero() {
				continue
			}
			end := c.closed
			if end.IsZero() {
				end = time.Now().Add(time.Hour)
			}
			if end.Sub(c.ready) < minLife {
				continue
			}
			evs = append(evs, ev{c.ready, 1}, ev{end, -1})
		}
		sort.Slice(evs, func(i, j int) bool {
			if evs[i].at.Equal(evs[j].at) {
				return evs[i].d < evs[j].d
			}
			return evs[i].at.Before(evs[j].at)
		})
		n, m := 0, 0
		for _, e := range evs {
			n += e.d
			m = max(m, n)
		}
		return m
	}
	return map[string]any{"ready_after_s": quantiles(waits), "life_of_closed_s": quantiles(lives), "close_kinds": errs,
		"peak_admitted": peak(0), "peak_admitted_2s": peak(2 * time.Second)}
}

func quantiles(v []float64) map[string]float64 {
	if len(v) == 0 {
		return nil
	}
	sort.Float64s(v)
	q := func(p float64) float64 { return float64(int(v[int(p*float64(len(v)-1))]*1000)) / 1000 }
	return map[string]float64{"n": float64(len(v)), "min": q(0), "p50": q(0.5), "p90": q(0.9), "max": q(1)}
}

// dnsQuery is a query of example.com A, base64url as DoH's GET takes it.
func dnsQuery() string {
	var b bytes.Buffer
	b.Write([]byte{0, 0, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0})
	for _, l := range []string{"example", "com"} {
		b.WriteByte(byte(len(l)))
		b.WriteString(l)
	}
	b.Write([]byte{0, 0, 1, 0, 1})
	return base64.RawURLEncoding.EncodeToString(b.Bytes())
}

func runDoH(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("doh", flag.ExitOnError)
	addr := fs.String("addr", "", "the node's address:443")
	link := fs.String("link", "", "file with the user's DoH link (its token)")
	mode := fs.String("mode", "h2idle", "h2idle, h2slow, h3idle, hs, hsfull, promoted, promoted3, initials")
	n := fs.Int("n", 20, "connections")
	rate := fs.Float64("rate", 10, "new connections a second")
	hold := fs.Duration("hold", 15*time.Second, "how long after the last one")
	flood := fs.Int("flood", 0, "initials: Initials a second from the pinned flow")
	ca := fs.String("ca", "", "the node's CA certificate (PEM)")
	_ = fs.Parse(args)
	if err := inBench(*addr); err != nil {
		return err
	}
	if err := loadCA(*ca); err != nil {
		return err
	}
	l, err := parseDoHLink(*link)
	if err != nil {
		return err
	}
	if *mode == "initials" {
		return runInitials(ctx, *addr, l, *flood, *n, *hold)
	}
	t0 := time.Now()
	tr := &dohTrack{}
	var statuses tally
	var maxOpen atomic.Int64
	line := func(phase string) {
		s, r, o, p, c := tr.counts()
		if int64(o) > maxOpen.Load() {
			maxOpen.Store(int64(o))
		}
		fmt.Fprintf(os.Stderr, "doh %s %s %s: started %d, ready %d, open %d, pending %d, closed %d; status%s\n",
			*mode, elapsed(t0), phase, s, r, o, p, c, statuses.String())
	}
	lctx, lstop := context.WithCancel(ctx)
	defer lstop()
	go every(lctx, time.Second, func() { line("") })
	var closers []func()
	var cmu sync.Mutex
	keep := func(f func()) {
		cmu.Lock()
		closers = append(closers, f)
		cmu.Unlock()
	}
	defer func() {
		cmu.Lock()
		for _, f := range closers {
			f()
		}
		cmu.Unlock()
	}()
	tick := time.NewTicker(time.Duration(float64(time.Second) / *rate))
	defer tick.Stop()
	for i := 0; i < *n; i++ {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-tick.C:
		}
		c := tr.add()
		switch *mode {
		case "h2idle", "h2slow":
			go h2Stranger(ctx, *addr, l.name, *mode == "h2slow", tr, c, keep)
		case "h3idle":
			go h3Stranger(ctx, *addr, l.name, tr, c, keep)
		case "hs", "hsfull":
			go stalledHandshake(ctx, *addr, l.name, *mode == "hsfull", tr, c, keep)
		case "promoted":
			go promotedH2(ctx, *addr, l, tr, c, &statuses, keep)
		case "promoted3":
			go promotedH3(ctx, *addr, l, tr, c, &statuses, keep)
		default:
			return fmt.Errorf("no mode %q", *mode)
		}
	}
	line("all started")
	select {
	case <-ctx.Done():
	case <-time.After(*hold):
	}
	lstop()
	line("end")
	s, r, o, p, c := tr.counts()
	out := map[string]any{"doh": *mode, "started": s, "ready": r, "open_at_end": o, "pending_at_end": p, "closed": c,
		"max_open_seen": maxOpen.Load(), "status": statuses.snapshot(), "seconds": time.Since(t0).Seconds()}
	for k, v := range tr.report() {
		out[k] = v
	}
	summary(out)
	return nil
}

func dialTLS(ctx context.Context, addr, name, alpn string) (*tls.Conn, error) {
	c, err := dialer(0, 0).DialContext(ctx, "tcp4", addr)
	if err != nil {
		return nil, err
	}
	tc := tls.Client(c, clientTLS(name, alpn))
	hctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	if err := tc.HandshakeContext(hctx); err != nil {
		_ = c.Close()
		return nil, err
	}
	return tc, nil
}

func closeKind(err error) string {
	if err == nil {
		return "nil"
	}
	return errKind(err)
}

// h2Stranger: a TLS connection with h2's preface and SETTINGS and no
// request; slow: then a header block left open, a literal begun, and a
// CONTINUATION of 1 MiB one byte short, then silence.
func h2Stranger(ctx context.Context, addr, name string, slow bool, tr *dohTrack, c *dohConn, keep func(func())) {
	tc, err := dialTLS(ctx, addr, name, "h2")
	if err != nil {
		tr.set(func() { c.closed, c.err = time.Now(), "handshake:"+closeKind(err) })
		return
	}
	keep(func() { _ = tc.Close() })
	var wmu sync.Mutex
	fr := http2.NewFramer(tc, tc)
	wmu.Lock()
	_, err = io.WriteString(tc, http2.ClientPreface)
	if err == nil {
		err = fr.WriteSettings(http2.Setting{ID: http2.SettingInitialWindowSize, Val: 65535})
	}
	if err == nil && slow {
		// A literal header field without indexing, new name, its value
		// announced longer than what follows.
		var hb bytes.Buffer
		enc := hpack.NewEncoder(&hb)
		_ = enc.WriteField(hpack.HeaderField{Name: ":method", Value: "GET"})
		_ = enc.WriteField(hpack.HeaderField{Name: ":scheme", Value: "https"})
		_ = enc.WriteField(hpack.HeaderField{Name: ":path", Value: "/dns-query"})
		_ = enc.WriteField(hpack.HeaderField{Name: ":authority", Value: name})
		frag := hb.Bytes()
		frag = append(frag, 0x00, 0x03, 'x', '-', 'a')
		// value length 1 MiB as an hpack integer, 7-bit prefix, no Huffman
		v := 1 << 20
		frag = append(frag, 0x7f)
		v -= 127
		for v >= 128 {
			frag = append(frag, byte(v%128+128))
			v /= 128
		}
		frag = append(frag, byte(v))
		err = fr.WriteHeaders(http2.HeadersFrameParam{StreamID: 1, BlockFragment: frag, EndHeaders: false, EndStream: true})
		if err == nil {
			// A CONTINUATION of 1 MiB, its last byte never sent.
			const size = 1 << 20
			hdr := []byte{byte(size >> 16 & 0xff), byte(size >> 8 & 0xff), byte(size & 0xff), byte(http2.FrameContinuation), 0, 0, 0, 0, 1}
			payload := make([]byte, size-1)
			for i := range payload {
				payload[i] = 'a'
			}
			_, err = tc.Write(append(hdr, payload...))
		}
	}
	wmu.Unlock()
	if err != nil {
		tr.set(func() { c.closed, c.err = time.Now(), "write:"+closeKind(err) })
		_ = tc.Close()
		return
	}
	for {
		f, err := fr.ReadFrame()
		if err != nil {
			tr.set(func() { c.closed, c.err = time.Now(), closeKind(err) })
			_ = tc.Close()
			return
		}
		// Admitted: the server's first frame comes once its handshake
		// ended with a place in the pool.
		tr.set(func() {
			if c.ready.IsZero() {
				c.ready = time.Now()
			}
		})
		switch f := f.(type) {
		case *http2.SettingsFrame:
			if !f.IsAck() && !slow {
				wmu.Lock()
				_ = fr.WriteSettingsAck()
				wmu.Unlock()
			}
		case *http2.GoAwayFrame:
			tr.set(func() { c.err = "goaway-" + f.ErrCode.String() })
		}
	}
}

// h3Stranger: a QUIC connection with h3's ALPN and no request.
func h3Stranger(ctx context.Context, addr, name string, tr *dohTrack, c *dohConn, keep func(func())) {
	pc, err := udpSocket(ctx)
	if err != nil {
		tr.set(func() { c.closed, c.err = time.Now(), "socket" })
		return
	}
	qt := &quic.Transport{Conn: pc}
	keep(func() { _ = qt.Close(); _ = pc.Close() })
	ua, _ := net.ResolveUDPAddr("udp4", addr)
	hctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	qc, err := qt.Dial(hctx, ua, clientTLS(name, http3.NextProtoH3), &quic.Config{MaxIdleTimeout: 5 * time.Minute, KeepAlivePeriod: 20 * time.Second})
	if err != nil {
		tr.set(func() { c.closed, c.err = time.Now(), "handshake:"+closeKind(err) })
		return
	}
	tr.set(func() { c.ready = time.Now() })
	<-qc.Context().Done()
	err = context.Cause(qc.Context())
	tr.set(func() { c.closed, c.err = time.Now(), closeKind(err) })
}

// stalledHandshake: TCP and the first half of a ClientHello, then nothing
// (the front, which routes by the name in it, waits for the rest); full:
// all of it, then nothing read or sent (DoH sends its flight and decides
// the stranger's place before the client's last flight).
func stalledHandshake(ctx context.Context, addr, name string, full bool, tr *dohTrack, c *dohConn, keep func(func())) {
	hello := clientHello(name)
	conn, err := dialer(0, 0).DialContext(ctx, "tcp4", addr)
	if err != nil {
		tr.set(func() { c.closed, c.err = time.Now(), "dial:"+closeKind(err) })
		return
	}
	keep(func() { _ = conn.Close() })
	part := hello[:len(hello)/2]
	if full {
		part = hello
	}
	if _, err := conn.Write(part); err != nil {
		tr.set(func() { c.closed, c.err = time.Now(), "write:"+closeKind(err) })
		return
	}
	tr.set(func() { c.ready = time.Now() })
	buf := make([]byte, 4096)
	for {
		if _, err := conn.Read(buf); err != nil {
			tr.set(func() { c.closed, c.err = time.Now(), closeKind(err) })
			_ = conn.Close()
			return
		}
	}
}

// capture is a net.Conn that keeps what is written to it and fails reads.
type capture struct {
	net.Conn
	buf bytes.Buffer
}

func (c *capture) Write(b []byte) (int, error) { return c.buf.Write(b) }
func (c *capture) Read([]byte) (int, error)    { return 0, errors.New("captured") }
func (c *capture) Close() error                { return nil }
func (c *capture) SetDeadline(time.Time) error { return nil }

func clientHello(name string) []byte {
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	cc := &capture{Conn: a}
	_ = tls.Client(cc, clientTLS(name, "h2")).Handshake()
	return cc.buf.Bytes()
}

// promotedH2: an HTTP/2 connection whose one query carries the token;
// the connection stays open after it (as a client keeps it).
func promotedH2(ctx context.Context, addr string, l dohLink, tr *dohTrack, c *dohConn, st *tally, keep func(func())) {
	tc, err := dialTLS(ctx, addr, l.name, "h2")
	if err != nil {
		tr.set(func() { c.closed, c.err = time.Now(), "handshake:"+closeKind(err) })
		return
	}
	keep(func() { _ = tc.Close() })
	// One connection, ours: the transport dials nothing but hands back tc,
	// and pings it after a second without frames (3 s for the ack), as a
	// client's health check does. cc.Err says "connection closed" either
	// way; wc tells a lost ping (the transport closed tc while its reads
	// still worked) from the server's close (a read failed first).
	wc := &watchConn{Conn: tc}
	t := &http.Transport{
		DialTLSContext: func(context.Context, string, string) (net.Conn, error) { return wc, nil },
		Protocols:      new(http.Protocols),
		HTTP2:          &http.HTTP2Config{SendPingTimeout: time.Second, PingTimeout: 3 * time.Second},
	}
	t.Protocols.SetHTTP2(true)
	cc, err := t.NewClientConn(ctx, "https", addr)
	if err != nil {
		tr.set(func() { c.closed, c.err = time.Now(), "h2:"+closeKind(err) })
		return
	}
	tr.set(func() { c.ready = time.Now() })
	rctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	req, _ := http.NewRequestWithContext(rctx, http.MethodGet, "https://"+l.name+l.path+"?dns="+dnsQuery(), nil)
	req.Header.Set("Accept", "application/dns-message")
	resp, err := cc.RoundTrip(req)
	cancel()
	if err != nil {
		st.add("err:" + errKind(err))
	} else {
		st.add(fmt.Sprint(resp.StatusCode))
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
	}
	for ctx.Err() == nil {
		time.Sleep(time.Second)
		switch err := cc.Err(); {
		case err == nil:
		case wc.lostPing(): // the health check's ping went unanswered
			tr.set(func() { c.closed, c.err = time.Now(), "ping:timeout" })
			return
		default:
			tr.set(func() { c.closed, c.err = time.Now(), "closed" })
			return
		}
	}
}

// watchConn notes which came first on its conn: a failed read (the
// server closed or reset it) or our own close (the transport's, after a
// ping went unanswered).
type watchConn struct {
	net.Conn
	mu             sync.Mutex
	readErr, ourCl bool
}

func (w *watchConn) Read(b []byte) (int, error) {
	n, err := w.Conn.Read(b)
	if err != nil {
		w.mu.Lock()
		if !w.ourCl {
			w.readErr = true
		}
		w.mu.Unlock()
	}
	return n, err
}

func (w *watchConn) Close() error {
	w.mu.Lock()
	if !w.readErr {
		w.ourCl = true
	}
	w.mu.Unlock()
	return w.Conn.Close()
}

// ConnectionState: the transport takes HTTP/2 from tc's ALPN through it
// (without it, a wrapped conn would be spoken HTTP/1 to).
func (w *watchConn) ConnectionState() tls.ConnectionState {
	return w.Conn.(*tls.Conn).ConnectionState()
}

// lostPing says that we closed the conn while its reads still worked.
func (w *watchConn) lostPing() bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.ourCl
}

// promotedH3: the same over HTTP/3.
func promotedH3(ctx context.Context, addr string, l dohLink, tr *dohTrack, c *dohConn, st *tally, keep func(func())) {
	pc, err := udpSocket(ctx)
	if err != nil {
		tr.set(func() { c.closed, c.err = time.Now(), "socket" })
		return
	}
	qt := &quic.Transport{Conn: pc}
	keep(func() { _ = qt.Close(); _ = pc.Close() })
	ua, _ := net.ResolveUDPAddr("udp4", addr)
	hctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	qc, err := qt.Dial(hctx, ua, clientTLS(l.name, http3.NextProtoH3), &quic.Config{MaxIdleTimeout: 5 * time.Minute, KeepAlivePeriod: 20 * time.Second})
	if err != nil {
		tr.set(func() { c.closed, c.err = time.Now(), "handshake:"+closeKind(err) })
		return
	}
	tr.set(func() { c.ready = time.Now() })
	h3 := (&http3.Transport{}).NewClientConn(qc)
	rctx, rcancel := context.WithTimeout(ctx, 20*time.Second)
	req, _ := http.NewRequestWithContext(rctx, http.MethodGet, "https://"+l.name+l.path+"?dns="+dnsQuery(), nil)
	req.Header.Set("Accept", "application/dns-message")
	resp, err := h3.RoundTrip(req)
	rcancel()
	if err != nil {
		st.add("err:" + errKind(err))
	} else {
		st.add(fmt.Sprint(resp.StatusCode))
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
	}
	<-qc.Context().Done()
	err = context.Cause(qc.Context())
	tr.set(func() { c.closed, c.err = time.Now(), closeKind(err) })
}

// runInitials pins one flow of the front to DoH3 with a real handshake,
// then sends flood long-header Initials of 1200 bytes a second from it
// (random connection IDs: quic-go cannot open them, the pool's bucket
// counts them all), while a fresh client tries a DoH3 handshake every
// 500 ms from flows of its own, n times: how many get through, how fast.
func runInitials(ctx context.Context, addr string, l dohLink, flood, n int, hold time.Duration) error {
	ua, _ := net.ResolveUDPAddr("udp4", addr)
	pc, err := udpSocket(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = pc.Close() }()
	qt := &quic.Transport{Conn: pc}
	defer func() { _ = qt.Close() }()
	hctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	qc, err := qt.Dial(hctx, ua, clientTLS(l.name, http3.NextProtoH3), &quic.Config{MaxIdleTimeout: 5 * time.Minute, KeepAlivePeriod: 10 * time.Second})
	cancel()
	if err != nil {
		return fmt.Errorf("the pinning handshake: %w", err)
	}
	defer func() { _ = qc.CloseWithError(0, "") }()
	t0 := time.Now()
	var sent atomic.Int64
	fctx, fstop := context.WithCancel(ctx)
	defer fstop()
	if flood > 0 {
		go func() {
			pkt := make([]byte, 1200)
			tick := time.NewTicker(time.Second / time.Duration(flood))
			defer tick.Stop()
			for {
				select {
				case <-fctx.Done():
					return
				case <-tick.C:
				}
				_, _ = rand.Read(pkt)
				pkt[0] = 0xc3 // long header, Initial, 4-byte packet number
				pkt[1], pkt[2], pkt[3], pkt[4] = 0, 0, 0, 1
				pkt[5] = 8 // DCID
				pkt[14] = 8
				pkt[23] = 0                                                      // no token
				pkt[24], pkt[25] = 0x40|byte((1200-26)>>8), byte((1200-26)&0xff) // length
				if _, err := pc.WriteToUDP(pkt, ua); err == nil {
					sent.Add(1)
				}
			}
		}()
		time.Sleep(3 * time.Second) // the bucket empties first
	}
	var oks, fails int
	var lat []float64
	errs := map[string]int{}
	for i := 0; i < n && ctx.Err() == nil; i++ {
		p2, err := udpSocket(ctx)
		if err != nil {
			return err
		}
		q2 := &quic.Transport{Conn: p2}
		start := time.Now()
		dctx, dcancel := context.WithTimeout(ctx, 5*time.Second)
		c2, err := q2.Dial(dctx, ua, clientTLS(l.name, http3.NextProtoH3), &quic.Config{HandshakeIdleTimeout: 5 * time.Second})
		dcancel()
		if err != nil {
			fails++
			errs[closeKind(err)]++
		} else {
			oks++
			lat = append(lat, time.Since(start).Seconds())
			_ = c2.CloseWithError(0, "")
		}
		_ = q2.Close()
		_ = p2.Close()
		fmt.Fprintf(os.Stderr, "initials %s: flood %d/s, sent %d, handshakes ok %d, failed %d\n", elapsed(t0), flood, sent.Load(), oks, fails)
		time.Sleep(500 * time.Millisecond)
	}
	_ = hold
	fstop()
	summary(map[string]any{"doh": "initials", "flood_per_s": flood, "flood_sent": sent.Load(), "handshakes_ok": oks, "handshakes_failed": fails,
		"handshake_s": quantiles(lat), "fail_kinds": errs, "pinned_alive": qc.Context().Err() == nil, "seconds": time.Since(t0).Seconds()})
	return nil
}
