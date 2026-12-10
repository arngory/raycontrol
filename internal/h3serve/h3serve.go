// Package h3serve is rayd's HTTP/3 server: naive-quic's (rayd naive) and
// DoH3's (rayd), on the datagrams the front passes. Both are one server to
// whoever has no password and no token: the same transport parameters, the
// same HTTP/3 SETTINGS, connection IDs of the same length and a stateless
// reset from both. What differs is what each one's key and handler make of
// a request, and, on a naive service with udp=on, the two lines that
// announce HTTP/3 datagrams (Options.Datagrams; spec/naive-udp-v1.md §7,
// §10.1). The numbers are the caller's (cmd/rayd: naive's limits and
// render's idle time); the package imports nothing of the node's, so that
// naive's own tests serve over it as rayd does.
package h3serve

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/congestion/bbr"
	"github.com/quic-go/quic-go/http3"
)

const (
	// ConnIDLen is the length of the server's connection IDs. The token
	// of a stateless reset is a function of the connection ID and the
	// service's key, which never changes, and the server tells the token
	// of any ID that is not live to whoever sends a packet with it: with
	// quic-go's default of 4 bytes the tokens are a table of 2^32 entries
	// that an admitted address can read out, and with it end any
	// connection whose packets it sees. 8 bytes, what large public
	// deployments use, is 2^64.
	ConnIDLen = 8

	// HeaderTimeout is how long a request stream has for its header, as
	// ReadHeaderTimeout gives a TLS handshake and an HTTP/1 request over
	// TCP. Not an HTTP/2 one: net/http does not apply it there, and a
	// header block left without END_HEADERS waits for the idle time.
	HeaderTimeout = 10 * time.Second

	// MaxPacketSize bounds the server's datagrams (the UDP payload) to a
	// client on IPv4: what Chrome sends and what the servers it talks to
	// send it. A session of Chrome's is not a proxy's
	// (SessionUsage::kDestination) and takes 1250 bytes; captures of Chrome
	// 157 against Google's and Cloudflare's servers saw none longer either
	// way (spec/naive-udp-v1.md §4.5). With quic-go's own 1280, and with its
	// search of the path's MTU upward, which runs where the socket can set
	// DF (to 1452), the node's packets were longer than any a real server
	// sends a browser, and the probes break on tunnels that drop what does
	// not fit.
	MaxPacketSize = 1250
	// MaxPacketSizeIPv6 is the same to a client on IPv6. Chrome takes 20
	// bytes off its packets when its socket is IPv6
	// (net/quic/quic_chromium_client_session.cc: kAdditionalOverheadForIPv6),
	// and a quiche server, which starts at 1000, sends what the client's
	// Initial measured (quic_connection.cc, ProcessValidatedPacket): 1230.
	// 1250 there is also 1298 bytes of IP, over the 1280 that IPv6 promises,
	// and with no search of the path a tunnel of 1280 dropped every full
	// packet of the server's.
	MaxPacketSizeIPv6 = MaxPacketSize - 20
)

// PacketSize is the server's packet size to a client at addr:
// MaxPacketSizeIPv6 to an IPv6 address that is not IPv4's, MaxPacketSize
// to any other. The front passes an IPv4 client's address as IPv4
// (nikoipc), a dual-stack socket as IPv4 in IPv6: both are IPv4 here.
func PacketSize(addr net.Addr) int {
	if ua, ok := addr.(*net.UDPAddr); ok && ua.IP.To4() == nil && len(ua.IP) == net.IPv6len {
		return MaxPacketSizeIPv6
	}
	return MaxPacketSize
}

// Options are what a server takes of its caller.
type Options struct {
	// ResetKey makes the tokens of stateless resets (RFC 9000 §10.3); nil:
	// none are sent. With the same key at every start, a client whose
	// connection the process does not know (it started anew) gets a reset
	// it believes at its next packet, not silence until its idle time.
	ResetKey *quic.StatelessResetKey
	// HeaderWait is HeaderTimeout when 0 (tests make it short).
	HeaderWait time.Duration
	// Idle closes a connection silent for that long, or without a request
	// for that long; no keepalive is the server's.
	Idle time.Duration
	// MaxStreams are the requests a connection carries at once,
	// PendingStreams those of them that may be without a complete header,
	// MaxHeaderBytes the bound of a request's header.
	MaxStreams     int64
	PendingStreams int
	MaxHeaderBytes int
	// ConnIDs makes the server's connection IDs, ConnIDLen bytes each: the
	// IDs with the backend's label the front routes a client by when its
	// address changes (internal/quiccid, spec/quic-cid-route-v1.md); nil,
	// random ones of ConnIDLen. A client whose address changes is answered
	// at the new one once quic-go has validated the path (its server's
	// path manager; the packet socket gives each datagram its address).
	// A generator that knows its IDs to come (Ahead, quiccid.Generator)
	// has the packets for them dropped before quic-go would answer them
	// with a stateless reset (aheadConn).
	ConnIDs quic.ConnectionIDGenerator
	// Datagrams announces HTTP/3 datagrams (RFC 9297): the transport
	// parameter max_datagram_frame_size and SETTINGS_H3_DATAGRAM, which
	// whoever completes a handshake sees. naive with udp=on
	// (spec/naive-udp-v1.md); off, the server is as it was without them.
	// On, quic-go keeps up to 32 datagrams for a request stream whose
	// header it has not read, and for an Extended CONNECT (connect-udp)
	// that does not read them; a datagram on any other request, a TCP
	// tunnel's, aborts its stream with H3_DATAGRAM_ERROR (RFC 9297 §2,
	// quic-go v0.66.0): the streams a peer holds bound it
	// (spec/naive-udp-v1.md §16.3). Each connection then has a sender of
	// its own (datagrams.go).
	Datagrams bool
	// Window, when not nil, is asked before a connection's receive window
	// grows by delta (quic-go's AllowConnectionWindowIncrease): false keeps
	// the window as it is. done ends with the connection. It is called
	// from quic-go's flow control and must not call into the connection or
	// its streams. The windows a connection starts with, and what its
	// transport parameters say, are the same with it and without: naive's
	// budget (spec/memory-v1.md §5); DoH3's never grows.
	Window func(conn *quic.Conn, done <-chan struct{}, delta uint64) bool
	// Accept, when not nil, is asked of each connection as it is accepted,
	// before any of its streams is taken: false closes it at once, as an
	// idle one is closed (CloseIdle). DoH3's pool of connections
	// (internal/dohconn); nil for naive-quic.
	Accept func(conn *quic.Conn) bool
	// ConnContext, when not nil, gives each connection's context what the
	// caller keeps of a connection, which its requests then find in
	// theirs: naive's app-attest state (naive.ConnContext; nil for DoH3).
	// It is called as the connection is accepted, for each one, and must
	// not wait.
	ConnContext func(ctx context.Context) context.Context
}

// CloseIdle closes qc as the server closes a connection without a request
// for its idle time (http3's idle timer): H3_NO_ERROR, "idle timeout".
func CloseIdle(qc *quic.Conn) {
	_ = qc.CloseWithError(quic.ApplicationErrorCode(http3.ErrCodeNoError), "idle timeout")
}

// Config is the QUIC side of a server: packets of PacketSize to each
// client, chosen once per connection, and no search of the path's MTU.
// What the server accepts is the same for both: quic-go's 1452.
func Config(o Options) *quic.Config { return config(o, nil) }

// config is Config with allow as quic-go's AllowConnectionWindowIncrease.
func config(o Options, allow func(*quic.Conn, uint64) bool) *quic.Config {
	v4 := &quic.Config{MaxIdleTimeout: o.Idle, KeepAlivePeriod: 0, MaxIncomingStreams: o.MaxStreams,
		InitialPacketSize: MaxPacketSize, DisablePathMTUDiscovery: true, EnableDatagrams: o.Datagrams,
		AllowConnectionWindowIncrease: allow,
		// BBR, not quic-go's NewReno: NewReno cuts its window to 0.7 at
		// each loss and grows a packet a round trip, so a download over a
		// path with losses of hundredths of a percent fell from the link's
		// rate to a tenth of it and stayed (spec/speed-v1.md §2.2; our fork,
		// arngory/quic-go#1). TCP on the node is BBR too (deploy's sysctl).
		CongestionControl: bbr.New}
	v6 := *v4
	v6.InitialPacketSize = MaxPacketSizeIPv6
	c := *v4
	c.GetConfigForClient = func(info *quic.ClientInfo) (*quic.Config, error) {
		if PacketSize(info.RemoteAddr) == MaxPacketSizeIPv6 {
			return &v6, nil
		}
		return v4, nil
	}
	return &c
}

// pending are the request streams of one QUIC connection that have no
// complete header yet, and when each was taken. A stream with its header
// is a request: the handler has it, and a password, a token or the site's
// answer bounds it. One without is nobody's, and costs a goroutine and the
// buffer of its header: a peer that opened every stream a connection may
// have and sent three bytes on each held megabytes of the process for as
// long as it liked, without a password. So only Options.PendingStreams are
// taken at a time, each has HeaderWait for its header, and a connection
// that is full of them when one runs out of time is closed.
//
// It keeps the streams being handled too (handled, Whole), with or
// without a header.
type pending struct {
	limit   int
	mu      sync.Mutex
	streams map[quic.StreamID]time.Time
	freed   chan struct{} // one place: a stream got its header, or ended
	handled map[quic.StreamID]*quic.Stream
}

type pendingKey struct{}

func newPending(limit int) *pending {
	return &pending{limit: limit, streams: map[quic.StreamID]time.Time{}, freed: make(chan struct{}, 1),
		handled: map[quic.StreamID]*quic.Stream{}}
}

// handle notes str as handled until its handler is done (gone).
func (p *pending) handle(str *quic.Stream) {
	p.mu.Lock()
	p.handled[str.StreamID()] = str
	p.mu.Unlock()
}

func (p *pending) gone(id quic.StreamID) {
	p.mu.Lock()
	delete(p.handled, id)
	p.mu.Unlock()
}

// Whole reports whether r's HTTP/3 request stream was reset by its client
// after the handler read all of it: the stream's final size is known and
// is what was read. A RESET_STREAM (RFC 9000 §3.2) discards what was
// received and not read yet: quic-go's Read then returns the reset at
// once, so the handler tells a reset after all the client sent from one
// that cut it short only by the final size against what was read of the
// stream (quic.Stream.ReadOffset, the fork's: the HTTP/3 frames' bytes are
// read as they go, none ahead). False when the final size is not known (the
// connection closed first: quic-go drops what was not read), when less was
// read, for a request of another server.
func Whole(r *http.Request) bool {
	p, _ := r.Context().Value(pendingKey{}).(*pending)
	b, ok := r.Body.(interface{ StreamID() quic.StreamID })
	if p == nil || !ok {
		return false
	}
	p.mu.Lock()
	str := p.handled[b.StreamID()]
	p.mu.Unlock()
	if str == nil {
		return false
	}
	// Called at once when the final size is known; else taken back (the
	// event loop may call it in between, hence the atomic). A connection
	// closed first never calls it.
	var final atomic.Int64
	final.Store(-1)
	str.SetReceiveFinalSizeCallback(func(n int64) { final.Store(n) })
	n := final.Load()
	if n < 0 {
		str.SetReceiveFinalSizeCallback(nil)
		return false
	}
	return str.ReadOffset() == n
}

// take waits for room among the streams without a header and takes it for
// id; false when the connection ended first.
func (p *pending) take(conn context.Context, id quic.StreamID) bool {
	for {
		p.mu.Lock()
		if len(p.streams) < p.limit {
			p.streams[id] = time.Now()
			p.mu.Unlock()
			return true
		}
		p.mu.Unlock()
		select {
		case <-p.freed:
		case <-conn.Done():
			return false
		}
	}
}

// done takes id from the streams without a header, if it is one still:
// its header is complete, or it ended. It reports true when it had been one
// for wait or longer while the connection was full of them: its peer does
// not send headers, it holds streams.
func (p *pending) done(id quic.StreamID, wait time.Duration) (holding bool) {
	p.mu.Lock()
	since, ok := p.streams[id]
	if ok {
		holding = len(p.streams) >= p.limit && time.Since(since) >= wait
		delete(p.streams, id)
	}
	p.mu.Unlock()
	if ok {
		select {
		case p.freed <- struct{}{}:
		default:
		}
	}
	return holding
}

// headerRead is h for a request whose header is complete: its stream is
// no longer one without a header, and the time it had for the header no
// longer bounds its reads.
func headerRead(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if p, _ := r.Context().Value(pendingKey{}).(*pending); p != nil {
			// quic-go's request body knows its stream.
			if b, ok := r.Body.(interface{ StreamID() quic.StreamID }); ok {
				p.done(b.StreamID(), time.Hour) // in time, whatever it took
			}
		}
		_ = http.NewResponseController(w).SetReadDeadline(time.Time{})
		h.ServeHTTP(w, r)
	})
}

// Serve serves h on QUIC over pc until ctx ends: TLS 1.3 (QUIC has no
// other) with Go's groups, X25519MLKEM768 first, as the site's TLS has
// them (site.TLSConfigFor), ALPN h3, the certificate cert gives at each
// handshake (certfile.Holder). Which requests need X25519MLKEM768 is h's
// to say (site.PostQuantum): before raycontrol v0.36.1 the handshake took
// no other group, and a probe without ML-KEM told the QUIC names from the
// site's name over TCP by the refusal.
func Serve(ctx context.Context, pc net.PacketConn, cert func(*tls.ClientHelloInfo) (*tls.Certificate, error), h http.Handler, o Options) error {
	if o.ConnIDs != nil && o.ConnIDs.ConnectionIDLen() != ConnIDLen {
		// Shorter IDs would make the table of stateless reset tokens
		// small enough to read out (ConnIDLen).
		return fmt.Errorf("h3serve: connection IDs of %d bytes, want %d", o.ConnIDs.ConnectionIDLen(), ConnIDLen)
	}
	if a, ok := o.ConnIDs.(interface{ Ahead([]byte) bool }); ok {
		pc = &aheadConn{PacketConn: pc, ahead: a.Ahead}
	}
	tlsConf := http3.ConfigureTLSConfig(&tls.Config{MinVersion: tls.VersionTLS13, GetCertificate: cert})
	tr := &quic.Transport{Conn: pc, StatelessResetKey: o.ResetKey, ConnectionIDLength: ConnIDLen, ConnectionIDGenerator: o.ConnIDs,
		// Each connection's streams without a header, where its requests
		// find them too: their contexts come from the connection's.
		ConnContext: func(ctx context.Context, _ *quic.ClientInfo) (context.Context, error) {
			ctx = context.WithValue(ctx, pendingKey{}, newPending(o.PendingStreams))
			if o.Datagrams {
				// The connection's sender of datagrams (datagrams.go): its
				// requests find it in their contexts.
				ctx = context.WithValue(ctx, senderKey{}, newSender())
			}
			if o.ConnContext != nil {
				ctx = o.ConnContext(ctx)
			}
			return ctx, nil
		}}
	// The connections Window may be asked of, and their ends: quic-go's
	// hook has the connection and nothing else, and may call nothing of it.
	var ends sync.Map // *quic.Conn → <-chan struct{}
	var allow func(*quic.Conn, uint64) bool
	if o.Window != nil {
		allow = func(c *quic.Conn, delta uint64) bool {
			v, _ := ends.Load(c)
			done, ok := v.(<-chan struct{})
			return ok && o.Window(c, done, delta)
		}
	}
	ln, err := tr.ListenEarly(tlsConf, config(o, allow))
	if err != nil {
		return err
	}
	// A connection without a request goes after the same time as a silent
	// one. Its requests know the connection (Conn).
	srv := &http3.Server{Handler: headerRead(h), IdleTimeout: o.Idle, MaxHeaderBytes: o.MaxHeaderBytes, EnableDatagrams: o.Datagrams,
		ConnContext: func(ctx context.Context, c *quic.Conn) context.Context { return context.WithValue(ctx, connKey{}, c) }}
	wait := o.HeaderWait
	if wait == 0 {
		wait = HeaderTimeout
	}
	// The connections are taken here, not by http3.Server's own loop,
	// which takes every stream a peer opens and waits for its header
	// without an end.
	var conns sync.WaitGroup
	for {
		qc, aerr := ln.Accept(ctx)
		if aerr != nil {
			err = aerr
			break
		}
		if o.Accept != nil && !o.Accept(qc) {
			go CloseIdle(qc) // it waits for the connection's end: not here
			continue
		}
		conns.Go(func() {
			if allow != nil {
				ends.Store(qc, qc.Context().Done())
				defer ends.Delete(qc)
			}
			serveConn(ctx, srv, qc, wait, o.PendingStreams)
		})
	}
	_ = ln.Close()
	conns.Wait() // each is closed with ctx, with a word to its client
	// The socket first: the transport waits for its reader, and a deadline
	// does not wake one that waits on the front's datagrams
	// (nikoipc.PacketConn).
	_ = pc.Close()
	_ = tr.Close()
	if ctx.Err() == nil && !errors.Is(err, quic.ErrServerClosed) {
		return err
	}
	return nil
}

type connKey struct{}

// Conn is the QUIC connection of a request the server serves; nil for
// any other context.
func Conn(ctx context.Context) *quic.Conn {
	c, _ := ctx.Value(connKey{}).(*quic.Conn)
	return c
}

// aheadConn drops a client's short-header packet for a connection ID the
// server's generator will issue and has not yet (quiccid.Generator.Ahead).
// quic-go answers a packet for an ID it does not know with a stateless
// reset whose token is a function of the ID and the service's key, which
// never changes: whoever has the label's key reads the counter in the
// server's IDs, could collect the tokens of the IDs to come and end those
// connections later (review of quic-cid-route-v1, F2). The socket's sizes
// are the socket's: quic-go asks for them as of a UDP socket.
type aheadConn struct {
	net.PacketConn
	ahead func([]byte) bool
}

// minShort is the shortest short-header packet with an ID of ConnIDLen
// that quic-go could open: the header, the packet number's 4 bytes and the
// 16 of the header protection's sample.
const minShort = 1 + ConnIDLen + 4 + 16

func (c *aheadConn) ReadFrom(b []byte) (int, net.Addr, error) {
	for {
		n, addr, err := c.PacketConn.ReadFrom(b)
		if err != nil || n < minShort || b[0]&0xc0 != 0x40 || !c.ahead(b[1:1+ConnIDLen]) {
			return n, addr, err
		}
	}
}

func (c *aheadConn) SetReadBuffer(bytes int) error {
	if s, ok := c.PacketConn.(interface{ SetReadBuffer(int) error }); ok {
		return s.SetReadBuffer(bytes)
	}
	return errors.New("h3serve: the socket has no read buffer to size")
}

func (c *aheadConn) SetWriteBuffer(bytes int) error {
	if s, ok := c.PacketConn.(interface{ SetWriteBuffer(int) error }); ok {
		return s.SetWriteBuffer(bytes)
	}
	return errors.New("h3serve: the socket has no write buffer to size")
}

// serveConn serves the requests of one connection until it ends, or ctx
// does: then the client is told (H3_NO_ERROR), as http3.Server.Close tells
// it.
func serveConn(ctx context.Context, srv *http3.Server, qc *quic.Conn, wait time.Duration, limit int) {
	hc, err := srv.NewRawServerConn(qc)
	if err != nil {
		_ = qc.CloseWithError(quic.ApplicationErrorCode(http3.ErrCodeInternalError), "")
		return
	}
	stop := context.AfterFunc(ctx, func() { _ = hc.CloseWithError(quic.ApplicationErrorCode(http3.ErrCodeNoError), "") })
	defer stop()
	waiting, _ := qc.Context().Value(pendingKey{}).(*pending)
	if waiting == nil {
		waiting = newPending(limit)
	}
	var streams sync.WaitGroup
	defer streams.Wait()
	// The requests' datagrams, while the connection lasts.
	if snd, ok := qc.Context().Value(senderKey{}).(*sender); ok {
		snd.qc = qc
		streams.Go(snd.run)
	}
	// The control and QPACK streams.
	streams.Go(func() {
		for {
			str, err := qc.AcceptUniStream(context.Background())
			if err != nil {
				return
			}
			go hc.HandleUnidirectionalStream(str)
		}
	})
	for {
		str, err := qc.AcceptStream(context.Background())
		if err != nil {
			return // the connection ended
		}
		id := str.StreamID()
		if !waiting.take(qc.Context(), id) {
			return
		}
		_ = str.SetReadDeadline(time.Now().Add(wait))
		waiting.handle(str)
		streams.Go(func() {
			// Until the request is handled, or the connection ended.
			hc.HandleRequestStream(str)
			waiting.gone(id)
			if waiting.done(id, wait) {
				// Not who: no address in the log, and nothing is logged.
				_ = hc.CloseWithError(quic.ApplicationErrorCode(http3.ErrCodeExcessiveLoad), "")
			}
		})
	}
}
