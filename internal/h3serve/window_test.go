package h3serve

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"reflect"
	"sync"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"github.com/quic-go/quic-go/qlog"
	"github.com/quic-go/quic-go/qlogwriter"
)

// Window is asked before a connection's receive window grows, with the
// connection its requests know (Conn) and an end that comes with the
// connection's; what it says is what quic-go does. Without it the server's
// QUIC configuration is the same but for the hook.
func TestWindow(t *testing.T) {
	o := Options{Idle: time.Minute, MaxStreams: 100, PendingStreams: 10, MaxHeaderBytes: 16 << 10}
	plain, hooked := Config(o), config(o, func(*quic.Conn, uint64) bool { return false })
	if hooked.AllowConnectionWindowIncrease == nil || plain.AllowConnectionWindowIncrease != nil {
		t.Fatal("the hook is not where it belongs")
	}
	// Both run BBR (funcs are never DeepEqual, so it is checked apart).
	if plain.CongestionControl == nil || hooked.CongestionControl == nil {
		t.Fatal("no congestion control of ours (BBR)")
	}
	hooked.AllowConnectionWindowIncrease, hooked.GetConfigForClient, plain.GetConfigForClient = nil, nil, nil
	hooked.CongestionControl, plain.CongestionControl = nil, nil
	if !reflect.DeepEqual(plain, hooked) {
		t.Fatalf("the hook changed the configuration:\n%+v\n%+v", plain, hooked)
	}
	for _, grant := range []bool{false, true} {
		var mu sync.Mutex
		var asked []*quic.Conn
		var grown uint64
		var ends []<-chan struct{}
		o.Window = func(c *quic.Conn, done <-chan struct{}, delta uint64) bool {
			mu.Lock()
			defer mu.Unlock()
			asked, ends = append(asked, c), append(ends, done)
			if grant {
				grown += delta
			}
			return grant
		}
		const body = 16 << 20
		conns := make(chan *quic.Conn, 16)
		h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			conns <- Conn(r.Context())
			n, _ := io.Copy(io.Discard, r.Body)
			if n != body {
				w.WriteHeader(http.StatusBadRequest)
			}
		})
		raw, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		// A round trip of some 10 ms: quic-go grows a window that is read
		// within a few of them, which loopback's alone are too short for.
		udp := &delayed{PacketConn: raw}
		cert := selfSigned(t)
		ctx, stop := context.WithCancel(context.Background())
		served := make(chan error, 1)
		go func() {
			served <- Serve(ctx, udp, func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return &cert, nil }, h, o)
		}()
		addr := udp.LocalAddr().String()
		seen := &maxData{}
		tr := &http3.Transport{
			QUICConfig: &quic.Config{Tracer: func(context.Context, bool, quic.ConnectionID) qlogwriter.Trace { return seen }},
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true, //nolint:gosec // G402: the test's own server
				CurvePreferences: []tls.CurveID{tls.X25519MLKEM768}},
			Dial: func(ctx context.Context, _ string, tlsConf *tls.Config, conf *quic.Config) (*quic.Conn, error) {
				return quic.DialAddrEarly(ctx, addr, tlsConf, conf)
			}}
		// quic-go asks once a window is read fast for its round trip: a
		// few uploads, for a slow run (the race detector).
		var qc *quic.Conn
		var n int
		var done []<-chan struct{}
		sent := int64(0)
		for range 5 {
			sent += body
			req, _ := http.NewRequest(http.MethodPost, "https://h3.test/", bytes.NewReader(make([]byte, body)))
			resp, err := tr.RoundTrip(req)
			if err != nil || resp.StatusCode != http.StatusOK {
				t.Fatalf("grant %v: %v %v", grant, resp, err)
			}
			resp.Body.Close()
			if c := <-conns; qc == nil {
				qc = c
			} else if c != qc {
				t.Fatal("the requests' connection changed")
			}
			mu.Lock()
			n, done = len(asked), ends
			mu.Unlock()
			if n > 0 {
				break
			}
		}
		mu.Lock()
		for _, c := range asked {
			if c != qc {
				t.Errorf("asked of another connection than the request's")
			}
		}
		mu.Unlock()
		if qc == nil || n == 0 {
			t.Fatalf("grant %v: the request's connection known %v, asked %d times", grant, qc != nil, n)
		}
		_ = tr.Close()
		for _, d := range done {
			select {
			case <-d:
			case <-time.After(5 * time.Second):
				t.Fatal("the connection's end did not come")
			}
		}
		stop()
		if err := <-served; err != nil {
			t.Fatal(err)
		}
		if grant && grown == 0 {
			t.Fatal("granted, the window did not grow")
		}
		// Denied, the window the server gives stays its first: what it lets
		// the client send is what it read and that window at most (and a
		// few kilobytes of the requests' headers).
		most := seen.most() - sent
		t.Logf("grant %v: the server's MAX_DATA %d KiB past what was sent", grant, most>>10)
		if seen.most() == 0 {
			t.Fatal("no MAX_DATA seen")
		}
		if !grant && most > 768<<10+16<<10 {
			t.Fatalf("denied, the server let %d KiB past what it read", most>>10)
		}
		if grant && most <= 768<<10+16<<10 {
			t.Fatalf("granted, the server let only %d KiB past what it read", most>>10)
		}
	}
	if Conn(context.Background()) != nil {
		t.Fatal("a connection of no request")
	}
}

// delayed is a server's socket whose datagrams go 10 ms late.
type delayed struct{ net.PacketConn }

func (d *delayed) WriteTo(b []byte, addr net.Addr) (int, error) {
	p := append([]byte(nil), b...)
	time.AfterFunc(10*time.Millisecond, func() { _, _ = d.PacketConn.WriteTo(p, addr) })
	return len(b), nil
}

// maxData keeps the largest MAX_DATA a client received.
type maxData struct {
	mu sync.Mutex
	n  int64
}

func (m *maxData) AddProducer() qlogwriter.Recorder { return m }
func (m *maxData) SupportsSchemas(string) bool      { return true }
func (m *maxData) Close() error                     { return nil }

func (m *maxData) RecordEvent(e qlogwriter.Event) {
	p, ok := e.(qlog.PacketReceived)
	if !ok {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, f := range p.Frames {
		switch f := f.Frame.(type) {
		case *qlog.MaxDataFrame:
			m.n = max(m.n, int64(f.MaximumData))
		case qlog.MaxDataFrame:
			m.n = max(m.n, int64(f.MaximumData))
		}
	}
}

func (m *maxData) most() int64 {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.n
}

// Accept is asked of each connection as it is accepted, before its
// handshake's end: false closes it as an idle connection is closed
// (CloseIdle), and serves none of its streams; true serves it as ever.
// Before the handshake is confirmed QUIC carries no application's close
// (RFC 9000 §10.2.3): the client reads a transport APPLICATION_ERROR.
func TestAccept(t *testing.T) {
	var mu sync.Mutex
	var asked int
	refuse := true
	o := Options{Idle: time.Minute, MaxStreams: 100, PendingStreams: 10, MaxHeaderBytes: 16 << 10,
		Accept: func(c *quic.Conn) bool {
			mu.Lock()
			defer mu.Unlock()
			asked++
			return !refuse
		}}
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	cert := selfSigned(t)
	ctx, stop := context.WithCancel(context.Background())
	served := make(chan error, 1)
	go func() {
		served <- Serve(ctx, pc, func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return &cert, nil }, http.NotFoundHandler(), o)
	}()
	defer func() {
		stop()
		if err := <-served; err != nil {
			t.Error(err)
		}
	}()
	conf := &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"h3"}} //nolint:gosec // G402: the test's own server
	c, err := quic.DialAddr(context.Background(), pc.LocalAddr().String(), conf, &quic.Config{MaxIdleTimeout: 10 * time.Second})
	if err == nil {
		select {
		case <-c.Context().Done():
		case <-time.After(10 * time.Second):
			t.Fatal("a refused connection is not closed")
		}
		err = context.Cause(c.Context())
	}
	var app *quic.ApplicationError
	var tr *quic.TransportError
	idle := errors.As(err, &app) && app.Remote && app.ErrorCode == quic.ApplicationErrorCode(http3.ErrCodeNoError) && app.ErrorMessage == "idle timeout"
	early := errors.As(err, &tr) && tr.Remote && tr.ErrorCode == quic.ApplicationErrorErrorCode
	if !idle && !early {
		t.Errorf("refused with %v, want an idle close", err)
	}
	mu.Lock()
	refuse = false
	mu.Unlock()
	h3 := &http3.Transport{TLSClientConfig: conf}
	defer h3.Close()
	h3.Dial = func(ctx context.Context, _ string, tlsConf *tls.Config, qc *quic.Config) (*quic.Conn, error) {
		return quic.DialAddrEarly(ctx, pc.LocalAddr().String(), tlsConf, qc)
	}
	req, _ := http.NewRequest(http.MethodGet, "https://h3.test/", nil)
	resp, err := h3.RoundTrip(req)
	if err != nil || resp.StatusCode != http.StatusNotFound {
		t.Fatalf("an accepted connection: %v %v", resp, err)
	}
	resp.Body.Close()
	mu.Lock()
	defer mu.Unlock()
	if asked != 2 {
		t.Errorf("asked %d times, want 2", asked)
	}
}
