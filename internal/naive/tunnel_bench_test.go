package naive

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"
	"unsafe"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"

	"github.com/arngory/raycontrol/internal/h3serve"
	"github.com/arngory/raycontrol/internal/site"
)

// A TCP tunnel's throughput over loopback, both ways, over each transport:
// the destination a TCP socket that sends zeros without an end (down) or
// takes all it gets (up), 1 MiB an iteration.
func BenchmarkTunnel(b *testing.B) {
	for _, proto := range protos {
		for _, dir := range []string{"down", "up"} {
			b.Run(proto+"/"+dir, func(b *testing.B) { benchTunnel(b, proto, dir == "up") })
		}
	}
}

func benchTunnel(b *testing.B, proto string, up bool) {
	dest, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		b.Fatal(err)
	}
	defer dest.Close()
	go func() {
		for {
			c, err := dest.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				if up {
					_, _ = io.Copy(io.Discard, c)
					return
				}
				buf := make([]byte, 64<<10)
				for {
					if _, err := c.Write(buf); err != nil {
						return
					}
				}
			}()
		}
	}()
	users := filepath.Join(b.TempDir(), "users.json")
	raw, _ := json.Marshal(map[string]string{HashPassword("pw"): "u5"})
	if err := os.WriteFile(users, raw, 0o600); err != nil {
		b.Fatal(err)
	}
	answer, _ := site.Responder(site.Answer404, "")
	var d net.Dialer
	h := &Server{Users: &Users{Path: users}, Answer: answer, Dial: d.DialContext, Log: slog.New(slog.DiscardHandler)}
	url, tr := benchServe(b, h, proto)
	pr, pw := io.Pipe()
	defer pw.Close()
	req, _ := http.NewRequest(http.MethodConnect, url, pr)
	req.Host = dest.Addr().String()
	req.Header.Set("Padding", paddingHeader())
	req.Header.Set("Proxy-Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte("niko:pw")))
	resp, err := tr.RoundTrip(req)
	if err != nil || resp.StatusCode != http.StatusOK {
		b.Fatal(resp, err)
	}
	defer resp.Body.Close()
	s := ClientStream(resp.Body, pw)
	buf := make([]byte, 1<<20)
	// Past the padded first frames.
	if up {
		_, _ = s.Write(buf[:64<<10])
	} else {
		_, _ = io.ReadFull(s, buf[:64<<10])
	}
	b.SetBytes(int64(len(buf)))
	for b.Loop() {
		if up {
			_, err = s.Write(buf)
		} else {
			_, err = io.ReadFull(s, buf)
		}
		if err != nil {
			b.Fatal(err)
		}
	}
}

// Many short tunnels, one after another over one connection: a CONNECT,
// 512 bytes up, 16 KiB down and the destination's end. What a tunnel
// costs to set up and tear down: the padding header, the first padded
// frames, the copies' start, the registry.
func BenchmarkConnect(b *testing.B) {
	for _, proto := range protos {
		b.Run(proto, func(b *testing.B) { benchConnect(b, proto, nil, nil) })
	}
}

// benchConnect is BenchmarkConnect's: setup, when not nil, sets the
// server up; conn, when not nil, is called once the server serves, and
// gives the headers each CONNECT carries besides naive's.
func benchConnect(b *testing.B, proto string, setup func(*Server), conn func(url string, tr http.RoundTripper) http.Header) {
	dest, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		b.Fatal(err)
	}
	defer dest.Close()
	answer := make([]byte, 16<<10)
	go func() {
		for {
			c, err := dest.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				req := make([]byte, 512)
				if _, err := io.ReadFull(c, req); err != nil {
					return
				}
				_, _ = c.Write(answer)
			}()
		}
	}()
	users := filepath.Join(b.TempDir(), "users.json")
	raw, _ := json.Marshal(map[string]string{HashPassword("pw"): "u5"})
	if err := os.WriteFile(users, raw, 0o600); err != nil {
		b.Fatal(err)
	}
	site404, _ := site.Responder(site.Answer404, "")
	var d net.Dialer
	h := &Server{Users: &Users{Path: users}, Answer: site404, Dial: d.DialContext, Log: slog.New(slog.DiscardHandler)}
	h.mem.budget = 1 << 40
	h.lim.off.Store(true)
	if setup != nil {
		setup(h)
	}
	url, tr := benchServe(b, h, proto)
	var extra http.Header
	if conn != nil {
		extra = conn(url, tr)
	}
	auth := "Basic " + base64.StdEncoding.EncodeToString([]byte("niko:pw"))
	req := make([]byte, 512)
	got := make([]byte, 32<<10)
	one := func() {
		pr, pw := io.Pipe()
		defer pw.Close()
		r, _ := http.NewRequest(http.MethodConnect, url, pr)
		r.Host = dest.Addr().String()
		r.Header.Set("Padding", paddingHeader())
		r.Header.Set("Proxy-Authorization", auth)
		for k, v := range extra {
			r.Header[k] = v
		}
		resp, err := tr.RoundTrip(r)
		if err != nil || resp.StatusCode != http.StatusOK {
			b.Fatal(resp, err)
		}
		defer resp.Body.Close()
		s := ClientStream(resp.Body, pw)
		if _, err := s.Write(req); err != nil {
			b.Fatal(err)
		}
		n := 0
		for {
			k, err := s.Read(got)
			n += k
			if errors.Is(err, io.EOF) {
				break
			}
			if err != nil {
				b.Fatal(err)
			}
		}
		if n != len(answer) {
			b.Fatalf("%d bytes down, not %d", n, len(answer))
		}
	}
	one() // the connection
	b.ReportAllocs()
	for b.Loop() {
		one()
	}
}

// benchServe serves h over proto as serveOver does, for a benchmark.
func benchServe(b *testing.B, h *Server, proto string) (string, http.RoundTripper) {
	cert, err := testCertOnce()
	if err != nil {
		b.Fatal(err)
	}
	if proto == "h2" {
		srv := httptest.NewUnstartedServer(h)
		srv.Config = h.HTTPServer()
		srv.EnableHTTP2 = true
		srv.TLS = &tls.Config{MinVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{tls.X25519MLKEM768}}
		srv.StartTLS()
		b.Cleanup(srv.Close)
		tr := &http.Transport{ForceAttemptHTTP2: true, TLSClientConfig: testClientTLS("h2")}
		b.Cleanup(tr.CloseIdleConnections)
		return srv.URL, tr
	}
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		b.Fatal(err)
	}
	ctx, stop := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- h3serve.Serve(ctx, pc, func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return &cert, nil }, h, h3Options())
	}()
	addr := pc.LocalAddr().String()
	tr := &http3.Transport{TLSClientConfig: testClientTLS(), QUICConfig: &quic.Config{MaxIdleTimeout: 30 * time.Second},
		Dial: func(ctx context.Context, _ string, tlsConf *tls.Config, conf *quic.Config) (*quic.Conn, error) {
			return quic.DialAddrEarly(ctx, addr, tlsConf, conf)
		}}
	b.Cleanup(func() {
		_ = tr.Close()
		stop()
		<-done
	})
	return "https://naive.test", tr
}

// A tunnel's bookkeeping a write, its two copies at once: each stamps its
// write (tunnelMem.up, down) and counts it (Traffic.upN, downN), next to
// each other in memory as they are ("shared"), or each copy's in a tunnel
// and a user of their own, a cache line of padding around them ("apart",
// checked: no line in common): what the two copies cost each other.
func BenchmarkTunnelStamps(b *testing.B) {
	// side is one copy's tunnel and user, alone on their lines.
	type side struct {
		_  [64]byte
		tm tunnelMem
		tr Traffic
		_  [64]byte
	}
	line := func(p unsafe.Pointer) uintptr { return uintptr(p) / 64 }
	for _, apart := range []bool{false, true} {
		name := "shared"
		if apart {
			name = "apart"
		}
		b.Run(name, func(b *testing.B) {
			up, down := new(side), new(side)
			if !apart {
				down = up
			}
			upWords := []uintptr{line(unsafe.Pointer(&up.tm.up)), line(unsafe.Pointer(&up.tr.upN))}
			downWords := []uintptr{line(unsafe.Pointer(&down.tm.down)), line(unsafe.Pointer(&down.tr.downN))}
			if apart && slices.ContainsFunc(upWords, func(l uintptr) bool { return slices.Contains(downWords, l) }) {
				b.Fatal("the two copies' words share a cache line")
			}
			ups := stampWriter{countWriter{io.Discard, up.tr.up()}, &up.tm.up, &up.tm.upN}
			downs := stampWriter{countWriter{io.Discard, down.tr.down()}, &down.tm.down, &down.tm.downN}
			p := make([]byte, 1)
			done := make(chan struct{})
			b.ResetTimer()
			go func() {
				for range b.N {
					_, _ = downs.Write(p)
				}
				close(done)
			}()
			for range b.N {
				_, _ = ups.Write(p)
			}
			<-done
		})
	}
}
