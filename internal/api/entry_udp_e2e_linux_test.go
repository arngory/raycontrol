package api_test

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"net/netip"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"

	"github.com/arngory/raycontrol/internal/attest/attesttest"
	"github.com/arngory/raycontrol/internal/h3serve"
	"github.com/arngory/raycontrol/internal/naive"
)

// h3Datagrams is cmd/rayd's naiveH3.
func h3Datagrams(ctx context.Context, w http.ResponseWriter) (func() naive.H3Stream, bool) {
	take, ok := h3serve.Datagrams(ctx, w)
	if !ok {
		return nil, false
	}
	return func() naive.H3Stream { return take() }, true
}

// entryQUIC is a phone's client of the entry over HTTP/3: one QUIC
// connection, which is what a proof confirms.
type entryQUIC struct {
	t       *testing.T
	cc      *http3.ClientConn
	node    [16]byte
	binding [32]byte
}

// newEntryQUIC serves ns over HTTP/3 as rayd relay-entry does, and
// connects to it.
func newEntryQUIC(t *testing.T, ns *naive.Server, cert tls.Certificate, pool *x509.CertPool, node [16]byte, binding [32]byte) *entryQUIC {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	run(t, func(ctx context.Context) {
		if err := h3serve.Serve(ctx, pc, func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return &cert, nil }, ns,
			h3serve.Options{Idle: 2 * time.Minute, MaxStreams: naive.MaxStreams, PendingStreams: naive.PendingStreams,
				MaxHeaderBytes: naive.MaxHeaderBytes, ConnContext: naive.ConnContext, Datagrams: true}); err != nil {
			t.Error(err)
		}
	})
	return dialEntryQUIC(t, pc.LocalAddr().String(), &tls.Config{RootCAs: pool}, node, binding)
}

func dialEntryQUIC(t *testing.T, addr string, conf *tls.Config, node [16]byte, binding [32]byte) *entryQUIC {
	t.Helper()
	conf.NextProtos, conf.MinVersion = []string{http3.NextProtoH3}, tls.VersionTLS13
	conf.CurvePreferences = []tls.CurveID{tls.X25519MLKEM768}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	qc, err := quic.DialAddr(ctx, addr, conf, &quic.Config{EnableDatagrams: true})
	if err != nil {
		t.Fatalf("QUIC to the entry: %v", err)
	}
	t.Cleanup(func() { _ = qc.CloseWithError(0, "") })
	return &entryQUIC{t: t, cc: (&http3.Transport{EnableDatagrams: true}).NewClientConn(qc), node: node, binding: binding}
}

func (q *entryQUIC) request(r *http.Request, password, tag string) (*http.Response, *http3.RequestStream) {
	q.t.Helper()
	r.Header.Set("Padding", naive.PaddingHeader())
	r.Header.Set("Proxy-Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte("niko:"+password)))
	if tag != "" {
		r.Header.Set(naive.AppSetHeader, tag)
	}
	rs, err := q.cc.OpenRequestStream(q.t.Context())
	if err != nil {
		q.t.Fatal(err)
	}
	q.t.Cleanup(func() { rs.CancelRead(0); rs.CancelWrite(0) })
	if err := rs.SendRequestHeader(r); err != nil {
		q.t.Fatal(err)
	}
	resp, err := rs.ReadResponse()
	if err != nil {
		q.t.Fatal(err)
	}
	return resp, rs
}

func (q *entryQUIC) connectUDP(password, tag string) (*http.Response, *http3.RequestStream) {
	q.t.Helper()
	r, _ := http.NewRequest(http.MethodConnect, "https://entry.test/.well-known/masque/udp/%2A/%2A/", nil)
	r.Proto = naive.ConnectUDP
	r.Header.Set("Capsule-Protocol", "?1")
	r.Header.Set(naive.UDPHeader, "1")
	return q.request(r, password, tag)
}

func (q *entryQUIC) prove(password string, d *attesttest.Device) byte {
	q.t.Helper()
	r, _ := http.NewRequest(http.MethodConnect, "https://entry.test", nil)
	r.Host = naive.AttestName + ":0"
	resp, rs := q.request(r, password, "")
	raw, err := base64.RawURLEncoding.DecodeString(resp.Header.Get(naive.AttestNonceHeader))
	if resp.StatusCode != http.StatusOK || err != nil || len(raw) != 32 {
		q.t.Fatalf("a proof's stream over HTTP/3: %s", resp.Status)
	}
	s := naive.ClientStream(io.NopCloser(rs), rs)
	if _, err := s.Write(d.Frame([32]byte(raw), q.node, q.binding)); err != nil {
		q.t.Fatal(err)
	}
	var b [1]byte
	if _, err := io.ReadFull(s, b[:]); err != nil {
		q.t.Fatalf("no status: %v", err)
	}
	return b[0]
}

// sourceServer answers each datagram with the address it came from.
func sourceServer(t *testing.T) netip.AddrPort {
	t.Helper()
	pc, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pc.Close() })
	go func() {
		for {
			_, from, err := pc.ReadFromUDPAddrPort(make([]byte, 2048))
			if err != nil {
				return
			}
			_, _ = pc.WriteToUDPAddrPort([]byte(from.String()), from)
		}
	}()
	return netip.MustParseAddrPort(pc.LocalAddr().String())
}

// udpSource asks the sourceServer at to, through the request rs, where it
// is seen from (naive-udp-v1 §3.2's datagrams).
func udpSource(t *testing.T, rs *http3.RequestStream, to netip.AddrPort) string {
	t.Helper()
	ip := to.Addr().As4()
	head := binary.BigEndian.AppendUint16(append([]byte{2, 4}, ip[:]...), to.Port())
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	if err := rs.SendDatagram(append(head, "where"...)); err != nil {
		t.Fatal(err)
	}
	b, err := rs.ReceiveDatagram(ctx)
	if err != nil {
		t.Fatalf("no answer through connect-udp: %v", err)
	}
	if len(b) < len(head) || string(b[:len(head)]) != string(head) {
		t.Fatalf("an answer not from %v: % x", to, b)
	}
	return string(b[len(head):])
}
