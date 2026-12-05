package api

import (
	"context"
	"crypto/tls"
	"io"
	"net/http"
	"os"
	"testing"
	"time"

	"connectrpc.com/connect"

	"github.com/arngory/raycontrol/internal/gen/raycontrol/device/v1/devicev1connect"
	nodev1 "github.com/arngory/raycontrol/internal/gen/raycontrol/node/v1"
	perimeterv1 "github.com/arngory/raycontrol/internal/gen/raycontrol/perimeter/v1"
	"github.com/arngory/raycontrol/internal/gen/raycontrol/perimeter/v1/perimeterv1connect"
	"github.com/arngory/raycontrol/internal/nodeupdate"
)

// A caller that sends a request's head and then its body a byte at a time,
// or not at all, gets an answer once remoteBodyTimeout is up: before, the
// handler waited for the body as long as the connection lasted, with any
// client certificate, before the caller was known (review 2026-12,
// finding 11).
func TestRemoteSlowBody(t *testing.T) {
	defer func(d time.Duration) { remoteBodyTimeout = d }(remoteBodyTimeout)
	remoteBodyTimeout = 300 * time.Millisecond
	srv, sock, _ := startServer(t)
	ctx := context.Background()
	if _, err := NewUnixClient(sock).CreateService(ctx, connect.NewRequest(&nodev1.CreateServiceRequest{Kind: "api", Name: "api"})); err != nil {
		t.Fatal(err)
	}
	addr, pin := startRemote(t, srv)
	cert, err := NewClientCertificate()
	if err != nil {
		t.Fatal(err)
	}
	hc := RemoteHTTPClient(pin, cert)
	body, w := io.Pipe()
	defer w.Close()
	// A byte now and then, never the end.
	go func() {
		for {
			if _, err := w.Write([]byte{0}); err != nil {
				return
			}
			time.Sleep(50 * time.Millisecond)
		}
	}()
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, "https://"+addr+devicev1connect.DeviceServiceGetSelfProcedure, body)
	req.Header.Set("Content-Type", "application/proto")
	done := make(chan error, 1)
	start := time.Now()
	go func() {
		resp, err := hc.Do(req)
		if err == nil {
			_, _ = io.Copy(io.Discard, resp.Body)
			resp.Body.Close()
		}
		done <- err
	}()
	select {
	case <-done:
		if took := time.Since(start); took < remoteBodyTimeout {
			t.Fatalf("answered after %v, before the body's time was up", took)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("a body that never ends held the call")
	}
}

// The deadline is the request's, not the connection's: a relay's feed,
// whose request is one message, goes on long after it, over HTTP/2 and
// over HTTP/1.1.
func TestRemoteBodyTimeoutStream(t *testing.T) {
	defer func(d time.Duration) { remoteBodyTimeout = d }(remoteBodyTimeout)
	remoteBodyTimeout = 100 * time.Millisecond
	srv, bundles, _, now, _ := relayNode(t, "v0.28.0", "r1")
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	at, _ := serveRemoteFrom(t, srv, "198.51.100.20:40000", func(r *Remote) { r.Perimeter.Refresh = 50 * time.Millisecond })
	b := bundles["r1"]
	cert, err := DecodeClientCertificate([]byte(b.Cert))
	if err != nil {
		t.Fatal(err)
	}
	h1 := PinnedTLS(b.API.Pin, &cert)
	h1.NextProtos = nil
	for proto, hc := range map[string]*http.Client{
		"h2":       remoteHTTP(b.API.Pin, cert),
		"http/1.1": {Transport: &http.Transport{TLSClientConfig: h1, TLSNextProto: map[string]func(string, *tls.Conn) http.RoundTripper{}}},
	} {
		_ = os.Remove(srv.NodeUpdate.Request)
		st := nodeupdate.Status{ID: "6f1c0e2a9b3d4c5e", State: nodeupdate.Done, From: "v0.27.0", To: "v0.28.0", Kind: nodeupdate.Remote, Ended: now()}
		if err := nodeupdate.WriteStatus(srv.NodeUpdate.Status, st); err != nil {
			t.Fatal(err)
		}
		s, err := perimeterv1connect.NewRelayServiceClient(hc, "https://"+at).WatchRelay(ctx,
			connect.NewRequest(&perimeterv1.WatchRelayRequest{Probe: true, Updates: true}))
		if err != nil {
			t.Fatal(err)
		}
		if !s.Receive() || s.Msg().Update == nil {
			t.Fatalf("%s, first: %v %v", proto, s.Msg(), s.Err())
		}
		time.Sleep(5 * remoteBodyTimeout)
		if err := nodeupdate.WriteRequest(srv.NodeUpdate.Request, nodeupdate.Request{ID: "ab", Kind: nodeupdate.Remote, Version: "latest", By: "x", At: now()}, now()); err != nil {
			t.Fatal(err)
		}
		if !s.Receive() || s.Msg().Update != nil {
			t.Fatalf("%s, after the deadline: %v %v", proto, s.Msg(), s.Err())
		}
		s.Close()
	}
}
