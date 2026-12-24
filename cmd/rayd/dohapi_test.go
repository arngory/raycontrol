package main

import (
	"bufio"
	"context"
	"io"
	"log/slog"
	"net"
	"net/http"
	"path/filepath"
	"testing"
	"time"

	"connectrpc.com/connect"

	"github.com/arngory/raycontrol/internal/api"
	nodev1 "github.com/arngory/raycontrol/internal/gen/raycontrol/node/v1"
	"github.com/arngory/raycontrol/internal/provision"
	"github.com/arngory/raycontrol/internal/render"
	"github.com/arngory/raycontrol/internal/store"
)

// RevokeDevice through the API reaches DoH's tokens by itself, before it
// answers: the API's change runs dohLinks.forget, whose Forget makes the
// handler load the tokens again, and the first query after the answer with
// the revoked device's token gets the quick 404, not when the handler's
// 30 s cache runs out nor when dohLinks.serve wakes; the sibling's goes on.
// Nothing in the test calls Forget or wakes dohLinks.serve.
func TestDoHRevokeThroughAPI(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	dir := t.TempDir()
	st, err := store.Open(ctx, filepath.Join(dir, "rayd.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	params, err := provision.Init(ctx, st, provision.Options{Host: "203.0.113.7", Domain: "example.test"})
	if err != nil {
		t.Fatal(err)
	}
	for _, kind := range []string{"reality", "doh"} {
		if _, err := provision.CreateService(ctx, st, store.Service{Kind: kind, Name: kind, Enabled: true}); err != nil {
			t.Fatal(err)
		}
	}
	site, err := st.ServiceByName(ctx, "site")
	if err != nil {
		t.Fatal(err)
	}
	k := newSiteKeyPair(t)
	chainPEM, _ := issueChain(t, k)
	if err := st.UpdateService(ctx, site.ID, store.ServiceUpdate{Set: map[string][]byte{
		provision.SecretTLSChain: chainPEM, provision.SecretTLSKey: k.der}}); err != nil {
		t.Fatal(err)
	}
	svc, err := st.ServiceByName(ctx, "doh")
	if err != nil {
		t.Fatal(err)
	}
	alice, err := st.CreateUser(ctx, store.User{Name: "alice", Enabled: true, Services: []int64{svc.ID}})
	if err != nil {
		t.Fatal(err)
	}
	devA, keyA, err := st.CreateDevice(ctx, "alice", "a", "user")
	if err != nil {
		t.Fatal(err)
	}
	_, keyB, err := st.CreateDevice(ctx, "alice", "b", "user")
	if err != nil {
		t.Fatal(err)
	}
	c, err := st.Credentials(ctx, svc.ID, []int64{alice.ID}, store.NewUUID)
	if err != nil {
		t.Fatal(err)
	}
	a, b := store.DoHDeviceToken(c[alice.ID], keyA[:]), store.DoHDeviceToken(c[alice.ID], keyB[:])

	// rayd's wiring: the API's changes are what dohLinks.serve wakes on.
	srv := &api.Server{Store: st, Params: params, Version: "test"}
	sock := filepath.Join(dir, "rayd.sock")
	apiDone := make(chan error, 1)
	go func() { apiDone <- srv.ServeUnix(ctx, sock, api.PeerPolicy{}) }()
	paths := render.Paths{Rendered: filepath.Join(dir, "rendered"), Run: filepath.Join(dir, "run"), Supervised: true}
	startDoHProcess(t, paths, slog.New(slog.DiscardHandler))
	links, err := newDoHLinks(ctx, st, paths, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	srv.AfterChange(links.forget)
	dohDone := make(chan struct{})
	go func() {
		links.serve(ctx, srv.Changes)
		close(dohDone)
	}()
	t.Cleanup(func() { cancel(); <-dohDone; <-apiDone; links.close() })
	// Until both take a connection: a socket's file is there from bind(2)
	// on, a moment before listen(2), and a dial in between is refused.
	for i := 0; ; i++ {
		ready := true
		for p, network := range map[string]string{paths.DoHSocket("doh"): "unixpacket", sock: "unix"} {
			c, err := net.Dial(network, p)
			if err != nil {
				ready = false
				continue
			}
			c.Close()
		}
		if ready {
			break
		}
		if i == 400 {
			t.Fatal("no DoH or API socket")
		}
		time.Sleep(10 * time.Millisecond)
	}
	dial := passed(t, paths.DoHSocket("doh"), "doh")
	status := func(tok string) int {
		t.Helper()
		conn, _, err := dial()
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		if _, err := io.WriteString(conn, "PUT /dns-query/"+tok+" HTTP/1.1\r\nHost: "+reloadName+"\r\nContent-Length: 0\r\n\r\n"); err != nil {
			t.Fatal(err)
		}
		resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	if status(a) != http.StatusMethodNotAllowed || status(b) != http.StatusMethodNotAllowed {
		t.Fatal("the devices' tokens before")
	}
	if _, err := api.NewUnixClient(sock).RevokeDevice(ctx, connect.NewRequest(&nodev1.RevokeDeviceRequest{Id: devA.ID})); err != nil {
		t.Fatal(err)
	}
	if got := status(a); got != http.StatusNotFound {
		t.Fatalf("the revoked device's token, right after the API's answer: %d", got)
	}
	if got := status(b); got != http.StatusMethodNotAllowed {
		t.Errorf("the sibling's token after the revocation: %d", got)
	}
}
