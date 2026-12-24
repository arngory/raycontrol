package main

import (
	"bufio"
	"context"
	"io"
	"log/slog"
	"net"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/arngory/raycontrol/internal/deploy"
	"github.com/arngory/raycontrol/internal/provision"
	"github.com/arngory/raycontrol/internal/render"
	"github.com/arngory/raycontrol/internal/store"
)

// DoH goes on while rayd is away, a restarted process gets everything from
// rayd again, a disabled service's process serves nothing until it is
// enabled, and a device revoked while the process was down is refused.
func TestDoHProcessRestarts(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, t.TempDir()+"/rayd.db")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if _, err := provision.Init(ctx, st, provision.Options{Host: "203.0.113.7", Domain: "example.test"}); err != nil {
		t.Fatal(err)
	}
	if _, err := provision.CreateService(ctx, st, store.Service{Kind: "reality", Name: "reality", Enabled: true}); err != nil {
		t.Fatal(err)
	}
	svc, err := provision.CreateService(ctx, st, store.Service{Kind: "doh", Name: "doh", Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	siteSvc, err := st.ServiceByName(ctx, "site")
	if err != nil {
		t.Fatal(err)
	}
	k := newSiteKeyPair(t)
	chain, _ := issueChain(t, k)
	if err := st.UpdateService(ctx, siteSvc.ID, store.ServiceUpdate{Set: map[string][]byte{
		provision.SecretTLSChain: chain, provision.SecretTLSKey: k.der}}); err != nil {
		t.Fatal(err)
	}
	alice, err := st.CreateUser(ctx, store.User{Name: "alice", Enabled: true, Services: []int64{svc.ID}})
	if err != nil {
		t.Fatal(err)
	}
	c, err := st.Credentials(ctx, svc.ID, []int64{alice.ID}, store.NewUUID)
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
	a, b := store.DoHDeviceToken(c[alice.ID], keyA[:]), store.DoHDeviceToken(c[alice.ID], keyB[:])

	dir := t.TempDir()
	paths := render.Paths{Rendered: dir + "/rendered", Run: dir + "/run", Supervised: true}
	quiet := slog.New(slog.DiscardHandler)
	// startRayd is rayd's side as rayd begins, before its loop's first
	// round; change is what a call of the API runs before it answers and
	// what the loop wakes on.
	startRayd := func() (stop, change func()) {
		t.Helper()
		rctx, cancel := context.WithCancel(ctx)
		links, err := newDoHLinks(rctx, st, paths, quiet)
		if err != nil {
			t.Fatal(err)
		}
		wakes := make(chan chan struct{}, 1)
		wakes <- make(chan struct{})
		done := make(chan struct{})
		go func() {
			links.serve(rctx, func() <-chan struct{} { w := <-wakes; wakes <- w; return w })
			close(done)
		}()
		return func() { cancel(); <-done; links.close() }, func() {
			close(<-wakes)
			wakes <- make(chan struct{})
			links.forget()
		}
	}
	// status is the answer to a method DoH does not take: 405 for a token
	// accepted; 0: no answer.
	status := func(tok string) int {
		front, err := net.DialUnix("unixpacket", nil, &net.UnixAddr{Name: paths.DoHSocket("doh"), Net: "unixpacket"})
		if err != nil {
			return 0
		}
		conn, _, err := passedTo(t, front, "doh")()
		if err != nil {
			return 0
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
		if _, err := io.WriteString(conn, "PUT /dns-query/"+tok+" HTTP/1.1\r\nHost: "+reloadName+"\r\nContent-Length: 0\r\n\r\n"); err != nil {
			return 0
		}
		resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
		if err != nil {
			return 0
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	until := func(what, tok string, want int) {
		t.Helper()
		got := -1
		for end := time.Now().Add(10 * time.Second); time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
			if got = status(tok); got == want {
				return
			}
		}
		t.Fatalf("%s: %d, want %d", what, got, want)
	}

	stopProc := startDoHProcess(t, paths, quiet)
	if got := status(a); got != 0 {
		t.Fatalf("the process before rayd: %d", got)
	}
	stopRayd, _ := startRayd()
	until("rayd started", a, http.StatusMethodNotAllowed)
	stopRayd()
	if got := status(b); got != http.StatusMethodNotAllowed {
		t.Fatalf("while rayd is away: %d", got)
	}

	// A device revoked by a call in rayd's first moment, before its loop has
	// been through the services, or in its last, after the loop has ended:
	// the process, which goes on, refuses it when the call has answered.
	for _, when := range []string{"first", "last"} {
		dev, key, err := st.CreateDevice(ctx, "alice", when, "user")
		if err != nil {
			t.Fatal(err)
		}
		links, err := newDoHLinks(ctx, st, paths, quiet)
		if err != nil {
			t.Fatal(err)
		}
		links.forget()
		tok := store.DoHDeviceToken(c[alice.ID], key[:])
		if got := status(tok); got != http.StatusMethodNotAllowed {
			t.Fatalf("rayd's %s moment, the device: %d", when, got)
		}
		if when == "first" { // a rayd that has said nothing yet
			links.close()
			if links, err = newDoHLinks(ctx, st, paths, quiet); err != nil {
				t.Fatal(err)
			}
		} else {
			ended, cancel := context.WithCancel(ctx)
			cancel()
			links.serve(ended, func() <-chan struct{} { return nil })
		}
		if _, err := st.RevokeDevice(ctx, dev.ID); err != nil {
			t.Fatal(err)
		}
		links.forget()
		if got := status(tok); got == http.StatusMethodNotAllowed {
			t.Errorf("rayd's %s moment: the revoked device's token is taken", when)
		}
		links.close()
	}

	// The process down while a device is revoked: nothing holds the call,
	// and the next process never takes the token.
	stopRayd, change := startRayd()
	defer func() { stopRayd() }()
	stopProc()
	if _, err := st.RevokeDevice(ctx, devA.ID); err != nil {
		t.Fatal(err)
	}
	at := time.Now()
	change()
	if took := time.Since(at); took > time.Second {
		t.Errorf("a change with no process: %v", took)
	}
	startDoHProcess(t, paths, quiet)
	until("the process restarted", b, http.StatusMethodNotAllowed)
	if got := status(a); got != http.StatusNotFound {
		t.Errorf("the device revoked while the process was down: %d", got)
	}

	if err := st.SetServiceEnabled(ctx, "doh", false); err != nil {
		t.Fatal(err)
	}
	change()
	until("the service disabled", b, 0)
	if err := st.SetServiceEnabled(ctx, "doh", true); err != nil {
		t.Fatal(err)
	}
	change()
	until("the service enabled", b, http.StatusMethodNotAllowed)
}

// Every flag the DoH unit gives rayd doh is one it knows.
func TestDoHUnitFlags(t *testing.T) {
	known := commandFlags(t, "doh.go", "cmdDoH")
	p := render.DefaultPaths
	p.Supervised = true // every flag
	plan := deploy.Build(deploy.Inputs{FrontTCP: true, Services: []deploy.ServiceInput{{Kind: "doh", Name: "d", UID: 9120}}}, p, deploy.DefaultBinaries)
	n := 0
	for _, pr := range plan.Processes {
		if len(pr.Args) < 2 || pr.Args[1] != "doh" {
			continue
		}
		n++
		for _, arg := range pr.Args[2:] {
			if name, ok := strings.CutPrefix(arg, "-"); ok && !slices.Contains(known, name) {
				t.Errorf("rayd doh does not know -%s", name)
			}
		}
	}
	if n != 1 {
		t.Fatalf("%d DoH processes in the plan", n)
	}
}
