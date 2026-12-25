package naive

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"

	"github.com/arngory/raycontrol/internal/attest"
	"github.com/arngory/raycontrol/internal/h3serve"
	"github.com/arngory/raycontrol/internal/relaydest"
	"github.com/arngory/raycontrol/internal/site"
)

// A Gate decides each authenticated CONNECT (the relay's entry,
// relay-entry-v1 §4.3): its refusal is a 403 with the reason and
// naive's Padding, before any dial; what it lets on is dialed. It is given
// the user (u5 of u5-ab12), and app-attest's tags count for nothing beside it.
func TestGate(t *testing.T) {
	overProtos(t, func(t *testing.T) {
		var mu sync.Mutex
		var users []string
		e := newAttestEnv(t, func(s *Server) {
			s.Attest = nil
			s.Gate = func(r *http.Request, user string, _ bool) (string, *relaydest.Destinations) {
				mu.Lock()
				users = append(users, user)
				mu.Unlock()
				if r.Host == "open.test:443" {
					return "", nil
				}
				return "policy", nil
			}
		})
		resp, _, err := e.connect(e.tr, "closed.test:443", req{tag: "bank-a"})
		if err != nil {
			t.Fatal(err)
		}
		wantRefused(t, "a stream the gate refuses", resp, "policy")
		resp, _, err = e.connect(e.tr, AttestName+":0", req{})
		if err != nil {
			t.Fatal(err)
		}
		wantRefused(t, "attest.niko.arpa without Attest", resp, "policy")
		resp, _, err = e.connect(e.tr, "open.test:443", req{})
		wantPass(t, "a stream the gate lets on", resp, err)
		eventually(t, "the dial", func() bool { return len(e.dials()) == 1 })
		if d := e.dials(); d[0] != "open.test:443" {
			t.Fatalf("dials %v", d)
		}
		// Without a password: the site's answer, the gate never asked.
		resp, _, err = e.connect(e.tr, "open.test:443", req{pw: "-"})
		if err != nil || resp.StatusCode != http.StatusNotFound {
			t.Fatalf("no password: %v %v", resp, err)
		}
		mu.Lock()
		defer mu.Unlock()
		if len(users) != 3 || users[0] != "u5" {
			t.Fatalf("the gate was asked for %v", users)
		}
	})
}

// A gate's refusal by the policy names the lists it is by (relay-entry-v1
// §4.3); one for the want of a proof does not, nor a node's own refusal.
func TestGateListsVersion(t *testing.T) {
	overProtos(t, func(t *testing.T) {
		var why atomic.Value
		e := newAttestEnv(t, func(s *Server) {
			s.Gate = func(*http.Request, string, bool) (string, *relaydest.Destinations) { return why.Load().(string), nil }
		})
		for _, c := range []struct{ why, version string }{{"policy", "42"}, {"attest", ""}, {"attest-required", ""}} {
			why.Store(c.why)
			resp, _, err := e.connect(e.tr, "closed.test:443", req{})
			if err != nil {
				t.Fatal(err)
			}
			wantRefused(t, c.why, resp, c.why)
			if v := resp.Header.Get(ListsVersionHeader); v != c.version {
				t.Errorf("%s: %s %q, want %q", c.why, ListsVersionHeader, v, c.version)
			}
		}
	})
}

// A Gate's refusal of a connect-udp request is a 403 before its 200, as a
// CONNECT's.
func TestGateUDP(t *testing.T) {
	users := filepath.Join(t.TempDir(), "users.json")
	writeUsersNamed(t, users, map[string]string{"pw": "u5-ab12"})
	answer, _ := site.Responder(site.Answer404, "")
	h := &Server{Users: &Users{Path: users}, Answer: answer, UDP: true, H3: h3Datagrams, Log: slog.New(slog.DiscardHandler),
		Gate: func(*http.Request, string, bool) (string, *relaydest.Destinations) { return "policy", nil }}
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	cert := testCert(t)
	ctx, stop := context.WithCancel(context.Background())
	served := make(chan error, 1)
	so := h3Options()
	so.Datagrams = true
	go func() {
		served <- h3serve.Serve(ctx, pc, func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return &cert, nil }, h, so)
	}()
	defer func() {
		stop()
		<-served
	}()
	qc, err := quic.DialAddr(t.Context(), pc.LocalAddr().String(), testClientTLS(http3.NextProtoH3), &quic.Config{EnableDatagrams: true})
	if err != nil {
		t.Fatal(err)
	}
	defer qc.CloseWithError(0, "")
	cc := (&http3.Transport{EnableDatagrams: true}).NewClientConn(qc)
	<-cc.ReceivedSettings()
	rs, err := cc.OpenRequestStream(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	r, _ := http.NewRequest(http.MethodConnect, "https://naive.test/.well-known/masque/udp/%2A/%2A/", nil)
	r.Proto = ConnectUDP
	r.Header.Set(UDPHeader, "1")
	r.Header.Set("Padding", paddingHeader())
	r.Header.Set("Proxy-Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte("niko:pw")))
	if err := rs.SendRequestHeader(r); err != nil {
		t.Fatal(err)
	}
	resp, err := rs.ReadResponse()
	if err != nil {
		t.Fatal(err)
	}
	wantRefused(t, "connect-udp the gate refuses", resp, "policy")
}

// A users file older than MaxAge is nobody (relay-entry-v1 §6): its
// passwords are refused and their live streams end; a fresh file brings
// them back. Without MaxAge the age counts for nothing.
func TestUsersMaxAge(t *testing.T) {
	path := filepath.Join(t.TempDir(), "users.json")
	writeUsersNamed(t, path, map[string]string{"pw": "u5-ab12"})
	u := &Users{Path: path, MaxAge: time.Hour, every: time.Nanosecond}
	plain := &Users{Path: path, every: time.Nanosecond}
	live, ok := u.admit(t.Context(), "pw")
	if !ok || u.Expired() {
		t.Fatal("a fresh file: not admitted")
	}
	defer live.leave()
	old := time.Now().Add(-2 * time.Hour)
	if err := os.Chtimes(path, old, old); err != nil {
		t.Fatal(err)
	}
	if u.Accepts("pw") || !u.Expired() {
		t.Fatal("a file older than MaxAge: still accepted")
	}
	if !errors.Is(context.Cause(live.ctx), errRevoked) {
		t.Fatalf("a live stream past MaxAge: %v", context.Cause(live.ctx))
	}
	if !plain.Accepts("pw") || plain.Expired() {
		t.Fatal("without MaxAge an old file is refused")
	}
	time.Sleep(2 * time.Millisecond)
	writeUsersNamed(t, path, map[string]string{"pw": "u5-ab12"})
	if !u.Accepts("pw") || u.Expired() {
		t.Fatal("a fresh file again: not accepted")
	}
}

// A Gate is told whether the stream's connection holds a live
// confirmation for the stream's user: not before a proof, then yes, not
// for another user's stream on that connection, not once the key is gone.
func TestGateConfirmed(t *testing.T) {
	overProtos(t, func(t *testing.T) {
		var mu sync.Mutex
		var said []bool
		e := newAttestEnv(t, func(s *Server) {
			s.Gate = func(_ *http.Request, _ string, confirmed bool) (string, *relaydest.Destinations) {
				mu.Lock()
				said = append(said, confirmed)
				mu.Unlock()
				return "policy", nil
			}
		})
		d := newDevice(t)
		e.fa.register("u5", d, true)
		ask := func(pw string) bool {
			t.Helper()
			resp, _, err := e.connect(e.tr, "dest.test:443", req{pw: pw, tag: "plain"})
			if err != nil {
				t.Fatal(err)
			}
			wantRefused(t, "the gate's", resp, "policy")
			mu.Lock()
			defer mu.Unlock()
			return said[len(said)-1]
		}
		if ask("pw") {
			t.Fatal("confirmed before a proof")
		}
		if st := e.prove(e.tr, "pw", d.good(t)); st != attest.StatusOK {
			t.Fatalf("status %#x", st)
		}
		if !ask("pw") {
			t.Fatal("not confirmed after a proof")
		}
		if ask("pw6") {
			t.Fatal("another user's stream confirmed")
		}
		e.fa.forget(d)
		if ask("pw") {
			t.Fatal("confirmed with the key gone")
		}
	})
}
