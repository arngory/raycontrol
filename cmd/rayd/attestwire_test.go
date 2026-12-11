package main

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/arngory/raycontrol/internal/appattest"
	"github.com/arngory/raycontrol/internal/attest"
	"github.com/arngory/raycontrol/internal/attest/attesttest"
	"github.com/arngory/raycontrol/internal/naive"
	"github.com/arngory/raycontrol/internal/nikoipc"
	"github.com/arngory/raycontrol/internal/provision"
	"github.com/arngory/raycontrol/internal/render"
	"github.com/arngory/raycontrol/internal/store"
	"github.com/arngory/raycontrol/internal/traffic"
)

// attestLists are the node's sets: ru-banks, and ads, which a rule blocks.
type attestLists struct{}

func (attestLists) AttestSets(context.Context) (uint64, []string, []string) {
	return 3, []string{"ads", "ru-banks"}, []string{"ads"}
}

// h2Through is a client of a backend behind the front: each connection a
// TCP connection whose socket is passed to the backend (as passed), with
// HTTP/2 over it. Each call is a client of its own connections.
func h2Through(t *testing.T, socket string) func() http.RoundTripper {
	t.Helper()
	front, err := net.DialUnix("unixpacket", nil, &net.UnixAddr{Name: socket, Net: "unixpacket"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { front.Close() })
	tcp, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { tcp.Close() })
	cfg := clientTLS(t, "h2")
	var mu sync.Mutex
	dial := func(ctx context.Context, _, _ string) (net.Conn, error) {
		mu.Lock()
		defer mu.Unlock()
		client, err := net.Dial("tcp", tcp.Addr().String())
		if err != nil {
			return nil, err
		}
		accepted, err := tcp.Accept()
		if err != nil {
			client.Close()
			return nil, err
		}
		src := netip.MustParseAddrPort(client.LocalAddr().String())
		err = nikoipc.Pass(front, accepted.(*net.TCPConn), nikoipc.Handoff{Route: "naive", Src: src, Dst: src, SNI: reloadName})
		accepted.Close()
		if err != nil {
			client.Close()
			return nil, err
		}
		c := tls.Client(client, cfg)
		if err := c.HandshakeContext(ctx); err != nil {
			client.Close()
			return nil, err
		}
		return c, nil
	}
	return func() http.RoundTripper {
		tr := &http.Transport{ForceAttemptHTTP2: true, DialTLSContext: dial}
		t.Cleanup(tr.CloseIdleConnections)
		return tr
	}
}

// attestConnect is a CONNECT of password's to target with the tag, over
// tr, unpadded: its answer and the upload's writer.
func attestConnect(t *testing.T, tr http.RoundTripper, password, target, tag string) (*http.Response, *io.PipeWriter) {
	t.Helper()
	pr, pw := io.Pipe()
	t.Cleanup(func() { pw.Close() })
	r, _ := http.NewRequestWithContext(t.Context(), http.MethodConnect, "https://"+reloadName, pr)
	r.Host = target
	r.Header.Set("Padding", naive.PaddingHeader())
	r.Header.Set(naive.PaddingTypeRequest, "0")
	r.Header.Set("Proxy-Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte("niko:"+password)))
	if tag != "" {
		r.Header.Set(naive.AppSetHeader, tag)
	}
	resp, err := tr.RoundTrip(r)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { resp.Body.Close() })
	return resp, pw
}

// attestStream is §7.1's decision on a stream: "" for its 200, else the
// reason of its 403.
func attestStream(t *testing.T, tr http.RoundTripper, password, tag string) string {
	t.Helper()
	resp, _ := attestConnect(t, tr, password, "203.0.113.9:443", tag)
	switch resp.StatusCode {
	case http.StatusOK:
		return ""
	case http.StatusForbidden:
		return resp.Header.Get(naive.RefusedHeader)
	}
	t.Fatalf("a stream: %s", resp.Status)
	return ""
}

// The separate naive process enforces what rayd's settings say
// (spec/app-attest-v1.md §7.1), through the file rayd's apply renders: the
// test sets the mode, the exemptions and the keys through rayd's own
// service (appattest), renders the state as the apply does (render, with
// the site's pins), and a `rayd naive -attest` process of its own,
// reached through the front's handoff over HTTP/2, decides each stream by
// it within its read of the file. Its stats socket says the mode it
// enforces, and why not where it does not (no file yet).
func TestNaiveProcessEnforcesAttest(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	dir := t.TempDir()

	// rayd's side.
	st, err := store.Open(ctx, filepath.Join(dir, "rayd.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	var ids [2]int64
	for i, name := range []string{"alice", "bob"} {
		u, err := st.CreateUser(ctx, store.User{Name: name, Enabled: true})
		if err != nil {
			t.Fatal(err)
		}
		ids[i] = u.ID
	}
	dev, _, err := st.CreateDevice(ctx, "alice", "phone", "user")
	if err != nil {
		t.Fatal(err)
	}
	svc := &appattest.Service{Store: st, Log: slog.New(slog.DiscardHandler)}
	if err := svc.Load(ctx); err != nil {
		t.Fatal(err)
	}
	nodeID := [16]byte{0xa0, 0xa1, 0xa2}
	k, next := newSiteKeyPair(t), newSiteKeyPair(t)
	chainPEM, _ := issueChain(t, k)
	site := render.Service{Service: store.Service{ID: 1, Kind: "site", Name: "www", Enabled: true, Settings: `{}`},
		Secrets: map[string][]byte{provision.SecretTLSChain: chainPEM, provision.SecretTLSKey: k.der, provision.NextSecret(provision.SecretTLSKey): next.der}}
	nv := render.Service{Service: store.Service{ID: 2, Kind: "naive", Name: "nv", Enabled: true, Settings: `{"site":"www","sni":"` + reloadName + `"}`}}

	chainFile, keyFile, users := filepath.Join(dir, "chain.pem"), filepath.Join(dir, "key.pem"), filepath.Join(dir, "users.json")
	attestFile, socket, stats := filepath.Join(dir, render.NaiveAttest), filepath.Join(dir, "naive.sock"), filepath.Join(dir, "stats.sock")
	replaceFile(t, chainFile, chainPEM)
	replaceFile(t, keyFile, k.pem)
	usersJSON, _ := json.Marshal(map[string]string{naive.HashPassword("pw-alice"): "u" + strconv.FormatInt(ids[0], 10),
		naive.HashPassword("pw-bob"): "u" + strconv.FormatInt(ids[1], 10)})
	replaceFile(t, users, usersJSON)

	// apply is rayd's apply: the state now, rendered for the service,
	// written whole.
	apply := func() {
		t.Helper()
		snap, err := svc.NaiveSnapshot(ctx, nodeID, attestLists{})
		if err != nil || snap == nil {
			t.Fatal(snap, err)
		}
		files, _, err := render.Render(render.Model{FrontTCP: true, FrontUDP: true, Now: time.Now(), Services: []render.Service{site, nv}, Attest: snap},
			render.DefaultPaths)
		if err != nil {
			t.Fatal(err)
		}
		for _, f := range files {
			if f.Path == render.DefaultPaths.Rendered+"/nv/"+render.NaiveAttest {
				replaceFile(t, attestFile, f.Content)
				return
			}
		}
		t.Fatal("no file rendered")
	}
	// enforced waits for the process to say it enforces mode, as rayctl
	// reads it (the stats socket).
	enforced := func(mode string) {
		t.Helper()
		var r traffic.Reading
		for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(100 * time.Millisecond) {
			if r, err = traffic.ReadLine(ctx, stats); err == nil && r.Attest != nil && r.Attest.Mode == mode && r.Attest.Problem == "" {
				return
			}
		}
		t.Fatalf("the process does not say it enforces %s: %+v %v", mode, r.Attest, err)
	}

	// The process starts before rayd's first apply: off, and it says why.
	cmd, out := startCommand(t, "naive", "-users", users, "-chain", chainFile, "-key", keyFile, "-socket", socket,
		"-front-uid", strconv.Itoa(os.Getuid()), "-attest", attestFile, "-stats-socket", stats)
	waitSocket(t, socket, out)
	waitSocket(t, stats, out)
	r, err := traffic.ReadLine(ctx, stats)
	if err != nil || r.Attest == nil || r.Attest.Mode != "off" || !strings.Contains(r.Attest.Problem, "no file") {
		t.Fatalf("before any file: %+v %v\n%s", r.Attest, err, out)
	}
	client := h2Through(t, socket)
	if why := attestStream(t, client(), "pw-alice", "ru-banks"); why != "" {
		t.Fatalf("off: a tag is any header: %q", why)
	}

	// consider with unattested deny: an untagged stream of a connection
	// with no proof is refused; with alice's key registered, her proof
	// over this node's pins holds and her tagged stream goes; a blocked
	// set's does not.
	if _, _, err := svc.SetMode(ctx, appattest.ModeConsider, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.SetUnattestedDeny(ctx, true, nil); err != nil {
		t.Fatal(err)
	}
	apply()
	enforced("consider")
	if why := attestStream(t, client(), "pw-alice", ""); why != "attest" {
		t.Fatalf("consider, unattested deny, no proof: %q", why)
	}
	d := attesttest.NewDevice()
	now := time.Now().UTC()
	month := int64(now.Year()*100 + int(now.Month()))
	if _, err := svc.Register(ctx, dev.ID, &attest.Verdict{Level: attest.LevelTEE, RKP: true, Boot: "verified",
		OSPatchLevel: month, VendorPatchLevel: month*100 + 1, SPKI: d.SPKI, KeyID: d.ID}); err != nil {
		t.Fatal(err)
	}
	apply()
	var set [][32]byte
	for _, p := range provision.SiteKeyPins(site.Service, site.Secrets, time.Now()) {
		b, _ := base64.RawURLEncoding.DecodeString(p)
		set = append(set, [32]byte(b))
	}
	binding, err := attest.Binding(attest.BindingPins, set)
	if err != nil {
		t.Fatal(err)
	}
	prove := func(tr http.RoundTripper) byte {
		t.Helper()
		resp, pw := attestConnect(t, tr, "pw-alice", naive.AttestName+":0", "")
		raw, err := base64.RawURLEncoding.DecodeString(resp.Header.Get(naive.AttestNonceHeader))
		if resp.StatusCode != http.StatusOK || err != nil || len(raw) != 32 {
			t.Fatalf("a proof's stream: %s\n%s", resp.Status, out)
		}
		go func() { _, _ = pw.Write(d.Frame([32]byte(raw), nodeID, binding)) }()
		var b [1]byte
		if _, err := io.ReadFull(resp.Body, b[:]); err != nil {
			t.Fatalf("no status: %v", err)
		}
		pw.Close()
		return b[0]
	}
	// The key reaches the process within its read of the file.
	proved := client()
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(200 * time.Millisecond) {
		s := prove(proved)
		if s == attest.StatusOK {
			break
		}
		if s != attest.StatusUnknownKey || time.Now().After(deadline) {
			t.Fatalf("the proof: status %#x", s)
		}
	}
	for _, c := range []struct {
		tag, why string
	}{{"ru-banks", ""}, {"ads", "policy"}, {"", ""}} {
		if why := attestStream(t, proved, "pw-alice", c.tag); why != c.why {
			t.Fatalf("consider, proven, tag %q: %q, want %q", c.tag, why, c.why)
		}
	}

	// strict: untagged refused even when proven; bob exempt: his untagged
	// stream goes.
	if _, err := svc.Allow(ctx, "ru-banks"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := svc.SetMode(ctx, appattest.ModeStrict, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Exempt(ctx, []string{"bob"}, true); err != nil {
		t.Fatal(err)
	}
	apply()
	enforced("strict")
	for _, c := range []struct {
		tr                 http.RoundTripper
		password, tag, why string
	}{
		{proved, "pw-alice", "ru-banks", ""}, {proved, "pw-alice", "", "policy"}, {client(), "pw-alice", "", "attest"},
		{client(), "pw-bob", "", ""}, {client(), "pw-bob", "ru-banks", "attest-required"},
	} {
		if why := attestStream(t, c.tr, c.password, c.tag); why != c.why {
			t.Fatalf("strict, %s, tag %q: %q, want %q", c.password, c.tag, why, c.why)
		}
	}

	// Alice's device revoked: with the next file her proven connection's
	// tagged stream is refused.
	if _, err := st.RevokeDevice(ctx, dev.ID); err != nil {
		t.Fatal(err)
	}
	apply()
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(200 * time.Millisecond) {
		why := attestStream(t, proved, "pw-alice", "ru-banks")
		if why == "attest-required" {
			break
		}
		if why != "" || time.Now().After(deadline) {
			t.Fatalf("after the revocation: %q", why)
		}
	}
	if !running(cmd) {
		t.Fatalf("the process exited:\n%s", out)
	}
	// A file taken away: the process keeps what it read, and says so.
	if err := os.Remove(attestFile); err != nil {
		t.Fatal(err)
	}
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(100 * time.Millisecond) {
		r, err := traffic.ReadLine(ctx, stats)
		if err == nil && r.Attest != nil && r.Attest.Mode == "strict" && strings.Contains(r.Attest.Problem, "before stay") {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("the file taken away: %+v %v", r.Attest, err)
		}
	}
	if why := attestStream(t, client(), "pw-alice", ""); why != "attest" {
		t.Fatalf("strict kept: %q", why)
	}
}
