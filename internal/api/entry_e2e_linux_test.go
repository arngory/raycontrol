package api_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"connectrpc.com/connect"

	"github.com/arngory/raycontrol/internal/api"
	"github.com/arngory/raycontrol/internal/appattest"
	"github.com/arngory/raycontrol/internal/attest"
	"github.com/arngory/raycontrol/internal/attest/attesttest"
	"github.com/arngory/raycontrol/internal/entryattest"
	"github.com/arngory/raycontrol/internal/entryhelper"
	nodev1 "github.com/arngory/raycontrol/internal/gen/raycontrol/node/v1"
	"github.com/arngory/raycontrol/internal/gen/raycontrol/perimeter/v1/perimeterv1connect"
	"github.com/arngory/raycontrol/internal/naive"
	"github.com/arngory/raycontrol/internal/node"
	"github.com/arngory/raycontrol/internal/provision"
	"github.com/arngory/raycontrol/internal/relayentry"
	"github.com/arngory/raycontrol/internal/relayprobe"
	"github.com/arngory/raycontrol/internal/rules"
	"github.com/arngory/raycontrol/internal/site"
	"github.com/arngory/raycontrol/internal/statuslist"
	"github.com/arngory/raycontrol/internal/store"
)

// insideTag is the inside-only set of the relay's country in the test's
// lists.
const insideTag = "yy-inside-only"

// Class 1 at a relay's entry end to end (relay-entry-v1 §7.1, item 1;
// app-attest-v1, the relay's entry), in one process with the real pieces:
// the exit's API and store, rayd relay's feed client writing the entry's
// users, the helper's input and the entry's policy, the helper on its two
// unix sockets checking the chains itself (under the test's attestation
// roots), and the entry, naive with the policy file and the helper, over
// TLS under its own certificate. The phone proves at the entry, a tagged
// stream reaches a local echo through the helper, a key the exit names
// whose chain does not check is unknown to the helper, strict lets only
// allow ∩ inside-only out, and the exit revoking the device ends the
// session and what it carries. Over HTTP/3 the same phone proves again and
// one connect-udp request reaches two destinations from one port of the
// helper's, and ends with the session too. Beside it class 2 (§7.1, item
// 2): untagged streams and connect-udp to the relay's country, by the entry
// itself, elsewhere 403. Not here: a session kept past 9 minutes
// by a proof with the handle (entryhelper TestSessions, naive's re-proof
// tests).
//
// The entry's certificate set goes the whole way: rayd relay reports it,
// the exit takes it and sends it in the feed, the helper binds proofs to
// it.
func TestRelayEntryClass1E2E(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}

	// The exit: relay r1 with its entry on, mode consider; alice's phone
	// registered with a chain of the test's roots, bob's key a raw SPKI
	// row whose "chain" is no chain (an exit that lies).
	srv, sock := api.StartServerForTest(t)
	st := srv.Store
	srv.Attest = &appattest.Service{Store: st, Dir: t.TempDir()}
	must(srv.Attest.Load(ctx))
	c := api.NewUnixClient(sock)
	_, err := c.CreateService(ctx, connect.NewRequest(&nodev1.CreateServiceRequest{Kind: "api", Name: "api"}))
	must(err)
	_, err = c.AddRelay(ctx, connect.NewRequest(&nodev1.AddRelayRequest{Name: "r1", Address: "198.51.100.20"}))
	must(err)
	br, err := srv.IssueRelayBundleForTest(ctx, &nodev1.IssueRelayBundleRequest{Name: "r1", ExitAddress: "203.0.113.7",
		Admin: []string{"192.0.2.7"}})
	must(err)
	bundle, err := node.DecodeRelayBundle(br.Bundle)
	must(err)
	_, err = st.SetRelayEntry(ctx, "r1", true)
	must(err)
	setAttest(ctx, t, c, &nodev1.SetAttestRequest{Op: &nodev1.SetAttestRequest_Mode{Mode: &nodev1.AttestSetMode{Mode: "consider"}}})
	alice, err := st.CreateUser(ctx, store.User{Name: "alice", Enabled: true})
	must(err)
	bob, err := st.CreateUser(ctx, store.User{Name: "bob", Enabled: true})
	must(err)
	ca := attesttest.NewCA()
	phone := attesttest.NewDevice()
	aliceDev := putKey(ctx, t, st, srv.Params.NodeID, "alice", phone, ca)
	liar := attesttest.NewDevice()
	putKey(ctx, t, st, srv.Params.NodeID, "bob", liar, nil)
	relay, err := provision.RelayParams(ctx, st, "r1")
	must(err)
	creds, err := st.EntryCredentials(ctx, []int64{alice.ID, bob.ID}, store.NewUUID)
	must(err)
	password := func(id int64) string { return relayentry.Password(creds[id].Current, relay.NodeID, "r1") }

	// The relay: rayd relay's feed client from r1's address, with the
	// bundle's certificate and pin; Google's revocation list from a local
	// server, as rayd relay fetches it itself.
	google := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"entries":{}}`))
	}))
	t.Cleanup(google.Close)
	exitAddr := api.ServeRemoteForTest(t, srv, "198.51.100.20:40000")
	relayCert, err := api.DecodeClientCertificate([]byte(bundle.Cert))
	must(err)
	chainPEM, keyPEM, err := relayentry.NewCertificate(netip.MustParseAddr("127.0.0.1"), time.Now())
	must(err)
	entryCert, err := tls.X509KeyPair(chainPEM, keyPEM)
	must(err)
	dir := t.TempDir() // rayd relay's: what the helper and the entry read
	usersPath, policyPath := filepath.Join(dir, "entry-users.json"), filepath.Join(dir, "entry-policy.json")
	// The country is 127.0.0.0/8, where the test's echoes are, and has one
	// listed name.
	destPath := filepath.Join(dir, "destinations")
	dest := testRelayDest()
	rs := &relayprobe.Server{Name: "r1", Log: slog.New(slog.DiscardHandler), EntryUsers: usersPath,
		Exit: perimeterv1connect.NewRelayServiceClient(api.RemoteHTTPClient(bundle.API.Pin, relayCert), "https://"+exitAddr),
		Attest: &relayprobe.EntryAttest{Path: filepath.Join(dir, entryhelper.InputFile), Policy: policyPath,
			List:  statuslist.Fetcher{State: new(statuslist.State), Dir: dir, URL: google.URL, AllowHTTP: true, HTTP: google.Client()},
			Lists: func() (uint64, string, []string) { return 7, "yy", []string{insideTag} },
			Dest:  destPath, Destinations: func() (*rules.RelayDest, error) { return dest, nil }}}
	rs.Entry = &relayprobe.EntryReport{Port: 20443, Certs: func(time.Time) [][]byte { return entryCert.Certificate[:1] }, Attest: rs.Attest, Every: 100 * time.Millisecond,
		Lists: func(context.Context) relayprobe.EntryLists { return relayprobe.EntryLists{Version: 7, Country: "yy"} }}
	run(t, rs.Watch)

	// The helper, on its sockets, answering this process's UID only.
	sockets, err := os.MkdirTemp("", "e2e") // short: a unix socket's path has room for 107 bytes
	must(err)
	t.Cleanup(func() { _ = os.RemoveAll(sockets) })
	ctlPath, tcpPath := filepath.Join(sockets, "ctl"), filepath.Join(sockets, "tcp")
	ctl, err := net.ListenUnix("unixpacket", &net.UnixAddr{Name: ctlPath, Net: "unixpacket"})
	must(err)
	tcp, err := net.ListenUnix("unix", &net.UnixAddr{Name: tcpPath, Net: "unix"})
	must(err)
	verifier := &entryattest.Verifier{Roots: ca.Roots()}
	// Loopback for the echo: the relay's kernel decides what the helper
	// reaches (§9.1), not this seam.
	helper := &entryhelper.Helper{Verifier: verifier, Public: func(netip.Addr) bool { return true }}
	in := &entryhelper.Input{Helper: helper, Dir: dir, State: t.TempDir()}
	run(t, func(ctx context.Context) {
		if err := in.Run(ctx, ctl, tcp, uint32(os.Getuid())); err != nil { //nolint:gosec // G115: a UID
			t.Error(err)
		}
	})

	// The entry, as rayd relay-entry runs it with -policy, -helper and
	// -helper-tcp.
	users := &naive.Users{Path: usersPath, MaxAge: 24 * time.Hour}
	run(t, users.Watch)
	pf := &relayentry.PolicyFile{Path: policyPath, Dest: destPath}
	pf.Load()
	run(t, pf.Watch)
	answer, err := site.Responder(site.Answer404, "")
	must(err)
	ns := &naive.Server{Users: users, Answer: answer, Log: slog.New(slog.DiscardHandler), ResolveChain: relayentry.HostChain,
		Allow: func(netip.Addr) bool { return true }, // the loopback echo, as the helper's Public
		UDP:   true, H3: h3Datagrams}
	pf.Carry(ns, &entryhelper.Client{Path: ctlPath, TCPPath: tcpPath})
	hs := ns.HTTPServer()
	hs.TLSConfig = &tls.Config{Certificates: []tls.Certificate{entryCert}, NextProtos: []string{"h2"}, MinVersion: tls.VersionTLS13}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	must(err)
	go func() { _ = hs.ServeTLS(ln, "", "") }()
	t.Cleanup(func() { _ = hs.Close() })
	leaf, err := x509.ParseCertificate(entryCert.Certificate[0])
	must(err)
	pool := x509.NewCertPool()
	pool.AddCert(leaf)
	e := &entryClient{t: t, url: "https://" + ln.Addr().String(), node: relay.NodeID,
		binding: certBinding(t, entryCert.Certificate[0]),
		tr:      &http.Transport{ForceAttemptHTTP2: true, TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS13}}}
	t.Cleanup(e.tr.CloseIdleConnections)
	echo := echoServer(t)
	q := newEntryQUIC(t, ns, entryCert, pool, relay.NodeID, e.binding)

	// Everything in place: the users, the policy, alice's key checked,
	// and the relay's report of its entry at the exit, with the
	// certificate the entry serves.
	waitFor(t, "the relay's files and the helper's check", func() bool {
		return users.Accepts(password(alice.ID)) && pf.ModeName() == "consider" && verifier.Lookup(alice.ID, phone.ID) != nil
	})
	waitFor(t, "the relay's report of its entry", func() bool {
		l, err := c.ListRelays(ctx, connect.NewRequest(&nodev1.ListRelaysRequest{}))
		if err != nil || len(l.Msg.Relays) != 1 {
			return false
		}
		e := l.Msg.Relays[0].EntryStatus
		return e != nil && e.State == "on" && e.Country == "yy" && e.ListsVersion == 7 && e.Port == 20443 && e.Certs == 1 && e.VerifiesChains && e.Unattested
	})

	// 1. The phone proves at the entry.
	if got := e.prove(password(alice.ID), phone); got != attest.StatusOK {
		t.Fatalf("alice's proof: %#x", got)
	}
	// 5. A key the exit names whose chain does not check: unknown to the
	// helper, whatever the exit said.
	if verifier.Lookup(bob.ID, liar.ID) != nil {
		t.Fatal("the helper took a key with no chain")
	}
	if got := e.with(e.other()).prove(password(bob.ID), liar); got != attest.StatusUnknownKey {
		t.Fatalf("a key with no chain: %#x", got)
	}

	// 2. A tagged stream reaches the echo through the helper; the stream
	// stays open.
	resp, s := e.connect(echo, password(alice.ID), insideTag)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("a tagged stream: %s %q", resp.Status, resp.Header.Get(naive.RefusedHeader))
	}
	roundTrip(t, s, "hello through the helper")
	// Untagged, class 2: to the country's address, by the entry itself,
	// whether the connection is confirmed or not; elsewhere refused before
	// any 200.
	for what, c := range map[string]*entryClient{"confirmed": e, "unconfirmed": e.with(e.other())} {
		resp, s := c.connect(echo, password(alice.ID), "")
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("an untagged stream, %s: %s %q", what, resp.Status, resp.Header.Get(naive.RefusedHeader))
		}
		roundTrip(t, s, "hello by the entry itself")
		if resp, _ := c.connect("203.0.113.9:443", password(alice.ID), ""); resp.StatusCode != http.StatusForbidden ||
			resp.Header.Get(naive.RefusedHeader) != naive.RefusedPolicy {
			t.Fatalf("an untagged stream abroad, %s: %s %q", what, resp.Status, resp.Header.Get(naive.RefusedHeader))
		}
	}

	// 3. UDP, over HTTP/3: refused until this connection proves too, then
	// one socket of the helper's for all the app sends.
	if resp, _ := q.connectUDP(password(alice.ID), insideTag); resp.StatusCode != http.StatusForbidden ||
		resp.Header.Get(naive.RefusedHeader) != naive.RefusedAttestRequired {
		t.Fatalf("connect-udp, unconfirmed: %s %q", resp.Status, resp.Header.Get(naive.RefusedHeader))
	}
	if got := q.prove(password(alice.ID), phone); got != attest.StatusOK {
		t.Fatalf("alice's proof over HTTP/3: %#x", got)
	}
	u2resp, udp2 := q.connectUDP(password(alice.ID), "")
	if u2resp.StatusCode != http.StatusOK {
		t.Fatalf("connect-udp, untagged: %s %q", u2resp.Status, u2resp.Header.Get(naive.RefusedHeader))
	}
	udpSource(t, udp2, sourceServer(t))
	uresp, udp := q.connectUDP(password(alice.ID), insideTag)
	if uresp.StatusCode != http.StatusOK {
		t.Fatalf("connect-udp: %s %q", uresp.Status, uresp.Header.Get(naive.RefusedHeader))
	}
	if a, b := udpSource(t, udp, sourceServer(t)), udpSource(t, udp, sourceServer(t)); a != b {
		t.Fatalf("one app's socket seen as %s and %s", a, b)
	}

	// 6. Strict: only allow ∩ inside-only; the policy follows the exit.
	setAttest(ctx, t, c, &nodev1.SetAttestRequest{Op: &nodev1.SetAttestRequest_Allow{Allow: &nodev1.AttestTags{Tags: []string{"other-set"}}}})
	setAttest(ctx, t, c, &nodev1.SetAttestRequest{Op: &nodev1.SetAttestRequest_Mode{Mode: &nodev1.AttestSetMode{Mode: "strict"}}})
	waitFor(t, "strict at the entry", func() bool { return pf.ModeName() == "strict" && pf.Allowed("other-set") })
	if resp, _ := e.connect(echo, password(alice.ID), insideTag); resp.StatusCode != http.StatusForbidden ||
		resp.Header.Get(naive.RefusedHeader) != naive.RefusedPolicy {
		t.Fatalf("strict, a tag not allowed: %s %q", resp.Status, resp.Header.Get(naive.RefusedHeader))
	}
	setAttest(ctx, t, c, &nodev1.SetAttestRequest{Op: &nodev1.SetAttestRequest_Allow{Allow: &nodev1.AttestTags{Tags: []string{insideTag}}}})
	waitFor(t, "the tag allowed at the entry", func() bool { return pf.Allowed(insideTag) })
	resp2, s2 := e.connect(echo, password(alice.ID), insideTag)
	if resp2.StatusCode != http.StatusOK {
		t.Fatalf("strict, the tag allowed: %s %q", resp2.Status, resp2.Header.Get(naive.RefusedHeader))
	}
	roundTrip(t, s2, "allowed")
	// Class 2 has no place in strict: attest for a connection that did not
	// prove, policy for one that did.
	for want, c := range map[string]*entryClient{naive.RefusedPolicy: e, naive.RefusedAttest: e.with(e.other())} {
		if resp, _ := c.connect(echo, password(alice.ID), ""); resp.StatusCode != http.StatusForbidden || resp.Header.Get(naive.RefusedHeader) != want {
			t.Fatalf("strict, untagged: %s %q, want %q", resp.Status, resp.Header.Get(naive.RefusedHeader), want)
		}
	}

	// 4. The exit revokes the phone: the helper's session goes with the
	// key, the streams it carries end, and the connection's next tagged
	// stream is told to prove again. With the overlap alice's entry
	// password stays good meanwhile: what ends the streams is the helper,
	// not the entry's users.
	_, err = c.RevokeDevice(ctx, connect.NewRequest(&nodev1.RevokeDeviceRequest{Id: aliceDev, Overlap: true}))
	must(err)
	waitFor(t, "the key gone at the helper", func() bool { return verifier.Lookup(alice.ID, phone.ID) == nil })
	for _, s := range []io.ReadWriter{s, s2} {
		if ended(t, s) {
			continue
		}
		t.Fatal("a stream of the revoked phone's session still open")
	}
	if !ended(t, udp) {
		t.Fatal("the UDP request of the revoked phone's session still open")
	}
	if resp, _ := q.connectUDP(password(alice.ID), insideTag); resp.StatusCode != http.StatusForbidden ||
		resp.Header.Get(naive.RefusedHeader) != naive.RefusedAttestRequired {
		t.Fatalf("connect-udp after the revocation: %s %q", resp.Status, resp.Header.Get(naive.RefusedHeader))
	}
	if !users.Accepts(password(alice.ID)) {
		t.Fatal("alice's entry password gone with the overlap")
	}
	// With niko-ack the helper's word comes back as the answer (the
	// connection still thought confirmed by the entry); then the
	// connection is not, and the gate says it before any dial.
	if resp, _ := e.connect(echo, password(alice.ID), insideTag, true); resp.StatusCode != http.StatusForbidden ||
		resp.Header.Get(naive.RefusedHeader) != naive.RefusedAttestRequired {
		t.Fatalf("a tagged stream after the revocation: %s %q", resp.Status, resp.Header.Get(naive.RefusedHeader))
	}
	if resp, _ := e.connect(echo, password(alice.ID), insideTag); resp.StatusCode != http.StatusForbidden ||
		resp.Header.Get(naive.RefusedHeader) != naive.RefusedAttestRequired {
		t.Fatalf("the next tagged stream: %s %q", resp.Status, resp.Header.Get(naive.RefusedHeader))
	}
}

// testRelayDest are a relay's destinations where the tests' servers are.
func testRelayDest() *rules.RelayDest {
	return &rules.RelayDest{Version: 7, Country: "yy", Suffixes: []string{"bank.example"}, Nation: []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}}
}

func setAttest(ctx context.Context, t *testing.T, c interface {
	SetAttest(context.Context, *connect.Request[nodev1.SetAttestRequest]) (*connect.Response[nodev1.SetAttestResponse], error)
}, req *nodev1.SetAttestRequest) {
	t.Helper()
	if _, err := c.SetAttest(ctx, connect.NewRequest(req)); err != nil {
		t.Fatal(err)
	}
}

// putKey keeps d as the key of a new device of user's, as a registration
// at the exit keeps it while a relay's entry is on (app-attest-v1 §3.7):
// with its chain for a challenge the exit gave and the context to check it
// by. ca nil: a "chain" that is none. It gives the device's ID.
func putKey(ctx context.Context, t *testing.T, st *store.Store, exitNode [16]byte, user string, d *attesttest.Device, ca *attesttest.CA) string {
	t.Helper()
	dev, _, err := st.CreateDevice(ctx, user, "phone", "user")
	if err != nil {
		t.Fatal(err)
	}
	var challenge, pin [32]byte
	_, _ = rand.Read(challenge[:])
	_, _ = rand.Read(pin[:])
	now := time.Now().Truncate(time.Second)
	chain := []byte{0x30, 0x03, 0x02, 0x01, 0x01}
	if ca != nil {
		b, err := attest.Binding(attest.BindingRegister, [][32]byte{pin})
		if err != nil {
			t.Fatal(err)
		}
		c := attest.RegisterChallenge(challenge, exitNode, b)
		chain = bytes.Join(ca.Chain(d, c[:], appattest.NikoMinVersion, now), nil)
	}
	k := store.AttestKey{Device: dev.ID, SPKI: d.SPKI, KeyID: d.ID, Level: "tee", Boot: "verified", Registered: now,
		Until: now.Add(time.Hour), Chain: chain, Context: bytes.Join([][]byte{challenge[:], exitNode[:], pin[:]}, nil)}
	if k, err = st.PutAttestKey(ctx, k); err != nil || !k.HasChain() {
		t.Fatalf("%s's key: %v", user, err)
	}
	return dev.ID
}

func certBinding(t *testing.T, der []byte) [32]byte {
	t.Helper()
	b, err := attest.Binding(attest.BindingCerts, [][32]byte{sha256.Sum256(der)})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// run runs f until the test ends, and waits for it then.
func run(t *testing.T, f func(context.Context)) {
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		f(ctx)
	}()
	t.Cleanup(func() {
		cancel()
		<-done
	})
}

func waitFor(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for deadline := time.Now().Add(30 * time.Second); !ok(); time.Sleep(20 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("no %s in 30 s", what)
		}
	}
}

// echoServer answers each connection with what it gets; it gives its
// address.
func echoServer(t *testing.T) string {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				_, _ = io.Copy(c, c)
			}()
		}
	}()
	return ln.Addr().String()
}

func roundTrip(t *testing.T, s io.ReadWriter, msg string) {
	t.Helper()
	if _, err := s.Write([]byte(msg)); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, len(msg))
	if _, err := io.ReadFull(s, got); err != nil || string(got) != msg {
		t.Fatalf("echo %q, %v", got, err)
	}
}

// ended reports whether s ends (EOF or an error) within 15 seconds.
func ended(t *testing.T, s io.ReadWriter) bool {
	t.Helper()
	got := make(chan error, 1)
	go func() {
		_, err := s.Read(make([]byte, 1))
		got <- err
	}()
	select {
	case err := <-got:
		return err != nil
	case <-time.After(15 * time.Second):
		return false
	}
}

// entryClient is a phone's naive client of the entry: one HTTP/2
// connection per transport, which is what a proof confirms.
type entryClient struct {
	t       *testing.T
	url     string
	node    [16]byte
	binding [32]byte
	tr      *http.Transport
}

// other is a client of another connection.
func (e *entryClient) other() *http.Transport {
	tr := &http.Transport{ForceAttemptHTTP2: true, TLSClientConfig: e.tr.TLSClientConfig.Clone()}
	e.t.Cleanup(tr.CloseIdleConnections)
	return tr
}

func (e *entryClient) with(tr *http.Transport) *entryClient {
	n := *e
	n.tr = tr
	return &n
}

// connect opens a CONNECT stream to target with the password and the tag
// ("" none), with niko-ack when ack says so.
func (e *entryClient) connect(target, password, tag string, ack ...bool) (*http.Response, io.ReadWriter) {
	e.t.Helper()
	pr, pw := io.Pipe()
	e.t.Cleanup(func() { _ = pw.Close() })
	r, err := http.NewRequestWithContext(e.t.Context(), http.MethodConnect, e.url, pr)
	if err != nil {
		e.t.Fatal(err)
	}
	r.Host = target
	r.Header.Set("Padding", naive.PaddingHeader())
	r.Header.Set("Proxy-Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte("niko:"+password)))
	if tag != "" {
		r.Header.Set(naive.AppSetHeader, tag)
	}
	if len(ack) > 0 && ack[0] {
		r.Header.Set(naive.AckHeader, "1")
	}
	resp, err := e.tr.RoundTrip(r)
	if err != nil {
		e.t.Fatalf("CONNECT %s: %v", target, err)
	}
	e.t.Cleanup(func() { _ = resp.Body.Close() })
	return resp, naive.ClientStream(resp.Body, pw)
}

// prove proves the connection with d's key for the entry's node and
// certificate set, and gives the status byte.
func (e *entryClient) prove(password string, d *attesttest.Device) byte {
	e.t.Helper()
	resp, s := e.connect(naive.AttestName+":0", password, "")
	raw, err := base64.RawURLEncoding.DecodeString(resp.Header.Get(naive.AttestNonceHeader))
	if resp.StatusCode != http.StatusOK || err != nil || len(raw) != 32 {
		e.t.Fatalf("a proof's stream: %s, nonce %q", resp.Status, resp.Header.Get(naive.AttestNonceHeader))
	}
	go func() { _, _ = s.Write(d.Frame([32]byte(raw), e.node, e.binding)) }()
	var b [1]byte
	if _, err := io.ReadFull(s, b[:]); err != nil {
		e.t.Fatalf("no status: %v", err)
	}
	return b[0]
}
