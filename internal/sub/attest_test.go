package sub_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"

	"github.com/arngory/raycontrol/internal/appattest"
	"github.com/arngory/raycontrol/internal/attest"
	"github.com/arngory/raycontrol/internal/attest/attesttest"
	"github.com/arngory/raycontrol/internal/h3serve"
	"github.com/arngory/raycontrol/internal/naive"
	"github.com/arngory/raycontrol/internal/node"
	"github.com/arngory/raycontrol/internal/provision"
	"github.com/arngory/raycontrol/internal/render"
	"github.com/arngory/raycontrol/internal/site"
	"github.com/arngory/raycontrol/internal/spa"
	"github.com/arngory/raycontrol/internal/store"
	"github.com/arngory/raycontrol/internal/sub"
)

// attestNode is a node with app-attest-v1 wired as rayd wires it: the
// subscription's endpoint with the registration (trusting the test's CA
// through sub.SetAttestRoots, a _test.go hook), and a naive service whose
// process reads the file rayd's apply renders for it.
type attestNode struct {
	log     syncBuffer // the server's
	t       *testing.T
	f       fixture
	svc     *appattest.Service
	srv     *sub.Server
	addr    string
	nv      store.Service
	changed atomic.Int32
	dir     string
	file    *naive.AttestFile
	ns      *naive.Server
	params  spa.Params
}

// lists are the node's sets: ru-banks, and ads, which a rule blocks.
type lists struct{}

func (lists) AttestSets(context.Context) (uint64, []string, []string) {
	return 9, []string{"ads", "ru-banks"}, []string{"ads"}
}

func newAttestNode(t *testing.T, ca *attesttest.CA) *attestNode {
	t.Helper()
	ctx := context.Background()
	n := &attestNode{t: t, f: setup(t), dir: t.TempDir()}
	st := n.f.st
	var err error
	if _, err := provision.CreateService(ctx, st, store.Service{Kind: "reality", Name: "r", Enabled: true}); err != nil {
		t.Fatal(err)
	}
	if n.nv, err = provision.CreateService(ctx, st, store.Service{Kind: "naive", Name: "nv", Enabled: true}); err != nil {
		t.Fatal(err)
	}
	siteSvc, err := st.ServiceByName(ctx, "site")
	if err != nil {
		t.Fatal(err)
	}
	keyDER, certDER, err := provision.SelfSigned("*.example.com")
	if err != nil {
		t.Fatal(err)
	}
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(st.SetServiceSecret(ctx, siteSvc.ID, provision.SecretTLSChain, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER})))
	must(st.SetServiceSecret(ctx, siteSvc.ID, provision.SecretTLSKey, keyDER))
	if _, err := provision.EnsureSiteNextKey(ctx, st, siteSvc.ID, time.Now()); err != nil {
		t.Fatal(err)
	}
	dns, err := st.ServiceByName(ctx, "dns")
	if err != nil {
		t.Fatal(err)
	}
	must(st.SetUserServices(ctx, "alice", []int64{dns.ID, n.nv.ID}))
	if _, err := st.CreateUser(ctx, store.User{Name: "bob", Enabled: true}); err != nil {
		t.Fatal(err)
	}
	must(st.SetUserServices(ctx, "bob", []int64{n.nv.ID}))
	if n.params, err = node.LoadParams(ctx, st); err != nil {
		t.Fatal(err)
	}

	// rayd's: the service with Google's revocation list as last fetched
	// (none revoked), no fetch.
	attestDir := t.TempDir()
	must(os.WriteFile(filepath.Join(attestDir, "revocation.json"), []byte(`{"entries":{}}`), 0o600))
	n.svc = &appattest.Service{Store: st, Dir: attestDir, Log: quiet()}
	must(n.svc.Load(ctx))
	n.srv = &sub.Server{Store: st, Keys: n.f.keys, Log: quiet(), Attest: n.svc, Changed: func() { n.changed.Add(1) }}
	if ca != nil {
		sub.SetAttestRoots(n.srv, ca.Roots())
	}
	sub.SetPace(n.srv, 100, time.Millisecond, 0)
	n.srv.Log = slog.New(slog.NewTextHandler(&n.log, nil)) // before Serve reads it
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	n.addr = ln.Addr().String()
	ln.Close()
	sctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go func() { _ = n.srv.Serve(sctx, n.addr, n.f.tlsCfg) }()
	for i := 0; ; i++ {
		c, err := net.Dial("tcp", n.addr)
		if err == nil {
			c.Close()
			break
		}
		if i > 100 {
			t.Fatal(err)
		}
		time.Sleep(20 * time.Millisecond)
	}

	// naive's: the process reads its users and the state rayd renders.
	n.publish()
	n.file = &naive.AttestFile{Path: filepath.Join(n.dir, render.NaiveAttest), Log: quiet()}
	n.file.Load()
	return n
}

// startNaive is a naive process of the service, as rayd naive starts with
// -attest: its users file and the state's file, read now.
func (n *attestNode) startNaive() {
	answer, err := site.Responder(site.Answer404, "")
	if err != nil {
		n.t.Fatal(err)
	}
	n.ns = &naive.Server{Users: &naive.Users{Path: filepath.Join(n.dir, render.NaiveUsers)}, Answer: answer, Attest: n.file,
		Log: slog.New(slog.DiscardHandler)}
	n.ns.Dial = func(context.Context, string, string) (net.Conn, error) {
		c, s := net.Pipe()
		go func() { _, _ = io.Copy(io.Discard, s); s.Close() }()
		return c, nil
	}
}

// publish is rayd's apply for the naive service: the state of now
// (live.Applier.Attest), rendered and written whole; then naive's read of
// it (AttestFile.Watch's).
func (n *attestNode) publish() {
	n.t.Helper()
	ctx := context.Background()
	snap, err := n.svc.NaiveSnapshot(ctx, n.params.NodeID, lists{})
	if err != nil {
		n.t.Fatal(err)
	}
	m, err := render.CollectForRender(ctx, n.f.st)
	if err != nil {
		n.t.Fatal(err)
	}
	m.Attest = snap
	files, _, err := render.Render(m, render.DefaultPaths)
	if err != nil {
		n.t.Fatal(err)
	}
	for _, f := range files {
		if dir, name := filepath.Split(f.Path); dir == render.DefaultPaths.Rendered+"/nv/" && (name == render.NaiveAttest || name == render.NaiveUsers) {
			tmp := filepath.Join(n.dir, name+".tmp")
			if err := os.WriteFile(tmp, f.Content, 0o600); err != nil {
				n.t.Fatal(err)
			}
			if err := os.Rename(tmp, filepath.Join(n.dir, name)); err != nil {
				n.t.Fatal(err)
			}
		}
	}
	if n.file != nil {
		n.file.Load()
	}
}

func (n *attestNode) client() *http.Client {
	return &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{
		InsecureSkipVerify: true, CurvePreferences: []tls.CurveID{tls.X25519MLKEM768}}}} //nolint:gosec // G402: the test's node
}

// call sends a request of the device (id, key) to the subscription's port.
func (n *attestNode) call(method, path string, dev store.Device, key [32]byte, body []byte) *http.Response {
	n.t.Helper()
	req, _ := http.NewRequest(method, "https://"+n.addr+path, bytes.NewReader(body))
	if dev.ID != "" {
		req.Header.Set(sub.DeviceHeader, dev.ID)
		req.Header.Set("Authorization", sub.AuthToken(key, time.Now().Unix()/60))
	}
	resp, err := n.client().Do(req)
	if err != nil {
		n.t.Fatal(err)
	}
	n.t.Cleanup(func() { resp.Body.Close() })
	return resp
}

func decode[T any](t *testing.T, resp *http.Response) T {
	t.Helper()
	var v T
	if resp.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(resp.Body)
		t.Fatalf("%s: %s", resp.Status, b)
	}
	if err := json.NewDecoder(resp.Body).Decode(&v); err != nil {
		t.Fatal(err)
	}
	return v
}

type challengeAnswer struct {
	V         int    `json:"v"`
	Challenge string `json:"challenge"`
	Expires   int64  `json:"expires"`
}

type registerAnswer struct {
	V       int    `json:"v"`
	Verdict string `json:"verdict"`
	Reason  string `json:"reason"`
	Level   string `json:"level"`
	RKP     bool   `json:"rkp"`
	Until   int64  `json:"until"`
	Key     string `json:"key"`
}

// subscription is the device's subscription, verified.
func (n *attestNode) subscription(dev store.Device, key [32]byte) *sub.Payload {
	n.t.Helper()
	env := decode[sub.Envelope](n.t, n.call(http.MethodGet, sub.Path, dev, key, nil))
	p, err := sub.Verify(env, n.f.keys.PublicJSON())
	if err != nil {
		n.t.Fatal(err)
	}
	return &p
}

// register is the client's registration (§3.2–§3.4): a challenge, a key
// made with c of it, and its chain from the test's CA.
func (n *attestNode) register(ca *attesttest.CA, d *attesttest.Device, dev store.Device, key [32]byte) registerAnswer {
	n.t.Helper()
	resp := n.call(http.MethodPost, sub.AttestPath+"challenge", dev, key, nil)
	ch := decode[challengeAnswer](n.t, resp)
	raw, err := base64.RawURLEncoding.DecodeString(ch.Challenge)
	if err != nil || len(raw) != 32 || ch.V != 1 || ch.Expires <= time.Now().Unix() {
		n.t.Fatalf("challenge %+v", ch)
	}
	// sub.pin: the key of the certificate this connection met.
	pin := sha256Sum(resp.TLS.PeerCertificates[0].RawSubjectPublicKeyInfo)
	b, err := attest.Binding(attest.BindingRegister, [][32]byte{pin})
	if err != nil {
		n.t.Fatal(err)
	}
	c := attest.RegisterChallenge([32]byte(raw), n.params.NodeID, b)
	var chain []string
	for _, der := range ca.Chain(d, c[:], appattest.NikoMinVersion, time.Now()) {
		chain = append(chain, base64.RawURLEncoding.EncodeToString(der))
	}
	body, _ := json.Marshal(map[string]any{"v": 1, "chain": chain})
	return decode[registerAnswer](n.t, n.call(http.MethodPost, sub.AttestPath+"register", dev, key, body))
}

// naiveLine is the device's naive line: its password, and binding(1, S)
// of the line's niko-pin.
func naiveLine(t *testing.T, p *sub.Payload) (password string, binding [32]byte, nodeID [16]byte) {
	t.Helper()
	for _, pr := range p.Profiles {
		if !strings.HasPrefix(pr.Link, "naive+https://") {
			continue
		}
		u, err := url.Parse(pr.Link)
		if err != nil {
			t.Fatal(err)
		}
		password, _ = u.User.Password()
		var set [][32]byte
		for _, pin := range strings.Split(u.Query().Get("niko-pin"), ",") {
			b, err := base64.RawURLEncoding.DecodeString(pin)
			if err != nil || len(b) != 32 {
				t.Fatalf("niko-pin %q", u.Query().Get("niko-pin"))
			}
			set = append(set, [32]byte(b))
		}
		if binding, err = attest.Binding(attest.BindingPins, set); err != nil {
			t.Fatal(err)
		}
		id, err := hexDecode(u.Query().Get("niko-node"))
		if err != nil || len(id) != 16 {
			t.Fatalf("niko-node %q", u.Query().Get("niko-node"))
		}
		return password, binding, [16]byte(id)
	}
	t.Fatal("no naive line")
	return
}

// naiveConn is one connection of a client to naive, over h2 or h3.
type naiveConn struct {
	t   *testing.T
	url string
	tr  http.RoundTripper
}

// serve serves n's naive over proto, as rayd naive does (ns.HTTPServer,
// naive-quic's options), and gives a way to open connections to it.
func (n *attestNode) serve(proto string) func() *naiveConn {
	t := n.t
	switch proto {
	case "h2":
		srv := httptest.NewUnstartedServer(n.ns)
		srv.Config = n.ns.HTTPServer()
		srv.EnableHTTP2 = true
		srv.TLS = &tls.Config{MinVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{tls.X25519MLKEM768}}
		srv.StartTLS()
		t.Cleanup(srv.Close)
		return func() *naiveConn {
			tr := &http.Transport{ForceAttemptHTTP2: true, TLSClientConfig: &tls.Config{InsecureSkipVerify: true,
				CurvePreferences: []tls.CurveID{tls.X25519MLKEM768}}} //nolint:gosec // G402: the test's node
			t.Cleanup(tr.CloseIdleConnections)
			return &naiveConn{t: t, url: srv.URL, tr: tr}
		}
	case "h3":
		pc, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		cert := n.f.tlsCfg.Certificates[0]
		ctx, stop := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() {
			done <- h3serve.Serve(ctx, pc, func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return &cert, nil }, n.ns,
				h3serve.Options{Idle: 2 * time.Minute, MaxStreams: naive.MaxStreams, PendingStreams: naive.PendingStreams,
					MaxHeaderBytes: naive.MaxHeaderBytes, ConnContext: naive.ConnContext})
		}()
		t.Cleanup(func() { stop(); <-done })
		addr := pc.LocalAddr().String()
		return func() *naiveConn {
			tr := &http3.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true, NextProtos: []string{http3.NextProtoH3},
				CurvePreferences: []tls.CurveID{tls.X25519MLKEM768}}, //nolint:gosec // G402: the test's node
				QUICConfig: &quic.Config{MaxIdleTimeout: 30 * time.Second},
				Dial: func(ctx context.Context, _ string, tlsConf *tls.Config, conf *quic.Config) (*quic.Conn, error) {
					return quic.DialAddrEarly(ctx, addr, tlsConf, conf)
				}}
			t.Cleanup(func() { _ = tr.Close() })
			return &naiveConn{t: t, url: "https://naive.test", tr: tr}
		}
	}
	t.Fatalf("no %s", proto)
	return nil
}

// connect is a CONNECT of password's to target with the tag, unpadded;
// the answer, and the upload's writer.
func (c *naiveConn) connect(password, target, tag string) (*http.Response, *io.PipeWriter) {
	c.t.Helper()
	pr, pw := io.Pipe()
	c.t.Cleanup(func() { pw.Close() })
	r, _ := http.NewRequestWithContext(c.t.Context(), http.MethodConnect, c.url, pr)
	r.Host = target
	// A naive client's Padding, and no padding asked for: the stream's
	// bytes are the frame's.
	r.Header.Set("Padding", naive.PaddingHeader())
	r.Header.Set(naive.PaddingTypeRequest, "0")
	r.Header.Set("Proxy-Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte("niko:"+password)))
	if tag != "" {
		r.Header.Set(naive.AppSetHeader, tag)
	}
	resp, err := c.tr.RoundTrip(r)
	if err != nil {
		c.t.Fatal(err)
	}
	c.t.Cleanup(func() { resp.Body.Close() })
	return resp, pw
}

// prove is the proof of §4: the nonce of attest.niko.arpa's 200, the
// frame signed over it, the node's status byte.
func (c *naiveConn) prove(password string, d *attesttest.Device, nodeID [16]byte, binding [32]byte) byte {
	c.t.Helper()
	resp, pw := c.connect(password, naive.AttestName+":0", "")
	raw, err := base64.RawURLEncoding.DecodeString(resp.Header.Get(naive.AttestNonceHeader))
	if resp.StatusCode != http.StatusOK || err != nil || len(raw) != 32 {
		c.t.Fatalf("a proof's stream: %s %q", resp.Status, resp.Header.Get(naive.AttestNonceHeader))
	}
	go func() { _, _ = pw.Write(d.Frame([32]byte(raw), nodeID, binding)) }()
	var b [1]byte
	if _, err := io.ReadFull(resp.Body, b[:]); err != nil {
		c.t.Fatalf("no status: %v", err)
	}
	pw.Close()
	return b[0]
}

// stream is a CONNECT's answer: "" for its 200, else the reason of its
// 403.
func (c *naiveConn) stream(password, tag string) string {
	c.t.Helper()
	resp, _ := c.connect(password, "example.com:443", tag)
	switch resp.StatusCode {
	case http.StatusOK:
		return ""
	case http.StatusForbidden:
		return resp.Header.Get(naive.RefusedHeader)
	}
	c.t.Fatalf("a stream: %s", resp.Status)
	return ""
}

// A registration leaves one line with the key's age, and no name in it.
func TestAttestKeyAgeLogged(t *testing.T) {
	ca := attesttest.NewCA()
	n := newAttestNode(t, ca)
	dev, key, err := n.f.st.CreateDevice(t.Context(), "alice", "phone-age", "user")
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := n.svc.SetMode(t.Context(), appattest.ModeConsider, nil); err != nil {
		t.Fatal(err)
	}
	n.publish()
	n.subscription(dev, key)
	if reg := n.register(ca, attesttest.NewDevice(), dev, key); reg.Verdict != "ok" {
		t.Fatalf("registration %+v", reg)
	}
	if out := n.log.String(); strings.Count(out, "attest: a key registered") != 1 || !strings.Contains(out, "key_age=") || !strings.Contains(out, "age_by=") ||
		strings.Contains(out, dev.ID) || strings.Contains(out, "alice") {
		t.Fatalf("the log:\n%s", out)
	}
}

// syncBuffer is a log written by the server while the test reads it.
type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}
func (s *syncBuffer) String() string { s.mu.Lock(); defer s.mu.Unlock(); return s.b.String() }

// The feature end to end, in one process and on no server: a device
// registers on the subscription's port with a key-attestation chain (a
// test CA's, trusted through sub.SetAttestRoots), its subscription says
// so, rayd's apply renders the state naive's file carries, and over naive
// h2 and h3 the device proves its connection with the binding of its
// line's pins; its tagged streams go through there and nowhere else. In
// strict an untagged stream is refused, an exempt user's goes through. A
// device revoked: its connection loses the proof at the next file, and
// its key proves nothing.
func TestAttestEndToEnd(t *testing.T) {
	ca := attesttest.NewCA()
	n := newAttestNode(t, ca)
	ctx := context.Background()
	for _, proto := range []string{"h2", "h3"} {
		t.Run(proto, func(t *testing.T) {
			n.t = t
			dev, key, err := n.f.st.CreateDevice(ctx, "alice", "phone-"+proto, "user")
			if err != nil {
				t.Fatal(err)
			}
			if _, _, err := n.svc.SetMode(ctx, appattest.ModeConsider, nil); err != nil {
				t.Fatal(err)
			}
			if _, err := n.svc.Exempt(ctx, []string{"bob"}, false); err != nil {
				t.Fatal(err)
			}
			n.publish()
			p := n.subscription(dev, key)
			if p.Attest == nil || p.Attest.Mode != "consider" || p.Attest.Unattested != "allow" || p.Attest.Until != 0 {
				t.Fatalf("the field before a registration: %+v", p.Attest)
			}
			password, binding, nodeID := naiveLine(t, p)
			if nodeID != n.params.NodeID {
				t.Fatal("niko-node is not the node's")
			}

			d := attesttest.NewDevice()
			before := n.changed.Load()
			reg := n.register(ca, d, dev, key)
			if reg.Verdict != "ok" || reg.Level != "tee" || !reg.RKP || reg.Key != base64.RawURLEncoding.EncodeToString(d.ID[:]) ||
				reg.Until <= time.Now().Unix() {
				t.Fatalf("registration %+v", reg)
			}
			if n.changed.Load() != before+1 {
				t.Fatal("a registration woke no apply")
			}
			if p := n.subscription(dev, key); p.Attest.Until != reg.Until || p.Attest.Level != "tee" || p.Attest.RKP == nil || !*p.Attest.RKP {
				t.Fatalf("the field after it: %+v", p.Attest)
			}
			// The key reaches naive with the next apply.
			n.startNaive()
			newConn := n.serve(proto)
			early := newConn()
			if s := early.prove(password, d, nodeID, binding); s != attest.StatusUnknownKey {
				t.Fatalf("before the apply: status %#x", s)
			}
			n.publish()

			proved, other := newConn(), newConn()
			if s := proved.prove(password, d, nodeID, binding); s != attest.StatusOK {
				t.Fatalf("the proof: status %#x", s)
			}
			// consider: a tagged stream of the proven connection goes; of
			// another it is refused; a blocked set's is refused; untagged
			// streams go.
			for _, c := range []struct {
				conn     *naiveConn
				tag, why string
			}{
				{proved, "ru-banks", ""}, {proved, "ads", "policy"}, {proved, "", ""},
				{other, "ru-banks", "attest-required"}, {other, "", ""},
			} {
				if why := c.conn.stream(password, c.tag); why != c.why {
					t.Fatalf("consider, tag %q, proven %v: %q, want %q", c.tag, c.conn == proved, why, c.why)
				}
			}

			// strict: the allowed set goes from the proven connection; an
			// untagged stream is refused there (policy) and elsewhere
			// (attest); an exempt user's untagged stream goes.
			if _, err := n.svc.Allow(ctx, "ru-banks"); err != nil {
				t.Fatal(err)
			}
			if _, _, err := n.svc.SetMode(ctx, appattest.ModeStrict, nil); err != nil {
				t.Fatal(err)
			}
			if _, err := n.svc.Exempt(ctx, []string{"bob"}, true); err != nil {
				t.Fatal(err)
			}
			n.publish()
			m, err := render.CollectForRender(ctx, n.f.st)
			if err != nil {
				t.Fatal(err)
			}
			bob, err := n.f.st.UserByName(ctx, "bob")
			if err != nil {
				t.Fatal(err)
			}
			bobPassword := m.Creds[n.nv.ID][bob.ID]
			if bobPassword == "" {
				t.Fatal("no password of bob's")
			}
			for _, c := range []struct {
				conn               *naiveConn
				password, tag, why string
			}{
				{proved, password, "ru-banks", ""}, {proved, password, "", "policy"}, {other, password, "", "attest"},
				{other, password, "ru-banks", "attest-required"}, {other, bobPassword, "", ""},
			} {
				if why := c.conn.stream(c.password, c.tag); why != c.why {
					t.Fatalf("strict, tag %q, proven %v, bob %v: %q, want %q", c.tag, c.conn == proved, c.password == bobPassword, why, c.why)
				}
			}
			if p := n.subscription(dev, key); p.Attest.Mode != "strict" || p.Attest.Unattested != "deny" {
				t.Fatalf("the field in strict: %+v", p.Attest)
			}

			// The device revoked: the next file has not its key; the proven
			// connection's next stream is refused, and a proof is not taken.
			if _, err := n.f.st.RevokeDevice(ctx, dev.ID); err != nil {
				t.Fatal(err)
			}
			n.publish()
			if why := proved.stream(password, "ru-banks"); why != "attest-required" {
				t.Fatalf("after the revocation: %q", why)
			}
			if s := newConn().prove(password, d, nodeID, binding); s != attest.StatusUnknownKey {
				t.Fatalf("a proof after the revocation: status %#x", s)
			}
		})
	}
}

// A registration with no kept chain is none for a device that is given a
// relay's entry (relay-entry-v1 §11.3): the relay could not check it. From
// before the entry went on, and after an entry went off and on; the one
// made then stands, and with no entry any does.
func TestAttestUntilNeedsChain(t *testing.T) {
	ca := attesttest.NewCA()
	n := newAttestNode(t, ca)
	ctx := t.Context()
	dev, key, err := n.f.st.CreateDevice(ctx, "alice", "phone-chain", "user")
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := n.svc.SetMode(ctx, appattest.ModeConsider, nil); err != nil {
		t.Fatal(err)
	}
	field := func(what string, until int64, entry bool) {
		t.Helper()
		p := n.subscription(dev, key)
		given := len(p.Relays) == 1 && p.Relays[0].Local != nil
		if given != entry || p.Attest == nil || p.Attest.Until != until || (p.Attest.Level != "") != (until != 0) || (p.Attest.RKP != nil) != (until != 0) {
			t.Fatalf("%s: %+v, the entry given %v; want until %d", what, p.Attest, given, until)
		}
	}
	reg := n.register(ca, attesttest.NewDevice(), dev, key)
	field("no relay", reg.Until, false)

	st := n.f.st
	if _, err := st.CreateRelay(ctx, "r1", netip.MustParseAddr("198.51.100.20")); err != nil {
		t.Fatal(err)
	}
	params, err := provision.RelayParams(ctx, st, "r1")
	if err != nil {
		t.Fatal(err)
	}
	params.PortBase, params.PortRange = 40000, 1024 // not over the entry's port
	b, _ := json.Marshal(node.FromParams(params))
	if err := st.IssueRelay(ctx, "r1", store.RelayIssue{SPA: b, SSHPort: 22, Admin: []string{"192.0.2.7/32"}, CertPin: "pin",
		ProbePort: 31000, ProbePin: "probe-pin"}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.SetRelayEntryPort(ctx, "r1", 20443); err != nil {
		t.Fatal(err)
	}
	now, cert := time.Now().Unix(), [][]byte{{0x30, 1}}
	if err := st.PutRelayEntryReport(ctx, "r1", store.RelayEntryReport{State: "on", Port: 20443, Country: "yy", ReceivedAt: now, VerifiesChains: true,
		Certs: cert, Sets: []store.RelayEntryCertSet{{Certs: cert, Since: now}}}); err != nil {
		t.Fatal(err)
	}
	entry := func(on bool) {
		t.Helper()
		if _, err := st.SetRelayEntry(ctx, "r1", on); err != nil {
			t.Fatal(err)
		}
	}
	entry(true)
	field("registered before the entry went on", 0, true)
	reg = n.register(ca, attesttest.NewDevice(), dev, key)
	field("registered with it on", reg.Until, true)
	entry(false)
	field("the entry off", reg.Until, false)
	entry(true)
	field("off and on: the chains were forgotten", 0, true)
	reg = n.register(ca, attesttest.NewDevice(), dev, key)
	field("registered again", reg.Until, true)
}

// The registration's HTTP surface (§3.2, §3.4): while the mode is off
// nothing is there; unauthenticated or not a POST, the subscription's
// plain 404; a body that is no registration, 400; a challenge serves one
// registration; over a day's challenges, 429 with Retry-After; a chain
// under no root the node trusts, refused with the reason chain.
func TestAttestEndpoints(t *testing.T) {
	n := newAttestNode(t, nil) // Google's roots only
	ctx := context.Background()
	dev, key := n.f.device, n.f.key
	status := func(method, path string, d store.Device, body string) int {
		t.Helper()
		return n.call(method, path, d, key, []byte(body)).StatusCode
	}
	if s := status(http.MethodPost, sub.AttestPath+"challenge", dev, ""); s != http.StatusNotFound {
		t.Fatalf("off: %d", s)
	}
	if p := n.subscription(dev, key); p.Attest != nil {
		t.Fatalf("off, and a field: %+v", p.Attest)
	}
	if _, _, err := n.svc.SetMode(ctx, appattest.ModeConsider, nil); err != nil {
		t.Fatal(err)
	}
	for name, s := range map[string]int{
		"no auth":      status(http.MethodPost, sub.AttestPath+"challenge", store.Device{}, ""),
		"another path": status(http.MethodPost, sub.AttestPath+"other", dev, ""),
		"a GET":        status(http.MethodGet, sub.AttestPath+"challenge", dev, ""),
	} {
		if s != http.StatusNotFound {
			t.Errorf("%s: %d", name, s)
		}
	}
	// A registration with no challenge outstanding: refused, challenge.
	if r := decode[registerAnswer](t, n.call(http.MethodPost, sub.AttestPath+"register", dev, key, []byte(`{"v":1,"chain":[]}`))); r.Verdict != "refused" || r.Reason != "challenge" {
		t.Fatalf("no challenge: %+v", r)
	}
	// A body that is no registration: 400, and the challenge is spent.
	decode[challengeAnswer](t, n.call(http.MethodPost, sub.AttestPath+"challenge", dev, key, nil))
	if s := status(http.MethodPost, sub.AttestPath+"register", dev, `{"v":2}`); s != http.StatusBadRequest {
		t.Fatalf("v 2: %d", s)
	}
	if r := decode[registerAnswer](t, n.call(http.MethodPost, sub.AttestPath+"register", dev, key, []byte(`{"v":1,"chain":["AA"]}`))); r.Reason != "challenge" {
		t.Fatalf("a challenge served twice: %+v", r)
	}
	decode[challengeAnswer](t, n.call(http.MethodPost, sub.AttestPath+"challenge", dev, key, nil))
	if s := status(http.MethodPost, sub.AttestPath+"register", dev, `{"v":1,"chain":["`+strings.Repeat("A", 70<<10)+`"]}`); s != http.StatusBadRequest {
		t.Fatalf("over 64 KiB: %d", s)
	}
	// A chain under no root the node trusts (the test CA's, Google's
	// only here): refused, chain; and the store has no key.
	ca, d := attesttest.NewCA(), attesttest.NewDevice()
	if r := n.register(ca, d, dev, key); r.Verdict != "refused" || r.Reason != "chain" {
		t.Fatalf("a chain of the test's CA under Google's roots: %+v", r)
	}
	if keys, err := n.f.st.AttestKeys(ctx, time.Now()); err != nil || len(keys) != 0 {
		t.Fatalf("keys %d %v", len(keys), err)
	}
	// 24 challenges a day: this device has had 3.
	for range appattest.MaxChallenges - 3 {
		decode[challengeAnswer](t, n.call(http.MethodPost, sub.AttestPath+"challenge", dev, key, nil))
	}
	resp := n.call(http.MethodPost, sub.AttestPath+"challenge", dev, key, nil)
	if retry, err := strconv.Atoi(resp.Header.Get("Retry-After")); resp.StatusCode != http.StatusTooManyRequests || err != nil || retry <= 0 || retry > 24*3600 {
		t.Fatalf("the 25th challenge: %s, Retry-After %q", resp.Status, resp.Header.Get("Retry-After"))
	}
	// Off again: 404 before anything else.
	if _, _, err := n.svc.SetMode(ctx, appattest.ModeOff, nil); err != nil {
		t.Fatal(err)
	}
	if s := status(http.MethodPost, sub.AttestPath+"challenge", dev, ""); s != http.StatusNotFound {
		t.Fatalf("off again: %d", s)
	}
}

func sha256Sum(b []byte) [32]byte { return sha256.Sum256(b) }

func hexDecode(s string) ([]byte, error) { return hex.DecodeString(s) }
