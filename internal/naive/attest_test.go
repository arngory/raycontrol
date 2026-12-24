package naive

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/quic-go/quic-go/http3"

	"github.com/arngory/raycontrol/internal/attest"
	"github.com/arngory/raycontrol/internal/site"
)

var (
	testNodeID = [16]byte{0xa0, 0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xa8, 0xa9, 0xaa, 0xab, 0xac, 0xad, 0xae, 0xaf}
	// The bindings the node accepts (the current and the previous set),
	// and one it no longer does.
	bindCur, bindPrev, bindOld = [32]byte{1}, [32]byte{2}, [32]byte{3}
)

// fakeAttest is the state PR 4's service gives the server: the settings
// behind an atomic pointer, the keys in a map.
type fakeAttest struct {
	p    atomic.Pointer[fakePolicy]
	mu   sync.Mutex
	keys map[[32]byte]fakeKey
}

// fakePolicy are the settings and the node's sets; nil: the mode off.
type fakePolicy struct {
	Strict, UnattestedDeny bool
	NodeID                 [16]byte
	Bindings               [][32]byte
	ListsVersion           uint64
	Exempt                 map[int64]bool
	Sets                   map[string]SetRule // with setAllowed
}

// setAllowed marks a set the administrator allows under strict.
const setAllowed SetRule = 1 << 7

type fakeKey struct {
	user       int64
	key        *attest.ProofKey
	acceptable bool
}

func (f *fakeAttest) Mode() AttestMode {
	p := f.p.Load()
	if p == nil {
		return AttestMode{}
	}
	return AttestMode{On: true, Strict: p.Strict, Deny: p.Strict || p.UnattestedDeny}
}

func (f *fakeAttest) Exempt(user int64) bool { return f.p.Load().Exempt[user] }

func (f *fakeAttest) Allowed(tag string) bool {
	return tag == NikoTag || f.p.Load().Sets[tag]&setAllowed != 0
}

func (f *fakeAttest) Enforce(tag string) (SetRule, bool) {
	r, ok := f.p.Load().Sets[tag]
	return r &^ setAllowed, ok
}

func (f *fakeAttest) ListsVersion() uint64 { return f.p.Load().ListsVersion }
func (f *fakeAttest) NodeID() [16]byte     { return f.p.Load().NodeID }
func (f *fakeAttest) Bindings() [][32]byte { return f.p.Load().Bindings }

func (f *fakeAttest) Key(user int64, id [32]byte) (*attest.ProofKey, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	k, ok := f.keys[id]
	if !ok || k.user != user {
		return nil, false
	}
	return k.key, k.acceptable
}

// register gives user (u5) d's key, acceptable or not; forget takes it
// away.
func (f *fakeAttest) register(user string, d *testDevice, acceptable bool) {
	id, ok := userID(user)
	if !ok {
		panic(user)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.keys == nil {
		f.keys = map[[32]byte]fakeKey{}
	}
	f.keys[d.id] = fakeKey{user: id, key: d.pk, acceptable: acceptable}
}

func (f *fakeAttest) forget(d *testDevice) {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.keys, d.id)
}

// setPolicy sets the settings: consider, the test's node, the two
// bindings, version 42 and its sets, changed by mut.
func (f *fakeAttest) setPolicy(mut func(*fakePolicy)) {
	p := &fakePolicy{NodeID: testNodeID, Bindings: [][32]byte{bindCur, bindPrev}, ListsVersion: 42, Sets: map[string]SetRule{
		"plain":         0,
		"allowed-a":     setAllowed,
		"blocked-x":     SetBlock,
		"ru-banks":      SetRelayOnly,
		"allowed-block": setAllowed | SetBlock,
		"own:mine":      SetBlock,
		"own:secretset": 0,
	}}
	if mut != nil {
		mut(p)
	}
	f.p.Store(p)
}

// testDevice is a phone's key in its TEE.
type testDevice struct {
	priv *ecdsa.PrivateKey
	id   [32]byte
	pk   *attest.ProofKey
}

func newDevice(t testing.TB) *testDevice {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	spki, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	pk, err := attest.ParseProofKey(spki)
	if err != nil {
		t.Fatal(err)
	}
	return &testDevice{priv: priv, id: pk.ID(), pk: pk}
}

// frame is d's proof over nonce for node and binding.
func (d *testDevice) frame(t testing.TB, nonce [32]byte, node [16]byte, binding [32]byte) []byte {
	t.Helper()
	h := sha256.Sum256(attest.ProofMessage(nonce, node, binding))
	sig, err := ecdsa.SignASN1(rand.Reader, d.priv, h[:])
	if err != nil {
		t.Fatal(err)
	}
	b, err := attest.AppendFrame(nil, attest.Frame{KeyID: d.id, Sig: sig})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// good is d's proof as the client makes it: the node's id, the current
// binding.
func (d *testDevice) good(t testing.TB) func([32]byte) []byte {
	return func(n [32]byte) []byte { return d.frame(t, n, testNodeID, bindCur) }
}

// attestEnv is a naive server with the feature's state, over the test's
// transport (serveOver): the users u5 (passwords pw and pw2, two
// credentials) and u6 (pw6), and destinations that take what they get.
type attestEnv struct {
	t   *testing.T
	h   *Server
	fa  *fakeAttest
	url string
	tr  http.RoundTripper

	mu     sync.Mutex
	dialed []string
}

func newAttestEnv(t *testing.T, setup func(*Server)) *attestEnv {
	t.Helper()
	users := filepath.Join(t.TempDir(), "users.json")
	writeUsersNamed(t, users, map[string]string{"pw": "u5-ab12", "pw2": "u5-cd34", "pw6": "u6-ef56"})
	answer, _ := site.Responder(site.Answer404, "")
	e := &attestEnv{t: t, fa: &fakeAttest{}}
	e.fa.setPolicy(nil)
	e.h = &Server{Users: &Users{Path: users}, Answer: answer, Attest: e.fa, Log: slog.New(slog.DiscardHandler)}
	e.h.Dial = func(_ context.Context, _, addr string) (net.Conn, error) {
		e.mu.Lock()
		e.dialed = append(e.dialed, addr)
		e.mu.Unlock()
		c, s := net.Pipe()
		go func() { _, _ = io.Copy(io.Discard, s); s.Close() }()
		return c, nil
	}
	if setup != nil {
		setup(e.h)
	}
	e.url, e.tr = serveOver(t, e.h)
	return e
}

func (e *attestEnv) dials() []string {
	e.mu.Lock()
	defer e.mu.Unlock()
	return append([]string(nil), e.dialed...)
}

// client is a client of another connection to the server.
func (e *attestEnv) client() http.RoundTripper {
	switch tr := e.tr.(type) {
	case *http.Transport:
		n := &http.Transport{ForceAttemptHTTP2: true, TLSClientConfig: tr.TLSClientConfig}
		e.t.Cleanup(n.CloseIdleConnections)
		return n
	case *http3.Transport:
		n := &http3.Transport{TLSClientConfig: tr.TLSClientConfig, QUICConfig: tr.QUICConfig, Dial: tr.Dial}
		e.t.Cleanup(func() { _ = n.Close() })
		return n
	}
	e.t.Fatalf("a transport %T", e.tr)
	return nil
}

// req is how a request differs from a tagless CONNECT of pw's.
type req struct {
	pw      string // "pw" when empty; "-" none
	tag     string // Niko-App-Set
	version string // Niko-Lists-Version
	ack     bool
}

// connect sends a CONNECT to target over tr and gives its answer, the
// tunnel's stream inside it, and the round trip's error.
func (e *attestEnv) connect(tr http.RoundTripper, target string, o req) (*http.Response, *paddedStream, error) {
	e.t.Helper()
	pr, pw := io.Pipe()
	e.t.Cleanup(func() { pw.Close() })
	r, _ := http.NewRequestWithContext(e.t.Context(), http.MethodConnect, e.url, pr)
	r.Host = target
	r.Header.Set("Padding", paddingHeader())
	if p := o.pw; p != "-" {
		if p == "" {
			p = "pw"
		}
		r.Header.Set("Proxy-Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte("niko:"+p)))
	}
	if o.tag != "" {
		r.Header.Set(AppSetHeader, o.tag)
	}
	if o.version != "" {
		r.Header.Set(ListsVersionHeader, o.version)
	}
	if o.ack {
		r.Header.Set(AckHeader, "1")
	}
	resp, err := tr.RoundTrip(r)
	if err != nil {
		return nil, nil, err
	}
	e.t.Cleanup(func() { resp.Body.Close() })
	return resp, &paddedStream{r: resp.Body, w: pw}, nil
}

// open opens a proof's stream over tr: its 200 and the nonce in it.
func (e *attestEnv) open(tr http.RoundTripper, pw string) (*http.Response, *paddedStream, [32]byte) {
	e.t.Helper()
	resp, s, err := e.connect(tr, AttestName+":0", req{pw: pw})
	if err != nil {
		e.t.Fatalf("a proof's stream: %v", err)
	}
	var nonce [32]byte
	raw, derr := base64.RawURLEncoding.DecodeString(resp.Header.Get(AttestNonceHeader))
	if resp.StatusCode != http.StatusOK || derr != nil || len(raw) != 32 {
		e.t.Fatalf("a proof's stream: %s, nonce %q", resp.Status, resp.Header.Get(AttestNonceHeader))
	}
	if n := len(resp.Header.Get("Padding")); n < 30 || n > 61 {
		e.t.Fatalf("a proof's 200 with a Padding header of %d bytes", n)
	}
	copy(nonce[:], raw)
	return resp, s, nonce
}

// prove proves the connection of tr for pw's user with the frame made of
// the nonce, and gives the status: the stream ends cleanly after it.
func (e *attestEnv) prove(tr http.RoundTripper, pw string, frame func([32]byte) []byte) byte {
	e.t.Helper()
	_, s, nonce := e.open(tr, pw)
	return e.finish(s, frame(nonce))
}

func (e *attestEnv) finish(s *paddedStream, frame []byte) byte {
	e.t.Helper()
	go func() { _, _ = s.Write(frame) }()
	var b [1]byte
	if _, err := io.ReadFull(s, b[:]); err != nil {
		e.t.Fatalf("no status: %v", err)
	}
	if n, err := s.Read(make([]byte, 16)); n != 0 || !errors.Is(err, io.EOF) {
		e.t.Fatalf("after the status: %d bytes, %v; want the stream's clean end", n, err)
	}
	return b[0]
}

// wantRefused checks §7.3's 403: the reason, naive's Padding as on a 200,
// no body, nothing of niko-ack.
func wantRefused(t *testing.T, what string, resp *http.Response, why string) {
	t.Helper()
	if resp == nil {
		t.Fatalf("%s: no answer", what)
	}
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("%s: %s; want 403 %q", what, resp.Status, why)
	}
	body, err := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusForbidden || resp.Header.Get(RefusedHeader) != why || len(body) != 0 || err != nil ||
		resp.Header.Get(AckHeader) != "" {
		t.Fatalf("%s: %s, %s %q, %d bytes after it (%v); want 403, %q and nothing", what, resp.Status, RefusedHeader,
			resp.Header.Get(RefusedHeader), len(body), err, why)
	}
	if n := len(resp.Header.Get("Padding")); n < 30 || n > 61 {
		t.Fatalf("%s: a 403 with a Padding header of %d bytes, a 200 has 30 to 61", what, n)
	}
}

func wantPass(t *testing.T, what string, resp *http.Response, err error) {
	t.Helper()
	if err != nil || resp.StatusCode != http.StatusOK || resp.Header.Get(RefusedHeader) != "" {
		t.Fatalf("%s: %v %v; want 200", what, resp, err)
	}
}

// Without the state, or with its mode off, attest.niko.arpa is any name
// and a tag any header: the CONNECT is dialed as it was before the
// feature, and the answer has nothing of it.
func TestAttestOff(t *testing.T) {
	overProtos(t, func(t *testing.T) {
		// The server is set up before it serves: a field written after
		// would race its handlers (no happens-before through the sockets).
		for _, c := range []struct {
			name  string
			setup func(*Server)
			set   func(*attestEnv)
		}{
			{"nil", func(s *Server) { s.Attest = nil }, func(*attestEnv) {}},
			{"mode off", nil, func(e *attestEnv) { e.fa.p.Store(nil) }},
		} {
			t.Run(c.name, func(t *testing.T) {
				e := newAttestEnv(t, c.setup)
				c.set(e)
				resp, _, err := e.connect(e.tr, AttestName+":0", req{})
				wantPass(t, "attest.niko.arpa", resp, err)
				if resp.Header.Get(AttestNonceHeader) != "" {
					t.Fatalf("a nonce with the feature off")
				}
				resp, _, err = e.connect(e.tr, "example.test:443", req{tag: "blocked-x", version: "1"})
				wantPass(t, "a tag", resp, err)
				deadline := time.Now().Add(5 * time.Second)
				for len(e.dials()) < 2 && time.Now().Before(deadline) {
					time.Sleep(10 * time.Millisecond)
				}
				// Each 200 comes before its dial: the two dials may come in
				// either order.
				if d := e.dials(); !slices.Equal(slices.Sorted(slices.Values(d)), []string{AttestName + ":0", "example.test:443"}) {
					t.Fatalf("dials %v", d)
				}
				if st := e.h.AttestStats(); st.Tagged != nil || st.ListsMismatch != 0 || st.Connections["unattested"] != 0 {
					t.Fatalf("counted with the feature off: %+v", st)
				}
			})
		}
	})
}

// A proof (§4.1): 200 with a fresh nonce and Padding, the frame, 0x00, the
// stream's clean end; then the connection's tagged streams pass, and
// another connection's do not: the nonce and the confirmation are this
// connection's. A repeat in the same connection is a new nonce.
func TestAttestProof(t *testing.T) {
	overProtos(t, func(t *testing.T) {
		e := newAttestEnv(t, nil)
		d := newDevice(t)
		e.fa.register("u5", d, true)
		resp, _, err := e.connect(e.tr, "example.test:443", req{tag: "plain"})
		if err != nil {
			t.Fatal(err)
		}
		wantRefused(t, "before the proof", resp, refusedAttestRequired)
		_, s, n1 := e.open(e.tr, "pw")
		if st := e.finish(s, d.frame(t, n1, testNodeID, bindCur)); st != attest.StatusOK {
			t.Fatalf("status %#x", st)
		}
		resp, _, err = e.connect(e.tr, "example.test:443", req{tag: "plain"})
		wantPass(t, "after the proof", resp, err)
		_, s, n2 := e.open(e.tr, "pw")
		if n2 == n1 {
			t.Fatal("the same nonce twice")
		}
		if st := e.finish(s, d.frame(t, n2, testNodeID, bindCur)); st != attest.StatusOK {
			t.Fatalf("a repeat: status %#x", st)
		}
		other := e.client()
		resp, _, err = e.connect(other, "example.test:443", req{tag: "plain"})
		if err != nil {
			t.Fatal(err)
		}
		wantRefused(t, "another connection", resp, refusedAttestRequired)
		// A frame signed over the first connection's nonce proves nothing
		// on another.
		_, s, _ = e.open(other, "pw")
		if st := e.finish(s, d.frame(t, n1, testNodeID, bindCur)); st != attest.StatusBadSig {
			t.Fatalf("another connection's nonce: status %#x", st)
		}
	})
}

// The status bytes of §4.2, and a refused proof leaves the connection
// unconfirmed.
func TestAttestStatus(t *testing.T) {
	overProtos(t, func(t *testing.T) {
		e := newAttestEnv(t, nil)
		d, other, stale, unknown := newDevice(t), newDevice(t), newDevice(t), newDevice(t)
		e.fa.register("u5", d, true)
		e.fa.register("u6", other, true)
		e.fa.register("u5", stale, false)
		badFrame := func(f func(b []byte) []byte) func([32]byte) []byte {
			return func(n [32]byte) []byte { return f(d.frame(t, n, testNodeID, bindCur)) }
		}
		for _, c := range []struct {
			name  string
			pw    string
			frame func([32]byte) []byte
			want  byte
		}{
			{"the current binding", "pw", d.good(t), attest.StatusOK},
			{"the previous binding", "pw", func(n [32]byte) []byte { return d.frame(t, n, testNodeID, bindPrev) }, attest.StatusOK},
			{"another credential of the user", "pw2", d.good(t), attest.StatusOK},
			{"a key not registered", "pw", unknown.good(t), attest.StatusUnknownKey},
			{"another user's key", "pw", other.good(t), attest.StatusUnknownKey},
			{"the key's user, another's password", "pw6", d.good(t), attest.StatusUnknownKey},
			{"a binding no longer accepted", "pw", func(n [32]byte) []byte { return d.frame(t, n, testNodeID, bindOld) }, attest.StatusBadSig},
			{"another node", "pw", func(n [32]byte) []byte { return d.frame(t, n, [16]byte{1}, bindCur) }, attest.StatusBadSig},
			{"another nonce", "pw", func(n [32]byte) []byte { n[0] ^= 1; return d.frame(t, n, testNodeID, bindCur) }, attest.StatusBadSig},
			{"a verdict no longer acceptable", "pw", stale.good(t), attest.StatusVerdict},
			{"version 2", "pw", badFrame(func(b []byte) []byte { b[0] = 2; return b }), attest.StatusBadFrame},
			{"a signature of 73 bytes", "pw", badFrame(func(b []byte) []byte {
				binary.BigEndian.PutUint16(b[33:], attest.MaxSigLen+1)
				return b
			}), attest.StatusBadFrame},
			{"a signature of 7 bytes", "pw", badFrame(func(b []byte) []byte {
				binary.BigEndian.PutUint16(b[33:], attest.MinSigLen-1)
				return b
			}), attest.StatusBadFrame},
		} {
			t.Run(c.name, func(t *testing.T) {
				tr := e.client()
				if st := e.prove(tr, c.pw, c.frame); st != c.want {
					t.Fatalf("status %#x, want %#x", st, c.want)
				}
				resp, _, err := e.connect(tr, "example.test:443", req{pw: c.pw, tag: "plain"})
				if c.want == attest.StatusOK {
					wantPass(t, "a tag", resp, err)
					return
				}
				if err != nil {
					t.Fatal(err)
				}
				wantRefused(t, "a tag", resp, refusedAttestRequired)
			})
		}
		// A frame cut short by the client's end: unreadable.
		t.Run("cut short", func(t *testing.T) {
			tr := e.client()
			_, s, n := e.open(tr, "pw")
			frame := d.frame(t, n, testNodeID, bindCur)
			go func() {
				_, _ = s.Write(frame[:20])
				s.w.(*io.PipeWriter).Close()
			}()
			var b [1]byte
			if _, err := io.ReadFull(s, b[:]); err != nil || b[0] != attest.StatusBadFrame {
				t.Fatalf("status %#x, %v", b[0], err)
			}
		})
	})
}

// No frame within the wait: the stream is reset at its end, not later, and
// the connection is as it was; its next proof is taken.
func TestAttestFrameTimeout(t *testing.T) {
	overProtos(t, func(t *testing.T) {
		const wait = 300 * time.Millisecond
		e := newAttestEnv(t, func(h *Server) { h.attestWait = wait })
		d := newDevice(t)
		e.fa.register("u5", d, true)
		start := time.Now()
		_, s, _ := e.open(e.tr, "pw")
		_, err := s.Read(make([]byte, 1))
		if took := time.Since(start); !serverReset(t, err) || took < wait || took > wait+2*time.Second {
			t.Fatalf("after %v: %v; want the server's reset at %v", took, err, wait)
		}
		resp, _, err := e.connect(e.tr, "example.test:443", req{tag: "plain"})
		if err != nil {
			t.Fatal(err)
		}
		wantRefused(t, "after the reset", resp, refusedAttestRequired)
		if st := e.prove(e.tr, "pw", d.good(t)); st != attest.StatusOK {
			t.Fatalf("the next proof: %#x", st)
		}
		if st := e.h.AttestStats(); st.Connections["failed"] != 1 || st.Connections["attested"] != 1 {
			t.Fatalf("%+v", st)
		}
	})
}

// One proof at a time on a connection: a second while the first waits for
// its frame is reset before any 200; another connection's is not; once
// the first is answered the next is taken.
func TestAttestOneAtATime(t *testing.T) {
	overProtos(t, func(t *testing.T) {
		e := newAttestEnv(t, nil)
		d := newDevice(t)
		e.fa.register("u5", d, true)
		_, first, nonce := e.open(e.tr, "pw")
		resp, _, err := e.connect(e.tr, AttestName+":0", req{})
		if err == nil {
			t.Fatalf("a second proof: %s", resp.Status)
		}
		if !serverReset(t, err) {
			t.Fatalf("a second proof: %v; want the server's reset", err)
		}
		_, s, n := e.open(e.client(), "pw")
		if st := e.finish(s, d.frame(t, n, testNodeID, bindCur)); st != attest.StatusOK {
			t.Fatalf("another connection's: %#x", st)
		}
		if st := e.finish(first, d.frame(t, nonce, testNodeID, bindCur)); st != attest.StatusOK {
			t.Fatalf("the first: %#x", st)
		}
		if st := e.prove(e.tr, "pw", d.good(t)); st != attest.StatusOK {
			t.Fatalf("the next: %#x", st)
		}
	})
}

// A confirmation lasts its life from the last proof (§4.1): each proof
// restarts it, and without one it ends.
func TestAttestLife(t *testing.T) {
	overProtos(t, func(t *testing.T) {
		const life = 600 * time.Millisecond
		e := newAttestEnv(t, func(h *Server) { h.attestLife = life })
		d := newDevice(t)
		e.fa.register("u5", d, true)
		tagged := func() (*http.Response, error) {
			resp, _, err := e.connect(e.tr, "example.test:443", req{tag: "plain"})
			return resp, err
		}
		start := time.Now()
		if st := e.prove(e.tr, "pw", d.good(t)); st != attest.StatusOK {
			t.Fatalf("%#x", st)
		}
		time.Sleep(life / 2)
		if st := e.prove(e.tr, "pw", d.good(t)); st != attest.StatusOK {
			t.Fatalf("%#x", st)
		}
		renewed := time.Now()
		time.Sleep(time.Until(start.Add(life + life/4)))
		resp, err := tagged()
		if time.Since(renewed) < life {
			wantPass(t, "past the first proof's life", resp, err)
		}
		time.Sleep(time.Until(renewed.Add(life + life/4)))
		resp, err = tagged()
		if err != nil {
			t.Fatal(err)
		}
		wantRefused(t, "past the last proof's life", resp, refusedAttestRequired)
		if st := e.prove(e.tr, "pw", d.good(t)); st != attest.StatusOK {
			t.Fatalf("%#x", st)
		}
		resp, err = tagged()
		wantPass(t, "a proof again", resp, err)
	})
}

// A key the node no longer has (the device revoked, the user removed), or
// whose verdict no longer suits the settings, ends the confirmation at the
// next stream; a confirmation is its user's: another user's password on
// the connection is not confirmed, another credential of the same user is.
func TestAttestKeyAndUser(t *testing.T) {
	overProtos(t, func(t *testing.T) {
		e := newAttestEnv(t, nil)
		d := newDevice(t)
		e.fa.register("u5", d, true)
		if st := e.prove(e.tr, "pw", d.good(t)); st != attest.StatusOK {
			t.Fatalf("%#x", st)
		}
		resp, _, err := e.connect(e.tr, "example.test:443", req{pw: "pw2", tag: "plain"})
		wantPass(t, "another credential of u5", resp, err)
		resp, _, err = e.connect(e.tr, "example.test:443", req{pw: "pw6", tag: "plain"})
		if err != nil {
			t.Fatal(err)
		}
		wantRefused(t, "u6 on u5's connection", resp, refusedAttestRequired)

		e.fa.register("u5", d, false)
		resp, _, err = e.connect(e.tr, "example.test:443", req{tag: "plain"})
		if err != nil {
			t.Fatal(err)
		}
		wantRefused(t, "a verdict no longer acceptable", resp, refusedAttestRequired)
		e.fa.register("u5", d, true)
		resp, _, err = e.connect(e.tr, "example.test:443", req{tag: "plain"})
		wantPass(t, "acceptable again", resp, err)
		e.fa.forget(d)
		resp, _, err = e.connect(e.tr, "example.test:443", req{tag: "plain"})
		if err != nil {
			t.Fatal(err)
		}
		wantRefused(t, "the key revoked", resp, refusedAttestRequired)
	})
}

// The order of §7.1, items 1 to 6, and §7.3's answers, for each mode.
//
// A pass's 200 comes before its dial, so the dial may land after the case
// has its answer, while the next case already counts: each case has its own
// destination, a pass waits for its own dial before the next case begins,
// and the destination is slow to take a dial so that a case counting
// another's dial fails on every run, not once in hundreds.
func TestAttestOrder(t *testing.T) {
	overProtos(t, func(t *testing.T) {
		e := newAttestEnv(t, func(h *Server) {
			next := h.Dial
			h.Dial = func(ctx context.Context, network, addr string) (net.Conn, error) {
				time.Sleep(20 * time.Millisecond)
				return next(ctx, network, addr)
			}
		})
		var passed []string
		d := newDevice(t)
		e.fa.register("u5", d, true)
		strict := func(p *fakePolicy) { p.Strict = true }
		deny := func(p *fakePolicy) { p.UnattestedDeny = true }
		for i, c := range []struct {
			name     string
			mode     func(*fakePolicy)
			attested bool
			tag      string
			want     string // "" passes
		}{
			// Item 1, in any mode.
			{"consider, a tag, unconfirmed", nil, false, "plain", refusedAttestRequired},
			{"strict, a tag, unconfirmed", strict, false, "allowed-a", refusedAttestRequired},
			{"strict, niko, unconfirmed", strict, false, NikoTag, refusedAttestRequired},
			{"deny, an unknown tag, unconfirmed", deny, false, "nope", refusedAttestRequired},
			{"consider, a malformed tag, unconfirmed", nil, false, "Not A Tag!", refusedAttestRequired},
			// Item 2.
			{"consider, no tag, unconfirmed", nil, false, "", ""},
			{"deny, no tag, unconfirmed", deny, false, "", refusedAttest},
			{"strict, no tag, unconfirmed", strict, false, "", refusedAttest},
			{"deny, no tag, confirmed", deny, true, "", ""},
			// Item 3.
			{"consider, blocked", nil, true, "blocked-x", refusedPolicy},
			{"consider, an own set blocked", nil, true, "own:mine", refusedPolicy},
			{"strict, allowed and blocked", strict, true, "allowed-block", refusedPolicy},
			// Item 4.
			{"consider, inside-only to a relay without fallback", nil, true, "ru-banks", refusedPolicy},
			{"deny, inside-only to a relay without fallback", deny, true, "ru-banks", refusedPolicy},
			// Item 5.
			{"strict, no tag, confirmed", strict, true, "", refusedPolicy},
			{"strict, not allowed", strict, true, "plain", refusedPolicy},
			{"strict, unknown", strict, true, "nope", refusedPolicy},
			{"strict, malformed", strict, true, "Not A Tag!", refusedPolicy},
			{"strict, allowed", strict, true, "allowed-a", ""},
			{"strict, niko", strict, true, NikoTag, ""},
			// Item 6.
			{"consider, a set without a rule", nil, true, "plain", ""},
			{"consider, unknown", nil, true, "nope", ""},
			{"consider, malformed", nil, true, "Not A Tag!", ""},
			{"consider, niko", nil, true, NikoTag, ""},
		} {
			target := fmt.Sprintf("c%d.example.test:443", i)
			t.Run(c.name, func(t *testing.T) {
				e.fa.setPolicy(c.mode)
				tr := e.client()
				if c.attested {
					if st := e.prove(tr, "pw", d.good(t)); st != attest.StatusOK {
						t.Fatalf("%#x", st)
					}
				}
				before := len(e.dials())
				resp, _, err := e.connect(tr, target, req{tag: c.tag})
				if c.want == "" {
					wantPass(t, "CONNECT", resp, err)
					deadline := time.Now().Add(5 * time.Second)
					for len(e.dials()) == before && time.Now().Before(deadline) {
						time.Sleep(time.Millisecond)
					}
					if d := e.dials(); len(d) != before+1 || d[before] != target {
						t.Fatalf("dials %v after the 200; want one, to %s", d[before:], target)
					}
					passed = append(passed, target)
					return
				}
				if err != nil {
					t.Fatal(err)
				}
				wantRefused(t, "CONNECT", resp, c.want)
				// UoT is weighed as a CONNECT is.
				resp, _, err = e.connect(tr, UoTName+":0", req{tag: c.tag})
				if err != nil {
					t.Fatal(err)
				}
				wantRefused(t, "UoT", resp, c.want)
				if n := len(e.dials()); n != before {
					t.Fatalf("a refused stream dialed")
				}
			})
		}
		// Each dial a pass's, once: none of a refused stream, not even one
		// that landed after its case had counted.
		if d := e.dials(); !t.Failed() && !slices.Equal(d, passed) {
			t.Fatalf("dials %v; want the passes' own, %v", d, passed)
		}
	})
}

// An unauthorised request gets the site's answer whatever it carries:
// never a 403, a nonce or a header that says the feature is there.
func TestAttestUnauthorised(t *testing.T) {
	overProtos(t, func(t *testing.T) {
		on := newAttestEnv(t, func(h *Server) { h.attestWait = 50 * time.Millisecond })
		on.fa.setPolicy(func(p *fakePolicy) { p.Strict = true })
		off := newAttestEnv(t, func(h *Server) { h.Attest = nil })
		for _, target := range []string{AttestName + ":0", "example.test:443"} {
			for _, pw := range []string{"-", "wrong"} {
				var got [2]*http.Response
				for i, e := range []*attestEnv{on, off} {
					resp, _, err := e.connect(e.tr, target, req{pw: pw, tag: "blocked-x", version: "1"})
					if err != nil {
						t.Fatal(err)
					}
					got[i] = resp
				}
				a, b := got[0], got[1]
				if a.StatusCode != http.StatusNotFound || a.StatusCode != b.StatusCode || headerNames(a.Header) != headerNames(b.Header) {
					t.Fatalf("%s, password %q: %s %v; without the feature %s %v", target, pw, a.Status, a.Header, b.Status, b.Header)
				}
			}
		}
		if len(on.dials()) != 0 {
			t.Fatal("dialed")
		}
		if st := on.h.AttestStats(); st.Tagged != nil || st.Connections["unattested"] != 0 {
			t.Fatalf("counted: %+v", st)
		}
	})
}

func headerNames(h http.Header) string {
	var names []string
	for k := range h {
		if k != "Date" {
			names = append(names, k)
		}
	}
	slices.Sort(names)
	return strings.Join(names, ",")
}

// A tagged stream is answered as soon as the policy is decided: its 200
// before the dial, as any CONNECT's; with niko-ack after the dial, as
// before the feature; a refused one never dials.
func TestAttestBeforeDial(t *testing.T) {
	overProtos(t, func(t *testing.T) {
		release := make(chan struct{})
		var began atomic.Int32
		e := newAttestEnv(t, func(s *Server) { // before it serves, as TestAttestOff
			next := s.Dial
			s.Dial = func(ctx context.Context, network, addr string) (net.Conn, error) {
				began.Add(1)
				select {
				case <-release:
				case <-ctx.Done():
					return nil, ctx.Err()
				}
				return next(ctx, network, addr)
			}
		})
		d := newDevice(t)
		e.fa.register("u5", d, true)
		if st := e.prove(e.tr, "pw", d.good(t)); st != attest.StatusOK {
			t.Fatalf("%#x", st)
		}
		resp, _, err := e.connect(e.tr, "example.test:443", req{tag: "plain"})
		wantPass(t, "without niko-ack", resp, err)
		if len(e.dials()) != 0 {
			t.Fatal("the 200 waited for the dial")
		}
		resp, _, err = e.connect(e.tr, "example.test:443", req{tag: "blocked-x", ack: true})
		if err != nil {
			t.Fatal(err)
		}
		wantRefused(t, "refused, niko-ack", resp, refusedPolicy)
		type answer struct {
			resp *http.Response
			err  error
		}
		got := make(chan answer, 1)
		go func() {
			resp, _, err := e.connect(e.tr, "example.test:443", req{tag: "plain", ack: true})
			got <- answer{resp, err}
		}()
		select {
		case a := <-got:
			t.Fatalf("niko-ack answered before the dial: %v %v", a.resp, a.err)
		case <-time.After(300 * time.Millisecond):
		}
		close(release)
		a := <-got
		wantPass(t, "niko-ack, after the dial", a.resp, a.err)
		if n := began.Load(); n != 2 {
			t.Fatalf("%d dials, want 2 (the refused one none)", n)
		}
	})
}

// The counters of §8: each connection once in each state, the tagged
// streams by the node's set (an unknown or malformed tag as "-", never the
// client's string), the versions that are not the node's; the stats
// socket's answer carries them.
func TestAttestCounters(t *testing.T) {
	overProtos(t, func(t *testing.T) {
		e := newAttestEnv(t, nil)
		e.h.Users.SetAttest(e.h.AttestStats)
		d := newDevice(t)
		e.fa.register("u5", d, true)
		for range 2 { // one connection: once
			resp, _, err := e.connect(e.tr, "example.test:443", req{tag: "plain"})
			if err != nil {
				t.Fatal(err)
			}
			wantRefused(t, "unconfirmed", resp, refusedAttestRequired)
		}
		if st := e.prove(e.tr, "pw", d.good(t)); st != attest.StatusOK {
			t.Fatalf("%#x", st)
		}
		if st := e.prove(e.tr, "pw", d.good(t)); st != attest.StatusOK {
			t.Fatalf("%#x", st)
		}
		bad := e.client()
		for range 2 {
			if st := e.prove(bad, "pw", newDevice(t).good(t)); st != attest.StatusUnknownKey {
				t.Fatalf("%#x", st)
			}
		}
		long := strings.Repeat("a", maxAppSet+1)
		for _, c := range []struct {
			tag, version string
			pass         bool
		}{
			{"plain", "42", true},
			{"plain", "41", true},
			{"blocked-x", "42", false},
			{NikoTag, "x42", true},
			{"zz-unknown", "", true},
			{"Not A Tag!", "", true},
			{long, "", true},
			{"own:" + long, "", true},
		} {
			resp, _, err := e.connect(e.tr, "example.test:443", req{tag: c.tag, version: c.version})
			if c.pass {
				wantPass(t, c.tag, resp, err)
			} else if err != nil {
				t.Fatal(err)
			}
		}
		want := AttestStats{
			Connections: map[string]int64{"attested": 1, "unattested": 1, "failed": 1},
			Tagged: map[string]map[string]int64{
				"plain":     {"pass": 2, "refused": 2},
				"blocked-x": {"pass": 0, "refused": 1},
				NikoTag:     {"pass": 1, "refused": 0},
				unknownSet:  {"pass": 4, "refused": 0},
			},
			ListsMismatch: 2,
		}
		got := e.h.Users.Snapshot().Attest
		if got == nil || !sameStats(*got, want) {
			t.Fatalf("%+v, want %+v", got, want)
		}
	})
}

func sameStats(a, b AttestStats) bool {
	if a.ListsMismatch != b.ListsMismatch || len(a.Connections) != len(b.Connections) || len(a.Tagged) != len(b.Tagged) {
		return false
	}
	for k, v := range b.Connections {
		if a.Connections[k] != v {
			return false
		}
	}
	for k, v := range b.Tagged {
		if a.Tagged[k]["pass"] != v["pass"] || a.Tagged[k]["refused"] != v["refused"] {
			return false
		}
	}
	return true
}

// lockedBuffer is a log's output, written from the handlers.
type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

// The tag is never in a log line (§8), whatever becomes of the stream:
// passed, refused, unknown, or a proof's.
func TestAttestTagNotLogged(t *testing.T) {
	overProtos(t, func(t *testing.T) {
		var out lockedBuffer
		e := newAttestEnv(t, func(h *Server) {
			h.Log = slog.New(slog.NewTextHandler(&out, &slog.HandlerOptions{Level: slog.LevelDebug}))
		})
		d := newDevice(t)
		e.fa.register("u5", d, true)
		tags := []string{"own:secretset", "zz-secret-unknown", "blocked-x"}
		for _, tag := range tags {
			_, _, _ = e.connect(e.tr, "example.test:443", req{tag: tag})
		}
		if st := e.prove(e.tr, "pw", d.good(t)); st != attest.StatusOK {
			t.Fatalf("%#x", st)
		}
		e.fa.setPolicy(func(p *fakePolicy) { p.Strict = true })
		for _, tag := range tags {
			_, _, _ = e.connect(e.tr, "example.test:443", req{tag: tag})
		}
		e.fa.setPolicy(nil)
		for _, tag := range tags {
			_, _, _ = e.connect(e.tr, "example.test:443", req{tag: tag})
		}
		log := out.String()
		if !strings.Contains(log, "app-attest") {
			t.Fatalf("no refusal logged at all:\n%s", log)
		}
		for _, tag := range tags {
			if strings.Contains(log, tag) {
				t.Fatalf("the tag %q in the log:\n%s", tag, log)
			}
		}
	})
}

// What a client may make the node hold with proofs: nothing past each
// stream's end, the wait at most, and the frame's bound. A frame followed
// by more is answered at the frame's end: the node reads no further.
func TestAttestBounds(t *testing.T) {
	overProtos(t, func(t *testing.T) {
		const wait = 300 * time.Millisecond
		e := newAttestEnv(t, func(h *Server) { h.attestWait = wait })
		d := newDevice(t)
		e.fa.register("u5", d, true)
		// Connections whose proofs held: what they keep is the baseline.
		const conns = 16
		trs := make([]http.RoundTripper, conns)
		for i := range trs {
			trs[i] = e.client()
			if st := e.prove(trs[i], "pw", d.good(t)); st != attest.StatusOK {
				t.Fatalf("%#x", st)
			}
		}
		settle := func() int {
			n := 0
			for range 50 {
				runtime.GC()
				time.Sleep(20 * time.Millisecond)
				n = runtime.NumGoroutine()
			}
			return n
		}
		base := settle()
		// Each connection's proof that sends nothing: held for the wait,
		// then gone.
		streams := make([]*paddedStream, conns)
		for i, tr := range trs {
			_, streams[i], _ = e.open(tr, "pw")
		}
		for _, s := range streams {
			if _, err := s.Read(make([]byte, 1)); !serverReset(t, err) {
				t.Fatalf("%v; want the server's reset", err)
			}
			// The client's sender of the body (HTTP/3's goes on after the
			// reset): not the server's to count.
			s.w.(*io.PipeWriter).Close()
		}
		if n := settle(); n > base+2 {
			t.Fatalf("%d goroutines after the proofs' wait, %d before", n, base)
		}
		// A frame and a megabyte after it.
		_, s, n := e.open(e.tr, "pw")
		more := append(d.frame(t, n, testNodeID, bindCur), make([]byte, 1<<20)...)
		go func() { _, _ = s.Write(more) }()
		var b [1]byte
		if _, err := io.ReadFull(s, b[:]); err != nil || b[0] != attest.StatusOK {
			t.Fatalf("%#x %v", b[0], err)
		}
	})
}

// A connection's state takes one proof at a time and keeps no nonce; the
// node's own nonces are fresh each time.
func TestAttestConnState(t *testing.T) {
	c := attestConnOf(ConnContext(context.Background()))
	if !c.begin() {
		t.Fatal("no proof")
	}
	if c.begin() {
		t.Fatal("two proofs at once")
	}
	c.end()
	if c.busy || !c.begin() {
		t.Fatal("the next proof refused")
	}
	var p localProver
	n1, ref, ok := p.Nonce(5)
	n2, _, _ := p.Nonce(5)
	if !ok || n1 == ([32]byte{}) || n1 == n2 || ref != ([16]byte{}) {
		t.Fatal("the node's nonces: not fresh")
	}
	if attestConnOf(context.Background()) != nil {
		t.Fatal("a state without ConnContext")
	}
}

// A connection without the state (a server whose transport does not give
// it) has no proofs: reset, and its tagged streams are unconfirmed.
func TestAttestNoConnState(t *testing.T) {
	e := newAttestEnv(t, nil)
	rec := &resetRecorder{header: http.Header{}}
	r, _ := http.NewRequest(http.MethodConnect, "https://naive.test", http.NoBody)
	r.Host = AttestName + ":0"
	a, ok := e.h.Users.admit(context.Background(), "pw")
	if !ok {
		t.Fatal("not admitted")
	}
	defer a.leave()
	func() {
		defer func() {
			if err, _ := recover().(error); !errors.Is(err, http.ErrAbortHandler) {
				t.Fatalf("%v; want the reset", err)
			}
		}()
		e.h.serveAttest(rec, r, a, "", true)
	}()
	if rec.status != 0 {
		t.Fatalf("answered %d", rec.status)
	}
	r.Host = "example.test:443"
	r.Header = http.Header{AppSetHeader: {"plain"}}
	if why := e.h.attestRefusal(r, "u5", e.fa.Mode()); why != refusedAttestRequired {
		t.Fatalf("%q", why)
	}
}

type resetRecorder struct {
	header http.Header
	status int
}

func (r *resetRecorder) Header() http.Header         { return r.header }
func (r *resetRecorder) Write(b []byte) (int, error) { return len(b), nil }
func (r *resetRecorder) WriteHeader(s int)           { r.status = s }

// A tag is looked up only when it may be one of the node's: the lists'
// grammar or own:, within the bound; anything else is unknown.
func TestWellFormedTag(t *testing.T) {
	for tag, want := range map[string]bool{
		"ru-banks":                              true,
		"a.b-c":                                 true,
		"own:mine":                              true,
		strings.Repeat("a", maxAppSet):          true,
		strings.Repeat("a", maxAppSet+1):        false,
		"own:" + strings.Repeat("a", 129):       false,
		"":                                      false,
		"own:":                                  false,
		"Upper":                                 false,
		"a b":                                   false,
		"a/b":                                   false,
		"own:own:x":                             false,
		"ru-banks\x00":                          false,
		"ру":                                    false,
		"plain, blocked-x":                      false,
		"own:mine\r\nNiko-App-Set: x":           false,
		strings.Repeat("own:", 40) + "a":        false,
		"a:b":                                   false,
		"(unknown)":                             false,
		"own:" + strings.Repeat("b", 128):       true,
		"own:" + strings.Repeat("b", 128) + "b": false,
	} {
		if got := wellFormedTag(tag); got != want {
			t.Errorf("%q: %v, want %v", tag, got, want)
		}
	}
}

// proveH3 proves the client's QUIC connection for pw's user.
func proveH3(t *testing.T, cc *http3.ClientConn, pw string, d *testDevice) byte {
	t.Helper()
	rs, err := cc.OpenRequestStream(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	r, _ := http.NewRequest(http.MethodConnect, "https://naive.test", nil)
	r.Host = AttestName + ":0"
	r.Header.Set("Padding", paddingHeader())
	r.Header.Set("Proxy-Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte("niko:"+pw)))
	if err := rs.SendRequestHeader(r); err != nil {
		t.Fatal(err)
	}
	resp, err := rs.ReadResponse()
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("%v %v", resp, err)
	}
	raw, _ := base64.RawURLEncoding.DecodeString(resp.Header.Get(AttestNonceHeader))
	var nonce [32]byte
	copy(nonce[:], raw)
	s := &paddedStream{r: rs, w: rs}
	if _, err := s.Write(d.frame(t, nonce, testNodeID, bindCur)); err != nil {
		t.Fatal(err)
	}
	var b [1]byte
	if _, err := io.ReadFull(s, b[:]); err != nil {
		t.Fatal(err)
	}
	return b[0]
}

// connect-udp is weighed as a CONNECT is (§7.1), and refused with the 403
// before any 200: no place taken, no socket opened.
func TestAttestConnectUDP(t *testing.T) {
	fa := &fakeAttest{}
	fa.setPolicy(nil)
	d := newDevice(t)
	fa.register("u5", d, true)
	var sockets atomic.Int32
	h, c := udpServer(t, func(h *Server) {
		h.Attest = fa
		open := func(ctx context.Context) (*net.UDPConn, error) {
			sockets.Add(1)
			return uotSocket(ctx, netip.AddrPort{})
		}
		h.udpSocket = open
	})
	tagged := func(tag string) *udpReq { return c.open(udpRequestOf{header: http.Header{AppSetHeader: {tag}}}) }
	refusedUDP := func(what string, q *udpReq, why string) {
		t.Helper()
		if q.resp.StatusCode != http.StatusForbidden || q.resp.Header.Get(RefusedHeader) != why || q.resp.Header.Get(UDPHeader) != "" {
			t.Fatalf("%s: %s %v", what, q.resp.Status, q.resp.Header)
		}
		if n := len(q.resp.Header.Get("Padding")); n < 30 || n > 61 {
			t.Fatalf("%s: Padding of %d bytes", what, n)
		}
		if n, err := q.rs.Read(make([]byte, 1)); n != 0 || err == nil {
			t.Fatalf("%s: a body after the 403", what)
		}
	}
	refusedUDP("a tag, unconfirmed", tagged("plain"), refusedAttestRequired)
	fa.setPolicy(func(p *fakePolicy) { p.UnattestedDeny = true })
	refusedUDP("no tag, deny", c.open(udpRequestOf{}), refusedAttest)
	if st := proveH3(t, c.cc, "pw", d); st != attest.StatusOK {
		t.Fatalf("%#x", st)
	}
	if q := c.open(udpRequestOf{}); q.resp.StatusCode != http.StatusOK {
		t.Fatalf("no tag, confirmed: %s", q.resp.Status)
	}
	refusedUDP("blocked", tagged("blocked-x"), refusedPolicy)
	fa.setPolicy(func(p *fakePolicy) { p.Strict = true })
	refusedUDP("strict, not allowed", tagged("plain"), refusedPolicy)
	if q := tagged("allowed-a"); q.resp.StatusCode != http.StatusOK {
		t.Fatalf("strict, allowed: %s", q.resp.Status)
	}
	if n := sockets.Load(); n != 2 {
		t.Fatalf("%d sockets, want 2: the refused requests opened none", n)
	}
	if st := h.UDPStats(); st.Requests != 2 || st.Refused != 0 {
		t.Fatalf("%+v", st)
	}
}

// A user trusted without a proof (§2.1): its untagged streams pass under
// strict and unattested deny, in any connection, confirmed or not; its
// tagged streams are weighed as anyone's (attest-required unconfirmed,
// items 3 to 5 confirmed). The exemption is the user's whose password the
// stream carries, never the connection's: a user not exempt on the same
// connection is refused, and on a confirmed connection under strict an
// untagged stream of its is refused with policy.
func TestAttestExempt(t *testing.T) {
	overProtos(t, func(t *testing.T) {
		e := newAttestEnv(t, nil)
		d5, d6 := newDevice(t), newDevice(t)
		e.fa.register("u5", d5, true)
		e.fa.register("u6", d6, true)
		exempt := func(p *fakePolicy) { p.Exempt = map[int64]bool{5: true} }
		for _, m := range []struct {
			name string
			mode func(*fakePolicy)
		}{
			{"deny", func(p *fakePolicy) { exempt(p); p.UnattestedDeny = true }},
			{"strict", func(p *fakePolicy) { exempt(p); p.Strict = true }},
		} {
			strict := m.name == "strict"
			t.Run(m.name, func(t *testing.T) {
				e.fa.setPolicy(m.mode)
				check := func(what string, tr http.RoundTripper, pw, tag, want string) {
					t.Helper()
					resp, _, err := e.connect(tr, "example.test:443", req{pw: pw, tag: tag})
					if want == "" {
						wantPass(t, what, resp, err)
						return
					}
					if err != nil {
						t.Fatal(err)
					}
					wantRefused(t, what, resp, want)
				}
				// Unconfirmed: u5's untagged stream passes, u6's on the same
				// connection does not; a tag needs a proof, exempt or not.
				tr := e.client()
				before := e.h.AttestStats().Connections["unattested"]
				check("u5, no tag, unconfirmed", tr, "pw", "", "")
				if after := e.h.AttestStats().Connections["unattested"]; after != before+1 {
					t.Fatalf("an exempt user's unconfirmed connection counted %d times", after-before)
				}
				check("u5's other credential, no tag, unconfirmed", tr, "pw2", "", "")
				check("u6, no tag, unconfirmed", tr, "pw6", "", refusedAttest)
				check("u5, a tag, unconfirmed", tr, "pw", "allowed-a", refusedAttestRequired)
				check("u6, a tag, unconfirmed", tr, "pw6", "allowed-a", refusedAttestRequired)
				// Confirmed for u5: untagged passes, tags are weighed.
				if st := e.prove(tr, "pw", d5.good(t)); st != attest.StatusOK {
					t.Fatalf("%#x", st)
				}
				check("u5, no tag, confirmed", tr, "pw", "", "")
				check("u5, blocked, confirmed", tr, "pw", "blocked-x", refusedPolicy)
				check("u5, inside-only to a relay, confirmed", tr, "pw", "ru-banks", refusedPolicy)
				check("u5, allowed, confirmed", tr, "pw", "allowed-a", "")
				notAllowed := ""
				if strict {
					notAllowed = refusedPolicy
				}
				check("u5, not allowed, confirmed", tr, "pw", "plain", notAllowed)
				// Confirmed for u6, not exempt.
				tr6 := e.client()
				if st := e.prove(tr6, "pw6", d6.good(t)); st != attest.StatusOK {
					t.Fatalf("%#x", st)
				}
				check("u6, no tag, confirmed", tr6, "pw6", "", notAllowed)
				check("u6, not allowed, confirmed", tr6, "pw6", "plain", notAllowed)
				check("u6, allowed, confirmed", tr6, "pw6", "allowed-a", "")
				// u5 on u6's confirmed connection: unconfirmed for u5, exempt.
				check("u5 on u6's connection, no tag", tr6, "pw", "", "")
				check("u5 on u6's connection, a tag", tr6, "pw", "allowed-a", refusedAttestRequired)
			})
		}
	})
}

// The exemption for connect-udp, as for a CONNECT (§2.1, §7.1).
func TestAttestExemptConnectUDP(t *testing.T) {
	for _, mode := range []string{"deny", "strict"} {
		t.Run(mode, func(t *testing.T) {
			fa := &fakeAttest{}
			strict := mode == "strict"
			fa.setPolicy(func(p *fakePolicy) {
				p.Exempt = map[int64]bool{5: true}
				p.Strict, p.UnattestedDeny = strict, !strict
			})
			d5, d6 := newDevice(t), newDevice(t)
			fa.register("u5", d5, true)
			fa.register("u6", d6, true)
			_, c := udpServer(t, func(h *Server) { h.Attest = fa })
			check := func(what, pw, tag, want string) {
				t.Helper()
				o := udpRequestOf{password: pw}
				if tag != "" {
					o.header = http.Header{AppSetHeader: {tag}}
				}
				q := c.open(o)
				if want == "" {
					if q.resp.StatusCode != http.StatusOK {
						t.Fatalf("%s: %s %v", what, q.resp.Status, q.resp.Header)
					}
					return
				}
				if q.resp.StatusCode != http.StatusForbidden || q.resp.Header.Get(RefusedHeader) != want {
					t.Fatalf("%s: %s %v; want 403 %q", what, q.resp.Status, q.resp.Header, want)
				}
			}
			check("u5, no tag, unconfirmed", "pw", "", "")
			check("u6, no tag, unconfirmed", "other", "", refusedAttest)
			check("u5, a tag, unconfirmed", "pw", "allowed-a", refusedAttestRequired)
			if st := proveH3(t, c.cc, "pw", d5); st != attest.StatusOK {
				t.Fatalf("%#x", st)
			}
			notAllowed := ""
			if strict {
				notAllowed = refusedPolicy
			}
			check("u5, no tag, confirmed", "pw", "", "")
			check("u5, blocked, confirmed", "pw", "blocked-x", refusedPolicy)
			check("u5, not allowed, confirmed", "pw", "plain", notAllowed)
			check("u5, allowed, confirmed", "pw", "allowed-a", "")
			if st := proveH3(t, c.cc, "other", d6); st != attest.StatusOK {
				t.Fatalf("%#x", st)
			}
			check("u6, no tag, confirmed", "other", "", notAllowed)
			check("u6, not allowed, confirmed", "other", "plain", notAllowed)
			check("u5 on u6's connection, no tag", "pw", "", "")
		})
	}
}

// A user is the number of its base name; a password the users file names
// otherwise has none: no keys, no exemption.
func TestUserID(t *testing.T) {
	for key, want := range map[string]int64{"u5": 5, "u123456": 123456, "u0": 0, "u": 0, "u-5": 0, "u+5": 0, "5": 0,
		"#0011223344556677": 0, "ux": 0, "u99999999999999999999": 0} {
		id, ok := userID(key)
		if id != want && ok || ok != (want != 0) {
			t.Errorf("%q: %d %v, want %d", key, id, ok, want)
		}
	}
}
