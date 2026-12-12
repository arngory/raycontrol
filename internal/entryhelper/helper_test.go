package entryhelper

import (
	"bytes"
	"context"
	"crypto/sha256"
	"net"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/arngory/raycontrol/internal/appattest"
	"github.com/arngory/raycontrol/internal/attest"
	"github.com/arngory/raycontrol/internal/attest/attesttest"
	"github.com/arngory/raycontrol/internal/entryattest"
)

type clock struct{ t time.Time }

func (c *clock) now() time.Time { return c.t }

type env struct {
	t       *testing.T
	clk     *clock
	h       *Helper
	v       *entryattest.Verifier
	ca      *attesttest.CA
	dev     *attesttest.Device
	key     entryattest.Key
	chain   entryattest.Chain
	revs    *attest.RevocationList
	binding [32]byte
	node    [16]byte
}

// newEnv is a helper with one live key, user 5's, and the entry's
// current binding.
func newEnv(t *testing.T) *env {
	t.Helper()
	clk := &clock{time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)}
	ca := attesttest.NewCA()
	revs, err := attest.ParseRevocationList(strings.NewReader(`{"entries":{}}`))
	if err != nil {
		t.Fatal(err)
	}
	v := &entryattest.Verifier{Roots: ca.Roots(), Now: clk.now}
	e := &env{t: t, clk: clk, v: v, ca: ca, revs: revs, node: [16]byte{0xee}}
	e.dev, e.key, e.chain = e.register(5)
	v.Check([]entryattest.Chain{e.chain}, revs)
	v.Update([]entryattest.Key{e.key}, revs, entryattest.Narrow{})
	if v.Lookup(5, e.dev.ID) == nil {
		t.Fatal("the key is not live")
	}
	e.binding, _ = attest.Binding(attest.BindingCerts, [][32]byte{sha256.Sum256([]byte("entry cert"))})
	e.h = &Helper{Verifier: v, Now: clk.now}
	e.h.SetTarget(e.node, [][32]byte{e.binding})
	return e
}

func (e *env) register(user int64) (*attesttest.Device, entryattest.Key, entryattest.Chain) {
	d := attesttest.NewDevice()
	ctx := make([]byte, entryattest.ContextSize)
	ctx[0] = byte(user)
	b, err := attest.Binding(attest.BindingRegister, [][32]byte{[32]byte(ctx[48:80])})
	if err != nil {
		e.t.Fatal(err)
	}
	c := attest.RegisterChallenge([32]byte(ctx[:32]), [16]byte(ctx[32:48]), b)
	der := bytes.Join(e.ca.Chain(d, c[:], appattest.NikoMinVersion, e.clk.t), nil)
	digest := sha256.Sum256(append(append([]byte{}, ctx...), der...))
	return d, entryattest.Key{ID: d.ID, User: user, Registered: e.clk.t, Until: e.clk.t.Add(24 * time.Hour), Digest: digest},
		entryattest.Chain{Digest: digest, Chain: der, Context: ctx}
}

// proof is the client's proof for a nonce the helper gave, signed over
// nodeID and binding by d.
func (e *env) proof(d *attesttest.Device, user uint64, handle [HandleSize]byte, nodeID [16]byte, binding [32]byte) *Proof {
	e.t.Helper()
	id, n, ok := e.h.Nonce(user)
	if !ok {
		e.t.Fatal("no nonce")
	}
	f, err := attest.ParseFrame(d.Frame(n, nodeID, binding))
	if err != nil {
		e.t.Fatal(err)
	}
	return &Proof{User: user, Handle: handle, NonceID: id, KeyID: f.KeyID, Sig: f.Sig}
}

func (e *env) prove(p *Proof) ([HandleSize]byte, byte) { return e.h.Prove(p) }

// A proof by a live key of the connection's user, signed over the relay's
// node_id and the entry's certificates, opens a session; everything else
// is refused with its own code.
func TestProve(t *testing.T) {
	e := newEnv(t)
	var none [HandleSize]byte
	p := e.proof(e.dev, 5, none, e.node, e.binding)
	h, code := e.prove(p)
	if code != OK || h == none {
		t.Fatalf("a good proof: %x %v", h, code)
	}
	if _, code := e.prove(p); code != RefNonce {
		t.Fatalf("the nonce again: %v", code)
	}
	if _, code := e.prove(&Proof{User: 5, NonceID: [16]byte{1}, KeyID: e.dev.ID, Sig: p.Sig}); code != RefNonce {
		t.Fatalf("a nonce never given: %v", code)
	}
	late := e.proof(e.dev, 5, none, e.node, e.binding)
	e.clk.t = e.clk.t.Add(NonceLife)
	if _, code := e.prove(late); code != RefNonce {
		t.Fatalf("a nonce 30 s old: %v", code)
	}
	if _, code := e.prove(e.proof(e.dev, 6, none, e.node, e.binding)); code != RefUnknownKey {
		t.Fatalf("user 5's key for user 6: %v", code)
	}
	if _, code := e.prove(e.proof(attesttest.NewDevice(), 5, none, e.node, e.binding)); code != RefUnknownKey {
		t.Fatalf("a key never verified: %v", code)
	}
	if _, code := e.prove(e.proof(e.dev, 0, none, e.node, e.binding)); code != RefUnknownKey {
		t.Fatalf("user 0: %v", code)
	}
	if _, code := e.prove(e.proof(e.dev, 1<<63, none, e.node, e.binding)); code != RefUnknownKey {
		t.Fatalf("a user past int64: %v", code)
	}
	if _, code := e.prove(e.proof(e.dev, 5, none, [16]byte{0xe7}, e.binding)); code != RefSignature {
		t.Fatalf("signed for another node: %v", code)
	}
	other, _ := attest.Binding(attest.BindingCerts, [][32]byte{{9}})
	if _, code := e.prove(e.proof(e.dev, 5, none, e.node, other)); code != RefSignature {
		t.Fatalf("signed over other certificates: %v", code)
	}
	// The previous set stays good beside the current; one dropped does not.
	e.h.SetTarget(e.node, [][32]byte{other, e.binding})
	if _, code := e.prove(e.proof(e.dev, 5, none, e.node, e.binding)); code != OK {
		t.Fatalf("the previous set: %v", code)
	}
	e.h.SetTarget(e.node, [][32]byte{other})
	if _, code := e.prove(e.proof(e.dev, 5, none, e.node, e.binding)); code != RefSignature {
		t.Fatalf("a set dropped: %v", code)
	}
	// No node_id yet: nothing passes, even a proof signed over zeros.
	e.h.SetTarget([16]byte{}, [][32]byte{e.binding})
	if _, code := e.prove(e.proof(e.dev, 5, none, [16]byte{}, e.binding)); code != RefSignature {
		t.Fatalf("no node_id: %v", code)
	}
}

// A session lives 9 minutes from its last proof, never past its key's
// until; a proof with its handle by its user extends it (the same
// handle), with another's opens another; past its time no connection
// opens under it.
func TestSessions(t *testing.T) {
	e := newEnv(t)
	var none [HandleSize]byte
	h, code := e.prove(e.proof(e.dev, 5, none, e.node, e.binding))
	if code != OK {
		t.Fatal(code)
	}
	done, code := e.h.Open(h, false)
	if code != OK {
		t.Fatal(code)
	}
	e.clk.t = e.clk.t.Add(4 * time.Minute)
	if h2, code := e.prove(e.proof(e.dev, 5, h, e.node, e.binding)); code != OK || h2 != h {
		t.Fatalf("extension: %x %v", h2, code)
	}
	e.clk.t = e.clk.t.Add(8 * time.Minute) // 12 from the first, 8 from the last
	if _, code := e.h.Open(h, false); code != OK {
		t.Fatalf("within 9 minutes of the last proof: %v", code)
	}
	// Another user's key with this handle: a session of its own.
	d6, k6, c6 := e.register(6)
	e.v.Check([]entryattest.Chain{e.chain, c6}, e.revs)
	e.v.Update([]entryattest.Key{e.key, k6}, e.revs, entryattest.Narrow{})
	if h6, code := e.prove(e.proof(d6, 6, h, e.node, e.binding)); code != OK || h6 == h {
		t.Fatalf("another user's proof with the handle: %x %v", h6, code)
	}
	e.clk.t = e.clk.t.Add(time.Minute + time.Second)
	if _, code := e.h.Open(h, false); code != RefNoSession {
		t.Fatalf("past 9 minutes: %v", code)
	}
	select {
	case <-done:
	default:
		t.Fatal("the session ended and its connections were not told")
	}
	if h2, code := e.prove(e.proof(e.dev, 5, h, e.node, e.binding)); code != OK || h2 == h {
		t.Fatalf("a proof with an ended handle: %x %v", h2, code)
	}
}

// A session ends at its key's until, and when its key leaves the index:
// its connections close at once.
func TestSessionEndsWithKey(t *testing.T) {
	e := newEnv(t)
	e.key.Until = e.clk.t.Add(time.Minute)
	e.v.Update([]entryattest.Key{e.key}, e.revs, entryattest.Narrow{})
	var none [HandleSize]byte
	h, _ := e.prove(e.proof(e.dev, 5, none, e.node, e.binding))
	done, code := e.h.Open(h, true)
	if code != OK {
		t.Fatal(code)
	}
	e.clk.t = e.clk.t.Add(time.Minute)
	if _, code := e.h.Open(h, true); code != RefNoSession {
		t.Fatalf("past the key's until: %v", code)
	}
	select {
	case <-done:
	default:
		t.Fatal("the session ended at its key's until and its connections were not told")
	}
	e.clk.t = e.clk.t.Add(-time.Minute)
	e.key.Until = e.clk.t.Add(time.Hour)
	e.v.Update([]entryattest.Key{e.key}, e.revs, entryattest.Narrow{})
	h, _ = e.prove(e.proof(e.dev, 5, none, e.node, e.binding))
	done, _ = e.h.Open(h, true)
	e.v.Update(nil, e.revs, entryattest.Narrow{}) // the exit drops the key
	e.h.Prune()
	select {
	case <-done:
	default:
		t.Fatal("the key is gone and its session's connections stay")
	}
}

// A session opens 20 connections a second with a burst of 200, and holds
// at most 1024 TCP and 256 UDP live.
func TestLimits(t *testing.T) {
	e := newEnv(t)
	var none [HandleSize]byte
	h, _ := e.prove(e.proof(e.dev, 5, none, e.node, e.binding))
	for i := range connBurst {
		if _, code := e.h.Open(h, false); code != OK {
			t.Fatalf("connection %d of the burst: %v", i, code)
		}
	}
	if _, code := e.h.Open(h, false); code != RefLimit {
		t.Fatalf("past the burst: %v", code)
	}
	e.clk.t = e.clk.t.Add(time.Second)
	for i := range connRate {
		if _, code := e.h.Open(h, false); code != OK {
			t.Fatalf("connection %d a second on: %v", i, code)
		}
	}
	if _, code := e.h.Open(h, false); code != RefLimit {
		t.Fatalf("past the rate: %v", code)
	}
	// Live: open up to the bound with time for the rate, then one more.
	open := func(udp bool, n int) byte {
		var code byte
		for range n {
			e.clk.t = e.clk.t.Add(time.Second / connRate)
			if _, code = e.h.Open(h, udp); code != OK {
				return code
			}
		}
		return code
	}
	if code := open(false, maxTCP-connBurst-connRate); code != OK {
		t.Fatalf("TCP to the bound: %v", code)
	}
	if code := open(false, 1); code != RefLimit {
		t.Fatalf("TCP past %d live: %v", maxTCP, code)
	}
	e.h.Close(h, false)
	if code := open(false, 1); code != OK {
		t.Fatalf("TCP after one closed: %v", code)
	}
	if code := open(true, maxUDP); code != OK {
		t.Fatalf("UDP to the bound: %v", code)
	}
	if code := open(true, 1); code != RefLimit {
		t.Fatalf("UDP past %d live: %v", maxUDP, code)
	}
}

// Handle answers the control requests; one that does not read gets no
// answer.
func TestHandle(t *testing.T) {
	e := newEnv(t)
	a := e.h.Handle(AppendNonce(nil, 5))
	if len(a) != 1+NonceIDSize+NonceSize || a[0] != OK {
		t.Fatalf("nonce answer %x", a)
	}
	var id [NonceIDSize]byte
	var n [NonceSize]byte
	copy(id[:], a[1:17])
	copy(n[:], a[17:])
	f, err := attest.ParseFrame(e.dev.Frame(n, e.node, e.binding))
	if err != nil {
		t.Fatal(err)
	}
	req, err := AppendProof(nil, &Proof{User: 5, NonceID: id, KeyID: f.KeyID, Sig: f.Sig})
	if err != nil {
		t.Fatal(err)
	}
	if a := e.h.Handle(req); len(a) != 1+HandleSize || a[0] != OK {
		t.Fatalf("proof answer %x", a)
	}
	if a := e.h.Handle(req); len(a) != 1 || a[0] != RefNonce {
		t.Fatalf("again %x", a)
	}
	for name, m := range map[string][]byte{
		"empty":          nil,
		"unknown type":   {9},
		"nonce, no user": {TypeNonce},
		"nonce + byte":   append(AppendNonce(nil, 5), 0),
		"connect here":   {TypeConnect},
		"short proof":    req[:len(req)-1],
		"long proof":     append(append([]byte{}, req...), 0),
	} {
		if a := e.h.Handle(m); a != nil {
			t.Errorf("%s: answered %x", name, a)
		}
	}
}

func FuzzParseRequest(f *testing.F) {
	p, _ := AppendProof(nil, &Proof{User: 5, Sig: make([]byte, 70)})
	f.Add(p)
	f.Add(AppendNonce(nil, 5))
	f.Add([]byte{TypeProof, 0, 0})
	f.Fuzz(func(t *testing.T, b []byte) {
		typ, p, err := ParseRequest(b)
		if err != nil {
			return
		}
		switch typ {
		case TypeNonce:
			if !bytes.Equal(AppendNonce(nil, p.User), b) {
				t.Fatal("a nonce request that does not write back as read")
			}
		case TypeProof:
			again, err := AppendProof(nil, p)
			if err != nil || !bytes.Equal(again, b) {
				t.Fatal("a proof that does not write back as read")
			}
		default:
			t.Fatalf("type %d", typ)
		}
	})
}

// The control socket answers the entry's UID, one message a request, and
// closes on a message that does not read; another UID is closed before
// any answer.
func TestServe(t *testing.T) {
	e := newEnv(t)
	path := t.TempDir() + "/ctl"
	ln, err := net.ListenUnix("unixpacket", &net.UnixAddr{Name: path, Net: "unixpacket"})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- e.h.Serve(ctx, ln, uint32(os.Getuid()), nil) }() //nolint:gosec // G115: a UID
	dial := func() net.Conn {
		c, err := net.Dial("unixpacket", path)
		if err != nil {
			t.Fatal(err)
		}
		_ = c.SetDeadline(time.Now().Add(5 * time.Second))
		return c
	}
	c := dial()
	if _, err := c.Write(AppendNonce(nil, 5)); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 128)
	n, err := c.Read(buf)
	if err != nil || n != 1+NonceIDSize+NonceSize || buf[0] != OK {
		t.Fatalf("nonce: %x %v", buf[:n], err)
	}
	if _, err := c.Write(AppendNonce(nil, 5)); err != nil {
		t.Fatal(err)
	}
	if n, err := c.Read(buf); err != nil || n != 1+NonceIDSize+NonceSize {
		t.Fatalf("a second request on the connection: %v", err)
	}
	if _, err := c.Write([]byte{9}); err != nil {
		t.Fatal(err)
	}
	if n, err := c.Read(buf); err == nil && n > 0 {
		t.Fatalf("answered a message that does not read: %x", buf[:n])
	}
	_ = c.Close()
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}

	// Another UID: the same helper with the entry's UID one off.
	ln, err = net.ListenUnix("unixpacket", &net.UnixAddr{Name: path + "2", Net: "unixpacket"})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel = context.WithCancel(t.Context())
	defer cancel()
	go func() { done <- e.h.Serve(ctx, ln, uint32(os.Getuid())+1, nil) }() //nolint:gosec // G115: a UID
	path += "2"
	c = dial()
	_, _ = c.Write(AppendNonce(nil, 5))
	if n, err := c.Read(buf); err == nil && n > 0 {
		t.Fatalf("answered another UID: %x", buf[:n])
	}
}

// A nonce is its user's: another user's proof over it is refused, and one
// user holds at most maxUserNonces unspent, the others' room untouched.
func TestNoncePerUser(t *testing.T) {
	e := newEnv(t)
	var none [HandleSize]byte
	p := e.proof(e.dev, 5, none, e.node, e.binding)
	p.User = 6
	if _, code := e.prove(p); code != RefNonce {
		t.Fatalf("user 5's nonce in user 6's proof: %v", code)
	}
	for i := range maxUserNonces {
		if _, _, ok := e.h.Nonce(7); !ok {
			t.Fatalf("nonce %d of user 7 refused", i)
		}
	}
	if _, _, ok := e.h.Nonce(7); ok {
		t.Fatal("user 7 past its bound")
	}
	if _, code := e.prove(e.proof(e.dev, 5, none, e.node, e.binding)); code != OK {
		t.Fatalf("user 5 while user 7 is at its bound: %v", code)
	}
	e.clk.t = e.clk.t.Add(NonceLife)
	if _, _, ok := e.h.Nonce(7); !ok {
		t.Fatal("user 7 once its nonces are past their life")
	}
}
