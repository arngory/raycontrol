package naive

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/arngory/raycontrol/internal/attest"
)

// updateWire writes testdata/app-attest-wire.json anew: go test
// ./internal/naive -run TestWireVectors -update-wire. Signatures are
// ECDSA's, random: a new file has new ones, each still checked here.
var updateWire = flag.Bool("update-wire", false, "write testdata/app-attest-wire.json anew")

const wireFile = "testdata/app-attest-wire.json"

// wireVectors are the proof's wire (app-attest-v1 §4.1, §4.2) as the node
// reads it, for the client's own tests: the keys, the bindings, and the
// frames with the status byte the node answers each with.
type wireVectors struct {
	About    string        `json:"about"`
	Keys     []wireKey     `json:"keys"`
	Bindings []wireBinding `json:"bindings"`
	NodeID   string        `json:"node_id"`
	// Accepted are the bindings the node takes in the cases, current
	// first: those of the set named so in Bindings.
	Accepted []string    `json:"accepted"`
	Cases    []wireProof `json:"cases"`
}

type wireKey struct {
	Name string `json:"name"`
	D    string `json:"d"`      // the P-256 private scalar, 32 bytes: test keys only
	SPKI string `json:"spki"`   // DER SubjectPublicKeyInfo
	ID   string `json:"key_id"` // SHA-256 of SPKI
}

type wireBinding struct {
	Name    string   `json:"name"`
	Kind    byte     `json:"kind"`
	Set     []string `json:"set"` // as given; the binding sorts them
	Binding string   `json:"binding"`
}

type wireProof struct {
	Name string `json:"name"`
	// Nonce is the one the node gave in Niko-Attest-Nonce, hex and as the
	// header carries it (base64url, no padding).
	Nonce    string `json:"nonce"`
	NonceB64 string `json:"nonce_header"`
	// Signed is what the key signed over (Message, its SHA-256): the
	// nonce, node_id and binding it signed, which may not be the stream's
	// and the node's.
	SignedNonce   string `json:"signed_nonce,omitempty"`
	SignedNodeID  string `json:"signed_node_id,omitempty"`
	SignedBinding string `json:"signed_binding,omitempty"`
	Message       string `json:"message,omitempty"`
	MessageSHA256 string `json:"message_sha256,omitempty"`
	Key           string `json:"key,omitempty"` // the key that signed (Keys' name)
	Sig           string `json:"sig,omitempty"` // DER
	// Frame is what the client writes to the stream, all of it.
	Frame string `json:"frame"`
	// Registered: the key is the user's at the node; Acceptable: its
	// verdict suits the settings now.
	Registered bool   `json:"registered"`
	Acceptable bool   `json:"acceptable"`
	Status     byte   `json:"status"`
	Why        string `json:"why"`
}

func wireKeyOf(t *testing.T, name string) (*ecdsa.PrivateKey, wireKey) {
	t.Helper()
	d := sha256.Sum256([]byte("app-attest-wire " + name))
	priv, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), d[:])
	if err != nil {
		t.Fatal(err)
	}
	spki, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	id := sha256.Sum256(spki)
	return priv, wireKey{Name: name, D: hex.EncodeToString(d[:]), SPKI: hex.EncodeToString(spki), ID: hex.EncodeToString(id[:])}
}

func seq(from byte, n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = from + byte(i)
	}
	return b
}

func h32(t *testing.T, s string) [32]byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != 32 {
		t.Fatalf("not 32 bytes of hex: %q", s)
	}
	return [32]byte(b)
}

func unhex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("not hex: %q", s)
	}
	return b
}

// makeWire is the file's content: fixed keys and inputs, fresh signatures.
func makeWire(t *testing.T) *wireVectors {
	t.Helper()
	phone, kPhone := wireKeyOf(t, "phone")
	other, kOther := wireKeyOf(t, "other phone")
	sum := func(s string) []byte { h := sha256.Sum256([]byte(s)); return h[:] }
	sets := []struct {
		name string
		kind byte
		set  [][]byte
	}{
		{"exit niko-pin", 1, [][]byte{bytes.Repeat([]byte{0x22}, 32), bytes.Repeat([]byte{0x11}, 32)}},
		{"relay entry certs, current", 2, [][]byte{sum("cert-b"), sum("cert-a")}},
		{"relay entry certs, previous", 2, [][]byte{sum("cert-old")}},
	}
	v := &wireVectors{
		About: "app-attest-v1 §4.1–4.2: the proof on attest.niko.arpa, as raycontrol's naive reads it " +
			"(internal/naive/wirevectors_test.go checks every case against the node's code)",
		Keys:   []wireKey{kPhone, kOther},
		NodeID: hex.EncodeToString(seq(0xa0, 16)),
	}
	bind := map[string][32]byte{}
	for _, s := range sets {
		var vals [][32]byte
		var shown []string
		for _, x := range s.set {
			vals = append(vals, [32]byte(x))
			shown = append(shown, hex.EncodeToString(x))
		}
		b, err := attest.Binding(s.kind, vals)
		if err != nil {
			t.Fatal(err)
		}
		bind[s.name] = b
		v.Bindings = append(v.Bindings, wireBinding{Name: s.name, Kind: s.kind, Set: shown, Binding: hex.EncodeToString(b[:])})
	}
	cur, prev := bind["relay entry certs, current"], bind["relay entry certs, previous"]
	v.Accepted = []string{hex.EncodeToString(cur[:]), hex.EncodeToString(prev[:])}
	node := [16]byte(seq(0xa0, 16))
	nonce := [32]byte(seq(0x00, 32))
	signed := func(name, why string, key *ecdsa.PrivateKey, kname string, n [32]byte, nd [16]byte, b [32]byte, reg, ok bool, st byte) wireProof {
		msg := attest.ProofMessage(n, nd, b)
		h := sha256.Sum256(msg)
		sig, err := ecdsa.SignASN1(rand.Reader, key, h[:])
		if err != nil {
			t.Fatal(err)
		}
		id := sha256.Sum256(unhex(t, map[string]string{kPhone.Name: kPhone.SPKI, kOther.Name: kOther.SPKI}[kname]))
		fr, err := attest.AppendFrame(nil, attest.Frame{KeyID: id, Sig: sig})
		if err != nil {
			t.Fatal(err)
		}
		return wireProof{Name: name, Why: why, Nonce: hex.EncodeToString(nonce[:]), NonceB64: base64.RawURLEncoding.EncodeToString(nonce[:]),
			SignedNonce: hex.EncodeToString(n[:]), SignedNodeID: hex.EncodeToString(nd[:]), SignedBinding: hex.EncodeToString(b[:]), Message: hex.EncodeToString(msg),
			MessageSHA256: hex.EncodeToString(h[:]), Key: kname, Sig: hex.EncodeToString(sig), Frame: hex.EncodeToString(fr),
			Registered: reg, Acceptable: ok, Status: st}
	}
	raw := func(name, why string, frame []byte) wireProof {
		return wireProof{Name: name, Why: why, Nonce: hex.EncodeToString(nonce[:]), NonceB64: base64.RawURLEncoding.EncodeToString(nonce[:]),
			Frame: hex.EncodeToString(frame), Registered: true, Acceptable: true, Status: attest.StatusBadFrame}
	}
	otherNonce := [32]byte(seq(0x40, 32))
	otherNode := [16]byte(seq(0xb0, 16))
	good := signed("ok", "the user's key, the node's nonce, node_id and current binding", phone, kPhone.Name, nonce, node, cur, true, true, attest.StatusOK)
	goodFrame := unhex(t, good.Frame)
	v.Cases = []wireProof{
		good,
		signed("ok, previous set", "the binding of the previous set the node still takes", phone, kPhone.Name, nonce, node, prev, true, true, attest.StatusOK),
		signed("unknown key", "a key the node does not have for this user (none registered, expired, another user's)", other, kOther.Name, nonce, node, cur, false, true, attest.StatusUnknownKey),
		signed("other nonce", "signed over a nonce not this stream's", phone, kPhone.Name, otherNonce, node, cur, true, true, attest.StatusBadSig),
		signed("other node", "signed for another node_id", phone, kPhone.Name, nonce, otherNode, cur, true, true, attest.StatusBadSig),
		signed("other binding", "signed over a binding the node does not take (exit pins at a relay entry)", phone, kPhone.Name, nonce, node, bind["exit niko-pin"], true, true, attest.StatusBadSig),
		signed("verdict", "the key is the user's, the signature holds, the verdict no longer suits the settings (rkp-only, patch age)", phone, kPhone.Name, nonce, node, cur, true, false, attest.StatusVerdict),
		raw("version 2", "the first byte is not 1", append([]byte{2}, goodFrame[1:]...)),
		raw("sig_len 7", "sig_len under 8", append(append(bytes.Clone(goodFrame[:33]), 0, 7), seq(0x30, 7)...)),
		raw("sig_len 73", "sig_len over 72", append(append(bytes.Clone(goodFrame[:33]), 0, 73), seq(0x30, 73)...)),
		raw("short", "the stream ends inside the frame", goodFrame[:len(goodFrame)-1]),
		raw("empty", "the stream ends before any byte", nil),
	}
	return v
}

// The wire vectors of app-attest-v1 hold as the node reads them: each
// key's ID is its SPKI's, each binding its set's, each message and
// signature what the frame carries, and each frame gets its status byte
// from the node's own code (ReadFrame, and the Prover a node uses). The
// client tests its side against the same file (shared/app-attest-wire).
func TestWireVectors(t *testing.T) {
	if *updateWire {
		v := makeWire(t)
		b, err := json.MarshalIndent(v, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Dir(wireFile), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(wireFile, append(b, '\n'), 0o644); err != nil { //nolint:gosec // G306: a test's data, in the repository
			t.Fatal(err)
		}
	}
	b, err := os.ReadFile(wireFile)
	if err != nil {
		t.Fatal(err)
	}
	var v wireVectors
	if err := json.Unmarshal(b, &v); err != nil {
		t.Fatal(err)
	}
	keys := map[string]*attest.ProofKey{}
	for _, k := range v.Keys {
		d := unhex(t, k.D)
		priv, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), d)
		if err != nil {
			t.Fatal(err)
		}
		spki, _ := x509.MarshalPKIXPublicKey(&priv.PublicKey)
		if !bytes.Equal(spki, unhex(t, k.SPKI)) {
			t.Fatalf("%s: SPKI not the scalar's", k.Name)
		}
		pk, err := attest.ParseProofKey(spki)
		if err != nil {
			t.Fatal(err)
		}
		if pk.ID() != h32(t, k.ID) {
			t.Fatalf("%s: key_id not SHA-256 of the SPKI", k.Name)
		}
		keys[k.Name] = pk
	}
	for _, s := range v.Bindings {
		var vals [][32]byte
		for _, x := range s.Set {
			vals = append(vals, h32(t, x))
		}
		got, err := attest.Binding(s.Kind, vals)
		if err != nil || got != h32(t, s.Binding) {
			t.Fatalf("binding %s: %x %v", s.Name, got, err)
		}
	}
	node := [16]byte(unhex(t, v.NodeID))
	var accepted [][32]byte
	for _, a := range v.Accepted {
		accepted = append(accepted, h32(t, a))
	}
	statuses := map[byte]int{}
	for _, c := range v.Cases {
		nonce := h32(t, c.Nonce)
		if c.NonceB64 != base64.RawURLEncoding.EncodeToString(nonce[:]) {
			t.Fatalf("%s: the header's nonce is not the nonce", c.Name)
		}
		frame := unhex(t, c.Frame)
		if c.Sig != "" {
			sNonce, sNode, sBind := h32(t, c.SignedNonce), [16]byte(unhex(t, c.SignedNodeID)), h32(t, c.SignedBinding)
			msg := attest.ProofMessage(sNonce, sNode, sBind)
			if !bytes.Equal(msg, unhex(t, c.Message)) {
				t.Fatalf("%s: message is not \"app-attest-v1\" 0x00 nonce node_id binding", c.Name)
			}
			if h := sha256.Sum256(msg); h != h32(t, c.MessageSHA256) {
				t.Fatalf("%s: message_sha256", c.Name)
			}
			k := keys[c.Key]
			if k == nil || !k.Verify(sNonce, sNode, sBind, unhex(t, c.Sig)) {
				t.Fatalf("%s: the signature does not hold over its own message", c.Name)
			}
			want, err := attest.AppendFrame(nil, attest.Frame{KeyID: k.ID(), Sig: unhex(t, c.Sig)})
			if err != nil || !bytes.Equal(want, frame) {
				t.Fatalf("%s: frame is not version, key_id, sig_len, sig", c.Name)
			}
		}
		// The node: one frame read from the stream, then the Prover.
		var got byte
		f, err := attest.ReadFrame(bytes.NewReader(frame))
		switch {
		case err == nil:
			fa := &fakeAttest{}
			fa.setPolicy(func(p *fakePolicy) { p.NodeID, p.Bindings = node, accepted })
			if c.Registered {
				fa.mu.Lock()
				fa.keys = map[[32]byte]fakeKey{f.KeyID: {user: 5, key: keys[c.Key], acceptable: c.Acceptable}}
				fa.mu.Unlock()
			}
			s := &Server{Attest: fa}
			st, _, ok := s.prover().Prove(5, nonce, [16]byte{}, f, Confirmation{})
			if !ok {
				t.Fatalf("%s: no answer", c.Name)
			}
			got = st
		case errors.Is(err, attest.ErrFrame), errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF):
			got = attest.StatusBadFrame // as serveAttest answers it
		default:
			t.Fatalf("%s: %v", c.Name, err)
		}
		if got != c.Status {
			t.Fatalf("%s: the node answers %#x, the file says %#x", c.Name, got, c.Status)
		}
		statuses[got]++
	}
	for st := attest.StatusOK; st <= attest.StatusBadFrame; st++ {
		if statuses[st] == 0 {
			t.Fatalf("no case of status %#x", st)
		}
	}
}
