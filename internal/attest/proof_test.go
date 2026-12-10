package attest

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"io"
	"testing"
)

func seq32(from byte) (b [32]byte) {
	for i := range b {
		b[i] = from + byte(i)
	}
	return b
}

func fill32(v byte) (b [32]byte) {
	for i := range b {
		b[i] = v
	}
	return b
}

func hexOf(b []byte) string { return hex.EncodeToString(b) }

// TestVectors: spec §4.2 «Векторы», as written there.
func TestVectors(t *testing.T) {
	nonce := seq32(0x00)
	b1, err := Binding(BindingPins, [][32]byte{fill32(0x11), fill32(0x22)})
	if err != nil {
		t.Fatal(err)
	}
	if hexOf(b1[:]) != "e45dab2ebb807e93837a09ac0a796d6d246d1f634b35a6bf3c3d53a6c82b9b89" {
		t.Errorf("binding(1, S) = %x", b1)
	}
	m := sha256.Sum256(ProofMessage(nonce, testNodeID, b1))
	if hexOf(m[:]) != "1460cb71b819ee1eea47a3d58377c9e4f5b19da4a978dd409428cd58916f24ac" {
		t.Errorf("SHA-256 of the message = %x", m)
	}
	b2, err := Binding(BindingCerts, [][32]byte{sha256.Sum256([]byte("cert-a")), sha256.Sum256([]byte("cert-b"))})
	if err != nil {
		t.Fatal(err)
	}
	if hexOf(b2[:]) != "359129aa5eb00880bfee773dc6a278fdddf0e14407cf07ed7e7c7f29f03804af" {
		t.Errorf("binding(2, S) = %x", b2)
	}
	b3, err := Binding(BindingRegister, [][32]byte{fill32(0x33)})
	if err != nil {
		t.Fatal(err)
	}
	if hexOf(b3[:]) != "40e9e884cc3c2faa8102e6d9f44c037bb992fedf204d42fa36c17de226fd82b2" {
		t.Errorf("binding(3, S) = %x", b3)
	}
	c := RegisterChallenge(seq32(0x40), testNodeID, b3)
	if hexOf(c[:]) != "09e47d4b15ec5113c085c99645c1642c3d4f47020668ae884b947f81b83cf463" {
		t.Errorf("c = %x", c)
	}
	if !bytes.Equal(c[:], theChallenge()) {
		t.Error("the synthetic chains' challenge is not the vector's c")
	}
}

// TestBindingSet: S is a set, 1 to 8 distinct values; order and repeats
// do not matter, the kind does.
func TestBindingSet(t *testing.T) {
	a, b := fill32(0x11), fill32(0x22)
	x, _ := Binding(1, [][32]byte{a, b})
	y, _ := Binding(1, [][32]byte{b, a, b, a})
	if x != y {
		t.Error("order or repeats changed the binding")
	}
	if z, _ := Binding(2, [][32]byte{a, b}); z == x {
		t.Error("the kind did not change the binding")
	}
	if _, err := Binding(1, nil); err == nil {
		t.Error("an empty set")
	}
	var nine [][32]byte
	for i := range 9 {
		nine = append(nine, fill32(byte(i)))
	}
	if _, err := Binding(1, nine); err == nil {
		t.Error("nine values")
	}
	if _, err := Binding(1, append(nine[:8], nine[0])); err != nil {
		t.Errorf("eight distinct and a repeat: %v", err)
	}
}

func TestFrame(t *testing.T) {
	id := fill32(0xaa)
	for _, n := range []int{MinSigLen, 70, MaxSigLen} {
		f := Frame{KeyID: id, Sig: bytes.Repeat([]byte{7}, n)}
		b, err := AppendFrame(nil, f)
		if err != nil {
			t.Fatal(err)
		}
		if len(b) != 35+n || b[0] != 1 || b[33] != 0 || int(b[34]) != n {
			t.Fatalf("wire % x", b[:35])
		}
		g, err := ParseFrame(b)
		if err != nil || g.KeyID != id || !bytes.Equal(g.Sig, f.Sig) {
			t.Fatalf("ParseFrame: %v", err)
		}
		r := bytes.NewReader(append(b, 0xee)) // a byte after the frame stays unread
		g, err = ReadFrame(r)
		if err != nil || !bytes.Equal(g.Sig, f.Sig) || r.Len() != 1 {
			t.Fatalf("ReadFrame: %v, %d left", err, r.Len())
		}
	}
	good, _ := AppendFrame(nil, Frame{KeyID: id, Sig: make([]byte, 70)})
	for name, b := range map[string][]byte{
		"empty":        nil,
		"short head":   good[:34],
		"version 0":    append([]byte{0}, good[1:]...),
		"version 2":    append([]byte{2}, good[1:]...),
		"sig_len 7":    append(append(append([]byte{}, good[:33]...), 0, 7), make([]byte, 7)...),
		"sig_len 73":   append(append(append([]byte{}, good[:33]...), 0, 73), make([]byte, 73)...),
		"sig_len 1024": append(append([]byte{}, good[:33]...), 4, 0),
		"short sig":    good[:len(good)-1],
		"long":         append(append([]byte{}, good...), 0),
	} {
		if _, err := ParseFrame(b); !errors.Is(err, ErrFrame) {
			t.Errorf("ParseFrame %s: %v", name, err)
		}
		_, err := ReadFrame(bytes.NewReader(b))
		switch name {
		case "long": // ReadFrame stops at the frame's end
			if err != nil {
				t.Errorf("ReadFrame %s: %v", name, err)
			}
		case "empty", "short head", "short sig":
			if !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
				t.Errorf("ReadFrame %s: %v", name, err)
			}
		default:
			if !errors.Is(err, ErrFrame) {
				t.Errorf("ReadFrame %s: %v", name, err)
			}
		}
	}
	if _, err := AppendFrame(nil, Frame{Sig: make([]byte, 73)}); err == nil {
		t.Error("AppendFrame took a 73-byte signature")
	}
}

func TestProofKey(t *testing.T) {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	spki, err := x509.MarshalPKIXPublicKey(&k.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	pk, err := ParseProofKey(spki)
	if err != nil {
		t.Fatal(err)
	}
	if pk.ID() != sha256.Sum256(spki) {
		t.Fatal("ID")
	}
	nonce, bind := seq32(0), fill32(0x11)
	h := sha256.Sum256(ProofMessage(nonce, testNodeID, bind))
	sig, err := ecdsa.SignASN1(rand.Reader, k, h[:])
	if err != nil {
		t.Fatal(err)
	}
	if !pk.Verify(nonce, testNodeID, bind, sig) {
		t.Fatal("a good proof did not verify")
	}
	other := testNodeID
	other[0] ^= 1
	for name, ok := range map[string]bool{
		"another nonce":   pk.Verify(seq32(1), testNodeID, bind, sig),
		"another node":    pk.Verify(nonce, other, bind, sig),
		"another binding": pk.Verify(nonce, testNodeID, fill32(0x12), sig),
		"a bent sig":      pk.Verify(nonce, testNodeID, bind, append(sig[:len(sig)-1], sig[len(sig)-1]^1)),
		"garbage":         pk.Verify(nonce, testNodeID, bind, make([]byte, 70)),
	} {
		if ok {
			t.Errorf("%s verified", name)
		}
	}
	rk, _ := rsa.GenerateKey(rand.Reader, 2048)
	rspki, _ := x509.MarshalPKIXPublicKey(&rk.PublicKey)
	p384, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	pspki, _ := x509.MarshalPKIXPublicKey(&p384.PublicKey)
	for name, b := range map[string][]byte{"RSA": rspki, "P-384": pspki, "garbage": {1, 2, 3}} {
		if _, err := ParseProofKey(b); err == nil {
			t.Errorf("%s parsed as a proof key", name)
		}
	}
}

// TestStatusBytes pins the wire values of spec §4.2.
func TestStatusBytes(t *testing.T) {
	if StatusOK != 0 || StatusUnknownKey != 1 || StatusBadSig != 2 || StatusVerdict != 3 || StatusBadFrame != 4 {
		t.Fatal("status bytes")
	}
	if MaxFrame != 1+32+2+72 {
		t.Fatal("MaxFrame")
	}
}
