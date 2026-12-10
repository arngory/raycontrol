package attest

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"slices"
)

// Binding kinds (spec §4.2): what the client checked in the TLS it signs
// over.
const (
	BindingPins     byte = 1 // the niko-pin set of an exit profile
	BindingCerts    byte = 2 // relay entry certificates, or a profile's own leaf
	BindingRegister byte = 3 // sub.pin, the subscription port's pin
)

// MaxBindingSet is the most values a binding covers.
const MaxBindingSet = 8

const (
	bindingLabel  = "app-attest-v1 binding"
	registerLabel = "app-attest-v1 register"
	proofLabel    = "app-attest-v1"
)

// Binding is binding(kind, S) of spec §4.2: SHA-256 over the label, a zero
// byte, kind, n and the n distinct values of S in ascending byte order.
// S is a set: order and repeats in set do not change the result. It is an
// error for S to hold no value or more than MaxBindingSet distinct ones.
func Binding(kind byte, set [][32]byte) ([32]byte, error) {
	s := slices.Clone(set)
	slices.SortFunc(s, func(a, b [32]byte) int { return bytes.Compare(a[:], b[:]) })
	s = slices.Compact(s)
	if len(s) == 0 || len(s) > MaxBindingSet {
		return [32]byte{}, fmt.Errorf("attest: a binding of %d values, not 1-%d", len(s), MaxBindingSet)
	}
	h := sha256.New()
	h.Write([]byte(bindingLabel))
	h.Write([]byte{0, kind, byte(len(s))})
	for _, v := range s {
		h.Write(v[:])
	}
	var out [32]byte
	h.Sum(out[:0])
	return out, nil
}

// RegisterChallenge is c of spec §3.3, the value the device's key
// carries as its attestationChallenge: SHA-256("app-attest-v1 register"
// || 0x00 || challenge || nodeID || binding), the binding being
// Binding(BindingRegister, {sub.pin}).
func RegisterChallenge(challenge [32]byte, nodeID [16]byte, binding [32]byte) [32]byte {
	h := sha256.New()
	h.Write([]byte(registerLabel))
	h.Write([]byte{0})
	h.Write(challenge[:])
	h.Write(nodeID[:])
	h.Write(binding[:])
	var out [32]byte
	h.Sum(out[:0])
	return out
}

// ProofMessage is the message a proof signs (spec §4.2):
// "app-attest-v1" || 0x00 || nonce || nodeID || binding.
func ProofMessage(nonce [32]byte, nodeID [16]byte, binding [32]byte) []byte {
	m := make([]byte, 0, len(proofLabel)+1+32+16+32)
	m = append(m, proofLabel...)
	m = append(m, 0)
	m = append(m, nonce[:]...)
	m = append(m, nodeID[:]...)
	return append(m, binding[:]...)
}

// The client's frame (spec §4.2).
const (
	FrameVersion = 1
	MinSigLen    = 8
	MaxSigLen    = 72 // a DER ECDSA P-256 signature is at most 72 bytes
	frameHead    = 1 + 32 + 2
	// MaxFrame is the longest frame, for a caller's read limit.
	MaxFrame = frameHead + MaxSigLen
)

// Status bytes the node answers a frame with (spec §4.2).
const (
	StatusOK         byte = 0x00 // attested
	StatusUnknownKey byte = 0x01 // no registration, expired, or another user's key
	StatusBadSig     byte = 0x02 // the signature does not verify
	StatusVerdict    byte = 0x03 // the verdict does not suit the mode (rkp-only turned on)
	StatusBadFrame   byte = 0x04 // the frame does not parse
)

// ErrFrame is a frame that does not parse: StatusBadFrame.
var ErrFrame = errors.New("attest: malformed proof frame")

// Frame is the client's proof: the key it signed with and the signature.
type Frame struct {
	KeyID [32]byte // SHA-256 of the key's SubjectPublicKeyInfo
	Sig   []byte   // DER ECDSA signature over SHA-256(ProofMessage)
}

// ReadFrame reads exactly one frame from r, at most MaxFrame bytes: it
// stops at the frame's end and never reads past it. An I/O error is
// returned as it is; bytes that are not a frame are ErrFrame.
func ReadFrame(r io.Reader) (Frame, error) {
	var head [frameHead]byte
	if _, err := io.ReadFull(r, head[:]); err != nil {
		return Frame{}, err
	}
	f, n, err := parseHead(head[:])
	if err != nil {
		return Frame{}, err
	}
	f.Sig = make([]byte, n)
	if _, err := io.ReadFull(r, f.Sig); err != nil {
		return Frame{}, err
	}
	return f, nil
}

// ParseFrame reads a frame that is all of b.
func ParseFrame(b []byte) (Frame, error) {
	if len(b) < frameHead {
		return Frame{}, ErrFrame
	}
	f, n, err := parseHead(b[:frameHead])
	if err != nil {
		return Frame{}, err
	}
	if len(b) != frameHead+n {
		return Frame{}, ErrFrame
	}
	f.Sig = bytes.Clone(b[frameHead:])
	return f, nil
}

func parseHead(h []byte) (Frame, int, error) {
	if h[0] != FrameVersion {
		return Frame{}, 0, ErrFrame
	}
	var f Frame
	copy(f.KeyID[:], h[1:33])
	n := int(binary.BigEndian.Uint16(h[33:35]))
	if n < MinSigLen || n > MaxSigLen {
		return Frame{}, 0, ErrFrame
	}
	return f, n, nil
}

// AppendFrame appends f's wire form to b: the client's side, and tests'.
func AppendFrame(b []byte, f Frame) ([]byte, error) {
	if len(f.Sig) < MinSigLen || len(f.Sig) > MaxSigLen {
		return nil, ErrFrame
	}
	b = append(b, FrameVersion)
	b = append(b, f.KeyID[:]...)
	b = binary.BigEndian.AppendUint16(b, uint16(len(f.Sig)))
	return append(b, f.Sig...), nil
}

// ProofKey is a registered key, parsed once from its stored SPKI so that
// a proof costs one signature check.
type ProofKey struct {
	pub *ecdsa.PublicKey
	id  [32]byte
}

// ParseProofKey reads a stored SubjectPublicKeyInfo; it must be ECDSA
// P-256, as Verify admits no other.
func ParseProofKey(spki []byte) (*ProofKey, error) {
	k, err := x509.ParsePKIXPublicKey(spki)
	if err != nil {
		return nil, err
	}
	pub, ok := k.(*ecdsa.PublicKey)
	if !ok || pub.Curve != elliptic.P256() {
		return nil, errors.New("attest: not an ECDSA P-256 key")
	}
	return &ProofKey{pub: pub, id: sha256.Sum256(spki)}, nil
}

// ID is the SHA-256 of the key's SPKI, the frame's key_id.
func (k *ProofKey) ID() [32]byte { return k.id }

// Verify checks a proof's signature over ProofMessage(nonce, nodeID,
// binding). The caller has found k by the frame's KeyID among the keys of
// the connection's user, and tries each binding it accepts (the current
// and the previous set).
func (k *ProofKey) Verify(nonce [32]byte, nodeID [16]byte, binding [32]byte, sig []byte) bool {
	h := sha256.Sum256(ProofMessage(nonce, nodeID, binding))
	return ecdsa.VerifyASN1(k.pub, h[:], sig)
}
