// Package entryhelper is the relay entry's socket helper, rayd
// relay-entry-sock (relay-entry-v1 §9.3): it gives the entry nonces,
// checks the phones' proofs itself against the keys whose chains it
// verified (entryattest), and keeps the sessions the entry asks
// connections under. The entry holds no key and no attested socket: its
// word on a proof is never taken, only the proof.
package entryhelper

import (
	"encoding/binary"
	"errors"

	"github.com/arngory/raycontrol/internal/attest"
)

// Request types (§9.3, «Кадры помощника»).
const (
	TypeNonce   byte = 1
	TypeProof   byte = 2
	TypeConnect byte = 3
)

// Answer codes (§9.3): 0x00 and the refusals.
const (
	OK             byte = 0x00
	RefUnknownKey  byte = 0x01
	RefSignature   byte = 0x02
	RefNonce       byte = 0x03
	RefFrame       byte = 0x04
	RefNoSession   byte = 0x05
	RefLimit       byte = 0x06
	RefPolicy      byte = 0x07
	RefRefused     byte = 0x08
	RefUnreachable byte = 0x09
	RefDialTimeout byte = 0x0a
)

// Sizes of the frames.
const (
	HandleSize  = 16
	NonceIDSize = 16
	NonceSize   = 32
	// proofHead is a proof request up to its signature: type, user,
	// handle, nonce_id, key_id, sig_len.
	proofHead = 1 + 8 + HandleSize + NonceIDSize + 32 + 2
	// MaxRequest is the longest request: a proof with the longest
	// signature.
	MaxRequest = proofHead + attest.MaxSigLen
	// nonceRequest is a nonce request: type and user.
	nonceRequest = 1 + 8
)

// Proof is a proof request (type 2): the entry's connection's user (from
// its name u<id>-…), the session's handle (zero: none yet), and the proof
// as the client sent it.
type Proof struct {
	User    uint64
	Handle  [HandleSize]byte
	NonceID [NonceIDSize]byte
	KeyID   [32]byte
	Sig     []byte
}

// errFrame is a request that does not read: an unknown type, a byte too
// many, a length not its own. The helper closes the connection without
// an answer.
var errFrame = errors.New("entryhelper: a request that does not read")

// ParseRequest reads one control request (types 1 and 2) strictly: the
// whole message, nothing more. A nonce request gives its user in Proof.User
// and nothing else.
func ParseRequest(b []byte) (byte, *Proof, error) {
	if len(b) == 0 {
		return 0, nil, errFrame
	}
	switch b[0] {
	case TypeNonce:
		if len(b) != nonceRequest {
			return 0, nil, errFrame
		}
		return TypeNonce, &Proof{User: binary.BigEndian.Uint64(b[1:9])}, nil
	case TypeProof:
		if len(b) < proofHead {
			return 0, nil, errFrame
		}
		p := &Proof{User: binary.BigEndian.Uint64(b[1:9])}
		copy(p.Handle[:], b[9:25])
		copy(p.NonceID[:], b[25:41])
		copy(p.KeyID[:], b[41:73])
		n := int(binary.BigEndian.Uint16(b[73:75]))
		if n < attest.MinSigLen || n > attest.MaxSigLen || len(b) != proofHead+n {
			return 0, nil, errFrame
		}
		p.Sig = append([]byte(nil), b[proofHead:]...)
		return TypeProof, p, nil
	}
	return 0, nil, errFrame
}

// AppendNonce is a nonce request's bytes for the connection's user: the
// entry's side.
func AppendNonce(b []byte, user uint64) []byte {
	return binary.BigEndian.AppendUint64(append(b, TypeNonce), user)
}

// AppendProof is a proof request's bytes: the entry's side.
func AppendProof(b []byte, p *Proof) ([]byte, error) {
	if len(p.Sig) < attest.MinSigLen || len(p.Sig) > attest.MaxSigLen {
		return nil, errFrame
	}
	b = append(b, TypeProof)
	b = binary.BigEndian.AppendUint64(b, p.User)
	b = append(b, p.Handle[:]...)
	b = append(b, p.NonceID[:]...)
	b = append(b, p.KeyID[:]...)
	b = binary.BigEndian.AppendUint16(b, uint16(len(p.Sig))) //nolint:gosec // G115: at most MaxSigLen
	return append(b, p.Sig...), nil
}

func nonceAnswer(id [NonceIDSize]byte, n [NonceSize]byte) []byte {
	return append(append([]byte{OK}, id[:]...), n[:]...)
}

func proofAnswer(h [HandleSize]byte) []byte { return append([]byte{OK}, h[:]...) }
