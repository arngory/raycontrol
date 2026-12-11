// Package hybridsig checks and makes the second, post-quantum signature of
// signed files (hybrid-sig-v1, agreed with the client): an ML-DSA-65
// signature in X.mldsa65 next to the minisign signature X.minisig, over
// the same BLAKE2b-512 of X and the same trusted comment. X.minisig does
// not change: a verifier that does not know X.mldsa65 works as before.
//
// X.mldsa65 is exactly four lines, each ending in a line feed, nothing
// after the last (§3):
//
//	niko-sig-v1 mldsa65
//	key: <16 lower-case hex: the first 8 bytes of the SHA-256 of the public key>
//	trusted comment: <byte for byte the trusted comment of X.minisig>
//	signature: <standard base64 of the 3309-byte signature>
//
// The signature is ML-DSA-65 (FIPS 204, pure mode, context "niko-sig-v1")
// over
//
//	"niko-sig-v1" || 0x00 || BLAKE2b-512(X) || len(tc) as a big-endian uint16 || tc
//
// The client's verifier is libcore/nikosig in arngory/niko; both read the
// vector in testdata/vector, the same bytes on both sides.
package hybridsig

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
	"golang.org/x/crypto/blake2b"
)

const (
	// Context is the ML-DSA-65 context string, and the domain the signed
	// message starts with.
	Context = "niko-sig-v1"
	// Extension is what X.mldsa65 adds to the signed file's name.
	Extension = ".mldsa65"
	// MaxFile is the largest X.mldsa65 taken, in bytes.
	MaxFile = 8 << 10
	// MaxComment is the longest trusted comment X.mldsa65 takes, in bytes:
	// shorter than minisign's 8192, ours are far shorter still.
	MaxComment = 1024

	header        = Context + " mldsa65"
	keyPrefix     = "key: "
	commentPrefix = "trusted comment: "
	sigPrefix     = "signature: "

	untrustedPrefix = "untrusted comment: "
)

// The refusals, one error each so that a test, or a log, tells them apart.
// None holds a file's contents.
var (
	// X.mldsa65
	ErrTooLarge        = errors.New("hybridsig: the .mldsa65 file is larger than 8 KiB")
	ErrFormat          = errors.New("hybridsig: the .mldsa65 file is not four lines of niko-sig-v1")
	ErrKeyID           = errors.New("hybridsig: the .mldsa65 key ID is not 16 lower-case hex digits")
	ErrCommentTooLong  = errors.New("hybridsig: the trusted comment is longer than 1024 bytes")
	ErrBase64          = errors.New("hybridsig: the .mldsa65 signature is not canonical standard base64")
	ErrSignatureSize   = errors.New("hybridsig: the .mldsa65 signature is not 3309 bytes")
	ErrUnknownKey      = errors.New("hybridsig: the .mldsa65 key is not pinned for this signer")
	ErrCommentMismatch = errors.New("hybridsig: the trusted comments of .mldsa65 and .minisig differ")
	ErrSignature       = errors.New("hybridsig: the ML-DSA-65 signature does not verify")
	ErrPublicKey       = errors.New("hybridsig: not an ML-DSA-65 public key")

	// X.minisig
	ErrMinisigFormat     = errors.New("hybridsig: the .minisig file is not four lines as minisign writes them")
	ErrMinisignPublicKey = errors.New("hybridsig: no minisign public key, or a bad one")
	ErrOtherMinisignKey  = errors.New("hybridsig: the .minisig is signed with a minisign key not pinned for this signer")
	ErrLegacy            = errors.New("hybridsig: the .minisig is legacy (Ed), not prehashed (ED)")
	ErrMinisigAlgorithm  = errors.New("hybridsig: the .minisig algorithm is unknown")
	ErrMinisig           = errors.New("hybridsig: the minisign signature does not verify")
	ErrMinisigComment    = errors.New("hybridsig: the minisign trusted comment does not verify")

	// Signing
	ErrSeed        = errors.New("hybridsig: the seed is not 32 bytes")
	ErrCommentText = errors.New("hybridsig: the trusted comment is not UTF-8 without control characters")
)

// PublicKey is a pinned ML-DSA-65 public key and its key ID.
type PublicKey struct {
	key *mldsa65.PublicKey
	id  string
}

// ParsePublicKey reads the standard base64 of a 1952-byte public key:
// canonical, with only spaces and line feeds around it trimmed (§3). Go's
// strict decoder still skips line breaks inside, so those are refused
// here.
func ParsePublicKey(text string) (PublicKey, error) {
	text = strings.TrimSpace(text)
	raw, err := base64.StdEncoding.Strict().DecodeString(text)
	if err != nil || len(raw) != mldsa65.PublicKeySize || strings.ContainsAny(text, "\r\n") {
		return PublicKey{}, ErrPublicKey
	}
	key := new(mldsa65.PublicKey)
	if key.UnmarshalBinary(raw) != nil {
		return PublicKey{}, ErrPublicKey
	}
	return PublicKey{key: key, id: keyIDOf(raw)}, nil
}

func keyIDOf(raw []byte) string {
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:8])
}

// ID is the key's ID as the line "key:" names it, and as the file name
// X.<ID>.mldsa65 does (§2): the ML-DSA-65 key's own, not the ID of the
// minisign key it is paired with.
func (k PublicKey) ID() string { return k.id }

// Signer is what a verifier pins for one signer (§4): its minisign keys
// (the base64 line of each .pub file) and its ML-DSA-65 keys.
type Signer struct {
	Minisign []string
	// MLDSA empty: X.mldsa65 is not read, and minisign alone decides, as
	// before step 1 (§5).
	MLDSA []PublicKey
}

// Verify is step 1 of §5: it checks X.minisig, prehashed only, and, when
// the signer has an ML-DSA-65 key pinned and mldsa is not nil, X.mldsa65
// too, and returns the trusted comment. mldsa is nil when there is no
// X.mldsa65 (a 404, no file on disk); an empty file is there, and refused.
// A file under a key not pinned is refused, never a fallback to minisign
// alone: that is how an attacker would try.
func (s Signer) Verify(x, minisig, mldsa []byte) (string, error) {
	sum := blake2b.Sum512(x)
	if len(s.MLDSA) == 0 || mldsa == nil {
		return s.verifyMinisig(sum, minisig)
	}
	f, err := parse(mldsa)
	if err != nil {
		return "", err
	}
	var key *mldsa65.PublicKey
	for _, k := range s.MLDSA {
		if k.key != nil && k.id == f.keyID {
			key = k.key
			break
		}
	}
	if key == nil {
		return "", ErrUnknownKey
	}
	trusted, err := s.verifyMinisig(sum, minisig)
	if err != nil {
		return "", err
	}
	if err := check(key, sum, trusted, f); err != nil {
		return "", err
	}
	return trusted, nil
}

// check is the ML-DSA-65 half of Verify: the comments compared as read
// from both files, not trimmed nor normalized, then the signature.
func check(key *mldsa65.PublicKey, sum [blake2b.Size]byte, trusted string, f file) error {
	if f.trusted != trusted {
		return ErrCommentMismatch
	}
	if !mldsa65.Verify(key, message(sum, f.trusted), []byte(Context), f.sig) {
		return ErrSignature
	}
	return nil
}

// message is what the ML-DSA-65 signature is over (§3).
func message(sum [blake2b.Size]byte, trusted string) []byte {
	m := make([]byte, 0, len(Context)+1+blake2b.Size+2+len(trusted))
	m = append(m, Context...)
	m = append(m, 0)
	m = append(m, sum[:]...)
	m = binary.BigEndian.AppendUint16(m, uint16(len(trusted))) //nolint:gosec // G115: at most MaxComment
	return append(m, trusted...)
}

// file is X.mldsa65 as read.
type file struct {
	keyID, trusted string
	sig            []byte
}

// parse reads X.mldsa65 strictly: only the bytes a signer writes, so that
// every reader of the same bytes reads the same thing. It does not check
// the signature.
func parse(b []byte) (file, error) {
	if len(b) > MaxFile {
		return file{}, ErrTooLarge
	}
	l := strings.Split(string(b), "\n")
	if bytes.IndexByte(b, '\r') >= 0 || len(l) != 5 || l[4] != "" || l[0] != header ||
		!strings.HasPrefix(l[1], keyPrefix) || !strings.HasPrefix(l[2], commentPrefix) || !strings.HasPrefix(l[3], sigPrefix) {
		return file{}, ErrFormat
	}
	id, trusted := l[1][len(keyPrefix):], l[2][len(commentPrefix):]
	if !isKeyID(id) {
		return file{}, ErrKeyID
	}
	if len(trusted) > MaxComment {
		return file{}, ErrCommentTooLong
	}
	sig, err := base64.StdEncoding.Strict().DecodeString(l[3][len(sigPrefix):])
	if err != nil {
		return file{}, ErrBase64
	}
	if len(sig) != mldsa65.SignatureSize {
		return file{}, ErrSignatureSize
	}
	return file{keyID: id, trusted: trusted, sig: sig}, nil
}

// isKeyID: 16 lower-case hex digits.
func isKeyID(s string) bool {
	if len(s) != 16 {
		return false
	}
	for i := range len(s) {
		if c := s[i]; (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// minisig is X.minisig as read: its algorithm, key ID, Ed25519 signature,
// trusted comment and global signature.
type minisig struct {
	alg, trusted string
	keyID        []byte
	sig          []byte
	global       string // still base64: a bad one is a comment that does not verify
}

// parseMinisig reads X.minisig strictly, as libcore/minisign's
// VerifyPrehashed does: the four lines minisign writes, each ending in a
// line feed, none with a carriage return, the signature in canonical
// base64. The trusted comment is what follows its prefix to the line feed.
func parseMinisig(b []byte) (minisig, error) {
	l := strings.Split(string(b), "\n")
	if bytes.IndexByte(b, '\r') >= 0 || len(l) != 5 || l[4] != "" ||
		!strings.HasPrefix(l[0], untrustedPrefix) || !strings.HasPrefix(l[2], commentPrefix) {
		return minisig{}, ErrMinisigFormat
	}
	raw, err := base64.StdEncoding.Strict().DecodeString(l[1])
	if err != nil || len(raw) != 2+8+ed25519.SignatureSize {
		return minisig{}, ErrMinisigFormat
	}
	return minisig{alg: string(raw[:2]), keyID: raw[2:10], sig: raw[10:], trusted: l[2][len(commentPrefix):], global: l[3]}, nil
}

// prehashed refuses any algorithm but "ED": the legacy "Ed" signs X
// itself, not the hash the ML-DSA-65 signature is over.
func (m minisig) prehashed() error {
	switch m.alg {
	case "ED":
		return nil
	case "Ed":
		return ErrLegacy
	}
	return ErrMinisigAlgorithm
}

// verifyMinisig checks X.minisig against the signer's minisign keys, the
// key chosen by the signature's key ID.
func (s Signer) verifyMinisig(sum [blake2b.Size]byte, b []byte) (string, error) {
	if len(s.Minisign) == 0 {
		return "", ErrMinisignPublicKey
	}
	keys := make([][]byte, 0, len(s.Minisign))
	for _, line := range s.Minisign {
		pk, err := base64.StdEncoding.DecodeString(strings.TrimSpace(line))
		if err != nil || len(pk) != 2+8+ed25519.PublicKeySize || string(pk[:2]) != "Ed" {
			return "", ErrMinisignPublicKey
		}
		keys = append(keys, pk)
	}
	m, err := parseMinisig(b)
	if err != nil {
		return "", err
	}
	var key ed25519.PublicKey
	for _, pk := range keys {
		if bytes.Equal(pk[2:10], m.keyID) {
			key = pk[10:]
			break
		}
	}
	if key == nil {
		return "", ErrOtherMinisignKey
	}
	if err := m.prehashed(); err != nil {
		return "", err
	}
	if !ed25519.Verify(key, sum[:], m.sig) {
		return "", ErrMinisig
	}
	global, err := base64.StdEncoding.Strict().DecodeString(m.global)
	if err != nil || len(global) != ed25519.SignatureSize || !ed25519.Verify(key, append(bytes.Clone(m.sig), m.trusted...), global) {
		return "", ErrMinisigComment
	}
	return m.trusted, nil
}

// Sign makes X.mldsa65 (§4, sigtool sign): the trusted comment copied byte
// for byte from X.minisig, which must be prehashed, a randomized signature
// with the key of the 32-byte seed, then the file checked with the public
// key the seed gives. It refuses a comment a verifier would refuse, or one
// that is not UTF-8 or has a control character, so that neither signature
// goes out with it. X.minisig's own signature is minisign's to check.
func Sign(seed, x, minisigFile []byte) ([]byte, error) {
	if len(seed) != mldsa65.SeedSize {
		return nil, ErrSeed
	}
	m, err := parseMinisig(minisigFile)
	if err == nil {
		err = m.prehashed()
	}
	if err != nil {
		return nil, err
	}
	if len(m.trusted) > MaxComment {
		return nil, ErrCommentTooLong
	}
	if !utf8.ValidString(m.trusted) || strings.IndexFunc(m.trusted, unicode.IsControl) >= 0 {
		return nil, ErrCommentText
	}
	pk, sk := mldsa65.NewKeyFromSeed((*[mldsa65.SeedSize]byte)(seed))
	sum := blake2b.Sum512(x)
	sig := make([]byte, mldsa65.SignatureSize)
	if err := mldsa65.SignTo(sk, message(sum, m.trusted), []byte(Context), true, sig); err != nil {
		return nil, err
	}
	out := []byte(header + "\n" + keyPrefix + keyIDOf(pk.Bytes()) + "\n" + commentPrefix + m.trusted + "\n" +
		sigPrefix + base64.StdEncoding.EncodeToString(sig) + "\n")
	f, err := parse(out)
	if err == nil {
		err = check(pk, sum, m.trusted, f)
	}
	if err != nil {
		return nil, err
	}
	return out, nil
}
