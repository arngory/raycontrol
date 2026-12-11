package hybridsig

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
	"golang.org/x/crypto/blake2b"
)

// edKey is a throwaway minisign key, made the way minisign makes one.
type edKey struct {
	line string // the .pub file's key line
	priv ed25519.PrivateKey
	id   []byte
}

func newEdKey(t testing.TB) edKey {
	t.Helper()
	seed := make([]byte, ed25519.SeedSize)
	_, _ = rand.Read(seed)
	id := make([]byte, 8)
	_, _ = rand.Read(id)
	return edKeyOf(seed, id)
}

func edKeyOf(seed, id []byte) edKey {
	priv := ed25519.NewKeyFromSeed(seed)
	raw := append(append([]byte("Ed"), id...), priv.Public().(ed25519.PublicKey)...)
	return edKey{line: base64.StdEncoding.EncodeToString(raw), priv: priv, id: id}
}

// minisig is X.minisig as minisign writes it: alg "ED" signs X's
// BLAKE2b-512 (minisign -S), "Ed" X itself (minisign -S -l).
func (k edKey) minisig(alg string, x []byte, trusted string) []byte {
	msg := x
	if alg == "ED" {
		h := blake2b.Sum512(x)
		msg = h[:]
	}
	sig := ed25519.Sign(k.priv, msg)
	global := ed25519.Sign(k.priv, append(slices.Clone(sig), trusted...))
	raw := append(append([]byte(alg), k.id...), sig...)
	return []byte("untrusted comment: signature from minisign secret key\n" + base64.StdEncoding.EncodeToString(raw) + "\n" +
		"trusted comment: " + trusted + "\n" + base64.StdEncoding.EncodeToString(global) + "\n")
}

// mlKey is a throwaway ML-DSA-65 key.
type mlKey struct {
	seed []byte
	pub  PublicKey
	priv *mldsa65.PrivateKey
}

func newMLKey(t testing.TB) mlKey {
	t.Helper()
	seed := make([]byte, mldsa65.SeedSize)
	_, _ = rand.Read(seed)
	return mlKeyOf(t, seed)
}

func mlKeyOf(t testing.TB, seed []byte) mlKey {
	t.Helper()
	pk, sk := mldsa65.NewKeyFromSeed((*[mldsa65.SeedSize]byte)(seed))
	pub, err := ParsePublicKey(base64.StdEncoding.EncodeToString(pk.Bytes()))
	if err != nil {
		t.Fatal(err)
	}
	return mlKey{seed: seed, pub: pub, priv: sk}
}

// sign writes X.mldsa65 by hand, naming key ID id: what a signer, or an
// attacker, could put there.
func (k mlKey) sign(t testing.TB, id string, x []byte, trusted string) []byte {
	t.Helper()
	sig := make([]byte, mldsa65.SignatureSize)
	if err := mldsa65.SignTo(k.priv, message(blake2b.Sum512(x), trusted), []byte(Context), true, sig); err != nil {
		t.Fatal(err)
	}
	return []byte(fileText(id, trusted, base64.StdEncoding.EncodeToString(sig)))
}

func fileText(id, trusted, sig string) string {
	return header + "\n" + keyPrefix + id + "\n" + commentPrefix + trusted + "\n" + sigPrefix + sig + "\n"
}

// fixture is a signed file, both of its signatures and the signer's keys.
type fixture struct {
	ed      edKey
	ml      mlKey
	x       []byte
	trusted string
	minisig []byte
	mldsa   []byte
}

func newFixture(t testing.TB) fixture {
	t.Helper()
	f := fixture{ed: newEdKey(t), ml: newMLKey(t), x: []byte("abc  raycontrol-linux-amd64.tar.gz\n"), trusted: "raycontrol v0.38.0"}
	f.minisig = f.ed.minisig("ED", f.x, f.trusted)
	f.mldsa = f.ml.sign(t, f.ml.pub.ID(), f.x, f.trusted)
	return f
}

func (f fixture) signer() Signer {
	return Signer{Minisign: []string{f.ed.line}, MLDSA: []PublicKey{f.ml.pub}}
}

func TestVerify(t *testing.T) {
	f := newFixture(t)
	if got, err := f.signer().Verify(f.x, f.minisig, f.mldsa); err != nil || got != f.trusted {
		t.Fatalf("both signatures: %q %v", got, err)
	}
	// Step 1 (§5): no X.mldsa65, minisign alone decides.
	if got, err := f.signer().Verify(f.x, f.minisig, nil); err != nil || got != f.trusted {
		t.Fatalf("no .mldsa65: %q %v", got, err)
	}
	// The keys are found by their IDs among several pinned, a key that
	// did not parse (the zero PublicKey) among them.
	s := Signer{Minisign: []string{newEdKey(t).line, f.ed.line}, MLDSA: []PublicKey{{}, newMLKey(t).pub, f.ml.pub}}
	if _, err := s.Verify(f.x, f.minisig, f.mldsa); err != nil {
		t.Fatalf("among several keys: %v", err)
	}
	// The longest trusted comment, an empty one, and spaces that are the
	// comment's own, signed so in both files.
	for _, trusted := range []string{strings.Repeat("x", MaxComment), "", " raycontrol v0.38.0  "} {
		got, err := f.signer().Verify(f.x, f.ed.minisig("ED", f.x, trusted), f.ml.sign(t, f.ml.pub.ID(), f.x, trusted))
		if err != nil || got != trusted {
			t.Fatalf("a trusted comment of %d bytes: %q %v", len(trusted), got, err)
		}
	}
	// The verifier does not judge the comment's text: raw bytes, the same
	// in both files (§3), invalid UTF-8 and a NUL included.
	raw := "raycontrol \xff\x00"
	if got, err := f.signer().Verify(f.x, f.ed.minisig("ED", f.x, raw), f.ml.sign(t, f.ml.pub.ID(), f.x, raw)); err != nil || got != raw {
		t.Fatalf("raw bytes: %q %v", got, err)
	}
}

// Each refusal of §3 and §5 on its own, everything else as in the good
// fixture.
func TestRefusals(t *testing.T) {
	f := newFixture(t)
	id := f.ml.pub.ID()
	l := strings.Split(string(f.mldsa), "\n")
	file := func(lines ...string) []byte { return []byte(strings.Join(lines, "\n")) }
	sigOf := func(b []byte) string { return sigPrefix + base64.StdEncoding.EncodeToString(b) }
	other := newMLKey(t)
	changed := append(slices.Clone(f.x), 'x')
	long := strings.Repeat("x", MaxComment+1)
	big := append(slices.Clone(f.mldsa), strings.Repeat("x", MaxFile+1-len(f.mldsa))...)
	sigLine := l[3][len(sigPrefix):]
	// 3309 bytes are 4412 characters, no padding. Strictness shows on 3308:
	// the last character before "=" carries 2 bits of padding, 'E' is
	// 0b000100, 'F' the same with a padding bit set. The strict decoder
	// refuses it before its length counts.
	nonCanonical := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0x01}, mldsa65.SignatureSize-1))
	if !strings.HasSuffix(nonCanonical, "AQE=") {
		t.Fatalf("the canonical form ends %q", nonCanonical[len(nonCanonical)-4:])
	}
	nonCanonical = nonCanonical[:len(nonCanonical)-2] + "F="
	ms := string(f.minisig)
	ml := strings.Split(ms, "\n")
	minisigOf := func(lines ...string) []byte { return []byte(strings.Join(lines, "\n")) }
	edRaw, _ := base64.StdEncoding.DecodeString(ml[1])
	otherAlg := slices.Clone(edRaw)
	copy(otherAlg, "EX")

	type c struct {
		x, minisig, mldsa []byte
		want              error
	}
	good := func(edit func(*c)) c {
		x := c{x: f.x, minisig: f.minisig, mldsa: f.mldsa}
		edit(&x)
		return x
	}
	for name, x := range map[string]c{
		// the signed file
		"a changed file": good(func(x *c) { x.x = changed; x.want = ErrMinisig }),
		"a changed file, its minisig made for it": good(func(x *c) {
			x.x, x.minisig, x.want = changed, f.ed.minisig("ED", changed, f.trusted), ErrSignature
		}),
		// the trusted comment
		"another comment in the .mldsa65": good(func(x *c) {
			x.mldsa, x.want = file(l[0], l[1], commentPrefix+"raycontrol v0.0.1", l[3], ""), ErrCommentMismatch
		}),
		"another comment in the .minisig, signed so": good(func(x *c) {
			x.minisig, x.want = f.ed.minisig("ED", f.x, "raycontrol v0.0.1"), ErrCommentMismatch
		}),
		"another comment in the .minisig, not signed so": good(func(x *c) {
			x.minisig, x.want = []byte(strings.Replace(ms, "v0.38.0", "v0.0.1", 1)), ErrMinisigComment
		}),
		"another comment in both, the .mldsa65 not signed so": good(func(x *c) {
			x.minisig = f.ed.minisig("ED", f.x, "raycontrol v0.0.1")
			x.mldsa, x.want = file(l[0], l[1], commentPrefix+"raycontrol v0.0.1", l[3], ""), ErrSignature
		}),
		"a space after the comment in the .mldsa65": good(func(x *c) {
			x.mldsa, x.want = file(l[0], l[1], l[2]+" ", l[3], ""), ErrCommentMismatch
		}),
		"a space after the comment in the .minisig, signed so": good(func(x *c) {
			x.minisig, x.want = f.ed.minisig("ED", f.x, f.trusted+" "), ErrCommentMismatch
		}),
		"a comment of 1025 bytes": good(func(x *c) {
			x.minisig, x.mldsa, x.want = f.ed.minisig("ED", f.x, long), f.ml.sign(t, id, f.x, long), ErrCommentTooLong
		}),
		// the key
		"another key under the pinned key's ID": good(func(x *c) { x.mldsa, x.want = other.sign(t, id, f.x, f.trusted), ErrSignature }),
		"another key under its own ID": good(func(x *c) {
			x.mldsa, x.want = other.sign(t, other.pub.ID(), f.x, f.trusted), ErrUnknownKey
		}),
		"an unknown key ID": good(func(x *c) { x.mldsa, x.want = file(l[0], keyPrefix+"0123456789abcdef", l[2], l[3], ""), ErrUnknownKey }),
		"an upper-case key ID": good(func(x *c) {
			x.mldsa, x.want = file(l[0], keyPrefix+"A"+strings.ToUpper(id[1:]), l[2], l[3], ""), ErrKeyID
		}), // a letter even when id is all digits
		"a key ID too short":      good(func(x *c) { x.mldsa, x.want = file(l[0], keyPrefix+id[:15], l[2], l[3], ""), ErrKeyID }),
		"a key ID too long":       good(func(x *c) { x.mldsa, x.want = file(l[0], keyPrefix+id+"0", l[2], l[3], ""), ErrKeyID }),
		"a key ID not hex":        good(func(x *c) { x.mldsa, x.want = file(l[0], keyPrefix+"g"+id[1:], l[2], l[3], ""), ErrKeyID }),
		"a space in the key line": good(func(x *c) { x.mldsa, x.want = file(l[0], keyPrefix+" "+id, l[2], l[3], ""), ErrKeyID }),
		// the lines
		"CRLF line ends":             good(func(x *c) { x.mldsa, x.want = bytes.ReplaceAll(f.mldsa, []byte("\n"), []byte("\r\n")), ErrFormat }),
		"one CRLF line":              good(func(x *c) { x.mldsa, x.want = file(l[0]+"\r", l[1], l[2], l[3], ""), ErrFormat }),
		"a CR at the comment's end":  good(func(x *c) { x.mldsa, x.want = file(l[0], l[1], l[2]+"\r", l[3], ""), ErrFormat }),
		"an extra line":              good(func(x *c) { x.mldsa, x.want = file(l[0], l[1], l[2], l[3], "more", ""), ErrFormat }),
		"an empty line after":        good(func(x *c) { x.mldsa, x.want = file(l[0], l[1], l[2], l[3], "", ""), ErrFormat }),
		"an empty line before":       good(func(x *c) { x.mldsa, x.want = file("", l[0], l[1], l[2], l[3], ""), ErrFormat }),
		"a missing line":             good(func(x *c) { x.mldsa, x.want = file(l[0], l[1], l[3], ""), ErrFormat }),
		"no header":                  good(func(x *c) { x.mldsa, x.want = file(l[1], l[2], l[3], ""), ErrFormat }),
		"another header":             good(func(x *c) { x.mldsa, x.want = file("niko-sig-v2 mldsa65", l[1], l[2], l[3], ""), ErrFormat }),
		"lines out of order":         good(func(x *c) { x.mldsa, x.want = file(l[0], l[2], l[1], l[3], ""), ErrFormat }),
		"no line feed at the end":    good(func(x *c) { x.mldsa, x.want = file(l[0], l[1], l[2], l[3]), ErrFormat }),
		"a byte after the last line": good(func(x *c) { x.mldsa, x.want = file(l[0], l[1], l[2], l[3], " "), ErrFormat }),
		"an empty file is there":     good(func(x *c) { x.mldsa, x.want = []byte{}, ErrFormat }),
		"a capitalized prefix":       good(func(x *c) { x.mldsa, x.want = file(l[0], "Key: "+id, l[2], l[3], ""), ErrFormat }),
		"no space after the prefix":  good(func(x *c) { x.mldsa, x.want = file(l[0], "key:"+id, l[2], l[3], ""), ErrFormat }),
		"a space before the header":  good(func(x *c) { x.mldsa, x.want = file(" "+l[0], l[1], l[2], l[3], ""), ErrFormat }),
		"a NUL after the header":     good(func(x *c) { x.mldsa, x.want = file(l[0]+"\x00", l[1], l[2], l[3], ""), ErrFormat }),
		"a file of 8 KiB and a byte": good(func(x *c) { x.mldsa, x.want = big, ErrTooLarge }),
		"the signature, bad base64":  good(func(x *c) { x.mldsa, x.want = file(l[0], l[1], l[2], sigPrefix+"!!"+sigLine[2:], ""), ErrBase64 }),
		"the signature, URL base64": good(func(x *c) {
			x.mldsa, x.want = file(l[0], l[1], l[2], sigPrefix+strings.NewReplacer("+", "-", "/", "_").Replace(sigLine), ""), ErrBase64
		}),
		"the signature, padding added": good(func(x *c) { x.mldsa, x.want = file(l[0], l[1], l[2], l[3]+"=", ""), ErrBase64 }),
		"the signature, padding bits":  good(func(x *c) { x.mldsa, x.want = file(l[0], l[1], l[2], sigPrefix+nonCanonical, ""), ErrBase64 }),
		"the signature, a space inside": good(func(x *c) {
			x.mldsa, x.want = file(l[0], l[1], l[2], sigPrefix+sigLine[:100]+" "+sigLine[100:], ""), ErrBase64
		}),
		"the signature, a space after":    good(func(x *c) { x.mldsa, x.want = file(l[0], l[1], l[2], l[3]+" ", ""), ErrBase64 }),
		"the signature, a space before":   good(func(x *c) { x.mldsa, x.want = file(l[0], l[1], l[2], sigPrefix+" "+sigLine, ""), ErrBase64 }),
		"a signature of 3308 bytes":       good(func(x *c) { x.mldsa, x.want = file(l[0], l[1], l[2], sigOf(make([]byte, 3308)), ""), ErrSignatureSize }),
		"a signature of 3310 bytes":       good(func(x *c) { x.mldsa, x.want = file(l[0], l[1], l[2], sigOf(make([]byte, 3310)), ""), ErrSignatureSize }),
		"an empty signature":              good(func(x *c) { x.mldsa, x.want = file(l[0], l[1], l[2], sigPrefix, ""), ErrSignatureSize }),
		"a signature of zeros":            good(func(x *c) { x.mldsa, x.want = file(l[0], l[1], l[2], sigOf(make([]byte, 3309)), ""), ErrSignature }),
		"a signature without the context": good(func(x *c) { x.mldsa, x.want = withoutContext(t, f.ml, id, f.x, f.trusted), ErrSignature }),
		// the minisign signature
		"a legacy Ed minisig, with .mldsa65": good(func(x *c) { x.minisig, x.want = f.ed.minisig("Ed", f.x, f.trusted), ErrLegacy }),
		"a legacy Ed minisig, no .mldsa65":   good(func(x *c) { x.minisig, x.mldsa, x.want = f.ed.minisig("Ed", f.x, f.trusted), nil, ErrLegacy }),
		"another minisig algorithm": good(func(x *c) {
			x.minisig, x.want = minisigOf(ml[0], base64.StdEncoding.EncodeToString(otherAlg), ml[2], ml[3], ""), ErrMinisigAlgorithm
		}),
		"another minisign key": good(func(x *c) { x.minisig, x.want = newEdKey(t).minisig("ED", f.x, f.trusted), ErrOtherMinisignKey }),
		"another minisign key, no .mldsa65": good(func(x *c) {
			x.minisig, x.mldsa, x.want = newEdKey(t).minisig("ED", f.x, f.trusted), nil, ErrOtherMinisignKey
		}),
		"a changed file, no .mldsa65":      good(func(x *c) { x.x, x.mldsa, x.want = changed, nil, ErrMinisig }),
		"a minisig with CRLF":              good(func(x *c) { x.minisig, x.want = []byte(strings.ReplaceAll(ms, "\n", "\r\n")), ErrMinisigFormat }),
		"a minisig with an extra line":     good(func(x *c) { x.minisig, x.want = []byte(ms+"\n"), ErrMinisigFormat }),
		"a minisig without its last LF":    good(func(x *c) { x.minisig, x.want = []byte(strings.TrimSuffix(ms, "\n")), ErrMinisigFormat }),
		"a minisig, no untrusted comment":  good(func(x *c) { x.minisig, x.want = minisigOf("comment", ml[1], ml[2], ml[3], ""), ErrMinisigFormat }),
		"a minisig, no trusted comment":    good(func(x *c) { x.minisig, x.want = minisigOf(ml[0], ml[1], "comment", ml[3], ""), ErrMinisigFormat }),
		"a minisig, a space after its sig": good(func(x *c) { x.minisig, x.want = minisigOf(ml[0], ml[1]+" ", ml[2], ml[3], ""), ErrMinisigFormat }),
		"a minisig, a short sig": good(func(x *c) {
			x.minisig, x.want = minisigOf(ml[0], base64.StdEncoding.EncodeToString(edRaw[:73]), ml[2], ml[3], ""), ErrMinisigFormat
		}),
		"a minisig, a space after its global": good(func(x *c) { x.minisig, x.want = minisigOf(ml[0], ml[1], ml[2], ml[3]+" ", ""), ErrMinisigComment }),
		"an empty minisig":                    good(func(x *c) { x.minisig, x.want = []byte{}, ErrMinisigFormat }),
	} {
		got, err := f.signer().Verify(x.x, x.minisig, x.mldsa)
		switch {
		case x.want == nil && (err != nil || got != f.trusted):
			t.Errorf("%s: %q %v", name, got, err)
		case x.want != nil && (!errors.Is(err, x.want) || got != ""):
			t.Errorf("%s: %q %v, want %v", name, got, err, x.want)
		}
		// The errors hold none of the files' contents.
		if err != nil && (strings.Contains(err.Error(), id) || strings.Contains(err.Error(), "v0.0.1") || strings.Contains(err.Error(), "raycontrol")) {
			t.Errorf("%s: the error tells the contents: %v", name, err)
		}
	}
	if len(big) != MaxFile+1 {
		t.Fatalf("the large file is %d bytes", len(big))
	}
	// A file of 8 KiB is not refused for its size.
	if _, err := f.signer().Verify(f.x, f.minisig, big[:MaxFile]); !errors.Is(err, ErrFormat) {
		t.Fatalf("a file of 8 KiB: %v", err)
	}
}

// withoutContext signs m with the empty context: the context is part of
// what is signed.
func withoutContext(t *testing.T, k mlKey, id string, x []byte, trusted string) []byte {
	t.Helper()
	sig := make([]byte, mldsa65.SignatureSize)
	if err := mldsa65.SignTo(k.priv, message(blake2b.Sum512(x), trusted), nil, true, sig); err != nil {
		t.Fatal(err)
	}
	return []byte(fileText(id, trusted, base64.StdEncoding.EncodeToString(sig)))
}

// A verifier with no ML-DSA-65 key pinned for the signer does not read
// X.mldsa65 (§5): there or not, good or not, minisign alone decides.
func TestNoKeysPinned(t *testing.T) {
	f := newFixture(t)
	s := Signer{Minisign: []string{f.ed.line}}
	l := strings.Split(string(f.mldsa), "\n")
	changed := append(slices.Clone(f.x), 'x')
	for name, mldsa := range map[string][]byte{
		"absent": nil, "good": f.mldsa, "empty": {}, "not a signature file": []byte("x"),
		"too large":               bytes.Repeat([]byte("x"), MaxFile+1),
		"another key's":           newMLKey(t).sign(t, strings.Repeat("0", 16), f.x, f.trusted),
		"another trusted comment": []byte(strings.Join([]string{l[0], l[1], commentPrefix + "raycontrol v0.0.1", l[3], ""}, "\n")),
	} {
		if got, err := s.Verify(f.x, f.minisig, mldsa); err != nil || got != f.trusted {
			t.Errorf("a file %s: %q %v", name, got, err)
		}
		if _, err := s.Verify(changed, f.minisig, mldsa); !errors.Is(err, ErrMinisig) {
			t.Errorf("a file %s, X changed: %v", name, err)
		}
		if _, err := s.Verify(f.x, f.ed.minisig("Ed", f.x, f.trusted), mldsa); !errors.Is(err, ErrLegacy) {
			t.Errorf("a file %s, a legacy minisig: %v", name, err)
		}
	}
}

func TestMinisignKeys(t *testing.T) {
	f := newFixture(t)
	for name, keys := range map[string][]string{
		"none":       nil,
		"not base64": {"!!"},
		"short":      {f.ed.line[:40]},
		"an ML-DSA-65 key": {
			base64.StdEncoding.EncodeToString(f.ml.priv.Public().(*mldsa65.PublicKey).Bytes()),
		},
	} {
		s := Signer{Minisign: keys, MLDSA: []PublicKey{f.ml.pub}}
		if _, err := s.Verify(f.x, f.minisig, f.mldsa); !errors.Is(err, ErrMinisignPublicKey) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// A pinned key line keeps the spaces and line feed around it, as the
	// release package reads its key.
	s := Signer{Minisign: []string{" " + f.ed.line + "\n"}}
	if _, err := s.Verify(f.x, f.minisig, nil); err != nil {
		t.Fatal(err)
	}
}

func TestPublicKey(t *testing.T) {
	k := newMLKey(t)
	raw := k.priv.Public().(*mldsa65.PublicKey).Bytes()
	text := base64.StdEncoding.EncodeToString(raw)
	key, err := ParsePublicKey(" " + text + "\n")
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(raw)
	if key.ID() != hex.EncodeToString(sum[:8]) || key.ID() != k.pub.ID() {
		t.Fatalf("key ID %q", key.ID())
	}
	if newMLKey(t).pub.ID() == key.ID() {
		t.Fatal("two keys, one ID")
	}
	ed := newEdKey(t)
	for name, s := range map[string]string{
		"empty":              "",
		"not base64":         "!!",
		"short":              base64.StdEncoding.EncodeToString(raw[1:]),
		"long":               base64.StdEncoding.EncodeToString(append(slices.Clone(raw), 0)),
		"URL base64":         base64.URLEncoding.EncodeToString(raw),
		"no padding":         strings.TrimRight(text, "="),
		"a space inside":     text[:100] + " " + text[100:],
		"a line feed inside": text[:100] + "\n" + text[100:],
		"two keys":           text + "\n" + text,
		"a minisign key":     ed.line,
	} {
		if _, err := ParsePublicKey(s); !errors.Is(err, ErrPublicKey) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestMessage(t *testing.T) {
	var sum [blake2b.Size]byte
	for i := range sum {
		sum[i] = byte(i)
	}
	want := append(append([]byte("niko-sig-v1\x00"), sum[:]...), 0, 2, 'a', 'b')
	if m := message(sum, "ab"); !bytes.Equal(m, want) {
		t.Fatalf("%x", m)
	}
	if m := message(sum, strings.Repeat("x", 1024)); !bytes.Equal(m[12+64:12+66], []byte{4, 0}) {
		t.Fatalf("the length of 1024: %x", m[12+64:12+66])
	}
}

func TestSign(t *testing.T) {
	f := newFixture(t)
	a, err := Sign(f.ml.seed, f.x, f.minisig)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := f.signer().Verify(f.x, f.minisig, a); err != nil || got != f.trusted {
		t.Fatalf("verify: %q %v", got, err)
	}
	if !strings.HasPrefix(string(a), header+"\n"+keyPrefix+f.ml.pub.ID()+"\n"+commentPrefix+f.trusted+"\n"+sigPrefix) {
		t.Fatalf("the file:\n%s", a)
	}
	// Randomized (§3): the same input, another signature.
	b, err := Sign(f.ml.seed, f.x, f.minisig)
	if err != nil || bytes.Equal(a, b) {
		t.Fatalf("not randomized: %v", err)
	}
	// The comment is copied byte for byte, spaces included.
	spaced := " raycontrol v0.38.0  "
	c, err := Sign(f.ml.seed, f.x, f.ed.minisig("ED", f.x, spaced))
	if err != nil || !strings.Contains(string(c), "\n"+commentPrefix+spaced+"\n") {
		t.Fatalf("spaces: %v", err)
	}
	if _, err := Sign(f.ml.seed, f.x, f.ed.minisig("ED", f.x, strings.Repeat("é", MaxComment/2))); err != nil {
		t.Fatalf("1024 bytes of UTF-8: %v", err)
	}
}

func TestSignRefusals(t *testing.T) {
	f := newFixture(t)
	for name, c := range map[string]struct {
		seed    []byte
		minisig []byte
		want    error
	}{
		"not UTF-8":            {f.ml.seed, f.ed.minisig("ED", f.x, "raycontrol \xff"), ErrCommentText},
		"a NUL":                {f.ml.seed, f.ed.minisig("ED", f.x, "raycontrol\x00"), ErrCommentText},
		"a tab":                {f.ml.seed, f.ed.minisig("ED", f.x, "raycontrol\tv1"), ErrCommentText},
		"an escape":            {f.ml.seed, f.ed.minisig("ED", f.x, "raycontrol\x1b[0m"), ErrCommentText},
		"a DEL":                {f.ml.seed, f.ed.minisig("ED", f.x, "raycontrol\x7f"), ErrCommentText},
		"a C1 control":         {f.ml.seed, f.ed.minisig("ED", f.x, "raycontrol\u0085"), ErrCommentText},
		"a CR":                 {f.ml.seed, []byte(strings.Replace(string(f.minisig), f.trusted+"\n", f.trusted+"\r\n", 1)), ErrMinisigFormat},
		"1025 bytes":           {f.ml.seed, f.ed.minisig("ED", f.x, strings.Repeat("x", MaxComment+1)), ErrCommentTooLong},
		"a legacy Ed minisig":  {f.ml.seed, f.ed.minisig("Ed", f.x, f.trusted), ErrLegacy},
		"not a minisig":        {f.ml.seed, []byte("x"), ErrMinisigFormat},
		"a short seed":         {f.ml.seed[:31], f.minisig, ErrSeed},
		"a long seed":          {append(slices.Clone(f.ml.seed), 0), f.minisig, ErrSeed},
		"an empty minisig":     {f.ml.seed, nil, ErrMinisigFormat},
		"a minisig of another": {f.ml.seed, f.ed.minisig("EX", f.x, f.trusted), ErrMinisigAlgorithm},
	} {
		out, err := Sign(c.seed, f.x, c.minisig)
		if !errors.Is(err, c.want) || out != nil {
			t.Errorf("%s: %v, want %v", name, err, c.want)
		}
		if err != nil && strings.Contains(err.Error(), base64.StdEncoding.EncodeToString(f.ml.seed)) {
			t.Errorf("%s: the error holds the seed", name)
		}
	}
}

// parse takes a file only as a signer writes it: what it takes, written
// back, is the same bytes.
func FuzzParse(f *testing.F) {
	fx := newFixture(f)
	f.Add(fx.mldsa)
	f.Add([]byte{})
	f.Add([]byte(fileText("0123456789abcdef", "", "")))
	f.Add(bytes.ReplaceAll(fx.mldsa, []byte("\n"), []byte("\r\n")))
	f.Add([]byte(header + "\n"))
	f.Add([]byte(fileText("0123456789ABCDEF", "x", "AA==")))
	f.Fuzz(func(t *testing.T, b []byte) {
		p, err := parse(b)
		if err != nil {
			if p.keyID != "" || p.trusted != "" || p.sig != nil {
				t.Fatalf("refused (%v) with a result", err)
			}
			return
		}
		if len(b) > MaxFile || len(p.sig) != mldsa65.SignatureSize || !isKeyID(p.keyID) || len(p.trusted) > MaxComment {
			t.Fatalf("taken: %q", b)
		}
		if got := fileText(p.keyID, p.trusted, base64.StdEncoding.EncodeToString(p.sig)); got != string(b) {
			t.Fatalf("not as written: %q", b)
		}
	})
}

func ExampleSigner_Verify() {
	// The keys a verifier pins for one signer: the minisign key line and
	// the ML-DSA-65 public keys. A verifier with none of the latter
	// checks minisign alone and does not read X.mldsa65.
	seed := make([]byte, mldsa65.SeedSize)
	_, _ = rand.Read(seed)
	pk, _ := mldsa65.NewKeyFromSeed((*[mldsa65.SeedSize]byte)(seed))
	mk, err := ParsePublicKey(base64.StdEncoding.EncodeToString(pk.Bytes()))
	if err != nil {
		panic(err)
	}
	ed := edKeyOf(make([]byte, 32), []byte("12345678"))
	x := []byte("hello\n")
	minisig := ed.minisig("ED", x, "example v1")
	mldsa, err := Sign(seed, x, minisig)
	if err != nil {
		panic(err)
	}
	trusted, err := Signer{Minisign: []string{ed.line}, MLDSA: []PublicKey{mk}}.Verify(x, minisig, mldsa)
	fmt.Println(trusted, err)
	// Output: example v1 <nil>
}
