package hybridsig

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
	"golang.org/x/crypto/blake2b"
)

// The shared vector (testdata/vector): the client's libcore/nikosig reads
// a copy of the same bytes. Its keys come from fixed labels, so that a new
// vector changes only the signatures, which are randomized:
//
//	go test ./internal/hybridsig -run TestVector -update
var update = flag.Bool("update", false, "write testdata/vector anew")

const vectorDir = "testdata/vector"

// The vector's TEST-ONLY keys, derived from these labels by SHA-256.
const (
	vectorEdSeedLabel = "hybrid-sig-v1 test vector: minisign Ed25519 seed, TEST ONLY"
	vectorEdIDLabel   = "hybrid-sig-v1 test vector: minisign key ID, TEST ONLY"
	vectorMLSeedLabel = "hybrid-sig-v1 test vector: ML-DSA-65 seed, TEST ONLY"
	vectorMessage     = "hybrid-sig-v1 test vector: the signed file X.\n"
	vectorComment     = "hybrid-sig-v1 test vector 1, тест"
)

// vectorCase is one line of cases.json: X is message.txt, the two
// signature files by name (mldsa65 null: there is none), and the result:
// "ok", or the refusal.
type vectorCase struct {
	Name    string  `json:"name"`
	Minisig string  `json:"minisig"`
	MLDSA65 *string `json:"mldsa65"`
	Result  string  `json:"result"`
}

// The refusals of the vector, by the word cases.json and README.md use.
var vectorResults = map[string]error{
	"ok":               nil,
	"signature":        ErrSignature,
	"comment-mismatch": ErrCommentMismatch,
	"format":           ErrFormat,
	"legacy":           ErrLegacy,
	"unknown-key":      ErrUnknownKey,
	"key-id":           ErrKeyID,
}

func vectorKeys(t testing.TB) (edKey, mlKey) {
	t.Helper()
	seed := sha256.Sum256([]byte(vectorEdSeedLabel))
	id := sha256.Sum256([]byte(vectorEdIDLabel))
	ml := sha256.Sum256([]byte(vectorMLSeedLabel))
	return edKeyOf(seed[:], id[:8]), mlKeyOf(t, ml[:])
}

func str(s string) *string { return &s }

// vectorFiles makes the vector anew: every file but README.md, which
// vectorReadme writes from the keys.
func vectorFiles(t testing.TB) (map[string][]byte, []vectorCase) {
	t.Helper()
	ed, ml := vectorKeys(t)
	x := []byte(vectorMessage)
	minisig := ed.minisig("ED", x, vectorComment)
	good, err := Sign(ml.seed, x, minisig)
	if err != nil {
		t.Fatal(err)
	}
	l := strings.Split(string(good), "\n")
	sigLine := l[3][len(sigPrefix):]
	sig, _ := base64.StdEncoding.DecodeString(sigLine)
	sig[100] ^= 0x01
	flipped := strings.Join([]string{l[0], l[1], l[2], sigPrefix + base64.StdEncoding.EncodeToString(sig), ""}, "\n")
	other := mlKeyOf(t, make([]byte, mldsa65.SeedSize)) // nobody's: the all-zero seed

	files := map[string][]byte{
		"message.txt":                      x,
		"message.txt.minisig":              minisig,
		"message.txt.mldsa65":              good,
		"test-minisign.pub":                []byte(fmt.Sprintf("untrusted comment: minisign public key %X\n%s\n", ed.id, ed.line)),
		"test-mldsa65.pub":                 []byte(base64.StdEncoding.EncodeToString(ml.priv.Public().(*mldsa65.PublicKey).Bytes()) + "\n"),
		"TEST-ONLY-mldsa65.seed":           []byte(base64.StdEncoding.EncodeToString(ml.seed) + "\n"),
		"neg-flipped-signature.mldsa65":    []byte(flipped),
		"neg-changed-comment.mldsa65":      []byte(strings.Replace(string(good), "vector 1,", "vector 2,", 1)),
		"neg-crlf-line.mldsa65":            []byte(strings.Replace(string(good), header+"\n", header+"\r\n", 1)),
		"neg-legacy-Ed.minisig":            ed.minisig("Ed", x, vectorComment),
		"neg-unknown-key.mldsa65":          other.sign(t, other.pub.ID(), x, vectorComment),
		"neg-uppercase-key-id.mldsa65":     []byte(strings.Replace(string(good), ml.pub.ID(), strings.ToUpper(ml.pub.ID()), 1)),
		"neg-empty.mldsa65":                {},
		"neg-changed-comment-both.minisig": ed.minisig("ED", x, strings.Replace(vectorComment, "vector 1,", "vector 2,", 1)),
	}
	cases := []vectorCase{
		{"both signatures", "message.txt.minisig", str("message.txt.mldsa65"), "ok"},
		{"no .mldsa65: minisign alone (step 1)", "message.txt.minisig", nil, "ok"},
		{"a flipped signature byte", "message.txt.minisig", str("neg-flipped-signature.mldsa65"), "signature"},
		{"another trusted comment in .mldsa65", "message.txt.minisig", str("neg-changed-comment.mldsa65"), "comment-mismatch"},
		{"another trusted comment in both, signed so in .minisig only", "neg-changed-comment-both.minisig", str("neg-changed-comment.mldsa65"), "signature"},
		{"a CRLF line", "message.txt.minisig", str("neg-crlf-line.mldsa65"), "format"},
		{"an empty .mldsa65 is there", "message.txt.minisig", str("neg-empty.mldsa65"), "format"},
		{"a legacy Ed minisig", "neg-legacy-Ed.minisig", str("message.txt.mldsa65"), "legacy"},
		{"a legacy Ed minisig, no .mldsa65", "neg-legacy-Ed.minisig", nil, "legacy"},
		{"a key not pinned", "message.txt.minisig", str("neg-unknown-key.mldsa65"), "unknown-key"},
		{"an upper-case key ID", "message.txt.minisig", str("neg-uppercase-key-id.mldsa65"), "key-id"},
	}
	return files, cases
}

// vectorReadme is README.md: everything in it follows from the keys and
// the message, so a test can say it is right.
func vectorReadme(t testing.TB, cases []vectorCase) string {
	t.Helper()
	ed, ml := vectorKeys(t)
	sum := blake2b.Sum512([]byte(vectorMessage))
	var b strings.Builder
	w := func(format string, args ...any) { fmt.Fprintf(&b, format, args...) }
	w("# hybrid-sig-v1 test vector\n\n")
	w("TEST VECTOR, TEST-ONLY KEYS: nobody signs anything real with them. The spec is hybrid-sig-v1, in\n")
	w("raycontrol's docs/spec. raycontrol reads these bytes in internal/hybridsig (TestVector), the client in\n")
	w("libcore/nikosig; both keep a copy of the same files. Made by\n`go test ./internal/hybridsig -run TestVector -update`")
	w(" in raycontrol: the keys come from fixed labels, the ML-DSA-65\nsignatures are randomized, so a new vector changes only them.\n\n")
	w("## Files\n\n")
	w("- `message.txt`: X, %d bytes.\n", len(vectorMessage))
	w("- `message.txt.minisig`: minisign, prehashed (`ED`), trusted comment `%s` (%d bytes, UTF-8).\n", vectorComment, len(vectorComment))
	w("- `message.txt.mldsa65`: the ML-DSA-65 signature file. Published under its key's ID too, it would be named\n")
	w("  `message.txt.%s.mldsa65`.\n", ml.pub.ID())
	w("- `test-minisign.pub`: the minisign public key, ID `%X`.\n", ed.id)
	w("- `test-mldsa65.pub`: the ML-DSA-65 public key, base64 of 1952 bytes, key ID `%s`.\n", ml.pub.ID())
	w("- `TEST-ONLY-mldsa65.seed`: the TEST ML-DSA-65 seed (32 bytes, base64), SHA-256 of `%s`.\n", vectorMLSeedLabel)
	w("  The minisign key: Ed25519 seed SHA-256 of `%s`, key ID the first 8 bytes of SHA-256 of\n", vectorEdSeedLabel)
	w("  `%s`. The other key of `neg-unknown-key.mldsa65` has the all-zero seed.\n", vectorEdIDLabel)
	w("- `neg-*`: the negative cases below; `cases.json`: all cases, machine-readable.\n\n")
	w("## Values\n\n")
	w("Context (11 bytes): `%s`\n\n", hex.EncodeToString([]byte(Context)))
	w("BLAKE2b-512(X):\n\n```\n%s\n```\n\n", hex.EncodeToString(sum[:]))
	w("m = \"niko-sig-v1\" || 0x00 || BLAKE2b-512(X) || u16 BE len(tc) || tc, %d bytes:\n\n```\n%s\n```\n\n",
		len(message(sum, vectorComment)), wrapHex(message(sum, vectorComment)))
	w("## Cases\n\n")
	w("The verifier pins `test-minisign.pub` and `test-mldsa65.pub` for the signer; X is `message.txt`.\n")
	w("A verifier with no ML-DSA-65 key pinned reads no `.mldsa65` and takes every case whose minisig is\n")
	w("`message.txt.minisig`.\n\n")
	w("| Case | .minisig | .mldsa65 | Result | raycontrol |\n|---|---|---|---|---|\n")
	for _, c := range cases {
		mldsa := "absent"
		if c.MLDSA65 != nil {
			mldsa = "`" + *c.MLDSA65 + "`"
		}
		name := "-"
		if err := vectorResults[c.Result]; err != nil {
			name = "`" + errName(err) + "`"
		}
		w("| %s | `%s` | %s | %s | %s |\n", c.Name, c.Minisig, mldsa, c.Result, name)
	}
	w("\nResults: `ok` verifies and returns the trusted comment; `signature`, the ML-DSA-65 signature does not\n")
	w("verify; `comment-mismatch`, the trusted comments of the two files differ; `format`, not the four lines of §3\n")
	w("(an empty file that is there included); `legacy`, a minisign signature not prehashed; `unknown-key`, the\n")
	w("`key:` is not pinned for the signer; `key-id`, the `key:` is not 16 lower-case hex digits (libcore/nikosig:\n")
	w("a format error).\n")
	return b.String()
}

func wrapHex(b []byte) string {
	h := hex.EncodeToString(b)
	var lines []string
	for len(h) > 64 {
		lines = append(lines, h[:64])
		h = h[64:]
	}
	return strings.Join(append(lines, h), "\n")
}

func errName(err error) string {
	for name, e := range map[string]error{
		"ErrSignature": ErrSignature, "ErrCommentMismatch": ErrCommentMismatch, "ErrFormat": ErrFormat,
		"ErrLegacy": ErrLegacy, "ErrUnknownKey": ErrUnknownKey, "ErrKeyID": ErrKeyID,
	} {
		if errors.Is(err, e) {
			return name
		}
	}
	return err.Error()
}

func TestVector(t *testing.T) {
	if *update {
		files, cases := vectorFiles(t)
		if err := os.MkdirAll(vectorDir, 0o755); err != nil {
			t.Fatal(err)
		}
		cj, err := json.MarshalIndent(cases, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		files["cases.json"] = append(cj, '\n')
		files["README.md"] = []byte(vectorReadme(t, cases))
		for name, b := range files {
			if err := os.WriteFile(filepath.Join(vectorDir, name), b, 0o644); err != nil { //nolint:gosec // G306: test data
				t.Fatal(err)
			}
		}
	}
	read := func(name string) []byte {
		t.Helper()
		b, err := os.ReadFile(filepath.Join(vectorDir, name)) //nolint:gosec // G304: test data
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	var cases []vectorCase
	if err := json.Unmarshal(read("cases.json"), &cases); err != nil {
		t.Fatal(err)
	}
	// The files the keys and the message make are as written; the
	// signatures, randomized, are checked by verifying them.
	want, wantCases := vectorFiles(t)
	for _, name := range []string{"message.txt", "test-minisign.pub", "test-mldsa65.pub", "TEST-ONLY-mldsa65.seed", "message.txt.minisig", "neg-legacy-Ed.minisig", "neg-changed-comment-both.minisig", "neg-empty.mldsa65"} {
		if !bytes.Equal(read(name), want[name]) {
			t.Errorf("%s is not what the keys make", name)
		}
	}
	if got, _ := json.Marshal(cases); !bytes.Equal(got, must(json.Marshal(wantCases))) {
		t.Errorf("cases.json is not the cases of the test")
	}
	if string(read("README.md")) != vectorReadme(t, cases) {
		t.Error("README.md is not what the keys and the message make")
	}
	// The pinned keys, read as a verifier reads them.
	mk, err := ParsePublicKey(string(read("test-mldsa65.pub")))
	if err != nil {
		t.Fatal(err)
	}
	pub := strings.Split(string(read("test-minisign.pub")), "\n")[1]
	s := Signer{Minisign: []string{pub}, MLDSA: []PublicKey{mk}}
	x := read("message.txt")
	for _, c := range cases {
		wantErr, ok := vectorResults[c.Result]
		if !ok {
			t.Fatalf("%s: unknown result %q", c.Name, c.Result)
		}
		var mldsa []byte
		if c.MLDSA65 != nil {
			mldsa = read(*c.MLDSA65)
		}
		got, err := s.Verify(x, read(c.Minisig), mldsa)
		if !errors.Is(err, wantErr) || (err == nil && got != vectorComment) {
			t.Errorf("%s: %q %v, want %s", c.Name, got, err, c.Result)
		}
	}
	// Each negative .mldsa65 differs from the good one in its one way.
	good := read("message.txt.mldsa65")
	for name, diff := range map[string]int{"neg-flipped-signature.mldsa65": 1, "neg-changed-comment.mldsa65": 1, "neg-uppercase-key-id.mldsa65": 1} {
		b := read(name)
		n := 0
		for i := range min(len(b), len(good)) {
			if b[i] != good[i] {
				n++
			}
		}
		if len(b) != len(good) || n < diff {
			t.Errorf("%s: %d bytes differ", name, n)
		}
	}
	if !bytes.Equal(read("neg-crlf-line.mldsa65"), bytes.Replace(good, []byte("\n"), []byte("\r\n"), 1)) {
		t.Error("neg-crlf-line.mldsa65 is not the good file with its first line ending CRLF")
	}
}

func must(b []byte, err error) []byte {
	if err != nil {
		panic(err)
	}
	return b
}
