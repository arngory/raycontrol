package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
	"golang.org/x/crypto/blake2b"

	"github.com/arngory/raycontrol/internal/hybridsig"
)

// minisignKey writes a throwaway minisign .pub file in dir and returns a
// function that signs as minisign does: alg "ED" (prehashed) or "Ed".
func minisignKey(t *testing.T, dir string) (pub string, sign func(alg string, x []byte, trusted string) []byte) {
	t.Helper()
	pk, sk, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	id := make([]byte, 8)
	_, _ = rand.Read(id)
	pub = filepath.Join(dir, "minisign.pub")
	line := base64.StdEncoding.EncodeToString(append(append([]byte("Ed"), id...), pk...))
	write(t, pub, "untrusted comment: minisign public key\n"+line+"\n")
	return pub, func(alg string, x []byte, trusted string) []byte {
		msg := x
		if alg == "ED" {
			h := blake2b.Sum512(x)
			msg = h[:]
		}
		sig := ed25519.Sign(sk, msg)
		global := ed25519.Sign(sk, append(slices.Clone(sig), trusted...))
		return []byte("untrusted comment: signature from minisign secret key\n" +
			base64.StdEncoding.EncodeToString(append(append([]byte(alg), id...), sig...)) + "\n" +
			"trusted comment: " + trusted + "\n" + base64.StdEncoding.EncodeToString(global) + "\n")
	}
}

func write(t *testing.T, path, s string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(s), 0o644); err != nil {
		t.Fatal(err)
	}
}

func sigtool(args ...string) (string, error) {
	var out bytes.Buffer
	err := run(args, &out)
	return out.String(), err
}

func TestKeygenSignVerify(t *testing.T) {
	dir := t.TempDir()
	seed, pub := filepath.Join(dir, "TEST.seed"), filepath.Join(dir, "TEST.pub")
	out, err := sigtool("keygen", "-seed", seed, "-pub", pub)
	if err != nil {
		t.Fatal(err)
	}
	st, err := os.Stat(seed)
	if err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("the seed file: %v %v", st.Mode(), err)
	}
	sb, _ := os.ReadFile(seed)
	raw, err := base64.StdEncoding.Strict().DecodeString(strings.TrimSpace(string(sb)))
	if err != nil || len(raw) != mldsa65.SeedSize {
		t.Fatalf("the seed: %d bytes, %v", len(raw), err)
	}
	pb, _ := os.ReadFile(pub)
	key, err := hybridsig.ParsePublicKey(string(pb))
	if err != nil {
		t.Fatal(err)
	}
	pk, _ := mldsa65.NewKeyFromSeed((*[mldsa65.SeedSize]byte)(raw))
	if strings.TrimSpace(string(pb)) != base64.StdEncoding.EncodeToString(pk.Bytes()) {
		t.Fatal("the public key is not the seed's")
	}
	if !strings.Contains(out, key.ID()) || strings.Contains(out, strings.TrimSpace(string(sb))) {
		t.Fatalf("keygen said %q", out)
	}
	// keygen does not overwrite a key.
	if _, err := sigtool("keygen", "-seed", seed, "-pub", filepath.Join(dir, "other.pub")); err == nil {
		t.Fatal("keygen over an existing seed")
	}

	mpub, msign := minisignKey(t, dir)
	x := filepath.Join(dir, "SHA256SUMS")
	write(t, x, "abc  raycontrol-linux-amd64.tar.gz\n")
	xb, _ := os.ReadFile(x)
	write(t, x+".minisig", string(msign("ED", xb, "raycontrol v0.38.0")))
	out, err = sigtool("sign", "-seed", seed, x)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out, strings.TrimSpace(string(sb))) {
		t.Fatalf("sign printed the seed: %q", out)
	}
	first, err := os.ReadFile(x + ".mldsa65")
	if err != nil {
		t.Fatal(err)
	}
	// The output says which signatures verified: a workflow's check
	// must not take minisign alone for both.
	both := "raycontrol v0.38.0\nverified: minisign + ML-DSA-65 key " + key.ID() + "\n"
	only := "raycontrol v0.38.0\nverified: minisign only\n"
	for _, args := range [][]string{{"-pub", pub, x}, {"-pub", pub, "-require", x}} {
		out, err = sigtool(append([]string{"verify", "-minisign-pub", mpub}, args...)...)
		if err != nil || out != both {
			t.Fatalf("verify %q: %q %v", args, out, err)
		}
	}
	// Randomized: signing again writes another signature.
	if _, err := sigtool("sign", "-seed", seed, "-o", filepath.Join(dir, "again"), x); err != nil {
		t.Fatal(err)
	}
	if again, _ := os.ReadFile(filepath.Join(dir, "again")); bytes.Equal(again, first) {
		t.Fatal("the same signature twice")
	}
	// Named files, the .mldsa65 under its key's ID (hybrid-sig-v1 §2),
	// none at the default path: the named one is the one verified.
	named := filepath.Join(dir, "SHA256SUMS."+key.ID()+".mldsa65")
	if _, err := sigtool("sign", "-seed", seed, "-minisig", x+".minisig", "-o", named, x); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(x+".mldsa65", filepath.Join(dir, "kept")); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(named); err != nil {
		t.Fatal(err)
	}
	verifyNamed := func() (string, error) {
		return sigtool("verify", "-minisign-pub", mpub, "-pub", pub, "-minisig", x+".minisig", "-mldsa65", named, x)
	}
	if out, err := verifyNamed(); err != nil || out != both {
		t.Fatalf("named: %q %v", out, err)
	}
	nb, _ := os.ReadFile(named)
	write(t, named, strings.Replace(string(nb), "v0.38.0", "v0.38.1", 1))
	if _, err := verifyNamed(); !errors.Is(err, hybridsig.ErrCommentMismatch) {
		t.Fatalf("named, changed: %v", err)
	}
	// A named file that is not there is an error, never minisign alone.
	if err := os.Remove(named); err != nil {
		t.Fatal(err)
	}
	if out, err := verifyNamed(); !errors.Is(err, fs.ErrNotExist) || out != "" {
		t.Fatalf("named, missing: %q %v", out, err)
	}
	// -require: no file at the default path is an error too.
	if out, err := sigtool("verify", "-minisign-pub", mpub, "-pub", pub, "-require", x); !errors.Is(err, fs.ErrNotExist) || out != "" {
		t.Fatalf("-require, no file: %q %v", out, err)
	}
	if err := os.Rename(filepath.Join(dir, "kept"), x+".mldsa65"); err != nil {
		t.Fatal(err)
	}

	// verify: a changed file, a key not pinned, no .mldsa65, no ML-DSA key.
	write(t, filepath.Join(dir, "changed"), "abd  raycontrol-linux-amd64.tar.gz\n")
	if _, err := sigtool("verify", "-minisign-pub", mpub, "-pub", pub, "-minisig", x+".minisig", "-mldsa65", x+".mldsa65", filepath.Join(dir, "changed")); !errors.Is(err, hybridsig.ErrMinisig) {
		t.Fatalf("a changed file: %v", err)
	}
	otherSeed, otherPub := filepath.Join(dir, "other.seed"), filepath.Join(dir, "other.pub")
	if _, err := sigtool("keygen", "-seed", otherSeed, "-pub", otherPub); err != nil {
		t.Fatal(err)
	}
	if _, err := sigtool("verify", "-minisign-pub", mpub, "-pub", otherPub, x); !errors.Is(err, hybridsig.ErrUnknownKey) {
		t.Fatalf("another key pinned: %v", err)
	}
	if out, err := sigtool("verify", "-minisign-pub", mpub, "-pub", otherPub, "-pub", pub, x); err != nil || out != both {
		t.Fatalf("two keys pinned: %q %v", out, err)
	}
	if err := os.Remove(x + ".mldsa65"); err != nil {
		t.Fatal(err)
	}
	if out, err := sigtool("verify", "-minisign-pub", mpub, "-pub", pub, x); err != nil || out != only {
		t.Fatalf("no .mldsa65: %q %v", out, err)
	}
	write(t, x+".mldsa65", "")
	if _, err := sigtool("verify", "-minisign-pub", mpub, "-pub", pub, x); !errors.Is(err, hybridsig.ErrFormat) {
		t.Fatalf("an empty .mldsa65: %v", err)
	}
	if out, err := sigtool("verify", "-minisign-pub", mpub, x); err != nil || out != only {
		t.Fatalf("no ML-DSA-65 key: %q %v", out, err)
	}
}

func TestSignRefusals(t *testing.T) {
	dir := t.TempDir()
	seed, pub := filepath.Join(dir, "TEST.seed"), filepath.Join(dir, "TEST.pub")
	if _, err := sigtool("keygen", "-seed", seed, "-pub", pub); err != nil {
		t.Fatal(err)
	}
	sb, _ := os.ReadFile(seed)
	_, msign := minisignKey(t, dir)
	x := filepath.Join(dir, "X")
	write(t, x, "x\n")
	for name, c := range map[string]struct {
		minisig []byte
		want    error
	}{
		"not UTF-8":          {msign("ED", []byte("x\n"), "raycontrol \xff"), hybridsig.ErrCommentText},
		"a NUL":              {msign("ED", []byte("x\n"), "raycontrol\x00"), hybridsig.ErrCommentText},
		"a control":          {msign("ED", []byte("x\n"), "raycontrol\x1b"), hybridsig.ErrCommentText},
		"a CR":               {bytes.Replace(msign("ED", []byte("x\n"), "raycontrol"), []byte("raycontrol\n"), []byte("raycontrol\r\n"), 1), hybridsig.ErrMinisigFormat},
		"1025 bytes":         {msign("ED", []byte("x\n"), strings.Repeat("x", 1025)), hybridsig.ErrCommentTooLong},
		"legacy Ed":          {msign("Ed", []byte("x\n"), "raycontrol"), hybridsig.ErrLegacy},
		"not a minisig file": {[]byte("x"), hybridsig.ErrMinisigFormat},
	} {
		write(t, x+".minisig", string(c.minisig))
		out, err := sigtool("sign", "-seed", seed, x)
		if !errors.Is(err, c.want) {
			t.Errorf("%s: %v, want %v", name, err, c.want)
		}
		if _, serr := os.Stat(x + ".mldsa65"); serr == nil {
			t.Errorf("%s: a .mldsa65 written", name)
			_ = os.Remove(x + ".mldsa65")
		}
		if strings.Contains(out, strings.TrimSpace(string(sb))) {
			t.Errorf("%s: printed the seed", name)
		}
	}
	// A seed file that is not a seed: the error does not quote it.
	write(t, x+".minisig", string(msign("ED", []byte("x\n"), "raycontrol")))
	bad := filepath.Join(dir, "bad.seed")
	secret := base64.StdEncoding.EncodeToString(make([]byte, 31))
	write(t, bad, secret+"\n")
	if _, err := sigtool("sign", "-seed", bad, x); err == nil || strings.Contains(err.Error(), secret) {
		t.Fatalf("a short seed: %v", err)
	}
	write(t, bad, "not base64 at all\n")
	if _, err := sigtool("sign", "-seed", bad, x); err == nil || strings.Contains(err.Error(), "not base64 at all") {
		t.Fatalf("a seed not base64: %v", err)
	}
}

func TestUsage(t *testing.T) {
	for _, args := range [][]string{nil, {"nope"}, {"keygen"}, {"sign", "-seed", "s"}, {"verify", "x"}, {"verify", "-minisign-pub", "p"}} {
		if _, err := sigtool(args...); err == nil {
			t.Errorf("%q: no error", args)
		}
	}
	// Without -pub, X.mldsa65 is not read: asking for it is a mistake. The
	// files are real and minisign holds, so only the usage rule refuses.
	dir := t.TempDir()
	mpub, sign := minisignKey(t, dir)
	x := filepath.Join(dir, "x")
	write(t, x, "x")
	write(t, x+".minisig", string(sign("ED", []byte("x"), "t")))
	if out, err := sigtool("verify", "-minisign-pub", mpub, x); err != nil || out != "t\nverified: minisign only\n" {
		t.Fatalf("minisign alone: %q, %v", out, err)
	}
	for _, args := range [][]string{{"verify", "-minisign-pub", mpub, "-require", x}, {"verify", "-minisign-pub", mpub, "-mldsa65", x + ".minisig", x}} {
		if out, err := sigtool(args...); err == nil || !strings.HasPrefix(err.Error(), "usage:") || out != "" {
			t.Errorf("%q: %q, %v; want a usage error", args, out, err)
		}
	}
}
