// Command sigtool makes and checks the ML-DSA-65 signature of a signed
// file, X.mldsa65 beside X.minisig (hybrid-sig-v1 §4):
//
//	go run ./scripts/sigtool keygen -seed KEY.seed -pub KEY.pub
//	go run ./scripts/sigtool sign -seed KEY.seed [-minisig X.minisig] [-o X.mldsa65] X
//	go run ./scripts/sigtool verify -minisign-pub M.pub [-pub KEY.pub]... [-require] [-minisig X.minisig] [-mldsa65 X.mldsa65] X
//
// keygen writes a new 32-byte seed (the secret, base64, mode 0600) and its
// 1952-byte public key (base64), and prints the key ID; it overwrites
// neither. sign copies the trusted comment of X.minisig, which minisign
// has made prehashed (minisign -S without -l), signs, and checks the file
// it wrote with the public key of the seed; X.minisig's own signature is
// the workflow's minisign -V step's to check. verify is the verifier's
// check (internal/hybridsig): with no -pub, minisign alone, and X.mldsa65
// is not read; with one, a present X.mldsa65 must verify and a missing one
// at the default path leaves minisign alone, as step 1 does. A file named
// with -mldsa65 must be there, and -require makes the default one so too:
// a workflow checks what it signed with -require, so that a file written
// elsewhere fails the check. verify prints the trusted comment, then which
// signatures it verified: "minisign only" or "minisign + ML-DSA-65 key
// <ID>". The seed is never printed: errors about it do not quote it.
package main

import (
	"crypto/rand"
	"encoding/base64"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"strings"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"

	"github.com/arngory/raycontrol/internal/hybridsig"
)

func main() {
	if err := run(os.Args[1:], os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "sigtool:", err)
		os.Exit(1)
	}
}

const usage = "usage: sigtool keygen|sign|verify (go doc ./scripts/sigtool)"

func run(args []string, stdout io.Writer) error {
	if len(args) == 0 {
		return errors.New(usage)
	}
	fl := flag.NewFlagSet("sigtool "+args[0], flag.ContinueOnError)
	fl.SetOutput(io.Discard)
	switch args[0] {
	case "keygen":
		seed := fl.String("seed", "", "the seed file to write (the secret)")
		pub := fl.String("pub", "", "the public key file to write")
		if err := fl.Parse(args[1:]); err != nil || *seed == "" || *pub == "" || fl.NArg() != 0 {
			return errors.New("usage: sigtool keygen -seed KEY.seed -pub KEY.pub")
		}
		return keygen(*seed, *pub, stdout)
	case "sign":
		seed := fl.String("seed", "", "the seed file")
		minisig := fl.String("minisig", "", "X.minisig (X.minisig when empty)")
		out := fl.String("o", "", "the file to write (X.mldsa65 when empty)")
		if err := fl.Parse(args[1:]); err != nil || *seed == "" || fl.NArg() != 1 {
			return errors.New("usage: sigtool sign -seed KEY.seed [-minisig X.minisig] [-o X.mldsa65] X")
		}
		x := fl.Arg(0)
		return sign(*seed, x, or(*minisig, x+".minisig"), or(*out, x+hybridsig.Extension), stdout)
	case "verify":
		mpub := fl.String("minisign-pub", "", "the minisign .pub file")
		var pubs list
		fl.Var(&pubs, "pub", "an ML-DSA-65 public key file (repeat for more)")
		minisig := fl.String("minisig", "", "X.minisig (X.minisig when empty)")
		mldsa := fl.String("mldsa65", "", "X.mldsa65, which must be there (X.mldsa65 when empty)")
		require := fl.Bool("require", false, "X.mldsa65 must be there: for a workflow's check of what it signed")
		// Without -pub, X.mldsa65 is not read: -require or -mldsa65 then
		// would pass on minisign alone, so they are refused.
		if err := fl.Parse(args[1:]); err != nil || *mpub == "" || fl.NArg() != 1 || len(pubs) == 0 && (*require || *mldsa != "") {
			return errors.New("usage: sigtool verify -minisign-pub M.pub [-pub KEY.pub]... [-require] [-minisig X.minisig] [-mldsa65 X.mldsa65] X" +
				" (-require and -mldsa65 need -pub; workflows pass -require)")
		}
		x := fl.Arg(0)
		return verify(*mpub, pubs, x, or(*minisig, x+".minisig"), or(*mldsa, x+hybridsig.Extension), *require || *mldsa != "", stdout)
	}
	return errors.New(usage)
}

type list []string

func (l *list) String() string     { return strings.Join(*l, ",") }
func (l *list) Set(s string) error { *l = append(*l, s); return nil }

func or(s, dflt string) string {
	if s == "" {
		return dflt
	}
	return s
}

func keygen(seedPath, pubPath string, stdout io.Writer) error {
	var seed [mldsa65.SeedSize]byte
	if _, err := rand.Read(seed[:]); err != nil {
		return err
	}
	pk, _ := mldsa65.NewKeyFromSeed(&seed)
	key, err := hybridsig.ParsePublicKey(base64.StdEncoding.EncodeToString(pk.Bytes()))
	if err != nil {
		return err
	}
	// The public key first: a seed is never left without its key.
	if err := create(pubPath, base64.StdEncoding.EncodeToString(pk.Bytes())+"\n", 0o644); err != nil {
		return err
	}
	if err := create(seedPath, base64.StdEncoding.EncodeToString(seed[:])+"\n", 0o600); err != nil {
		_ = os.Remove(pubPath) //nolint:gosec // G703: the operator's path, the file keygen just wrote
		return err
	}
	_, err = fmt.Fprintf(stdout, "ML-DSA-65 key %s: the seed in %s (secret), the public key in %s\n", key.ID(), seedPath, pubPath)
	return err
}

// create writes a new file, never over one.
func create(path, s string, mode os.FileMode) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode) //nolint:gosec // G304: the operator's path
	if err != nil {
		return err
	}
	_, err = f.WriteString(s)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		_ = os.Remove(path) //nolint:gosec // G703: the operator's path, the file just created
	}
	return err
}

// readSeed reads a seed file: base64 of 32 bytes, spaces and line feeds
// around it trimmed. Its errors never quote it.
func readSeed(path string) ([]byte, error) {
	b, err := os.ReadFile(path) //nolint:gosec // G304: the operator's path
	if err != nil {
		return nil, err
	}
	seed, err := base64.StdEncoding.Strict().DecodeString(strings.TrimSpace(string(b)))
	if err != nil || len(seed) != mldsa65.SeedSize {
		return nil, fmt.Errorf("%s: not the base64 of a 32-byte seed", path)
	}
	return seed, nil
}

func sign(seedPath, x, minisigPath, out string, stdout io.Writer) error {
	seed, err := readSeed(seedPath)
	if err != nil {
		return err
	}
	xb, err := os.ReadFile(x) //nolint:gosec // G304: the operator's path
	if err != nil {
		return err
	}
	minisig, err := os.ReadFile(minisigPath) //nolint:gosec // G304: the operator's path
	if err != nil {
		return err
	}
	file, err := hybridsig.Sign(seed, xb, minisig)
	if err != nil {
		return fmt.Errorf("%s: %w", minisigPath, err)
	}
	if err := os.WriteFile(out, file, 0o644); err != nil { //nolint:gosec // G306: a signature, public
		return err
	}
	_, err = fmt.Fprintf(stdout, "%s: signed and verified\n", out)
	return err
}

func verify(minisignPub string, pubs []string, x, minisigPath, mldsaPath string, required bool, stdout io.Writer) error {
	line, err := minisignLine(minisignPub)
	if err != nil {
		return err
	}
	s := hybridsig.Signer{Minisign: []string{line}}
	for _, p := range pubs {
		b, err := os.ReadFile(p) //nolint:gosec // G304: the operator's path
		if err != nil {
			return err
		}
		k, err := hybridsig.ParsePublicKey(string(b))
		if err != nil {
			return fmt.Errorf("%s: %w", p, err)
		}
		s.MLDSA = append(s.MLDSA, k)
	}
	xb, err := os.ReadFile(x) //nolint:gosec // G304: the operator's path
	if err != nil {
		return err
	}
	minisig, err := os.ReadFile(minisigPath) //nolint:gosec // G304: the operator's path
	if err != nil {
		return err
	}
	var mldsa []byte
	if len(s.MLDSA) > 0 {
		// Absent is nil, unless required; an empty file is there (§3),
		// not nil.
		mldsa, err = os.ReadFile(mldsaPath) //nolint:gosec // G304: the operator's path
		switch {
		case errors.Is(err, fs.ErrNotExist) && !required:
			mldsa = nil
		case err != nil:
			return err
		case mldsa == nil:
			mldsa = []byte{}
		}
	}
	trusted, err := s.Verify(xb, minisig, mldsa)
	if err != nil {
		return err
	}
	how := "minisign only"
	if mldsa != nil {
		// Verified, so its second line is exactly "key: <ID>" (§3).
		how = "minisign + ML-DSA-65 key " + strings.TrimPrefix(strings.Split(string(mldsa), "\n")[1], "key: ")
	}
	_, err = fmt.Fprintf(stdout, "%s\nverified: %s\n", trusted, how)
	return err
}

// minisignLine is the key line of a minisign .pub file: the one line that
// is not its untrusted comment.
func minisignLine(path string) (string, error) {
	b, err := os.ReadFile(path) //nolint:gosec // G304: the operator's path
	if err != nil {
		return "", err
	}
	var key []string
	for _, l := range strings.Split(string(b), "\n") {
		if l = strings.TrimSpace(l); l != "" && !strings.HasPrefix(l, "untrusted comment:") {
			key = append(key, l)
		}
	}
	if len(key) != 1 {
		return "", fmt.Errorf("%s: not a minisign public key file", path)
	}
	return key[0], nil
}
