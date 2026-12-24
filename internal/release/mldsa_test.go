package release

import (
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"

	"github.com/arngory/raycontrol/internal/hybridsig"
)

// pair gives k an ML-DSA-65 key for the test and returns what signs with it.
func (k testKey) pair(t *testing.T, seed byte) func(sums, minisig []byte) []byte {
	t.Helper()
	s := [32]byte{seed}
	pk, _ := mldsa65.NewKeyFromSeed(&s)
	paired[k.pub] = append(paired[k.pub], mustKey(base64.StdEncoding.EncodeToString(pk.Bytes())))
	t.Cleanup(func() { delete(paired, k.pub) })
	return signWith(t, seed)
}

func signWith(t *testing.T, seed byte) func(sums, minisig []byte) []byte {
	return func(sums, minisig []byte) []byte {
		t.Helper()
		b, err := hybridsig.Sign(append([]byte{seed}, make([]byte, 31)...), sums, minisig)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
}

// The second signature of a release: checked when it is there, in every way
// a release is read; missing, minisign alone; never one that does not hold.
func TestSecondSignature(t *testing.T) {
	k, arc := newKey(t), []byte("the archive")
	sign := k.pair(t, 1)
	h := sha256.Sum256(arc)
	sums := []byte(fmt.Sprintf("%x  %s\n", h, Archive("amd64")))
	sig := k.sign(sums, "raycontrol v0.38.1", false)
	good := sign(sums, sig)
	for _, c := range []struct {
		name   string
		second []byte
		want   error // nil: taken
	}{
		{"there", good, nil},
		{"none", nil, nil},
		{"another key's", signWith(t, 2)(sums, sig), hybridsig.ErrUnknownKey},
		{"empty", []byte{}, hybridsig.ErrFormat},
		{"too large", append(slices.Clone(good), make([]byte, hybridsig.MaxFile)...), hybridsig.ErrTooLarge},
		{"of other sums", sign([]byte("other"), k.sign([]byte("other"), "raycontrol v0.38.1", false)), hybridsig.ErrSignature},
		{"of another version", sign(sums, k.sign(sums, "raycontrol v0.38.2", false)), hybridsig.ErrCommentMismatch},
	} {
		t.Run(c.name, func(t *testing.T) {
			files := map[string][]byte{"SHA256SUMS": sums, "SHA256SUMS.minisig": sig, Archive("amd64"): arc}
			if c.second != nil {
				files[SecondSig] = c.second
			}
			dir := t.TempDir()
			for name, b := range files {
				if err := os.WriteFile(filepath.Join(dir, name), b, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				v := filepath.Base(filepath.Dir(r.URL.Path))
				b, ok := files[filepath.Base(r.URL.Path)]
				if !ok || v != "download" && v != "v0.38.1" {
					http.NotFound(w, r)
					return
				}
				_, _ = w.Write(b)
			}))
			defer srv.Close()
			f := &Fetcher{Base: srv.URL, HTTP: srv.Client()}
			ok := func(how string, err error) {
				t.Helper()
				if !errors.Is(err, c.want) || c.want == nil && err != nil || c.want != nil && !errors.Is(err, ErrUnverified) {
					t.Errorf("%s: %v, want %v", how, err, c.want)
				}
			}
			r, err := f.Fetch(t.Context(), "latest", "amd64", k.pub)
			ok("Fetch", err)
			if err == nil && (string(r.Second) != string(c.second) || (r.Second == nil) != (c.second == nil)) {
				t.Error("Fetch does not hand on the second signature as it was")
			}
			_, err = f.Latest(t.Context(), k.pub)
			ok("Latest", err)
			v, err := f.NewestPatch(t.Context(), k.pub, "v0.38.0", "")
			ok("NewestPatch", err)
			if (v == "v0.38.1") != (c.want == nil) {
				t.Errorf("NewestPatch: %q", v)
			}
			_, err = Local(dir, "amd64", k.pub)
			ok("Local", err)
		})
	}
}

// One that is there but cannot be had is not a release without it; and a
// signer with no ML-DSA-65 key is not asked for it.
func TestSecondSignatureNotHad(t *testing.T) {
	k := newKey(t)
	sums := []byte("x")
	asked := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, SecondSig):
			asked++
			w.WriteHeader(http.StatusBadGateway)
		case strings.HasSuffix(r.URL.Path, ".minisig"):
			_, _ = w.Write(k.sign(sums, "raycontrol v0.38.1", false))
		default:
			_, _ = w.Write(sums)
		}
	}))
	defer srv.Close()
	f := &Fetcher{Base: srv.URL, HTTP: srv.Client()}
	if v, err := f.Latest(t.Context(), k.pub); err != nil || v != "v0.38.1" || asked != 0 {
		t.Errorf("no key: %q %v, asked %d times", v, err, asked)
	}
	k.pair(t, 1)
	if _, err := f.Latest(t.Context(), k.pub); err == nil || errors.Is(err, ErrUnverified) || asked != 1 {
		t.Errorf("502: %v, asked %d times", err, asked)
	}
}

// The pinned key is the owner's, and bootstrap.sh has the same.
func TestPinnedPair(t *testing.T) {
	if keys := paired[PubKey]; len(keys) != 1 || keys[0].ID() != "911775ab0621f080" {
		t.Fatalf("%v", keys)
	}
	b, err := os.ReadFile("../../install/bootstrap.sh")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), "\nMLDSA_PUBKEY=\""+strings.TrimSpace(mldsaPub)+"\"\n") {
		t.Error("install/bootstrap.sh has another ML-DSA-65 key")
	}
}
