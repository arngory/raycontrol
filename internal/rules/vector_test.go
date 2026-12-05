package rules

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/arngory/raycontrol/internal/release"
)

const vectorDir = "testdata/vectors/basic"

func readVector(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(vectorDir, "expected", name))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// vectorKeys is the vector's lists key in epoch: 0 is the vector's own.
func vectorKeys(t *testing.T, epoch uint64) KeySet {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(vectorDir, "keys", "TEST-ONLY-lists.pub"))
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(b)), "\n")
	k, err := newKeySet(epoch, lines[len(lines)-1])
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// vectorSigs are the vector's signatures under the names a reader uses.
func vectorSigs(t *testing.T, keys KeySet) map[string][]byte {
	sigs := map[string][]byte{}
	for _, k := range keys.Keys() {
		if b, err := os.ReadFile(filepath.Join(vectorDir, "expected", ManifestKeySig(k.ID))); err == nil {
			sigs[ManifestKeySig(k.ID)] = b
		}
	}
	return sigs
}

// The vector of niko-routes verifies in the order of §3.5 under its TEST
// key in epoch 0, every file by its size and SHA-256.
func TestVector(t *testing.T) {
	keys := vectorKeys(t, 0)
	mb := readVector(t, ManifestName)
	m, by, err := keys.VerifyManifest(mb, vectorSigs(t, keys), Accepted{})
	if err != nil {
		t.Fatal(err)
	}
	if by != keys.Keys()[0].ID || m.Epoch != 0 || m.Version != 1 {
		t.Fatalf("by %s, epoch %d, version %d", by, m.Epoch, m.Version)
	}
	ts, err := VerifyTimestamp(m, mb, readVector(t, TimestampName), readVector(t, TimestampSig))
	if err != nil {
		t.Fatal(err)
	}
	if ts.Signed != 1767225600 || ts.Expires != 1768435200 || ts.State(ts.Signed+86400) != Fresh {
		t.Fatalf("timestamp %+v", ts)
	}
	if len(m.Files) == 0 {
		t.Fatal("no files")
	}
	for _, f := range m.Files {
		b := readVector(t, f.Name)
		if int64(len(b)) != f.Size || SHA256(b) != f.SHA256 {
			t.Errorf("%s: size or SHA-256", f.Name)
		}
	}
	if f, ok := m.Set("cdn-testcdn", FormText); !ok || f.Kind != KindCDN {
		t.Error("no cdn-testcdn.txt")
	}
	if _, ok := m.Set("zz-inside-only", FormSRS); !ok {
		t.Error("no zz-inside-only.srs")
	}
	// The vector's key in epoch 1, and the production keys: refused.
	if _, _, err := vectorKeys(t, 1).VerifyManifest(mb, vectorSigs(t, keys), Accepted{}); err == nil || !strings.Contains(err.Error(), "epoch") {
		t.Errorf("epoch 1: %v", err)
	}
	prod := ProductionKeys()
	sigs := vectorSigs(t, keys)
	// Under the production key's name too: the key, not the name, refuses.
	sigs[ManifestKeySig(prod.Keys()[0].ID)] = sigs[ManifestKeySig(keys.Keys()[0].ID)]
	if _, _, err := prod.VerifyManifest(mb, sigs, Accepted{}); err == nil {
		t.Error("the production keys took the vector")
	}
	// The plain manifest.json.minisig is a copy for people: alone, it
	// verifies nothing.
	plain := map[string][]byte{"manifest.json.minisig": readVector(t, "manifest.json.minisig")}
	if _, _, err := keys.VerifyManifest(mb, plain, Accepted{}); err == nil {
		t.Error("the plain signature name was taken")
	}
}

// refuseReason is what each file of testdata/vectors/refuse is refused for
// (its README), as this reader words it.
var refuseReason = map[string]string{
	"manifest-bom.json":                    "byte-order mark",
	"manifest-cdn-country.json":            "kind cdn is text only, without country",
	"manifest-comment-without-epoch.json":  `trusted comment "niko-routes manifest 1"`,
	"manifest-country-bad.json":            `country "zzz" is not [a-z]{2}`,
	"manifest-country-null.json":           `"country" is not a string`,
	"manifest-duplicate-key.json":          `duplicate key "version"`,
	"manifest-epoch-1.json":                "epoch 1, this node's is 0",
	"manifest-freshness-empty.json":        "freshness_keys is empty",
	"manifest-freshness-not-key.json":      "is not a minisign public key",
	"manifest-invalid-utf8.json":           "invalid UTF-8",
	"manifest-issued-missing.json":         `"issued" missing`,
	"manifest-key-grammar.json":            `key "x-y" does not match`,
	"manifest-legacy-signature.json":       "not a prehashed (ED) signature",
	"manifest-name-bad.json":               `name "ads.srs.txt" is not`,
	"manifest-number-above-2-53.json":      "above 2^53",
	"manifest-number-exponent.json":        "fraction or an exponent",
	"manifest-number-fraction.json":        "fraction or an exponent",
	"manifest-number-leading-zero.json":    "leading zero",
	"manifest-number-negative.json":        "unexpected '-'",
	"manifest-sha256-upper.json":           "sha256 is not 64 lower-case hex",
	"manifest-size-string.json":            `"size" is not an integer`,
	"manifest-trailing-newline.json":       "after the value",
	"manifest-uppercase-key.json":          `key "EPOCH" does not match`,
	"manifest-v2.json":                     "v 2",
	"manifest-version-0.json":              "version 0",
	"timestamp-comment-without-epoch.json": `trusted comment "niko-routes timestamp 1767225600"`,
	"timestamp-epoch-1.json":               "epoch 1, the manifest's is 0",
	"timestamp-expires-not-14d.json":       "expires is not signed + 14 days",
	"timestamp-expires-short.json":         "expires is not signed + 14 days",
	"timestamp-signed-0.json":              "signed below 1",
	"timestamp-trailing-newline.json":      "after the value",
	"timestamp-v2.json":                    "v 2",
}

// Every file of testdata/vectors/refuse is refused, for the reason its
// README gives: each is validly signed (but the legacy one), so the
// signature is not what refuses it.
func TestVectorRefuse(t *testing.T) {
	keys := vectorKeys(t, 0)
	id := keys.Keys()[0].ID
	mb := readVector(t, ManifestName)
	m, _, err := keys.VerifyManifest(mb, vectorSigs(t, keys), Accepted{})
	if err != nil {
		t.Fatal(err)
	}
	fresh, err := os.ReadFile(filepath.Join(vectorDir, "keys", "TEST-ONLY-freshness.pub"))
	if err != nil {
		t.Fatal(err)
	}
	freshLines := strings.Split(strings.TrimSpace(string(fresh)), "\n")
	entries, err := os.ReadDir("testdata/vectors/refuse")
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, e := range entries {
		name := e.Name()
		if !strings.HasSuffix(name, ".json") {
			continue
		}
		n++
		b, err := os.ReadFile(filepath.Join("testdata/vectors/refuse", name))
		if err != nil {
			t.Fatal(err)
		}
		sig, err := os.ReadFile(filepath.Join("testdata/vectors/refuse", name+".minisig"))
		if err != nil {
			t.Fatal(err)
		}
		signer := keys.Keys()[0].Line
		if strings.HasPrefix(name, "timestamp-") {
			signer = freshLines[len(freshLines)-1]
		}
		if _, err := release.Verify(b, sig, signer); err != nil && name != "manifest-legacy-signature.json" {
			t.Errorf("%s: its signature does not verify (%v): it would test the signature, not the rule", name, err)
		}
		var verr error
		switch {
		case strings.HasPrefix(name, "manifest-"):
			_, _, verr = keys.VerifyManifest(b, map[string][]byte{ManifestKeySig(id): sig}, Accepted{})
		case strings.HasPrefix(name, "timestamp-"):
			_, verr = VerifyTimestamp(m, mb, b, sig)
		default:
			t.Errorf("%s: neither a manifest nor a timestamp", name)
			continue
		}
		want, known := refuseReason[name]
		switch {
		case !known:
			t.Errorf("%s: a refuse vector this test does not know: add its reason", name)
		case verr == nil:
			t.Errorf("%s: taken", name)
		case !strings.Contains(verr.Error(), want):
			t.Errorf("%s: refused for %v, want %q", name, verr, want)
		}
	}
	if n != len(refuseReason) {
		t.Fatalf("%d refuse vectors, %d reasons", n, len(refuseReason))
	}
}
