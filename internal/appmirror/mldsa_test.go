package appmirror

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

// The ML-DSA-65 signatures of SHA256SUMS (hybrid-sig-v1 §3, §5): carried
// as the release has them, after SHA256SUMS.minisig, served by name; a
// release without them as before. The node checks their size and number
// only, and a later rayd the hashes it took.
func TestSyncMLDSA(t *testing.T) {
	ctx := context.Background()
	k := newKey(t)
	g := newGitHub(t)
	g.release(k, "v1.38.0", apks("v1.38.0"), "", nil)
	withID, bare := "SHA256SUMS.0123456789abcdef.mldsa65", "SHA256SUMS.mldsa65"
	sigA, sigB := bytes.Repeat([]byte("a"), maxMLDSA), []byte("niko-sig-v1 mldsa65\n")
	g.upload("v1.38.0", withID, sigA)
	g.upload("v1.38.0", bare, sigB)
	// Four in all, the most a release may have, in the manifest by name.
	g.upload("v1.38.0", "SHA256SUMS.ffffffffffffffff.mldsa65", sigB)
	g.upload("v1.38.0", "SHA256SUMS.0000000000000000.mldsa65", sigB)
	// Not ours: an upper-case ID, another file's signature.
	g.upload("v1.38.0", "SHA256SUMS.0123456789ABCDEF.mldsa65", []byte("x"))
	g.upload("v1.38.0", "other.mldsa65", []byte("x"))
	m := newMirror(t, g, k)
	if err := m.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	rels := m.Status(ctx).Releases
	if len(rels) != 1 {
		t.Fatalf("held %v", tags(rels))
	}
	var names []string
	for _, f := range rels[0].Files {
		names = append(names, f.Name)
	}
	if len(names) != 8 || !slices.Equal(names[:6], []string{sumsName, sigName, "SHA256SUMS.0000000000000000.mldsa65", withID,
		"SHA256SUMS.ffffffffffffffff.mldsa65", bare}) {
		t.Fatalf("files %v", names)
	}
	// Another rayd takes them from the disk; one changed there, the
	// release goes.
	m2 := &Mirror{Store: m.Store, Dir: m.Dir, PubKey: k.pub}
	m2.load()
	if got := tags(m2.Status(ctx).Releases); !slices.Equal(got, []string{"v1.38.0"}) {
		t.Fatalf("loaded %v", got)
	}

	// Served by name, as text; one the release did not have is a 404.
	if err := m.Store.SetSetting(ctx, settingEnabled, []byte("on")); err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(m.Handler(func(*http.Request) (string, error) { return "d1", nil }))
	defer srv.Close()
	for name, want := range map[string][]byte{withID: sigA, bare: sigB, "SHA256SUMS.fedcba9876543210.mldsa65": nil} {
		resp, err := http.Get(srv.URL + Path + "niko/v1.38.0/" + name)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		switch {
		case want == nil && resp.StatusCode != 404:
			t.Errorf("%s: %d", name, resp.StatusCode)
		case want != nil && (resp.StatusCode != 200 || !bytes.Equal(b, want) || resp.Header.Get("Content-Type") != "text/plain; charset=utf-8"):
			t.Errorf("%s: %d %q", name, resp.StatusCode, resp.Header.Get("Content-Type"))
		}
	}

	if err := os.WriteFile(filepath.Join(m.Dir, App, "v1.38.0", bare), []byte("changed"), 0o600); err != nil {
		t.Fatal(err)
	}
	m3 := &Mirror{Store: m.Store, Dir: m.Dir, PubKey: k.pub}
	m3.load()
	if got := tags(m3.Status(ctx).Releases); len(got) != 0 {
		t.Errorf("a changed signature file loaded: %v", got)
	}
}

// A release whose ML-DSA-65 signatures are too many or one too large is
// not taken.
func TestSyncMLDSARefuses(t *testing.T) {
	ctx := context.Background()
	for name, up := range map[string]map[string][]byte{
		"too large": {"SHA256SUMS.mldsa65": bytes.Repeat([]byte("a"), maxMLDSA+1)},
		"too many": {"SHA256SUMS.mldsa65": {1}, "SHA256SUMS.0000000000000001.mldsa65": {1}, "SHA256SUMS.0000000000000002.mldsa65": {1},
			"SHA256SUMS.0000000000000003.mldsa65": {1}, "SHA256SUMS.0000000000000004.mldsa65": {1}},
	} {
		k := newKey(t)
		g := newGitHub(t)
		g.release(k, "v1.38.0", apks("v1.38.0"), "", nil)
		for n, b := range up {
			g.upload("v1.38.0", n, b)
		}
		m := newMirror(t, g, k)
		err := m.Sync(ctx)
		if got := tags(m.Status(ctx).Releases); len(got) != 0 || err == nil {
			t.Errorf("%s: held %v, %v", name, got, err)
		}
	}
}
