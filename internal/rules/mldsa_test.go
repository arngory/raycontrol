package rules

import (
	"bytes"
	"context"
	"errors"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/arngory/raycontrol/internal/hybridsig"
)

// hybridRepo is a repository whose manifests carry the second signature,
// with the keys of a build that has both and the second one's name.
func hybridRepo(t *testing.T) (r *testRepo, keys KeySet, name string) {
	t.Helper()
	r = newTestRepo(t, 1)
	r.seed = bytes.Repeat([]byte{7}, 32)
	keys, err := r.lists.set(t, 1).withMLDSA(testMLDSAPub(r.seed))
	if err != nil {
		t.Fatal(err)
	}
	return r, keys, ManifestMLDSASig(testMLDSA(t, r.seed).ID())
}

// Step 1 of hybrid-sig-v1 §5: the second signature is checked when there is
// one, and one that does not hold refuses the manifest.
func TestManifestMLDSA(t *testing.T) {
	r, keys, name := hybridRepo(t)
	f := r.files(7, nil)
	mb, mini := f[ManifestName], f[ManifestKeySig(r.lists.id)]
	both := map[string][]byte{ManifestKeySig(r.lists.id): mini, name: f[name]}
	with := func(b []byte) map[string][]byte {
		m := maps.Clone(both)
		m[name] = b
		return m
	}
	if _, by, err := keys.VerifyManifest(mb, both, Accepted{}); err != nil || by != r.lists.id {
		t.Fatalf("both signatures: by %q, %v", by, err)
	}
	if _, _, err := keys.VerifyManifest(mb, sigs(r, f), Accepted{}); err != nil {
		t.Fatalf("minisign alone: %v", err)
	}
	flipped := bytes.Clone(f[name])
	flipped[len(flipped)-100] ^= 1
	other := r.files(8, nil)
	for what, tc := range map[string]struct {
		sig []byte
		err error
	}{
		"nil":               {nil, nil},
		"empty":             {[]byte{}, nil},
		"flipped":           {flipped, nil},
		"of another key":    {signMLDSA(t, bytes.Repeat([]byte{8}, 32), mb, mini), hybridsig.ErrUnknownKey},
		"of another file":   {other[name], nil},
		"another comment":   {signMLDSA(t, r.seed, mb, r.lists.sign(mb, ManifestComment(1, 8), false)), nil},
		"minisign's, there": {mini, nil},
	} {
		if _, _, err := keys.VerifyManifest(mb, with(tc.sig), Accepted{}); err == nil || tc.err != nil && !errors.Is(err, tc.err) {
			t.Errorf("%s: %v", what, err)
		}
	}
	// The second signature is no substitute for the first.
	if _, _, err := keys.VerifyManifest(mb, map[string][]byte{name: f[name]}, Accepted{}); err == nil {
		t.Error("taken without minisign")
	}
	// A build without the key does not look at the file.
	if _, _, err := r.lists.set(t, 1).VerifyManifest(mb, with([]byte("x")), Accepted{}); err != nil {
		t.Errorf("without a key: %v", err)
	}
}

// The mirror fetches the second signature, gives it to the devices and to
// the relays under its name, and holds it over a restart.
func TestMirrorMLDSA(t *testing.T) {
	ctx := t.Context()
	r, keys, name := hybridRepo(t)
	f := r.publish(3)
	m, st := testMirror(t, r, "ads")
	m.Keys = keys
	syncOK(t, m)
	h := m.Handler(func(*http.Request) (string, error) { return "dev1", nil })
	get := func() (int, []byte) {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest("GET", Path+"m/3"+name[len("manifest"):], nil))
		return w.Code, w.Body.Bytes()
	}
	if code, b := get(); code != http.StatusOK || !bytes.Equal(b, f[name]) {
		t.Fatalf("served: %d, %d bytes", code, len(b))
	}
	if sig := m.Field(ctx).Manifest.Sig; sig != Path+"m/3.json."+r.lists.id+".minisig" {
		t.Errorf("the subscription names %s", sig)
	}
	rc, err := m.OpenRelayFile(ctx, name, 3)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(rc)
	rc.Close()
	if !bytes.Equal(b, f[name]) {
		t.Error("not the relay's bytes")
	}
	for what, k := range map[string]KeySet{"restart": keys, "a build without the key": r.lists.set(t, 1)} {
		again := &Mirror{Store: st, Dir: m.Dir, Keys: k, Source: m.Source, HTTP: m.HTTP}
		again.load(ctx)
		if cur := again.Current(); cur == nil || cur.Version != 3 {
			t.Fatalf("%s: %v", what, cur)
		}
	}

	// GitHub fails on it: not the same as no file; the version waits.
	r.publish(4)
	r.edit(func() { r.failSuffix = ".mldsa65" })
	if err := m.Sync(ctx); err == nil || m.Current().Version != 3 {
		t.Fatalf("taken without the file GitHub failed on: version %d, %v", m.Current().Version, err)
	}
	r.edit(func() { r.failSuffix = "" })
	syncOK(t, m)
	if m.Current().Version != 4 {
		t.Fatalf("version %d", m.Current().Version)
	}
	// One that does not hold: the version is refused.
	bad := r.files(5, nil)
	bad[name] = f[name]
	r.release(5, bad)
	r.timestamp(5, bad[ManifestName])
	if err := m.Sync(ctx); err == nil || m.Current().Version != 4 {
		t.Fatalf("version %d, %v", m.Current().Version, err)
	}
	// None: as before the key.
	none := r.files(6, nil)
	delete(none, name)
	r.release(6, none)
	r.timestamp(6, none[ManifestName])
	syncOK(t, m)
	if m.Current().Version != 6 {
		t.Fatalf("version %d", m.Current().Version)
	}
}

// A manifest whose second signature did not hold at GitHub does not come in
// through an exit that knows none.
func TestRelayExitNoWayAround(t *testing.T) {
	ctx := t.Context()
	r, keys, name := hybridRepo(t)
	r.publish(3)
	bad := r.files(4, nil)
	good := bad[name]
	bad[name] = r.files(5, nil)[name]
	r.release(4, bad)
	r.timestamp(4, bad[ManifestName])
	old := exitMirror(t, r, &RelayNeed{All: true}, "ads") // without the key
	if old.Current().Version != 4 {
		t.Fatalf("the exit is at %d", old.Current().Version)
	}
	l := relayLists(t, r, "198.51.100.20")
	l.Mirror.Keys, l.Mirror.Exit = keys, exitOf(old)
	if err := l.Mirror.Sync(ctx); err == nil || l.Mirror.Current() != nil && l.Mirror.Current().Version == 4 {
		t.Fatalf("taken from the exit: %v", err)
	}
	// Signed as it should be, it is taken.
	r.edit(func() { bad[name] = good })
	if err := l.Mirror.Sync(ctx); err != nil || l.Mirror.Current().Version != 4 {
		t.Fatalf("after the repair: %v", err)
	}
	// An exit that lost the file says it failed, not that there is none.
	m, _ := testMirror(t, r, "ads")
	m.Keys = keys
	syncOK(t, m)
	if err := os.Remove(filepath.Join(m.versionDir(4), name)); err != nil {
		t.Fatal(err)
	}
	if _, err := m.OpenRelayFile(ctx, name, 4); err == nil || errors.Is(err, ErrNoFile) {
		t.Errorf("a lost signature: %v", err)
	}
}

// A relay takes the second signature from the exit too; one the exit
// changed is refused, one it does not have is not missed.
func TestRelayExitMLDSA(t *testing.T) {
	ctx := t.Context()
	r, keys, name := hybridRepo(t)
	f := r.publish(3)
	exit, _ := testMirror(t, r, "ads")
	exit.Keys = keys
	exit.Relays = func(context.Context) (RelayNeed, error) { return RelayNeed{All: true}, nil }
	syncOK(t, exit)
	for what, tc := range map[string]struct {
		answer []byte
		err    error
		taken  bool
	}{
		"as it is":        {answer: f[name], taken: true},
		"an exit without": {err: ErrNoFile, taken: true},
		"changed":         {answer: []byte("no")},
	} {
		t.Run(what, func(t *testing.T) {
			asked := false
			l, _ := cutOff(t, r, func(ctx context.Context, n string, v uint64, w io.Writer) error {
				if n != name {
					return exitOf(exit)(ctx, n, v, w)
				}
				asked = true
				if tc.err != nil {
					return tc.err
				}
				_, err := w.Write(tc.answer)
				return err
			})
			l.Mirror.Keys = keys
			err := l.Mirror.Sync(ctx)
			if !asked || (l.Mirror.Current() != nil) != tc.taken || (err == nil) != tc.taken {
				t.Errorf("asked %v, version %v, %v", asked, l.Mirror.Current(), err)
			}
		})
	}
}
