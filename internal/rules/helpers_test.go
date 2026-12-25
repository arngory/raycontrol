package rules

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
	"golang.org/x/crypto/blake2b"

	"github.com/arngory/raycontrol/internal/hybridsig"
	"github.com/arngory/raycontrol/internal/store"
)

// testKey is a throwaway minisign key, made from a seed byte.
type testKey struct {
	num  [8]byte
	priv ed25519.PrivateKey
	line string
	id   string
}

func newTestKey(seed byte) testKey {
	s := bytes.Repeat([]byte{seed}, ed25519.SeedSize)
	priv := ed25519.NewKeyFromSeed(s)
	var k testKey
	k.priv = priv
	for i := range k.num {
		k.num[i] = seed + byte(i)
	}
	pub := append(append([]byte("Ed"), k.num[:]...), priv.Public().(ed25519.PublicKey)...)
	k.line = base64.StdEncoding.EncodeToString(pub)
	k.id = fmt.Sprintf("%016X", binary.LittleEndian.Uint64(k.num[:]))
	return k
}

// sign writes a .minisig as the minisign CLI does: prehashed (ED), or the
// legacy form (Ed) when legacy is set.
func (k testKey) sign(msg []byte, trusted string, legacy bool) []byte {
	alg, signed := "ED", msg
	if legacy {
		alg = "Ed"
	} else {
		h := blake2b.Sum512(msg)
		signed = h[:]
	}
	sig := ed25519.Sign(k.priv, signed)
	global := ed25519.Sign(k.priv, append(bytes.Clone(sig), trusted...))
	return []byte("untrusted comment: test\n" +
		base64.StdEncoding.EncodeToString(append(append([]byte(alg), k.num[:]...), sig...)) + "\n" +
		"trusted comment: " + trusted + "\n" + base64.StdEncoding.EncodeToString(global) + "\n")
}

func (k testKey) set(t *testing.T, epoch uint64) KeySet {
	t.Helper()
	ks, err := newKeySet(epoch, k.line)
	if err != nil {
		t.Fatal(err)
	}
	return ks
}

// testMLDSA is the ML-DSA-65 public key of a seed, and pub its .pub text.
func testMLDSA(t *testing.T, seed []byte) hybridsig.PublicKey {
	t.Helper()
	k, err := hybridsig.ParsePublicKey(testMLDSAPub(seed))
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func testMLDSAPub(seed []byte) string {
	pub, _ := mldsa65.NewKeyFromSeed((*[mldsa65.SeedSize]byte)(seed))
	return base64.StdEncoding.EncodeToString(pub.Bytes())
}

func signMLDSA(t *testing.T, seed, msg, minisig []byte) []byte {
	t.Helper()
	b, err := hybridsig.Sign(seed, msg, minisig)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// canon writes JSON as the builder does: keys sorted, no whitespace.
func canon(v any) []byte {
	var b bytes.Buffer
	e := json.NewEncoder(&b)
	e.SetEscapeHTML(false)
	if err := e.Encode(v); err != nil {
		panic(err)
	}
	return bytes.TrimSuffix(b.Bytes(), []byte("\n"))
}

func sum(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

// testRepo is the lists' repository as GitHub serves it (§2.6): commits
// by SHA, tags in git smart-HTTP, the timestamp branch.
type testRepo struct {
	t      *testing.T
	lists  testKey
	fresh  testKey
	epoch  uint64
	signed int64  // the next timestamp's
	seed   []byte // of the ML-DSA-65 lists key; nil: no second signature

	mu         sync.Mutex
	commits    map[string]map[string][]byte
	tags       map[string]string
	stamp      map[string][]byte
	status     int             // answer everything with it when set (403, 429)
	failSuffix string          // answer paths ending so with 502 when set
	cutSuffix  string          // cut the body of paths ending so midway, Content-Length whole
	pulls      int             // pull requests, each two refs in the listing
	annotated  map[string]bool // tags with a tag object, peeled to their commit
	v2Status   int             // answer protocol v2 with it when set (400: v0 then)
	v2Body     string          // answer protocol v2 with it when set
	v2Type     string          // the Content-Type of v2's answer when set
	hits       map[string]int
}

func newTestRepo(t *testing.T, epoch uint64) *testRepo {
	return &testRepo{t: t, lists: newTestKey(1), fresh: newTestKey(2), epoch: epoch, signed: 1767225600,
		commits: map[string]map[string][]byte{}, tags: map[string]string{}, stamp: map[string][]byte{}, hits: map[string]int{},
		annotated: map[string]bool{}}
}

// testSets are a version's sets: tag → kind, country; each gets srs, text
// and entries (cdn: text only).
var testSets = map[string][2]string{
	"ads":            {KindAds, ""},
	"zz-blocked":     {KindBlocked, "zz"},
	"zz-inside-only": {KindInsideOnly, "zz"},
	"cdn-testcdn":    {KindCDN, ""},
}

// files makes a version's files and manifest, every byte depending on the
// version.
func (r *testRepo) files(version uint64, mutate func(map[string]any)) map[string][]byte {
	out := map[string][]byte{}
	var files []any
	for _, tag := range slices.Sorted(maps.Keys(testSets)) {
		kc := testSets[tag]
		forms := []string{FormSRS, FormText, FormEntries}
		if kc[0] == KindCDN {
			forms = []string{FormText}
		}
		for _, form := range forms {
			name := tag + extOf(form)
			b := fmt.Appendf(nil, "%s of version %d\n", name, version)
			switch { // a text is read as a set (RelayLists.Destinations)
			case form == FormText && kc[0] == KindCDN:
				b = fmt.Appendf(nil, "cidr:10.%d.%d.0/24\n", version>>8&0xff, version&0xff)
			case form == FormText:
				b = fmt.Appendf(nil, "suffix:v%d.%s.example\n", version, tag)
			}
			out[name] = b
			f := map[string]any{"form": form, "kind": kc[0], "license": "CC0-1.0", "name": name, "sha256": sum(b), "size": len(b)}
			if kc[1] != "" {
				f["country"] = kc[1]
			}
			if form == FormSRS {
				f["srs_version"] = 5
			}
			files = append(files, f)
		}
	}
	slices.SortFunc(files, func(a, b any) int {
		return strings.Compare(a.(map[string]any)["name"].(string), b.(map[string]any)["name"].(string))
	})
	man := map[string]any{"epoch": r.epoch, "files": files, "freshness_keys": []string{r.fresh.line}, "issued": 1767225600, "v": 1, "version": version}
	if mutate != nil {
		mutate(man)
	}
	mb := canon(man)
	out[ManifestName] = mb
	out[ManifestKeySig(r.lists.id)] = r.lists.sign(mb, ManifestComment(r.epoch, version), false)
	if r.seed != nil {
		out[ManifestMLDSASig(testMLDSA(r.t, r.seed).ID())] = signMLDSA(r.t, r.seed, mb, out[ManifestKeySig(r.lists.id)])
	}
	return out
}

// release commits a version and tags it m<E>.<V>; it returns the commit.
func (r *testRepo) release(version uint64, files map[string][]byte) string {
	r.mu.Lock()
	defer r.mu.Unlock()
	commit := sum(fmt.Appendf(nil, "commit %d %d", version, len(r.commits)))[:40]
	r.commits[commit] = files
	r.tags[TagName(r.epoch, version)] = commit
	return commit
}

// timestamp signs a timestamp for a version's manifest on the branch.
func (r *testRepo) timestamp(version uint64, mb []byte) {
	r.mu.Lock()
	defer r.mu.Unlock()
	tb := canon(map[string]any{"epoch": r.epoch, "expires": r.signed + FreshnessPeriod,
		"manifest": map[string]any{"sha256": sum(mb), "version": version}, "signed": r.signed, "v": 1})
	r.stamp[TimestampName] = tb
	r.stamp[TimestampSig] = r.fresh.sign(tb, TimestampComment(r.epoch, version, r.signed), false)
}

// publish releases a version and signs its timestamp.
func (r *testRepo) publish(version uint64) map[string][]byte {
	f := r.files(version, nil)
	r.release(version, f)
	r.timestamp(version, f[ManifestName])
	return f
}

// hitsOf takes the paths asked for since the last call, and forgets them.
func (r *testRepo) hitsOf() map[string]int {
	r.mu.Lock()
	defer r.mu.Unlock()
	h := r.hits
	r.hits = map[string]int{}
	return h
}

// edit changes the repository under its lock (the server reads it).
func (r *testRepo) edit(f func()) {
	r.mu.Lock()
	defer r.mu.Unlock()
	f()
}

// tagObject is an annotated tag's object.
func tagObject(name string) string { return sum([]byte("tag " + name))[:40] }

// lsRefs answers protocol v2's ls-refs as github.com does: the tags under
// the prefixes asked for, peeled when asked.
func (r *testRepo) lsRefs(w http.ResponseWriter, req *http.Request) {
	if r.v2Status != 0 {
		w.WriteHeader(r.v2Status)
		return
	}
	w.Header().Set("Content-Type", "application/x-git-upload-pack-result")
	if r.v2Type != "" {
		w.Header().Set("Content-Type", r.v2Type)
	}
	if r.v2Body != "" {
		_, _ = w.Write([]byte(r.v2Body))
		return
	}
	body, _ := io.ReadAll(req.Body)
	if req.Header.Get("Git-Protocol") != "version=2" || req.Header.Get("Content-Type") != "application/x-git-upload-pack-request" ||
		!strings.HasPrefix(string(body), pkt("command=ls-refs\n")+"0001") || !strings.HasSuffix(string(body), "0000") {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	var prefixes []string
	peel := false
	for rest := string(body); len(rest) >= 4; {
		n, err := strconv.ParseUint(rest[:4], 16, 16)
		if err != nil || n == 2 || n == 3 || int(n) > len(rest) {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if n < 4 {
			rest = rest[4:]
			continue
		}
		line := strings.TrimSuffix(rest[4:n], "\n")
		rest = rest[n:]
		if p, ok := strings.CutPrefix(line, "ref-prefix "); ok {
			prefixes = append(prefixes, p)
		}
		peel = peel || line == "peel"
	}
	var b strings.Builder
	for _, name := range slices.Sorted(maps.Keys(r.tags)) {
		full := "refs/tags/" + name
		if !slices.ContainsFunc(prefixes, func(p string) bool { return strings.HasPrefix(full, p) }) {
			continue
		}
		switch {
		case r.annotated[name] && peel:
			b.WriteString(pkt(tagObject(name) + " " + full + " peeled:" + r.tags[name] + "\n"))
		case r.annotated[name]:
			b.WriteString(pkt(tagObject(name) + " " + full + "\n"))
		default:
			b.WriteString(pkt(r.tags[name] + " " + full + "\n"))
		}
	}
	b.WriteString("0000")
	_, _ = w.Write([]byte(b.String()))
}

// cut sends b's headers whole and half its body, then closes the
// connection: the network failing midway.
func (r *testRepo) cut(w http.ResponseWriter, b []byte) {
	conn, buf, err := http.NewResponseController(w).Hijack()
	if err != nil {
		r.t.Error(err)
		return
	}
	defer func() { _ = conn.Close() }()
	_, _ = fmt.Fprintf(buf, "HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n", len(b))
	_, _ = buf.Write(b[:len(b)/2])
	_ = buf.Flush()
}

func pkt(s string) string { return fmt.Sprintf("%04x%s", len(s)+4, s) }

func (r *testRepo) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.hits[req.URL.Path]++
	if r.status != 0 {
		w.WriteHeader(r.status)
		return
	}
	if r.failSuffix != "" && strings.HasSuffix(req.URL.Path, r.failSuffix) {
		w.WriteHeader(http.StatusBadGateway)
		return
	}
	p := strings.TrimPrefix(req.URL.Path, "/")
	if p == "info/refs" {
		if req.URL.Query().Get("service") != "git-upload-pack" {
			http.NotFound(w, req)
			return
		}
		var b strings.Builder
		b.WriteString(pkt("# service=git-upload-pack\n"))
		b.WriteString("0000")
		b.WriteString(pkt(strings.Repeat("a", 40) + " HEAD\x00multi_ack side-band-64k\n"))
		b.WriteString(pkt(strings.Repeat("a", 40) + " refs/heads/main\n"))
		for i := range r.pulls {
			b.WriteString(pkt(fmt.Sprintf("%040x refs/pull/%d/head\n", i, i+1)))
			b.WriteString(pkt(fmt.Sprintf("%040x refs/pull/%d/merge\n", i+1, i+1)))
		}
		for _, name := range slices.Sorted(maps.Keys(r.tags)) {
			if r.annotated[name] {
				b.WriteString(pkt(tagObject(name) + " refs/tags/" + name + "\n"))
				b.WriteString(pkt(r.tags[name] + " refs/tags/" + name + "^{}\n"))
				continue
			}
			b.WriteString(pkt(r.tags[name] + " refs/tags/" + name + "\n"))
		}
		b.WriteString("0000")
		_, _ = w.Write([]byte(b.String()))
		return
	}
	if p == "git-upload-pack" && req.Method == http.MethodPost {
		r.lsRefs(w, req)
		return
	}
	dir, name, _ := strings.Cut(p, "/")
	if dir == TimestampBranch(r.epoch) {
		if b, ok := r.stamp[name]; ok {
			_, _ = w.Write(b)
			return
		}
	}
	if files, ok := r.commits[dir]; ok {
		if b, ok := files[name]; ok {
			if r.cutSuffix != "" && strings.HasSuffix(req.URL.Path, r.cutSuffix) {
				r.cut(w, b)
				return
			}
			_, _ = w.Write(b)
			return
		}
	}
	http.NotFound(w, req)
}

// testMirror is a mirror of r through an httptest server, on, with tags
// enabled.
func testMirror(t *testing.T, r *testRepo, tags ...string) (*Mirror, *store.Store) {
	t.Helper()
	srv := httptest.NewServer(r)
	t.Cleanup(srv.Close)
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "rayd.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	m := &Mirror{Store: st, Dir: filepath.Join(t.TempDir(), "rules"), Keys: r.lists.set(t, r.epoch),
		Source: Source{Raw: srv.URL, Git: srv.URL, AllowHTTP: true}, HTTP: srv.Client()}
	if err := st.SetSetting(ctx, settingMirror, []byte("on")); err != nil {
		t.Fatal(err)
	}
	if len(tags) > 0 {
		if _, err := m.SetSets(ctx, tags, nil); err != nil {
			t.Fatal(err)
		}
	}
	return m, st
}

func decodeLoose(b []byte, v any) error { return json.Unmarshal(b, v) }
