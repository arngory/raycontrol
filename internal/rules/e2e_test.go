package rules_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/arngory/raycontrol/internal/appmirror"
	"github.com/arngory/raycontrol/internal/provision"
	"github.com/arngory/raycontrol/internal/rules"
	"github.com/arngory/raycontrol/internal/store"
	"github.com/arngory/raycontrol/internal/sub"
)

const vectorFiles = "testdata/vectors/basic/expected"

// vectorGitHub serves niko-routes' vector as GitHub serves the lists'
// repository (§2.6): tag m0.1 in git smart-HTTP, the files at its commit
// on raw, timestamp.json on the branch timestamp-e0.
func vectorGitHub(t *testing.T) *httptest.Server {
	t.Helper()
	const commit = "c4feec2b80b2fc597bf36f904f1f6fabf47ec1d6" // the vector's, on niko-routes main
	pkt := func(s string) string { return fmt.Sprintf("%04x%s", len(s)+4, s) }
	refs := pkt("# service=git-upload-pack\n") + "0000" +
		pkt(commit+" HEAD\x00multi_ack side-band-64k\n") + pkt(commit+" refs/heads/main\n") +
		pkt(commit+" refs/tags/m0.1\n") + "0000"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := strings.TrimPrefix(r.URL.Path, "/")
		if p == "info/refs" && r.URL.Query().Get("service") == "git-upload-pack" {
			_, _ = io.WriteString(w, refs)
			return
		}
		dir, name, _ := strings.Cut(p, "/")
		switch {
		case dir == commit && name != rules.TimestampName && name != rules.TimestampSig,
			dir == rules.TimestampBranch(0) && (name == rules.TimestampName || name == rules.TimestampSig):
			if strings.Contains(name, "/") {
				break
			}
			if b, err := os.ReadFile(filepath.Join(vectorFiles, name)); err == nil {
				_, _ = w.Write(b)
				return
			}
		}
		http.NotFound(w, r)
	}))
	t.Cleanup(srv.Close)
	return srv
}

func vectorKeySet(t *testing.T) rules.KeySet {
	t.Helper()
	b, err := os.ReadFile("testdata/vectors/basic/keys/TEST-ONLY-lists.pub")
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(b)), "\n")
	k, err := rules.NewKeySetForTest(0, lines[len(lines)-1])
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// The whole path of part 1 (§4, §5): the mirror takes the vector from a
// "GitHub", the subscription names it, and a device takes the manifest,
// its signature, the timestamp and each set by the paths given, every
// byte as the lists' repository has it.
func TestEndToEnd(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "rayd.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if _, err := provision.Init(ctx, st, provision.Options{Host: "203.0.113.7", Domain: "example.com"}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.CreateUser(ctx, store.User{Name: "alice", Enabled: true}); err != nil {
		t.Fatal(err)
	}
	dev, devKey, err := st.CreateDevice(ctx, "alice", "phone", "user")
	if err != nil {
		t.Fatal(err)
	}
	keys, err := provision.LoadNodeKeys(ctx, st)
	if err != nil {
		t.Fatal(err)
	}
	svc, _ := st.ServiceByName(ctx, provision.SubscriptionService)
	secrets, _ := st.ServiceSecrets(ctx, svc.ID)
	tlsCfg, err := sub.TLSConfig(secrets[provision.SecretTLSCert], secrets[provision.SecretTLSKey])
	if err != nil {
		t.Fatal(err)
	}

	gh := vectorGitHub(t)
	quiet := slog.New(slog.NewTextHandler(io.Discard, nil))
	app := &appmirror.Mirror{Store: st, Dir: t.TempDir(), Log: quiet}
	at := time.Unix(1767225600+3600, 0) // an hour after the vector's timestamp
	m := &rules.Mirror{Store: st, Dir: filepath.Join(t.TempDir(), "rules"), Keys: vectorKeySet(t),
		Source: rules.Source{Raw: gh.URL, Git: gh.URL, AllowHTTP: true}, HTTP: gh.Client(),
		Downloads: app, Log: quiet, Now: func() time.Time { return at }}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()
	srv := &sub.Server{Store: st, Keys: keys, Log: quiet, App: app, Rules: m}
	go srv.Serve(ctx, addr, tlsCfg)
	pin, _ := provision.SPKIPin(secrets[provision.SecretTLSCert])
	c := sub.Client{Addr: addr, Pin: pin, DeviceID: dev.ID, DeviceKey: devKey, NodeKeys: keys.PublicJSON()}
	fetch := func() sub.Payload {
		t.Helper()
		var p sub.Payload
		for i := 0; ; i++ {
			if p, err = c.Fetch(ctx, time.Now()); err == nil {
				return p
			}
			if i == 100 {
				t.Fatal(err)
			}
			time.Sleep(20 * time.Millisecond)
		}
	}
	get := func(path string) (int, []byte) {
		t.Helper()
		req, _ := http.NewRequestWithContext(ctx, "GET", c.Base()+path, nil)
		c.Authorize(req)
		resp, err := c.HTTP().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatal(err)
		}
		return resp.StatusCode, b
	}

	// Off by default: nothing in the subscription, nothing served.
	if p := fetch(); p.Rules != nil {
		t.Fatalf("off: %+v", p.Rules)
	}
	if code, _ := get(rules.Path + "m/1.json"); code != http.StatusNotFound {
		t.Fatalf("off: %d", code)
	}

	if err := m.SetEnabled(ctx, true); err != nil {
		t.Skip("too little room here for the mirror:", err)
	}
	if err := rules.SetPreset(ctx, st, "ru"); err != nil {
		t.Fatal(err)
	}
	if _, err := m.SetSets(ctx, []string{"ads", "zz-blocked"}, nil); err != nil {
		t.Fatal(err)
	}
	if err := m.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := m.AddRule(ctx, rules.Rule{Set: "zz-blocked", Action: rules.ActionNode}, 0, false); err != nil {
		t.Fatal(err)
	}

	mb, err := os.ReadFile(filepath.Join(vectorFiles, rules.ManifestName))
	if err != nil {
		t.Fatal(err)
	}
	man, err := rules.ParseManifest(mb)
	if err != nil {
		t.Fatal(err)
	}
	p := fetch()
	got, err := json.Marshal(p.Rules)
	if err != nil {
		t.Fatal(err)
	}
	ads, _ := man.Set("ads", rules.FormSRS)
	zz, _ := man.Set("zz-blocked", rules.FormSRS)
	setJSON := func(f rules.File) string {
		return fmt.Sprintf(`{"tag":%q,"sha256":%q,"size":%d,"path":"/rules/v1/%s.srs"}`, f.Tag(), f.SHA256, f.Size, f.SHA256)
	}
	// The field as a device reads it (§5), byte for byte.
	want := `{"v":1,"preset":"ru",` +
		`"timestamp":{"signed":1767225600,"path":"/rules/v1/t/1767225600.json","sig":"/rules/v1/t/1767225600.json.minisig"},` +
		`"manifest":{"version":1,"sha256":"` + rules.SHA256(mb) + `","path":"/rules/v1/m/1.json","sig":"/rules/v1/m/1.json.2B1864395E91D0CF.minisig"},` +
		`"sets":[` + setJSON(ads) + `,` + setJSON(zz) + `],` +
		`"enforce":[{"set":"zz-blocked","action":"node"}]}`
	if string(got) != want {
		t.Fatalf("rules field\n got %s\nwant %s", got, want)
	}

	// Every path the field names gives the bytes the lists' repository
	// has, and the device verifies them as §3.5 says.
	read := func(name string) []byte {
		b, err := os.ReadFile(filepath.Join(vectorFiles, name))
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	check := func(path string, want []byte) []byte {
		t.Helper()
		code, b := get(path)
		if code != http.StatusOK || string(b) != string(want) {
			t.Fatalf("%s: %d, %d bytes, want %d", path, code, len(b), len(want))
		}
		return b
	}
	gotMB := check(p.Rules.Manifest.Path, mb)
	sig := check(p.Rules.Manifest.Sig, read("manifest.json.2B1864395E91D0CF.minisig"))
	vm, _, err := vectorKeySet(t).VerifyManifest(gotMB, map[string][]byte{rules.ManifestKeySig("2B1864395E91D0CF"): sig}, rules.Accepted{})
	if err != nil {
		t.Fatal(err)
	}
	tb := check(p.Rules.Timestamp.Path, read(rules.TimestampName))
	tsig := check(p.Rules.Timestamp.Sig, read(rules.TimestampSig))
	if _, err := rules.VerifyTimestamp(vm, gotMB, tb, tsig); err != nil {
		t.Fatal(err)
	}
	for _, s := range p.Rules.Sets {
		f, ok := vm.Set(s.Tag, rules.FormSRS)
		if !ok {
			t.Fatalf("%s: not in the manifest", s.Tag)
		}
		b := check(s.Path, read(f.Name))
		h := sha256.Sum256(b)
		if hex.EncodeToString(h[:]) != f.SHA256 || int64(len(b)) != f.Size {
			t.Fatalf("%s: hash or size", s.Tag)
		}
		// The records beside the set, by their own hash.
		e, ok := vm.Set(s.Tag, rules.FormEntries)
		if !ok {
			t.Fatalf("%s: no entries", s.Tag)
		}
		check(rules.Path+e.SHA256+".json", read(e.Name)) // §4.3
	}
	// A resume as the client does it (arngory/niko#270): the 206 has the
	// 200's ETag and Content-Range to the file's end, and neither has a
	// content encoding, asked for one or not.
	if rules.Family != appmirror.FamilyRules {
		t.Fatalf("rules.Family %q, appmirror.FamilyRules %q", rules.Family, appmirror.FamilyRules)
	}
	{
		e, _ := vm.Set(p.Rules.Sets[0].Tag, rules.FormEntries)
		whole := read(e.Name)
		ranged := func(hdr map[string]string) (*http.Response, []byte) {
			t.Helper()
			req, _ := http.NewRequestWithContext(ctx, "GET", c.Base()+rules.Path+e.SHA256+".json", nil)
			c.Authorize(req)
			req.Header.Set("Accept-Encoding", "gzip") // set by hand: the transport leaves the body as sent
			for k, v := range hdr {
				req.Header.Set(k, v)
			}
			resp, err := c.HTTP().Do(req)
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			b, err := io.ReadAll(resp.Body)
			if err != nil {
				t.Fatal(err)
			}
			return resp, b
		}
		r200, b := ranged(nil)
		etag := r200.Header.Get("ETag")
		if r200.StatusCode != http.StatusOK || string(b) != string(whole) || etag != `"`+e.SHA256+`"` || r200.Header.Get("Content-Encoding") != "" {
			t.Fatalf("whole: %d, ETag %q, Content-Encoding %q", r200.StatusCode, etag, r200.Header.Get("Content-Encoding"))
		}
		from := len(whole) / 3
		r206, b := ranged(map[string]string{"Range": fmt.Sprintf("bytes=%d-", from), "If-Range": etag})
		if r206.StatusCode != http.StatusPartialContent || string(b) != string(whole[from:]) ||
			r206.Header.Get("ETag") != etag || r206.Header.Get("Content-Encoding") != "" ||
			r206.Header.Get("Content-Range") != fmt.Sprintf("bytes %d-%d/%d", from, len(whole)-1, len(whole)) ||
			r206.ContentLength != int64(len(whole)-from) {
			t.Fatalf("resume: %d, ETag %q, Content-Range %q, Content-Encoding %q, %d bytes",
				r206.StatusCode, r206.Header.Get("ETag"), r206.Header.Get("Content-Range"), r206.Header.Get("Content-Encoding"), len(b))
		}
	}
	// A set not enabled is not served, whatever its hash.
	news, _ := vm.Set("zz.news", rules.FormSRS)
	if code, _ := get(rules.Path + news.SHA256 + ".srs"); code != http.StatusNotFound {
		t.Fatalf("a set not enabled: %d", code)
	}
	// Without the device's auth: 404, as /sub/v1.
	req, _ := http.NewRequestWithContext(ctx, "GET", c.Base()+p.Rules.Manifest.Path, nil)
	resp, err := c.HTTP().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("no auth: %d", resp.StatusCode)
	}
}
