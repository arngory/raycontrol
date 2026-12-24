package naive

import (
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/arngory/raycontrol/internal/attest"
)

// CONNECTs as BenchmarkConnect's, on a node with app-attest-v1's state:
// consider and untagged, the stream that must cost what it did without
// the feature; strict with a tag allowed on a confirmed connection, the
// stream the feature weighs in full (its confirmation and key looked up,
// its tag and version read, counted).
func BenchmarkConnectAttest(b *testing.B) {
	for _, proto := range protos {
		for _, c := range []struct {
			name string
			mode func(*fakePolicy)
			tag  string
		}{
			{"consider-untagged", nil, ""},
			{"strict-tagged", func(p *fakePolicy) { p.Strict = true }, "allowed-a"},
		} {
			b.Run(proto+"/"+c.name, func(b *testing.B) {
				fa := &fakeAttest{}
				fa.setPolicy(c.mode)
				d := newDevice(b)
				fa.register("u5", d, true)
				hdr := http.Header{}
				if c.tag != "" {
					hdr.Set(AppSetHeader, c.tag)
					hdr.Set(ListsVersionHeader, "42")
				}
				benchConnect(b, proto, func(h *Server) { h.Attest = fa }, func(url string, tr http.RoundTripper) http.Header {
					if c.tag != "" {
						benchProve(b, url, tr, d)
					}
					return hdr
				})
			})
		}
	}
}

// benchProve proves the connection of tr for u5 (password pw) with d.
func benchProve(b *testing.B, url string, tr http.RoundTripper, d *testDevice) {
	b.Helper()
	pr, pw := io.Pipe()
	defer pw.Close()
	r, _ := http.NewRequest(http.MethodConnect, url, pr)
	r.Host = AttestName + ":0"
	r.Header.Set("Padding", paddingHeader())
	r.Header.Set("Proxy-Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte("niko:pw")))
	resp, err := tr.RoundTrip(r)
	if err != nil || resp.StatusCode != http.StatusOK {
		b.Fatal(resp, err)
	}
	defer resp.Body.Close()
	raw, _ := base64.RawURLEncoding.DecodeString(resp.Header.Get(AttestNonceHeader))
	var nonce [32]byte
	copy(nonce[:], raw)
	s := ClientStream(resp.Body, pw)
	go func() { _, _ = s.Write(d.frame(b, nonce, testNodeID, bindCur)) }()
	var st [1]byte
	if _, err := io.ReadFull(s, st[:]); err != nil || st[0] != attest.StatusOK {
		b.Fatalf("proof: %#x %v", st[0], err)
	}
}

// attestRefusal alone, the decision of §7.1 for one stream: nothing on
// the heap, in each case.
func BenchmarkAttestRefusal(b *testing.B) {
	fa := &fakeAttest{}
	d := newDevice(b)
	fa.register("u5", d, true)
	h := &Server{Attest: fa}
	ctx := ConnContext(context.Background())
	c := attestConnOf(ctx)
	c.conf.Store(&attestConf{user: 5, conf: Confirmation{Key: d.id}, until: mono() + int64(attestLife)})
	for _, cs := range []struct {
		name string
		mode func(*fakePolicy)
		tag  string
	}{
		{"consider-untagged", nil, ""},
		{"deny-untagged", func(p *fakePolicy) { p.UnattestedDeny = true }, ""},
		{"consider-tagged", nil, "plain"},
		{"strict-tagged", func(p *fakePolicy) { p.Strict = true }, "allowed-a"},
	} {
		b.Run(cs.name, func(b *testing.B) {
			fa.setPolicy(cs.mode)
			r, _ := http.NewRequestWithContext(ctx, http.MethodConnect, "https://naive.test", nil)
			if cs.tag != "" {
				r.Header.Set(AppSetHeader, cs.tag)
				r.Header.Set(ListsVersionHeader, "42")
			}
			h.attestRefusal(r, "u5", fa.Mode()) // the set's counter
			b.ReportAllocs()
			for b.Loop() {
				if why := h.attestRefusal(r, "u5", fa.Mode()); why != "" {
					b.Fatal(why)
				}
			}
		})
	}
}

// BenchmarkConnectAttest's streams with the state as rayd naive has it
// (AttestFile, the file rayd writes): off, the row that must cost what
// BenchmarkConnect does without any state; consider untagged; strict with
// a tag allowed on a confirmed connection, its key from the file's map.
func BenchmarkConnectAttestFile(b *testing.B) {
	for _, proto := range protos {
		for _, c := range []struct {
			mode, tag string
		}{{"off", ""}, {"consider", ""}, {"strict", "allowed-a"}} {
			name := c.mode
			if c.tag != "" {
				name += "-tagged"
			}
			b.Run(proto+"/"+name, func(b *testing.B) {
				d := newDevice(b)
				spki, err := x509.MarshalPKIXPublicKey(&d.priv.PublicKey)
				if err != nil {
					b.Fatal(err)
				}
				path := filepath.Join(b.TempDir(), "attest.json")
				snap := AttestSnapshot{V: 1, Mode: c.mode}
				if c.mode != "off" {
					snap.NodeID, snap.Bindings = hex.EncodeToString(testNodeID[:]), []string{hex.EncodeToString(bindCur[:])}
					snap.Allow, snap.Sets = []string{"allowed-a"}, map[string]SetRule{"allowed-a": 0}
					snap.Keys = []AttestSnapshotKey{{User: 5, SPKI: spki, Until: time.Now().Add(time.Hour).Unix(), OK: true}}
				}
				js, _ := json.Marshal(snap)
				if err := os.WriteFile(path, js, 0o600); err != nil {
					b.Fatal(err)
				}
				f := &AttestFile{Path: path}
				f.Load()
				if f.ModeName() != c.mode {
					b.Fatal(f.Problem())
				}
				hdr := http.Header{}
				if c.tag != "" {
					hdr.Set(AppSetHeader, c.tag)
				}
				benchConnect(b, proto, func(h *Server) { h.Attest = f }, func(url string, tr http.RoundTripper) http.Header {
					if c.tag != "" {
						benchProve(b, url, tr, d)
					}
					return hdr
				})
			})
		}
	}
}
