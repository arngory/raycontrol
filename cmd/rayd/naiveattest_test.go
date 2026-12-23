package main

import (
	"encoding/base64"
	"net/http"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"

	"github.com/arngory/raycontrol/internal/attest"
	"github.com/arngory/raycontrol/internal/naive"
)

// attestOn is app-attest-v1 in consider, with no keys and no sets: enough
// for a proof's stream to be one.
type attestOn struct{}

func (attestOn) Mode() naive.AttestMode                       { return naive.AttestMode{On: true} }
func (attestOn) Exempt(int64) bool                            { return false }
func (attestOn) Allowed(string) bool                          { return false }
func (attestOn) Enforce(string) (naive.SetRule, bool)         { return 0, false }
func (attestOn) ListsVersion() uint64                         { return 0 }
func (attestOn) NodeID() [16]byte                             { return [16]byte{} }
func (attestOn) Bindings() [][32]byte                         { return nil }
func (attestOn) Key(int64, [32]byte) (*attest.ProofKey, bool) { return nil, false }

// naive-quic's connections carry naive's app-attest state, as HTTP/2's
// do (ns.HTTPServer): the options cmdNaive serves HTTP/3 with give it,
// DoH3's do not, and over them a proof's stream gets its nonce, where a
// connection without the state would have it reset.
func TestNaiveQUICAttestState(t *testing.T) {
	ns, cert := naiveTest(t, sink)
	for _, udp := range []bool{false, true} {
		if h3Options(naiveQUIC(ns, udp)).ConnContext == nil {
			t.Fatalf("udp=%v: naive-quic's connections without the app-attest state", udp)
		}
	}
	if h3Options(doh3Options(testDoHPool())).ConnContext != nil {
		t.Fatal("DoH3's connections with naive's state")
	}
	ns.Attest = attestOn{}
	addr := serveQUIC(t, ns, cert, naiveQUIC(ns, false))
	qc, err := quic.DialAddr(t.Context(), addr, naiveClientTLS(http3.NextProtoH3), &quic.Config{MaxIdleTimeout: 30 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = qc.CloseWithError(0, "") })
	rs, err := (&http3.Transport{}).NewClientConn(qc).OpenRequestStream(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { rs.CancelRead(0); rs.CancelWrite(0) })
	req, _ := http.NewRequest(http.MethodConnect, "https://naive.test", nil)
	req.Host = naive.AttestName + ":0"
	req.Header.Set("Padding", naive.PaddingHeader())
	req.Header.Set("Proxy-Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte("niko:"+naiveTestPassword)))
	if err := rs.SendRequestHeader(req); err != nil {
		t.Fatal(err)
	}
	resp, err := rs.ReadResponse()
	if err != nil || resp.StatusCode != http.StatusOK || len(resp.Header.Get(naive.AttestNonceHeader)) != 43 {
		t.Fatalf("a proof's stream over naive-quic: %v %v", resp, err)
	}
}
