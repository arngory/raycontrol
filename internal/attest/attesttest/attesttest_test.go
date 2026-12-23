package attesttest

import (
	"strings"
	"testing"
	"time"

	"github.com/arngory/raycontrol/internal/attest"
)

// A test device's chain passes the node's check under its CA, and under
// Google's roots it does not.
func TestChainPasses(t *testing.T) {
	ca, d, now := NewCA(), NewDevice(), time.Now()
	c := make([]byte, 32)
	c[0] = 7
	list, err := attest.ParseRevocationList(strings.NewReader(`{"entries":{}}`))
	if err != nil {
		t.Fatal(err)
	}
	p := &attest.Params{Now: now, Roots: ca.Roots(), Revocations: list, Challenges: [][]byte{c}, PatchAgeMonths: 12,
		Package: "io.niko", MinVersion: 100, SigningCerts: [][32]byte{NikoDigest}}
	chain := ca.Chain(d, c, 100, now)
	v, err := attest.Verify(chain, p)
	if err != nil {
		t.Fatal(err)
	}
	if !v.RKP || v.Level != attest.LevelTEE || v.KeyID != d.ID {
		t.Fatalf("verdict %+v", v)
	}
	p.Roots = attest.GoogleRoots()
	if r, _ := attest.ReasonOf(func() error { _, err := attest.Verify(chain, p); return err }()); r != attest.ReasonChain {
		t.Fatalf("under Google's roots: %q", r)
	}
}
