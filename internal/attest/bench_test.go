package attest

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"testing"
	"time"
)

// The price of spec §10 and §16: a registration verifies one chain, a
// connection one proof. The chains are real: an RKP one under the RSA
// root (one RSA-4096 and two P-384 signatures besides P-256), one under
// Key Attestation CA1 (P-384 and P-256 only), and a factory one.
func BenchmarkVerifyChain(b *testing.B) {
	for _, tc := range []struct{ label, name string }{
		{"rkp-rsa-root", "caiman/sdk36/TEE_EC_RKP"},
		{"rkp-ca1-root", "frankel/sdk37/TEE_EC_2026"},
		{"factory", "sony-xperia10-iii/sdk33/TEE_EC"},
	} {
		b.Run(tc.label, func(b *testing.B) {
			chain := loadChain(b, tc.name+".pem")
			p := benchParams(b, tc.name, chain, tc.label == "factory")
			if _, err := Verify(chain, p); err != nil {
				b.Fatal(err)
			}
			b.ReportAllocs()
			for b.Loop() {
				if _, err := Verify(chain, p); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

// benchParams are sampleParams for a benchmark.
func benchParams(b *testing.B, name string, chain [][]byte, factory bool) *Params {
	s := loadSample(b, name+".json")
	p := goodParams(GoogleRoots())
	p.Revocations = snapshot(b) // the real list: lookups in 1850 entries
	p.Challenges = [][]byte{s.AttestationChallenge}
	p.PatchAgeMonths = 36
	a := s.SoftwareEnforced.AttestationApplicationID
	p.Package = a.Packages[0].Name
	p.SigningCerts = [][32]byte{[32]byte(a.Signatures[0])}
	p.MinVersion = 0
	if factory {
		p.Now = p.Now.AddDate(0, -6, 0) // 2026-06: inside 36 months of its 2023-07 patches
		return p
	}
	var at time.Time
	for _, der := range chain[1 : len(chain)-1] {
		c, err := x509.ParseCertificate(der)
		if err != nil {
			b.Fatal(err)
		}
		if c.NotBefore.After(at) {
			at = c.NotBefore
		}
	}
	p.Now = at.Add(time.Hour)
	return p
}

func BenchmarkProof(b *testing.B) {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		b.Fatal(err)
	}
	spki, _ := x509.MarshalPKIXPublicKey(&k.PublicKey)
	pk, err := ParseProofKey(spki)
	if err != nil {
		b.Fatal(err)
	}
	nonce, bind := seq32(0), fill32(0x11)
	h := sha256.Sum256(ProofMessage(nonce, testNodeID, bind))
	sig, err := ecdsa.SignASN1(rand.Reader, k, h[:])
	if err != nil {
		b.Fatal(err)
	}
	frame, _ := AppendFrame(nil, Frame{KeyID: pk.ID(), Sig: sig})
	b.ReportAllocs()
	for b.Loop() {
		f, err := ParseFrame(frame)
		if err != nil || !pk.Verify(nonce, testNodeID, bind, f.Sig) {
			b.Fatal("proof")
		}
	}
}
