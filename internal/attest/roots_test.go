package attest

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/hex"
	"testing"
	"time"
)

// TestGoogleRoots pins the embedded file and what spec §3.6 says of it:
// the RSA-4096 key of SERIALNUMBER=f92009e853b6b045 and the ECDSA P-384
// Key Attestation CA1 (2025-2035). Google's list of 2026-12-10 holds the
// 2022 edition of the RSA root only; the 2016, 2019 and 2021 editions
// carry the same key (TestRealFactoryExpired, TestRealPasses).
func TestGoogleRoots(t *testing.T) {
	sum := sha256.Sum256(rootsPEM)
	const want = "cc3222d36b5e83cff89569d720bf0d52a7f147d71f3ddc3dac4c663af9e3bfaf"
	if got := hex.EncodeToString(sum[:]); got != want {
		t.Fatalf("roots.pem SHA-256 %s, want %s: regenerate with scripts/attestroots and update both", got, want)
	}
	certs := GoogleRoots().Certificates()
	if len(certs) != 2 {
		t.Fatalf("%d roots", len(certs))
	}
	spki := func(i int) string {
		s := sha256.Sum256(certs[i].RawSubjectPublicKeyInfo)
		return hex.EncodeToString(s[:])
	}
	r, ok := certs[0].PublicKey.(*rsa.PublicKey)
	if !ok || r.N.BitLen() != 4096 || certs[0].Subject.SerialNumber != "f92009e853b6b045" ||
		spki(0) != "feb2ea7551ee316ed4bb443c8293b884dbfdea40b603ee3e4f4a897e4580fbae" {
		t.Errorf("root 0: %v", certs[0].Subject)
	}
	e, ok := certs[1].PublicKey.(*ecdsa.PublicKey)
	if !ok || e.Curve != elliptic.P384() || certs[1].Subject.String() != "CN=Key Attestation CA1,OU=Android,O=Google LLC,C=US" ||
		certs[1].NotBefore.Year() != 2025 || certs[1].NotAfter.Year() != 2035 ||
		spki(1) != "3ee44512a1af2beb39c889490c60ea3f82e43f5d5a5532f5ab9419f676cd07ec" {
		t.Errorf("root 1: %v", certs[1].Subject)
	}
	for _, c := range certs {
		if err := c.CheckSignatureFrom(c); err != nil {
			t.Errorf("%v: %v", c.Subject, err)
		}
		if c.NotAfter.Before(time.Date(2035, 1, 1, 0, 0, 0, 0, time.UTC)) {
			t.Errorf("%v ends %v", c.Subject, c.NotAfter)
		}
	}
	if _, err := ParseRoots([]byte("nothing")); err == nil {
		t.Error("an empty root file parsed")
	}
}
