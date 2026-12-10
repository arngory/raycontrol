package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"os"
	"regexp"
	"testing"
	"time"
)

func cert(t *testing.T, cn string, key, signer *ecdsa.PrivateKey) []byte {
	t.Helper()
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: cn},
		NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true}
	parent := tmpl
	if signer != key {
		parent = &x509.Certificate{Subject: pkix.Name{CommonName: "someone"}}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, &key.PublicKey, signer)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

// TestRender: Google's JSON form in, the PEM file out, in order, with the
// key hashes the header lists; what is not a list of self-signed
// certificates is refused.
func TestRender(t *testing.T) {
	k1, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	k2, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	js, _ := json.Marshal([]string{string(cert(t, "A", k1, k1)), string(cert(t, "B", k2, k2))})
	certs, err := Parse(js)
	if err != nil {
		t.Fatal(err)
	}
	out := Render(certs, "2026-12-10")
	if !bytes.Contains(out, []byte("# count: 2")) || !bytes.Contains(out, []byte("# spki-sha256 "+SPKI(certs[1]))) ||
		bytes.Index(out, []byte("# CN=A")) > bytes.Index(out, []byte("# CN=B")) {
		t.Fatalf("output:\n%s", out)
	}
	var n int
	for b := out; ; n++ {
		var blk *pem.Block
		if blk, b = pem.Decode(b); blk == nil {
			break
		}
	}
	if n != 2 {
		t.Fatalf("%d PEM blocks", n)
	}
	notSelf, _ := json.Marshal([]string{string(cert(t, "C", k1, k2))})
	two, _ := json.Marshal([]string{string(cert(t, "A", k1, k1)) + string(cert(t, "B", k2, k2))})
	for name, in := range map[string][]byte{"not JSON": []byte("x"), "empty": []byte("[]"), "not PEM": []byte(`["x"]`),
		"not self-signed": notSelf, "two in one entry": two} {
		if _, err := Parse(in); err == nil {
			t.Errorf("%s parsed", name)
		}
	}
}

// TestCommittedFile: the committed roots.pem is what Render makes of the
// certificates in it (the file was not edited by hand).
func TestCommittedFile(t *testing.T) {
	b, err := os.ReadFile("../../internal/attest/roots.pem")
	if err != nil {
		t.Fatal(err)
	}
	var pems []string
	for rest := b; ; {
		var blk *pem.Block
		if blk, rest = pem.Decode(rest); blk == nil {
			break
		}
		pems = append(pems, string(pem.EncodeToMemory(blk)))
	}
	js, _ := json.Marshal(pems)
	certs, err := Parse(js)
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`(?m)^# date: (\S+)$`).FindSubmatch(b)
	if m == nil {
		t.Fatal("no date in the header")
	}
	if got := Render(certs, string(m[1])); !bytes.Equal(got, b) {
		t.Fatalf("roots.pem is not Render's output:\n%s", got)
	}
}
