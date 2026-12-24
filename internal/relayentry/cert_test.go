package relayentry

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"math/big"
	"net/netip"
	"testing"
	"time"
)

// The entry's certificate: a pair that loads, self-signed P-256, the
// address in its SAN, ten years; two are never the same.
func TestNewCertificate(t *testing.T) {
	now := time.Now()
	addr := netip.MustParseAddr("198.51.100.20")
	chain, key, err := NewCertificate(addr, now)
	if err != nil {
		t.Fatal(err)
	}
	pair, err := tls.X509KeyPair(chain, key)
	if err != nil {
		t.Fatal(err)
	}
	c := pair.Leaf
	pub, ok := c.PublicKey.(*ecdsa.PublicKey)
	if !ok || pub.Curve != elliptic.P256() || c.CheckSignature(c.SignatureAlgorithm, c.RawTBSCertificate, c.Signature) != nil || len(c.IPAddresses) != 1 ||
		!c.IPAddresses[0].Equal(addr.AsSlice()) || c.NotAfter.Sub(now) < 9*365*24*time.Hour || c.IsCA {
		t.Fatalf("certificate: %v, %v, %v to %v, CA %v", c.PublicKeyAlgorithm, c.IPAddresses, c.NotBefore, c.NotAfter, c.IsCA)
	}
	chain2, _, err := NewCertificate(addr, now)
	if err != nil {
		t.Fatal(err)
	}
	b1, _ := pem.Decode(chain)
	b2, _ := pem.Decode(chain2)
	if string(b1.Bytes) == string(b2.Bytes) {
		t.Fatal("the same certificate twice")
	}
	c1, err := x509.ParseCertificate(b1.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	// What it makes is what the exit publishes.
	if err := CheckCertificate(c1); err != nil {
		t.Fatalf("its own certificate refused: %v", err)
	}
}

// Only the relay's own self-signed P-256 leaf is published (app-attest-v1
// §4.2): never a CA's, one without basic constraints, one another key
// signed, or another key type.
func TestCheckCertificate(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	p384, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cert := func(pub, by any, shape func(*x509.Certificate)) *x509.Certificate {
		tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour), BasicConstraintsValid: true}
		if shape != nil {
			shape(tmpl)
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, by)
		if err != nil {
			t.Fatal(err)
		}
		c, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	if err := CheckCertificate(cert(&key.PublicKey, key, nil)); err != nil {
		t.Fatalf("a self-signed leaf: %v", err)
	}
	for name, c := range map[string]*x509.Certificate{
		"a CA's":                cert(&key.PublicKey, key, func(c *x509.Certificate) { c.IsCA = true }),
		"no basic constraints":  cert(&key.PublicKey, key, func(c *x509.Certificate) { c.BasicConstraintsValid = false }),
		"signed by another key": cert(&key.PublicKey, signer, nil),
		"P-384":                 cert(&p384.PublicKey, p384, nil),
	} {
		if CheckCertificate(c) == nil {
			t.Errorf("%s: taken", name)
		}
	}
}
