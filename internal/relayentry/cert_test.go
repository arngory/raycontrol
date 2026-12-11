package relayentry

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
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
	if _, err := x509.ParseCertificate(b1.Bytes); err != nil {
		t.Fatal(err)
	}
}
