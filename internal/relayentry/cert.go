package relayentry

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"net/netip"
	"time"
)

// certLife is how long the entry's certificate says it holds (relay-entry-v1
// §4.2): clients look at no dates, and the key changes by rotation.
const certLife = 10 * 365 * 24 * time.Hour

// NewCertificate makes a certificate for the relay's entry and its key
// (relay-entry-v1 §4.2): self-signed, ECDSA P-256, the relay's public
// address in its SAN for order's sake (clients trust its DER exactly, not
// its names). PEM, the key as PKCS#8.
func NewCertificate(addr netip.Addr, now time.Time) (chainPEM, keyPEM []byte, err error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		return nil, nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: addr.String()},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(certLife),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IPAddresses:           []net.IP{net.IP(addr.AsSlice())},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, nil, err
	}
	pk, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pk}), nil
}

// CheckCertificate says whether c may be one of the entry's published
// certificates, relays[].local.certs (relay-entry-v1 §4.2, app-attest-v1
// §4.2): the relay's own self-signed leaf with an ECDSA P-256 key. A CA's
// certificate (CA=true, or no basic constraints at all) would give every
// server under that CA the same binding; one not signed by its own key is
// not the relay's own.
func CheckCertificate(c *x509.Certificate) error {
	if k, ok := c.PublicKey.(*ecdsa.PublicKey); !ok || k.Curve != elliptic.P256() {
		return errors.New("its key is not ECDSA P-256")
	}
	if !c.BasicConstraintsValid || c.IsCA {
		return errors.New("it is not a leaf (basic constraints CA=false)")
	}
	if err := c.CheckSignature(c.SignatureAlgorithm, c.RawTBSCertificate, c.Signature); err != nil {
		return errors.New("it is not self-signed")
	}
	return nil
}
