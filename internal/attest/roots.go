package attest

import (
	"bytes"
	"crypto/x509"
	_ "embed"
	"encoding/pem"
	"errors"
	"sync"
)

//go:embed roots.pem
var rootsPEM []byte

// Roots are the trust anchors of a chain, compared by the DER
// SubjectPublicKeyInfo of the chain's last certificate. The certificate
// around the key is not trusted for anything: Google's RSA key comes in
// four editions, one of which (2016) expired on 2026-05-24 and still ends
// the factory chains of devices in use.
type Roots struct {
	keys []*x509.Certificate
}

// NewRoots makes roots of the keys of certs. The node uses GoogleRoots;
// tests pass a CA of their own.
func NewRoots(certs ...*x509.Certificate) *Roots {
	return &Roots{keys: append([]*x509.Certificate(nil), certs...)}
}

// ParseRoots reads every CERTIFICATE block of a PEM file.
func ParseRoots(b []byte) (*Roots, error) {
	r := &Roots{}
	for {
		var blk *pem.Block
		blk, b = pem.Decode(b)
		if blk == nil {
			break
		}
		if blk.Type != "CERTIFICATE" {
			continue
		}
		c, err := x509.ParseCertificate(blk.Bytes)
		if err != nil {
			return nil, err
		}
		r.keys = append(r.keys, c)
	}
	if len(r.keys) == 0 {
		return nil, errors.New("attest: no root certificates")
	}
	return r, nil
}

var googleRoots = sync.OnceValue(func() *Roots {
	r, err := ParseRoots(rootsPEM)
	if err != nil {
		panic("attest: embedded roots.pem: " + err.Error()) // a build defect: TestGoogleRoots
	}
	return r
})

// GoogleRoots are Google's attestation roots as embedded at build time
// (roots.pem, scripts/attestroots): the RSA-4096 key of
// SERIALNUMBER=f92009e853b6b045 and the P-384 Key Attestation CA1.
func GoogleRoots() *Roots { return googleRoots() }

// Certificates are the certificates the roots were made of, for display.
func (r *Roots) Certificates() []*x509.Certificate {
	return append([]*x509.Certificate(nil), r.keys...)
}

// match is the root whose key c carries, or nil.
func (r *Roots) match(c *x509.Certificate) *x509.Certificate {
	for _, k := range r.keys {
		if bytes.Equal(k.RawSubjectPublicKeyInfo, c.RawSubjectPublicKeyInfo) {
			return k
		}
	}
	return nil
}
