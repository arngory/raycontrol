// Package attesttest makes software test devices for app-attest-v1's
// tests across packages: an RKP-shaped key-attestation chain under a CA the
// test generates, for a key the test holds, and the proof frames of that
// key. No node trusts the CA unless a test hands its roots to the check
// itself (attest.Params.Roots); nothing outside tests imports this
// package, so it is in no build of rayd.
package attesttest

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"math/big"
	"time"

	"github.com/arngory/raycontrol/internal/attest"
)

var (
	oidKeyDescription = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 11129, 2, 1, 17}
	oidCommonName     = asn1.ObjectIdentifier{2, 5, 4, 3}
	oidOrganization   = asn1.ObjectIdentifier{2, 5, 4, 10}
)

// NikoDigest is the digest of the certificate of Niko's oss signature, as
// the node takes it (appattest.NikoSigningCerts).
var NikoDigest = [32]byte{0xf4, 0xac, 0x83, 0x65, 0x5f, 0x2e, 0x6b, 0xe3, 0x62, 0x35, 0x70, 0x63, 0x03, 0xbc, 0x4e, 0x4a,
	0x1d, 0xd7, 0xbb, 0x36, 0xfc, 0xc2, 0x28, 0x5d, 0xc5, 0x26, 0xf9, 0xdf, 0x56, 0x36, 0xc1, 0x3f}

// CA is a test's attestation root and the RKP intermediates under it:
// Droid CA2, Droid CA3 and an attestation key of a TEE.
type CA struct {
	root, ca2, ca3, att *ecdsa.PrivateKey
	rootCert            *x509.Certificate
}

// NewCA makes the keys and the root's certificate.
func NewCA() *CA {
	ca := &CA{root: newKey(), ca2: newKey(), ca3: newKey(), att: newKey()}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(0x7001), Subject: name("CN", "Test Attestation Root"),
		NotBefore: time.Now().AddDate(-1, 0, 0), NotAfter: time.Now().AddDate(10, 0, 0), BasicConstraintsValid: true, IsCA: true}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &ca.root.PublicKey, ca.root)
	if err != nil {
		panic(err)
	}
	if ca.rootCert, err = x509.ParseCertificate(der); err != nil {
		panic(err)
	}
	return ca
}

// Roots are the roots a check must be given to take the CA's chains.
func (ca *CA) Roots() *attest.Roots { return attest.NewRoots(ca.rootCert) }

// Device is a phone's key in its TEE, as the test holds it.
type Device struct {
	Key *ecdsa.PrivateKey
	// SPKI is its DER SubjectPublicKeyInfo, ID its SHA-256 (key_id).
	SPKI []byte
	ID   [32]byte
}

// NewDevice makes a key, as Niko makes one at each registration.
func NewDevice() *Device {
	k := newKey()
	spki, err := x509.MarshalPKIXPublicKey(&k.PublicKey)
	if err != nil {
		panic(err)
	}
	return &Device{Key: k, SPKI: spki, ID: sha256.Sum256(spki)}
}

// Chain is the device's key-attestation chain, leaf first, for the
// challenge c (attest.RegisterChallenge), as a locked Pixel with verified
// boot, this month's patches and Niko (io.niko, versionCode version, the
// oss signature) would give it at now.
func (ca *CA) Chain(d *Device, c []byte, version int64, now time.Time) [][]byte {
	from, to := now.Add(-24*time.Hour), now.Add(29*24*time.Hour)
	levels := []struct {
		name pkix.Name
		key  *ecdsa.PrivateKey
		pub  *ecdsa.PublicKey
		ext  []pkix.Extension
		from time.Time
		to   time.Time
	}{
		{name("CN", "Test Attestation Root"), ca.root, &ca.root.PublicKey, nil, ca.rootCert.NotBefore, ca.rootCert.NotAfter},
		{name("CN", "Droid CA2", "O", "Google LLC"), ca.ca2, &ca.ca2.PublicKey, nil, from, to},
		{name("O", "Google LLC", "CN", "Droid CA3"), ca.ca3, &ca.ca3.PublicKey, nil, from, to},
		{name("O", "TEE", "CN", "25f2f99a7bc98eaec6fcab92601ea8b0"), ca.att, &ca.att.PublicKey, nil, from, to},
		{name("CN", "Android Keystore Key"), nil, &d.Key.PublicKey,
			[]pkix.Extension{{Id: oidKeyDescription, Value: keyDescription(c, version, now)}}, time.Unix(0, 0), time.Date(2048, 1, 1, 0, 0, 0, 0, time.UTC)},
	}
	out := make([][]byte, len(levels))
	parent := ca.rootCert
	parentKey := ca.root
	out[len(levels)-1] = ca.rootCert.Raw
	for i := 1; i < len(levels); i++ {
		l := levels[i]
		tmpl := &x509.Certificate{SerialNumber: big.NewInt(int64(0x7001 + i)), Subject: l.name, NotBefore: l.from, NotAfter: l.to,
			ExtraExtensions: l.ext, BasicConstraintsValid: true, IsCA: i != len(levels)-1}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, l.pub, parentKey)
		if err != nil {
			panic(err)
		}
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			panic(err)
		}
		out[len(levels)-1-i] = der
		parent, parentKey = cert, l.key
	}
	return out
}

// Frame is the device's proof frame (spec §4.2) for a nonce, a node and a
// binding.
func (d *Device) Frame(nonce [32]byte, nodeID [16]byte, binding [32]byte) []byte {
	h := sha256.Sum256(attest.ProofMessage(nonce, nodeID, binding))
	sig, err := ecdsa.SignASN1(rand.Reader, d.Key, h[:])
	if err != nil {
		panic(err)
	}
	b, err := attest.AppendFrame(nil, attest.Frame{KeyID: d.ID, Sig: sig})
	if err != nil {
		panic(err)
	}
	return b
}

func newKey() *ecdsa.PrivateKey {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		panic(err)
	}
	return k
}

func name(pairs ...string) pkix.Name {
	oids := map[string]asn1.ObjectIdentifier{"CN": oidCommonName, "O": oidOrganization}
	var n pkix.Name
	for i := 0; i+1 < len(pairs); i += 2 {
		n.ExtraNames = append(n.ExtraNames, pkix.AttributeTypeAndValue{Type: oids[pairs[i]], Value: pairs[i+1]})
	}
	return n
}

// keyDescription is KeyMint 4.0's, TEE: an EC P-256 signing key made in
// the TEE for challenge c, io.niko at version under Niko's signature,
// verified boot on a locked device, the patches of now's month.
func keyDescription(c []byte, version int64, now time.Time) []byte {
	const tee = 1
	ym := int64(now.Year()*100 + int(now.Month()))
	appID := seq(set(seq(oct([]byte("io.niko")), integer(version))), set(oct(NikoDigest[:])))
	rot := seq(oct(make([]byte, 32)), boolean(true), enum(0), oct(make([]byte, 32)))
	sw := seq(exp(709, oct(appID)))
	hw := seq(
		exp(1, set(integer(2), integer(3))),
		exp(2, integer(3)),
		exp(3, integer(256)),
		exp(5, set(integer(4))),
		exp(10, integer(1)),
		exp(503, []byte{0x05, 0x00}),
		exp(702, integer(0)),
		exp(704, rot),
		exp(705, integer(160000)),
		exp(706, integer(ym)),
		exp(718, integer(ym*100+5)),
		exp(719, integer(ym*100+5)),
	)
	return seq(integer(400), enum(tee), integer(400), enum(tee), oct(c), oct(nil), sw, hw)
}

// A DER encoder for what encoding/asn1 does not write: the tags of an
// AuthorizationList go up to 724.

func tlv(class int, constructed bool, tag int, body ...[]byte) []byte {
	b0 := byte(class << 6)
	if constructed {
		b0 |= 0x20
	}
	var out []byte
	if tag < 31 {
		out = []byte{b0 | byte(tag)}
	} else {
		out = []byte{b0 | 0x1f}
		var groups []byte
		for t := tag; t > 0; t >>= 7 {
			groups = append([]byte{byte(t & 0x7f)}, groups...)
		}
		for i := range groups[:len(groups)-1] {
			groups[i] |= 0x80
		}
		out = append(out, groups...)
	}
	n := 0
	for _, b := range body {
		n += len(b)
	}
	switch {
	case n < 0x80:
		out = append(out, byte(n))
	case n < 0x100:
		out = append(out, 0x81, byte(n))
	default:
		out = append(out, 0x82, byte(n>>8), byte(n))
	}
	for _, b := range body {
		out = append(out, b...)
	}
	return out
}

func seq(b ...[]byte) []byte       { return tlv(0, true, 16, b...) }
func set(b ...[]byte) []byte       { return tlv(0, true, 17, b...) }
func oct(b []byte) []byte          { return tlv(0, false, 4, b) }
func integer(v int64) []byte       { return tlv(0, false, 2, intBytes(v)) }
func enum(v int64) []byte          { return tlv(0, false, 10, intBytes(v)) }
func exp(tag int, b []byte) []byte { return tlv(2, true, tag, b) }

func boolean(v bool) []byte {
	if v {
		return tlv(0, false, 1, []byte{0xff})
	}
	return tlv(0, false, 1, []byte{0})
}

// intBytes is v >= 0 in DER's minimal two's complement.
func intBytes(v int64) []byte {
	if v == 0 {
		return []byte{0}
	}
	b := big.NewInt(v).Bytes()
	if b[0]&0x80 != 0 {
		b = append([]byte{0}, b...)
	}
	return b
}
