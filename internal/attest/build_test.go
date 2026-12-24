package attest

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"math/big"
	"strings"
	"sync"
	"testing"
	"time"
)

// A DER encoder for the tests' key descriptions: the tags of an
// AuthorizationList go up to 724, past what encoding/asn1 and cryptobyte
// write.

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

func dSeq(b ...[]byte) []byte       { return tlv(classUniversal, true, tagSequence, b...) }
func dSet(b ...[]byte) []byte       { return tlv(classUniversal, true, tagSet, b...) }
func dOct(b []byte) []byte          { return tlv(classUniversal, false, tagOctetString, b) }
func dBool(v byte) []byte           { return tlv(classUniversal, false, tagBoolean, []byte{v}) }
func dInt(v int64) []byte           { return tlv(classUniversal, false, tagInteger, intBytes(v)) }
func dEnum(v int64) []byte          { return tlv(classUniversal, false, tagEnumerated, intBytes(v)) }
func dNull() []byte                 { return []byte{0x05, 0x00} }
func dExp(tag int, b []byte) []byte { return tlv(classContext, true, tag, b) }

func intBytes(v int64) []byte {
	b := big.NewInt(v).Bytes()
	if v == 0 {
		return []byte{0}
	}
	if v > 0 {
		if b[0]&0x80 != 0 {
			b = append([]byte{0}, b...)
		}
		return b
	}
	// two's complement, minimal
	out := make([]byte, 8)
	for i := range 8 {
		out[7-i] = byte(v >> (8 * i))
	}
	for len(out) > 1 && out[0] == 0xff && out[1]&0x80 != 0 {
		out = out[1:]
	}
	return out
}

// authEntry is one [tag] EXPLICIT element; val is what is inside.
type authEntry struct {
	tag int
	val []byte
}

// kdSpec is a KeyDescription to encode.
type kdSpec struct {
	version, attLevel, kmVersion, kmLevel int64
	challenge                             []byte
	sw, hw                                []authEntry
	trailing                              [][]byte // elements after the eighth
}

func (k *kdSpec) encode() []byte {
	list := func(es []authEntry) []byte {
		var parts [][]byte
		for _, e := range es {
			if e.tag < 0 { // a raw element, not [n] EXPLICIT
				parts = append(parts, e.val)
				continue
			}
			parts = append(parts, dExp(e.tag, e.val))
		}
		return dSeq(parts...)
	}
	parts := [][]byte{dInt(k.version), dEnum(k.attLevel), dInt(k.kmVersion), dEnum(k.kmLevel),
		dOct(k.challenge), dOct(nil), list(k.sw), list(k.hw)}
	return dSeq(append(parts, k.trailing...)...)
}

func setEntry(es []authEntry, tag int, val []byte) []authEntry {
	for i := range es {
		if es[i].tag == tag {
			es[i].val = val
			return es
		}
	}
	return append(es, authEntry{tag, val})
}

func delEntry(es []authEntry, tag int) []authEntry {
	var out []authEntry
	for _, e := range es {
		if e.tag != tag {
			out = append(out, e)
		}
	}
	return out
}

// The fixtures of the synthetic chain.
var (
	testNow      = time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	nikoDigest   = mustHex32("f4ac83655f2e6be36235706303bc4e4a1dd7bb36fcc2285dc526f9df5636c13f")
	grapheneKey  = mustHex32("096b8bd6d44527a24ac1564b308839f67e78202185cbff9cfdcb10e63250bc5e") // Pixel 8a, grapheneos.org/install/cli
	testNodeID   = [16]byte{0xa0, 0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xa8, 0xa9, 0xaa, 0xab, 0xac, 0xad, 0xae, 0xaf}
	testSubPin   = [32]byte{0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33}
	testCall     = [32]byte{0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48, 0x49, 0x4a, 0x4b, 0x4c, 0x4d, 0x4e, 0x4f, 0x50, 0x51, 0x52, 0x53, 0x54, 0x55, 0x56, 0x57, 0x58, 0x59, 0x5a, 0x5b, 0x5c, 0x5d, 0x5e, 0x5f}
	testChalOnce sync.Once
	testChal     [32]byte
)

func mustHex32(s string) [32]byte {
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != 32 {
		panic(s)
	}
	return [32]byte(b)
}

// theChallenge is c for testCall, testNodeID and testSubPin: the value
// the spec's third vector pins.
func theChallenge() []byte {
	testChalOnce.Do(func() {
		b, err := Binding(BindingRegister, [][32]byte{testSubPin})
		if err != nil {
			panic(err)
		}
		testChal = RegisterChallenge(testCall, testNodeID, b)
	})
	return testChal[:]
}

func appIDDER(pkgs []packageInfo, sigs ...[]byte) []byte {
	var p, s [][]byte
	for _, pi := range pkgs {
		p = append(p, dSeq(dOct(pi.name), dInt(pi.version)))
	}
	for _, d := range sigs {
		s = append(s, dOct(d))
	}
	return dSeq(dSet(p...), dSet(s...))
}

func rotDER(key []byte, locked byte, state int64) []byte {
	return dSeq(dOct(key), dBool(locked), dEnum(state), dOct(make([]byte, 32)))
}

// goodKD is the key description of a device that passes: KeyMint 4.0,
// TEE, the test challenge, an EC P-256 signing key, io.niko 100 under
// Niko's signing certificate, Verified and locked, December 2026 patches.
func goodKD() *kdSpec {
	return &kdSpec{
		version: 400, attLevel: levelTEE, kmVersion: 400, kmLevel: levelTEE,
		challenge: theChallenge(),
		sw: []authEntry{
			{701, dInt(1765000000000)}, // creationDateTime, decides nothing
			{709, dOct(appIDDER([]packageInfo{{[]byte("io.niko"), 100}}, nikoDigest[:]))},
			{724, dOct(make([]byte, 32))}, // moduleHash, unread
		},
		hw: []authEntry{
			{1, dSet(dInt(2), dInt(3))},
			{2, dInt(3)},
			{3, dInt(256)}, // keySize, unread
			{5, dSet(dInt(4))},
			{10, dInt(1)},
			{503, dNull()},
			{702, dInt(0)},
			{704, rotDER(make([]byte, 32), 0xff, 0)},
			{705, dInt(160000)},
			{706, dInt(202611)},
			{718, dInt(20261105)},
			{719, dInt(20261105)},
		},
	}
}

// keys are made once: P-256 throughout, so a chain costs microseconds.
type testKeys struct {
	root, other, top, ca3, attest, leaf *ecdsa.PrivateKey
}

var keysOnce = sync.OnceValue(func() *testKeys {
	g := func() *ecdsa.PrivateKey {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			panic(err)
		}
		return k
	}
	return &testKeys{root: g(), other: g(), top: g(), ca3: g(), attest: g(), leaf: g()}
})

func name(pairs ...string) pkix.Name {
	oids := map[string]asn1.ObjectIdentifier{"CN": oidCommonName, "O": oidOrganization, "SERIALNUMBER": oidSerialNumber,
		"OU": {2, 5, 4, 11}, "C": {2, 5, 4, 6}, "title": {2, 5, 4, 12}}
	var n pkix.Name
	for i := 0; i < len(pairs); i += 2 {
		n.ExtraNames = append(n.ExtraNames, pkix.AttributeTypeAndValue{Type: oids[pairs[i]], Value: pairs[i+1]})
	}
	return n
}

// level is one certificate of a synthetic chain, from the root down.
type level struct {
	name     pkix.Name
	key      *ecdsa.PrivateKey
	pub      crypto.PublicKey // the certified key; key's when nil
	serial   int64
	from, to time.Time
	exts     []pkix.Extension
	signer   *ecdsa.PrivateKey // overrides the issuer's key (a bad signature)
	issuer   *pkix.Name        // overrides the issuer's name (broken chaining)
}

// tchain is a synthetic chain to tweak before build: RKP of five
// certificates by default, factory of four with factoryChain.
type tchain struct {
	levels []level // root first
	kd     *kdSpec
	kdAt   []int // leaf-first indices that carry the key description; {0}
	leafAt int   // index in levels of the leaf
}

const (
	serialRoot   = 0x7001
	serialTop    = 0x7002
	serialCA3    = 0x7003
	serialAttest = 0x7004
)

func rkpChain() *tchain {
	k := keysOnce()
	from, to := testNow.Add(-24*time.Hour), testNow.Add(29*24*time.Hour)
	return &tchain{
		levels: []level{
			{name: name("CN", "Test Attestation Root"), key: k.root, serial: serialRoot, from: testNow.AddDate(-1, 0, 0), to: testNow.AddDate(10, 0, 0)},
			{name: name("CN", "Droid CA2", "O", "Google LLC"), key: k.top, serial: serialTop, from: testNow.AddDate(-1, 0, 0), to: testNow.AddDate(3, 0, 0)},
			{name: name("O", "Google LLC", "CN", "Droid CA3"), key: k.ca3, serial: serialCA3, from: from, to: testNow.AddDate(0, 2, 0)},
			{name: name("O", "TEE", "CN", "25f2f99a7bc98eaec6fcab92601ea8b0"), key: k.attest, serial: serialAttest, from: from, to: to,
				exts: []pkix.Extension{{Id: oidProvisioning, Value: []byte{0xa2, 0x01, 0x18, 0x20, 0x03, 0x66, 'G', 'o', 'o', 'g', 'l', 'e'}}}},
			{name: name("CN", "Android Keystore Key"), key: k.leaf, serial: 1, from: time.Unix(0, 0), to: time.Date(2048, 1, 1, 0, 0, 0, 0, time.UTC)},
		},
		kd:     goodKD(),
		kdAt:   []int{0},
		leafAt: 4,
	}
}

func factoryChain() *tchain {
	k := keysOnce()
	return &tchain{
		levels: []level{
			{name: name("SERIALNUMBER", "f92009e853b6b045"), key: k.root, serial: serialRoot, from: time.Date(2016, 5, 26, 0, 0, 0, 0, time.UTC), to: time.Date(2026, 5, 24, 0, 0, 0, 0, time.UTC)},
			{name: name("title", "TEE", "SERIALNUMBER", "e18c4f2ca699739a"), key: k.top, serial: serialTop, from: time.Date(2016, 5, 26, 0, 0, 0, 0, time.UTC), to: time.Date(2026, 5, 24, 0, 0, 0, 0, time.UTC)},
			{name: name("title", "TEE", "SERIALNUMBER", "a0b63a35743673b7"), key: k.attest, serial: serialAttest, from: time.Date(2018, 7, 20, 0, 0, 0, 0, time.UTC), to: time.Date(2026, 5, 24, 0, 0, 0, 0, time.UTC)},
			{name: name("CN", "Android Keystore Key"), key: k.leaf, serial: 1, from: time.Unix(0, 0), to: time.Date(2106, 2, 7, 0, 0, 0, 0, time.UTC)},
		},
		kd:     goodKD(),
		kdAt:   []int{0},
		leafAt: 3,
	}
}

// at is the level of a leaf-first index.
func (c *tchain) at(i int) *level { return &c.levels[len(c.levels)-1-i] }

func (c *tchain) roots() *Roots { return NewRoots(c.rootCert()) }

func (c *tchain) rootCert() *x509.Certificate {
	der := c.build(nil)
	cert, err := x509.ParseCertificate(der[len(der)-1])
	if err != nil {
		panic(err)
	}
	return cert
}

// build makes the DER chain, leaf first.
func (c *tchain) build(t *testing.T) [][]byte {
	if t != nil {
		t.Helper()
	}
	kdDER := c.kd.encode()
	var parent *x509.Certificate
	var parentKey *ecdsa.PrivateKey
	out := make([][]byte, len(c.levels))
	for i, l := range c.levels {
		exts := append([]pkix.Extension(nil), l.exts...)
		leafFirst := len(c.levels) - 1 - i
		for _, j := range c.kdAt {
			if j == leafFirst {
				exts = append(exts, pkix.Extension{Id: oidKeyDescription, Value: kdDER})
			}
		}
		tmpl := &x509.Certificate{SerialNumber: big.NewInt(l.serial), Subject: l.name, NotBefore: l.from, NotAfter: l.to,
			ExtraExtensions: exts, BasicConstraintsValid: true, IsCA: i != c.leafAt}
		pub := l.pub
		if pub == nil {
			pub = &l.key.PublicKey
		}
		par, signer := parent, parentKey
		if i == 0 {
			par, signer = tmpl, l.key
		}
		if l.issuer != nil {
			fake := *par
			fake.RawSubject = nil
			fake.Subject = *l.issuer
			fake.PublicKey = nil
			par = &fake
		}
		if l.signer != nil {
			signer = l.signer
			if l.issuer == nil {
				fake := *par
				fake.PublicKey = nil
				par = &fake
			}
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, par, pub, signer)
		if err != nil {
			panic(err)
		}
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			panic(err)
		}
		out[leafFirst] = der
		parent, parentKey = cert, l.key
	}
	return out
}

func goodParams(roots *Roots) *Params {
	empty, err := ParseRevocationList(strings.NewReader(`{"entries":{}}`))
	if err != nil {
		panic(err)
	}
	return &Params{
		Now: testNow, Roots: roots, Revocations: empty,
		Challenges:     [][]byte{theChallenge()},
		PatchAgeMonths: 12,
		Package:        "io.niko", MinVersion: 100,
		SigningCerts: [][32]byte{nikoDigest},
	}
}
