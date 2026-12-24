package attest

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"fmt"
	"strings"
	"time"
)

// MaxChain is the most certificates a registration may carry (spec §3.4).
const MaxChain = 10

var (
	oidKeyDescription = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 11129, 2, 1, 17}
	oidProvisioning   = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 11129, 2, 1, 30}
	oidCommonName     = asn1.ObjectIdentifier{2, 5, 4, 3}
	oidSerialNumber   = asn1.ObjectIdentifier{2, 5, 4, 5}
	oidOrganization   = asn1.ObjectIdentifier{2, 5, 4, 10}
	errParams         = errors.New("attest: bad parameters")
)

// Level is where the attested key lives.
type Level string

// The levels a verdict may carry; Software is always refused.
const (
	LevelTEE       Level = "tee"
	LevelStrongBox Level = "strongbox"
)

// BootKey is a verified-boot key the administrator accepts for a device
// that boots an OS signed with its owner's key (SelfSigned, spec §3.5
// item 9): GrapheneOS and the like.
type BootKey struct {
	// SHA256 is the SHA-256 of the AVB public key, as GrapheneOS publishes
	// it and as the attestation's verifiedBootKey carries it.
	SHA256 [32]byte
	Name   string // shown in the verdict; may be empty
}

// Params are what the caller decides; Verify reads no clock, file or
// network of its own.
type Params struct {
	Now   time.Time
	Roots *Roots // GoogleRoots(), or a test CA
	// Revocations is Google's status list; nil while the node has never
	// fetched one, which refuses everything (ReasonRevocationList).
	Revocations *RevocationList
	// Challenges are the values the leaf's attestationChallenge may
	// equal: c of RegisterChallenge for the device's outstanding challenge
	// under each accepted sub.pin binding (32 bytes each; Google's sample
	// chains carry other lengths, hence a slice).
	Challenges     [][]byte
	RKPOnly        bool
	PatchAgeMonths int // 1-36
	BootKeys       []BootKey
	Package        string // io.niko
	MinVersion     int64  // the lowest versionCode accepted
	// SigningCerts are the SHA-256 digests of the app's signing
	// certificates, one per build channel.
	SigningCerts [][32]byte
}

func (p *Params) check() error {
	switch {
	case p.Now.IsZero():
		return fmt.Errorf("%w: no time", errParams)
	case p.Roots == nil || len(p.Roots.keys) == 0:
		return fmt.Errorf("%w: no roots", errParams)
	case p.PatchAgeMonths < 1 || p.PatchAgeMonths > 36:
		return fmt.Errorf("%w: patch age %d months, not 1-36", errParams, p.PatchAgeMonths)
	case len(p.Challenges) == 0:
		return fmt.Errorf("%w: no challenge", errParams)
	case p.Package == "":
		return fmt.Errorf("%w: no package", errParams)
	case len(p.SigningCerts) == 0:
		return fmt.Errorf("%w: no signing certificate", errParams)
	}
	return nil
}

// Verdict is what a node keeps of a registration that passed (spec §3.7).
type Verdict struct {
	Level Level
	RKP   bool // the chain is a Remote Key Provisioning one; else factory
	// OSPatchLevel is YYYYMM and VendorPatchLevel YYYYMMDD (or YYYYMM on
	// some devices), as the certificate carries them.
	OSPatchLevel     int64
	VendorPatchLevel int64
	// Boot is "verified", or for a SelfSigned boot the Name of the
	// administrator's key that matched (its hex SHA-256 if unnamed).
	Boot    string
	BootKey [32]byte // the matched key; zero for "verified"
	SPKI    []byte   // the attested key, DER SubjectPublicKeyInfo, ECDSA P-256
	KeyID   [32]byte // SHA-256 of SPKI: the key_id of the proof frame
	// Created is when the certificate says the key was made; zero when it
	// says nothing of use. It decides nothing (spec §3.5): the OS writes
	// it, by the phone's clock, unless CreatedTEE.
	Created    time.Time
	CreatedTEE bool
}

// Verify checks a registration's chain, DER certificates from the leaf to
// the root, by spec §3.5. It returns a Verdict, or a *Refusal naming the
// first check that failed in the spec's order, or another error when p
// itself is unusable (a caller's bug, not the device's).
func Verify(chain [][]byte, p *Params) (*Verdict, error) {
	if err := p.check(); err != nil {
		return nil, err
	}
	// Item 13 first: without the list no chain can pass item 2, and the
	// device should hear the node's problem, not a guess about its own.
	if p.Revocations == nil || p.Revocations.entries == nil {
		return nil, refuse(ReasonRevocationList, "no revocation list yet")
	}
	certs, rkp, err := verifyChain(chain, p)
	if err != nil {
		return nil, err
	}
	for _, c := range certs {
		if p.Revocations.Revoked(c.SerialNumber) {
			return nil, refuse(ReasonRevoked, "a certificate of the chain is on the revocation list")
		}
	}
	kd, err := keyDescriptionOf(certs)
	if err != nil {
		return nil, err
	}
	v := &Verdict{RKP: rkp}
	if !knownVersion(kd.attestationVersion) {
		return nil, refuse(ReasonVersion, fmt.Sprintf("attestation version %d", kd.attestationVersion))
	}
	if v.Level, err = checkLevel(kd, certs, rkp); err != nil {
		return nil, err
	}
	if !challengeOK(kd.challenge, p.Challenges) {
		return nil, refuse(ReasonChallenge, "attestationChallenge is not the expected value")
	}
	if err := checkKey(kd, certs[0]); err != nil {
		return nil, err
	}
	if err := checkApp(kd, p); err != nil {
		return nil, err
	}
	if v.Boot, v.BootKey, err = checkBoot(kd, p.BootKeys); err != nil {
		return nil, err
	}
	if v.OSPatchLevel, v.VendorPatchLevel, err = checkPatch(kd, p.Now, p.PatchAgeMonths); err != nil {
		return nil, err
	}
	if p.RKPOnly && !rkp {
		return nil, refuse(ReasonRKP, "a factory chain, and only RKP chains are accepted")
	}
	if rkp {
		if err := checkLost(certs[1], v.Level); err != nil {
			return nil, err
		}
	}
	// Item 14, last in the spec's order: a leaf that carries the phone's
	// identifiers is not Niko's (it never asks for them), and its chain
	// would take them to the relays (§3.7).
	for _, l := range []*authList{&kd.sw, &kd.hw} {
		if l.idTag != 0 {
			return nil, refuse(ReasonExtension, fmt.Sprintf("device ID attestation (tag %d)", l.idTag))
		}
	}
	if v.CreatedTEE = kd.hw.created > 0; v.CreatedTEE {
		v.Created = time.UnixMilli(kd.hw.created)
	} else if kd.sw.created > 0 {
		v.Created = time.UnixMilli(kd.sw.created)
	}
	v.SPKI = bytes.Clone(certs[0].RawSubjectPublicKeyInfo)
	v.KeyID = sha256.Sum256(v.SPKI)
	return v, nil
}

// verifyChain is item 1. The chain's kind is read from the certificate
// right under the root, which Google's root signed, never from what the
// leaf says: CN=Droid CA2, O=Google LLC is an RKP chain of exactly five
// certificates (leaf, attestation key, Droid CA3, Droid CA2, root),
// SERIALNUMBER a factory chain of exactly four (leaf, attestation key,
// intermediate, root), as KeyAttestationCertPath.kt and every sample
// chain have it. Droid CA2 sits under both roots: the 2026 chains under
// Key Attestation CA1 have it there too, with Droid CA3 below it. Signatures are checked with the issuer's key alone, as
// Google's library does: factory attestation-key certificates may say
// CA:FALSE (walleye's and the Xperia 10 III's do) and still sign the leaf.
func verifyChain(chain [][]byte, p *Params) (certs []*x509.Certificate, rkp bool, err error) {
	if len(chain) == 0 || len(chain) > MaxChain {
		return nil, false, refuse(ReasonChain, fmt.Sprintf("%d certificates", len(chain)))
	}
	certs = make([]*x509.Certificate, len(chain))
	for i, der := range chain {
		if certs[i], err = x509.ParseCertificate(der); err != nil {
			return nil, false, refuse(ReasonChain, fmt.Sprintf("certificate %d does not parse", i))
		}
	}
	n := len(certs)
	if n < 2 {
		return nil, false, refuse(ReasonChain, "no root")
	}
	anchor := p.Roots.match(certs[n-1])
	if anchor == nil {
		return nil, false, refuse(ReasonChain, "the root's key is not a known root")
	}
	top := certs[n-2]
	isRKP := attrIs(top.Subject, oidCommonName, "Droid CA2") && attrIs(top.Subject, oidOrganization, "Google LLC")
	isFactory := len(attrs(top.Subject, oidSerialNumber)) > 0
	// A name that is both is held to both lengths, which no chain has.
	switch {
	case isRKP && n != 5:
		return nil, false, refuse(ReasonChain, fmt.Sprintf("an RKP chain of %d certificates, not 5", n))
	case isFactory && n != 4:
		return nil, false, refuse(ReasonChain, fmt.Sprintf("a factory chain of %d certificates, not 4", n))
	case !isRKP && !isFactory:
		return nil, false, refuse(ReasonChain, "the intermediate is neither RKP nor factory")
	}
	for i := 0; i < n-1; i++ {
		c, issuer := certs[i], certs[i+1]
		if i == n-2 {
			issuer = anchor // the same key; the embedded certificate is the one trusted
		}
		if !bytes.Equal(c.RawIssuer, certs[i+1].RawSubject) {
			return nil, false, refuse(ReasonChain, fmt.Sprintf("certificate %d: issuer is not the next subject", i))
		}
		if err := issuer.CheckSignature(c.SignatureAlgorithm, c.RawTBSCertificate, c.Signature); err != nil {
			return nil, false, refuse(ReasonChain, fmt.Sprintf("certificate %d: signature", i))
		}
	}
	// Validity: RKP certificates live days to weeks so that a compromise
	// ends soon, and their dates are checked; factory ones cannot be
	// rotated and stay good expired until revoked (Google's page, "Expired
	// factory keys"). The leaf's dates come from the keystore, and the
	// root is trusted for its key, not its certificate: neither is read.
	if isRKP {
		for i := 1; i < n-1; i++ {
			if p.Now.Before(certs[i].NotBefore) || p.Now.After(certs[i].NotAfter) {
				return nil, false, refuse(ReasonChain, fmt.Sprintf("certificate %d: outside its validity", i))
			}
		}
	}
	return certs, isRKP, nil
}

// attrs are the values of one attribute type in a name, whatever their
// order: the RKP attestation key's subject was CN, O in 2024 and O, CN in
// 2026.
func attrs(n pkix.Name, oid asn1.ObjectIdentifier) []string {
	var out []string
	for _, a := range n.Names {
		if a.Type.Equal(oid) {
			s, _ := a.Value.(string)
			out = append(out, s)
		}
	}
	return out
}

// attrIs says whether the name holds exactly one attribute of the type,
// with this value.
func attrIs(n pkix.Name, oid asn1.ObjectIdentifier, v string) bool {
	a := attrs(n, oid)
	return len(a) == 1 && a[0] == v
}

// keyDescriptionOf is item 3: the extension in the leaf and in no other
// certificate. Google trusts only the occurrence nearest the root; with
// the chain's length fixed by item 1, one occurrence, in the leaf, is the
// same rule and leaves nothing to choose.
func keyDescriptionOf(certs []*x509.Certificate) (*keyDescription, error) {
	var ext []byte
	for i, c := range certs {
		for _, e := range c.Extensions {
			if !e.Id.Equal(oidKeyDescription) {
				continue
			}
			if i != 0 {
				return nil, refuse(ReasonExtension, fmt.Sprintf("a key description in certificate %d", i))
			}
			ext = e.Value // x509 refuses a certificate with an extension twice
		}
	}
	if ext == nil {
		return nil, refuse(ReasonExtension, "no key description in the leaf")
	}
	kd, err := parseKeyDescription(ext)
	if err != nil {
		return nil, refuse(ReasonExtension, "the key description does not parse")
	}
	return kd, nil
}

// knownVersion is item 4: 3 and 4 (Keymaster 4.0, 4.1), 100 and above
// (KeyMint 1.0-5.0 are 100-500; a later KeyMint goes on in hundreds and
// is read by the fields known here). Below 3 there is no
// vendorPatchLevel.
func knownVersion(v int64) bool { return v == 3 || v == 4 || v >= 100 }

// checkLevel is item 5: both levels equal, TEE or StrongBox, and what the
// chain says of the attestation key agrees. The last part is not in the
// spec; it is Google's SecurityLevelConstraint.MATCHES_CERTIFICATE, the
// working half of item 12's key 4, which no real RKP chain carries: the
// RKP server names the attestation key's home in its certificate's O
// (TEE or StrongBox), a factory StrongBox chain says StrongBox in a
// subject attribute, and a TEE must not pass as StrongBox.
func checkLevel(kd *keyDescription, certs []*x509.Certificate, rkp bool) (Level, error) {
	if kd.attestationLevel != kd.keyMintLevel {
		return "", refuse(ReasonLevel, "attestation and KeyMint levels differ")
	}
	var lv Level
	switch kd.attestationLevel {
	case levelTEE:
		lv = LevelTEE
	case levelStrongBox:
		lv = LevelStrongBox
	default:
		return "", refuse(ReasonLevel, fmt.Sprintf("security level %d", kd.attestationLevel))
	}
	if rkp {
		var claim Level
		switch o := attrs(certs[1].Subject, oidOrganization); {
		case len(o) == 1 && o[0] == "TEE":
			claim = LevelTEE
		case len(o) == 1 && o[0] == "StrongBox":
			claim = LevelStrongBox
		}
		if claim != lv {
			return "", refuse(ReasonLevel, "the RKP attestation key's certificate names another level")
		}
		return lv, nil
	}
	strongbox := false
	for _, c := range certs[1:3] {
		for _, a := range c.Subject.Names {
			if s, ok := a.Value.(string); ok && strings.Contains(strings.ToLower(s), "strongbox") {
				strongbox = true
			}
		}
	}
	if strongbox != (lv == LevelStrongBox) {
		return "", refuse(ReasonLevel, "the factory chain names another level")
	}
	return lv, nil
}

func challengeOK(got []byte, want [][]byte) bool {
	ok := 0
	for _, w := range want {
		if len(w) > 0 {
			ok |= subtle.ConstantTimeCompare(got, w)
		}
	}
	return ok == 1
}

// checkKey is item 7, from hardwareEnforced: an EC P-256 signing key the
// hardware generated. The leaf's own key must be that too: it is the key
// every proof is checked with.
func checkKey(kd *keyDescription, leaf *x509.Certificate) error {
	hw := &kd.hw
	switch {
	case !hw.has[tagAlgorithm] || hw.algorithm != algorithmEC:
		return refuse(ReasonKey, "not an EC key")
	case !hw.has[tagECCurve] || hw.ecCurve != curveP256:
		return refuse(ReasonKey, "not P-256")
	case !hw.has[tagOrigin] || hw.origin != originGenerate:
		return refuse(ReasonKey, "not generated in hardware")
	}
	sign := false
	for _, p := range hw.purposes {
		sign = sign || p == purposeSign
	}
	if !sign {
		return refuse(ReasonKey, "no SIGN purpose")
	}
	pub, ok := leaf.PublicKey.(*ecdsa.PublicKey)
	if !ok || pub.Curve != elliptic.P256() {
		return refuse(ReasonKey, "the leaf's key is not ECDSA P-256")
	}
	return nil
}

// checkApp is item 8: exactly one package, ours, not older than the
// minimum, and exactly one signing-certificate digest, one of ours.
func checkApp(kd *keyDescription, p *Params) error {
	raw, ok := kd.appIDOf()
	if !ok {
		return refuse(ReasonApp, "no attestationApplicationId, or two that differ")
	}
	id, err := parseAppID(raw)
	if err != nil {
		return refuse(ReasonApp, "attestationApplicationId does not parse")
	}
	if len(id.packages) != 1 {
		return refuse(ReasonApp, fmt.Sprintf("%d packages", len(id.packages)))
	}
	if string(id.packages[0].name) != p.Package {
		return refuse(ReasonApp, "another package")
	}
	if id.packages[0].version < p.MinVersion {
		return refuse(ReasonApp, "the app is older than the minimum")
	}
	if len(id.signatures) != 1 {
		return refuse(ReasonApp, fmt.Sprintf("%d signing certificates", len(id.signatures)))
	}
	for _, want := range p.SigningCerts {
		if subtle.ConstantTimeCompare(id.signatures[0], want[:]) == 1 {
			return nil
		}
	}
	return refuse(ReasonApp, "an unknown signing certificate")
}

// checkBoot is item 9, rootOfTrust from hardwareEnforced: locked, and
// Verified or SelfSigned under one of the administrator's keys.
//
// verifiedBootKey is 32 bytes on every sample: the SHA-256 of the AVB key,
// which KeyMint computes when the bootloader hands it the key itself
// (longer than 32 bytes). Should a device write the key unhashed, its
// SHA-256 is what is compared; a field of 32 bytes is compared as it is.
func checkBoot(kd *keyDescription, keys []BootKey) (string, [32]byte, error) {
	var zero [32]byte
	rot := kd.hw.rootOfTrust
	switch {
	case rot == nil:
		return "", zero, refuse(ReasonBoot, "no rootOfTrust in hardwareEnforced")
	case !rot.deviceLocked:
		return "", zero, refuse(ReasonBoot, "bootloader unlocked")
	case rot.verifiedBootState == bootVerified:
		return "verified", zero, nil
	case rot.verifiedBootState != bootSelfSigned:
		return "", zero, refuse(ReasonBoot, fmt.Sprintf("verified boot state %d", rot.verifiedBootState))
	}
	var got [32]byte
	switch k := rot.verifiedBootKey; {
	case len(k) == 32:
		copy(got[:], k)
	case len(k) > 32:
		got = sha256.Sum256(k)
	default:
		return "", zero, refuse(ReasonBoot, "self-signed with no boot key")
	}
	for _, bk := range keys {
		if subtle.ConstantTimeCompare(got[:], bk.SHA256[:]) == 1 {
			name := bk.Name
			if name == "" {
				name = fmt.Sprintf("%x", bk.SHA256)
			}
			return name, bk.SHA256, nil
		}
	}
	return "", zero, refuse(ReasonBoot, "self-signed with a key the administrator did not add")
}

// checkPatch is item 10: osPatchLevel and vendorPatchLevel from
// hardwareEnforced, each no more than ageMonths months before now's
// month. The spec has osPatchLevel as YYYYMM and vendorPatchLevel as
// YYYYMMDD; Google's samples have a vendorPatchLevel of 201809 (Pixel 3,
// TEE), so either length is read for either, as Google's library does,
// and only the month counts.
func checkPatch(kd *keyDescription, now time.Time, ageMonths int) (int64, int64, error) {
	hw := &kd.hw
	if !hw.has[tagOSPatchLevel] || !hw.has[tagVendorPatchLevel] {
		return 0, 0, refuse(ReasonPatch, "no osPatchLevel or vendorPatchLevel in hardwareEnforced")
	}
	now = now.UTC()
	oldest := now.Year()*12 + int(now.Month()) - 1 - ageMonths
	for _, v := range []int64{hw.osPatchLevel, hw.vendorPatchLevel} {
		m, ok := patchMonth(v)
		if !ok {
			return 0, 0, refuse(ReasonPatch, fmt.Sprintf("patch level %d is not a date", v))
		}
		if m < oldest {
			return 0, 0, refuse(ReasonPatch, fmt.Sprintf("patch level %d older than %d months", v, ageMonths))
		}
	}
	return hw.osPatchLevel, hw.vendorPatchLevel, nil
}

// PatchesFresh is item 10 again for a verdict a node kept: both levels are
// dates, none more than ageMonths months before now's month. The node asks
// it of a stored verdict when the administrator lowers the age after the
// registration (status 0x03, spec §4.2), and as the days pass.
func PatchesFresh(osPatch, vendorPatch int64, now time.Time, ageMonths int) bool {
	now = now.UTC()
	oldest := now.Year()*12 + int(now.Month()) - 1 - ageMonths
	for _, v := range []int64{osPatch, vendorPatch} {
		if m, ok := patchMonth(v); !ok || m < oldest {
			return false
		}
	}
	return true
}

// patchMonth is a patch level's year*12+month-1, from YYYYMM or YYYYMMDD
// (day 00-31: some bootloaders write 00).
func patchMonth(v int64) (int, bool) {
	switch {
	case v >= 200001 && v <= 999912:
	case v >= 20000100 && v <= 99991231:
		if v%100 > 31 {
			return 0, false
		}
		v /= 100
	default:
		return 0, false
	}
	y, m := int(v/100), int(v%100)
	if m < 1 || m > 12 {
		return 0, false
	}
	return y*12 + m - 1, true
}

// checkLost is item 12, read from the RKP attestation-key certificate
// (cert[1]) only: the RKP server signed it, while a leaked factory key
// could write anything into a leaf. Key 6 true is a lost device; key 4,
// when present, must name the level the key description claims. Both
// keys are optional in practice: no sample chain carries either, and
// Google's library reads neither (it parses key 1 only, and skips the
// extension when it does not parse). An extension that does not parse is
// refused here: it is the RKP server's, so a broken one is not noise.
func checkLost(attestKey *x509.Certificate, lv Level) error {
	for _, e := range attestKey.Extensions {
		if !e.Id.Equal(oidProvisioning) {
			continue
		}
		pi, err := parseProvisioningInfo(e.Value)
		if err != nil {
			return refuse(ReasonLost, "the provisioning info does not parse")
		}
		if pi.lost {
			return refuse(ReasonLost, "the device is marked lost")
		}
		if pi.hasEntity {
			want := "TEE"
			if lv == LevelStrongBox {
				want = "STRONG_BOX"
			}
			if pi.entity != want {
				return refuse(ReasonLost, "the provisioning info names another level")
			}
		}
	}
	return nil
}
