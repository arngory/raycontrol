package attest

import (
	"bytes"
	"errors"
	"fmt"
)

// KeyMint's values (hardware/interfaces/security/keymint/aidl, Tag.aidl,
// Algorithm.aidl, EcCurve.aidl, KeyPurpose.aidl, KeyOrigin.aidl).
const (
	tagPurpose          = 1
	tagAlgorithm        = 2
	tagECCurve          = 10
	tagCreationDateTime = 701
	tagOrigin           = 702
	tagRootOfTrust      = 704
	tagOSPatchLevel     = 706
	tagAppID            = 709
	tagVendorPatchLevel = 718

	algorithmEC    = 3
	curveP256      = 1
	purposeSign    = 2
	originGenerate = 0

	levelSoftware  = 0
	levelTEE       = 1
	levelStrongBox = 2

	bootVerified   = 0
	bootSelfSigned = 1
)

// Bounds on what one KeyDescription may hold. Real ones hold one purpose
// or two, one package and one digest (several only for apps sharing a
// UID); Google's library stops at 32 packages and 10 digests.
const (
	maxPurposes   = 16
	maxPackages   = 32
	maxSignatures = 10
	maxNameLen    = 256 // an Android package name is at most 255 bytes
	maxExtension  = 16 << 10
)

// keyDescription holds the fields of the KeyDescription (OID
// 1.3.6.1.4.1.11129.2.1.17) the checks of spec §3.5 read, nothing else.
type keyDescription struct {
	attestationVersion int64
	attestationLevel   int64
	keyMintVersion     int64
	keyMintLevel       int64
	challenge          []byte
	sw, hw             authList
}

// authList is an AuthorizationList cut down to the tags read here. has
// records which of them were present, as KeyMint omits a tag rather than
// writing a default.
type authList struct {
	has              map[int]bool
	purposes         []int64
	algorithm        int64
	ecCurve          int64
	origin           int64
	rootOfTrust      *rootOfTrust
	osPatchLevel     int64
	vendorPatchLevel int64
	appID            []byte // the DER inside the OCTET STRING, parsed by the app check
	created          int64  // creationDateTime, ms since 1970: 0 when absent or not readable, which refuses nothing
	idTag            int    // the first device ID attestation tag seen, 0 for none (spec §3.5 item 14)
}

// isIDTag reports whether tag is one of device ID attestation's: 710–717
// (brand, device, product, serial, IMEI, MEID, manufacturer, model) and
// 723 (second IMEI). Niko never asks for them (spec §3.5 item 14).
func isIDTag(tag int) bool { return tag >= 710 && tag <= 717 || tag == 723 }

type rootOfTrust struct {
	verifiedBootKey   []byte
	deviceLocked      bool
	verifiedBootState int64
}

type appID struct {
	packages   []packageInfo
	signatures [][]byte
}

type packageInfo struct {
	name    []byte
	version int64
}

// parseKeyDescription reads the extension's value. It refuses what is not
// DER of the schema in the parts it reads, a known tag twice in one list
// (which of two values would be meant is a guess), and anything over the
// bounds above; it steps over tags it does not know, so a KeyMint version
// newer than this code still parses (spec §3.5 item 4).
func parseKeyDescription(der []byte) (*keyDescription, error) {
	if len(der) > maxExtension {
		return nil, errors.New("key description too long")
	}
	top := derReader{der}
	seq, err := top.expect(tagSequence)
	if err != nil {
		return nil, err
	}
	if !top.empty() {
		return nil, errDER
	}
	r := derReader{seq}
	kd := &keyDescription{}
	if kd.attestationVersion, err = r.int64(tagInteger); err != nil {
		return nil, err
	}
	if kd.attestationLevel, err = r.int64(tagEnumerated); err != nil {
		return nil, err
	}
	if kd.keyMintVersion, err = r.int64(tagInteger); err != nil {
		return nil, err
	}
	if kd.keyMintLevel, err = r.int64(tagEnumerated); err != nil {
		return nil, err
	}
	if kd.challenge, err = r.expect(tagOctetString); err != nil {
		return nil, err
	}
	if _, err = r.expect(tagOctetString); err != nil { // uniqueId
		return nil, err
	}
	for _, l := range []*authList{&kd.sw, &kd.hw} {
		b, err := r.expect(tagSequence)
		if err != nil {
			return nil, err
		}
		if err := l.parse(b); err != nil {
			return nil, err
		}
	}
	// Elements after the eighth are left alone, as unknown tags are: a
	// later schema may append some.
	return kd, nil
}

func (l *authList) parse(b []byte) error {
	l.has = map[int]bool{}
	r := derReader{b}
	for !r.empty() {
		e, err := r.next()
		if err != nil {
			return err
		}
		if e.class != classContext {
			return errDER
		}
		switch e.tag {
		case tagPurpose, tagAlgorithm, tagECCurve, tagOrigin, tagRootOfTrust,
			tagOSPatchLevel, tagAppID, tagVendorPatchLevel:
		default:
			if isIDTag(e.tag) && l.idTag == 0 {
				l.idTag = e.tag
			}
			if e.tag == tagCreationDateTime && e.constructed && l.created == 0 {
				if ms, err := oneInt(e.body, tagInteger); err == nil && ms > 0 {
					l.created = ms
				}
			}
			continue
		}
		if !e.constructed { // every known tag is EXPLICIT
			return errDER
		}
		if l.has[e.tag] {
			return fmt.Errorf("tag %d twice in one authorization list", e.tag)
		}
		l.has[e.tag] = true
		switch e.tag {
		case tagPurpose:
			set, err := one(e.body, tagSet)
			if err != nil {
				return err
			}
			sr := derReader{set}
			for !sr.empty() {
				if len(l.purposes) == maxPurposes {
					return errors.New("too many purposes")
				}
				p, err := sr.int64(tagInteger)
				if err != nil {
					return err
				}
				l.purposes = append(l.purposes, p)
			}
		case tagAlgorithm:
			l.algorithm, err = oneInt(e.body, tagInteger)
		case tagECCurve:
			l.ecCurve, err = oneInt(e.body, tagInteger)
		case tagOrigin:
			l.origin, err = oneInt(e.body, tagInteger)
		case tagOSPatchLevel:
			l.osPatchLevel, err = oneInt(e.body, tagInteger)
		case tagVendorPatchLevel:
			l.vendorPatchLevel, err = oneInt(e.body, tagInteger)
		case tagAppID:
			l.appID, err = one(e.body, tagOctetString)
		case tagRootOfTrust:
			l.rootOfTrust, err = parseRootOfTrust(e.body)
		}
		if err != nil {
			return err
		}
	}
	return nil
}

// parseRootOfTrust reads RootOfTrust: verifiedBootKey, deviceLocked,
// verifiedBootState and, from attestation version 3, verifiedBootHash,
// which is not read.
func parseRootOfTrust(b []byte) (*rootOfTrust, error) {
	seq, err := one(b, tagSequence)
	if err != nil {
		return nil, err
	}
	r := derReader{seq}
	rot := &rootOfTrust{}
	if rot.verifiedBootKey, err = r.expect(tagOctetString); err != nil {
		return nil, err
	}
	locked, err := r.expect(tagBoolean)
	if err != nil {
		return nil, err
	}
	if len(locked) != 1 {
		return nil, errDER
	}
	// DER says 0xff for true; some devices write 0x01 (Google's sample
	// invalid/malformed_rot_device_locked.pem), and Google's library reads
	// any non-zero byte as true. So does this: the byte is the TEE's, and
	// refusing such a device would not make the answer more certain.
	rot.deviceLocked = locked[0] != 0
	if rot.verifiedBootState, err = r.int64(tagEnumerated); err != nil {
		return nil, err
	}
	return rot, nil
}

// parseAppID reads AttestationApplicationId:
//
//	SEQUENCE { SET OF SEQUENCE { name OCTET STRING, version INTEGER },
//	           SET OF OCTET STRING }
func parseAppID(b []byte) (*appID, error) {
	seq, err := one(b, tagSequence)
	if err != nil {
		return nil, err
	}
	r := derReader{seq}
	pkgs, err := r.expect(tagSet)
	if err != nil {
		return nil, err
	}
	sigs, err := r.expect(tagSet)
	if err != nil {
		return nil, err
	}
	if !r.empty() {
		return nil, errDER
	}
	id := &appID{}
	pr := derReader{pkgs}
	for !pr.empty() {
		if len(id.packages) == maxPackages {
			return nil, errors.New("too many packages")
		}
		p, err := pr.expect(tagSequence)
		if err != nil {
			return nil, err
		}
		er := derReader{p}
		var pi packageInfo
		if pi.name, err = er.expect(tagOctetString); err != nil {
			return nil, err
		}
		if len(pi.name) > maxNameLen {
			return nil, errors.New("package name too long")
		}
		if pi.version, err = er.int64(tagInteger); err != nil {
			return nil, err
		}
		if !er.empty() {
			return nil, errDER
		}
		id.packages = append(id.packages, pi)
	}
	sr := derReader{sigs}
	for !sr.empty() {
		if len(id.signatures) == maxSignatures {
			return nil, errors.New("too many signature digests")
		}
		s, err := sr.expect(tagOctetString)
		if err != nil {
			return nil, err
		}
		id.signatures = append(id.signatures, s)
	}
	return id, nil
}

// appIDOf is the attestationApplicationId the key description carries.
// The OS keystore writes it, so it is in softwareEnforced on every sample
// seen; spec §16 leaves open whether a vendor puts it in hardwareEnforced,
// so either is taken, and both only when they are the same bytes.
func (kd *keyDescription) appIDOf() ([]byte, bool) {
	sw, hw := kd.sw.has[tagAppID], kd.hw.has[tagAppID]
	switch {
	case sw && hw:
		return kd.sw.appID, bytes.Equal(kd.sw.appID, kd.hw.appID)
	case sw:
		return kd.sw.appID, true
	case hw:
		return kd.hw.appID, true
	}
	return nil, false
}
