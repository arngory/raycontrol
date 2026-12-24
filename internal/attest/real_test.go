package attest

import (
	"bufio"
	"bytes"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// Google's sample chains (testdata/keyattestation, SOURCE there): real
// devices' attestations, each with the key description Google's library
// decoded from it. They carry other apps' packages and old patches, so
// each test passes the parameters that match the sample and a clock
// inside its certificates' dates, then bends one parameter to see the
// check that reads it refuse.

const sampleDir = "testdata/keyattestation"

func loadChain(t testing.TB, rel string) [][]byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(sampleDir, rel))
	if err != nil {
		t.Fatal(err)
	}
	var out [][]byte
	for {
		var blk *pem.Block
		blk, b = pem.Decode(b)
		if blk == nil {
			break
		}
		out = append(out, blk.Bytes)
	}
	return out
}

// sampleKD is the part of Google's decoded JSON the tests compare.
type sampleKD struct {
	AttestationVersion       string `json:"attestationVersion"`
	AttestationSecurityLevel string `json:"attestationSecurityLevel"`
	KeyMintVersion           string `json:"keyMintVersion"`
	KeyMintSecurityLevel     string `json:"keyMintSecurityLevel"`
	AttestationChallenge     []byte `json:"attestationChallenge"`
	SoftwareEnforced         sampleAuth
	HardwareEnforced         sampleAuth
}

type sampleAuth struct {
	Purposes         []string `json:"purposes"`
	Algorithms       string   `json:"algorithms"`
	ECCurve          string   `json:"ecCurve"`
	Origin           string   `json:"origin"`
	OSPatchLevel     string   `json:"osPatchLevel"`
	VendorPatchLevel string   `json:"vendorPatchLevel"`
	Created          string   `json:"creationDateTime"`
	RootOfTrust      *struct {
		VerifiedBootKey   []byte `json:"verifiedBootKey"`
		DeviceLocked      bool   `json:"deviceLocked"`
		VerifiedBootState string `json:"verifiedBootState"`
	} `json:"rootOfTrust"`
	AttestationApplicationID *struct {
		Packages []struct {
			Name    string `json:"name"`
			Version string `json:"version"`
		} `json:"packages"`
		Signatures [][]byte `json:"signatures"`
	} `json:"attestationApplicationId"`
}

// loadSample reads a sample's JSON; one has // comments, which go.
func loadSample(t testing.TB, rel string) *sampleKD {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(sampleDir, rel))
	if err != nil {
		t.Fatal(err)
	}
	var clean bytes.Buffer
	sc := bufio.NewScanner(bytes.NewReader(b))
	for sc.Scan() {
		if !strings.HasPrefix(strings.TrimSpace(sc.Text()), "//") {
			clean.Write(sc.Bytes())
			clean.WriteByte('\n')
		}
	}
	var s sampleKD
	if err := json.Unmarshal(clean.Bytes(), &s); err != nil {
		t.Fatalf("%s: %v", rel, err)
	}
	return &s
}

// samples are every chain with Google's decoding beside it.
var samples = []string{
	"akita/sdk34/SB_RSA_NONE", "akita/sdk34/TEE_EC_NONE", "akita/sdk34/TEE_RSA_BASE+IMEI",
	"akita/sdk34/TEE_RSA_NONE", "akita/sdk34/TEE_RSA_NONE_USERAUTH",
	"blueline/sdk28/SB_RSA_NONE", "blueline/sdk28/SB_RSA_NONE_USERAUTH", "blueline/sdk28/TEE_EC_NONE",
	"blueline/sdk28/TEE_RSA_BASE+IMEI", "blueline/sdk28/TEE_RSA_NONE",
	"caiman/sdk36/SB_EC_RKP", "caiman/sdk36/TEE_EC_RKP",
	"frankel/sdk37/TEE_EC_2026",
	"marlin/sdk29/TEE_EC_NONE", "marlin/sdk29/TEE_RSA_NONE",
	"sony-xperia10-iii/sdk33/TEE_EC",
	"tegu/sdk36/SB_EC_2026_ROOT", "tegu/sdk36/TEE_EC_2026_ROOT",
	"tegu/sdk37/TEE_MAX_USAGE_COUNT", "tegu/sdk37/TEE_TRUSTED_CONF",
	"tokay/sdk37/TEE_MLDSA_FACTORY", "tokay/sdk37/TEE_MLDSA_RKP",
	"walleye/sdk27/TEE_EC_NONE",
}

var levelNames = map[string]int64{"SOFTWARE": 0, "TRUSTED_ENVIRONMENT": 1, "STRONG_BOX": 2}

var originNames = map[string]int64{"GENERATED": 0, "DERIVED": 1, "IMPORTED": 2, "SECURELY_IMPORTED": 4}

var bootNames = map[string]int64{"VERIFIED": 0, "SELF_SIGNED": 1, "UNVERIFIED": 2, "FAILED": 3}

func atoi(t *testing.T, s string) int64 {
	t.Helper()
	if s == "" {
		return 0
	}
	v, err := strconv.ParseInt(s, 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

// TestParserMatchesGoogle: the parser reads every real key description
// as Google's library does, field by field, where it reads the field.
func TestParserMatchesGoogle(t *testing.T) {
	for _, name := range samples {
		t.Run(name, func(t *testing.T) {
			chain := loadChain(t, name+".pem")
			want := loadSample(t, name+".json")
			leaf, err := x509.ParseCertificate(chain[0])
			if err != nil {
				t.Fatal(err)
			}
			kd, err := keyDescriptionOf([]*x509.Certificate{leaf})
			if err != nil {
				t.Fatal(err)
			}
			eq := func(what string, got, want any) {
				t.Helper()
				if fmt.Sprint(got) != fmt.Sprint(want) {
					t.Errorf("%s: %v, Google %v", what, got, want)
				}
			}
			eq("attestationVersion", kd.attestationVersion, atoi(t, want.AttestationVersion))
			eq("keyMintVersion", kd.keyMintVersion, atoi(t, want.KeyMintVersion))
			eq("attestationSecurityLevel", kd.attestationLevel, levelNames[want.AttestationSecurityLevel])
			eq("keyMintSecurityLevel", kd.keyMintLevel, levelNames[want.KeyMintSecurityLevel])
			eq("challenge", kd.challenge, want.AttestationChallenge)
			for _, l := range []struct {
				name string
				got  *authList
				want *sampleAuth
			}{{"sw", &kd.sw, &want.SoftwareEnforced}, {"hw", &kd.hw, &want.HardwareEnforced}} {
				var purposes []int64
				for _, p := range l.want.Purposes {
					purposes = append(purposes, atoi(t, p))
				}
				eq(l.name+" purposes", l.got.purposes, purposes)
				eq(l.name+" algorithm", l.got.algorithm, atoi(t, l.want.Algorithms))
				eq(l.name+" ecCurve", l.got.ecCurve, atoi(t, l.want.ECCurve))
				eq(l.name+" has origin", l.got.has[tagOrigin], l.want.Origin != "")
				eq(l.name+" origin", l.got.origin, originNames[l.want.Origin])
				eq(l.name+" osPatchLevel", l.got.osPatchLevel, atoi(t, l.want.OSPatchLevel))
				eq(l.name+" vendorPatchLevel", l.got.vendorPatchLevel, atoi(t, l.want.VendorPatchLevel))
				eq(l.name+" creationDateTime", l.got.created, atoi(t, l.want.Created))
				eq(l.name+" has rootOfTrust", l.got.rootOfTrust != nil, l.want.RootOfTrust != nil)
				if r := l.want.RootOfTrust; r != nil && l.got.rootOfTrust != nil {
					if r.VerifiedBootKey != nil { // removed from five files (SOURCE)
						eq(l.name+" verifiedBootKey", l.got.rootOfTrust.verifiedBootKey, r.VerifiedBootKey)
					}
					eq(l.name+" deviceLocked", l.got.rootOfTrust.deviceLocked, r.DeviceLocked)
					eq(l.name+" verifiedBootState", l.got.rootOfTrust.verifiedBootState, bootNames[r.VerifiedBootState])
				}
				eq(l.name+" has appId", l.got.has[tagAppID], l.want.AttestationApplicationID != nil)
				if a := l.want.AttestationApplicationID; a != nil && l.got.has[tagAppID] {
					id, err := parseAppID(l.got.appID)
					if err != nil {
						t.Fatal(err)
					}
					var pk, wpk []string
					for _, p := range id.packages {
						pk = append(pk, fmt.Sprintf("%s/%d", p.name, p.version))
					}
					for _, p := range a.Packages {
						wpk = append(wpk, p.Name+"/"+p.Version)
					}
					eq(l.name+" packages", pk, wpk)
					eq(l.name+" signatures", id.signatures, a.Signatures)
				}
			}
		})
	}
}

// sampleParams are parameters under which a sample passes every check it
// can pass: its challenge, package, version and signing digest, the
// patch age that covers its patches, and a clock inside its dates.
func sampleParams(t *testing.T, name string, now time.Time) *Params {
	t.Helper()
	s := loadSample(t, name+".json")
	p := goodParams(GoogleRoots())
	p.Now = now
	p.Challenges = [][]byte{s.AttestationChallenge}
	p.PatchAgeMonths = 36
	if a := s.SoftwareEnforced.AttestationApplicationID; a != nil {
		p.Package = a.Packages[0].Name
		p.MinVersion = atoi(t, a.Packages[0].Version)
		p.SigningCerts = [][32]byte{[32]byte(a.Signatures[0])}
	}
	return p
}

// within is a moment inside the dates of certificates 1 to n-2 of a
// chain: the latest start, plus an hour.
func within(t *testing.T, chain [][]byte) time.Time {
	t.Helper()
	var at time.Time
	for _, der := range chain[1 : len(chain)-1] {
		c, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		if c.NotBefore.After(at) {
			at = c.NotBefore
		}
	}
	return at.Add(time.Hour)
}

func TestRealPasses(t *testing.T) {
	for _, tc := range []struct {
		name  string
		rkp   bool
		level Level
		os    int64
		ids   bool // the leaf carries device ID attestation tags (verifyButIDs)
	}{
		{"caiman/sdk36/TEE_EC_RKP", true, LevelTEE, 202511, true},           // RKP under the RSA root (2019 edition)
		{"caiman/sdk36/SB_EC_RKP", true, LevelStrongBox, 202511, true},      // RKP StrongBox
		{"tegu/sdk36/TEE_EC_2026_ROOT", true, LevelTEE, 202602, false},      // RKP under Key Attestation CA1
		{"tegu/sdk36/SB_EC_2026_ROOT", true, LevelStrongBox, 202602, false}, // and StrongBox
		{"frankel/sdk37/TEE_EC_2026", true, LevelTEE, 202611, false},        // KeyMint 5.0, a nested map in the provisioning info
	} {
		t.Run(tc.name, func(t *testing.T) {
			chain := loadChain(t, tc.name+".pem")
			p := sampleParams(t, tc.name, within(t, chain))
			if tc.ids {
				verifyButIDs(t, chain, p)
				p.RKPOnly = true
				verifyButIDs(t, chain, p)
				return
			}
			v, err := Verify(chain, p)
			if err != nil {
				t.Fatal(err)
			}
			if v.RKP != tc.rkp || v.Level != tc.level || v.OSPatchLevel != tc.os || v.Boot != "verified" {
				t.Fatalf("verdict %+v", v)
			}
			p.RKPOnly = true
			if _, err := Verify(chain, p); err != nil {
				t.Fatalf("rkp-only: %v", err)
			}
		})
	}
}

// verifyButIDs runs Verify on a sample whose leaf carries device ID
// attestation tags: Google's sample collector asked for them, which Niko
// never does (spec §3.5 item 14). Item 14 is the last check, so its
// refusal, and no other, means items 1–13 passed.
func verifyButIDs(t *testing.T, chain [][]byte, p *Params) {
	t.Helper()
	_, err := Verify(chain, p)
	var r *Refusal
	if !errors.As(err, &r) || r.Reason != ReasonExtension || !strings.HasPrefix(r.Detail, "device ID attestation") {
		t.Fatalf("want item 14's refusal and no other, got %v", err)
	}
}

// TestRealFactoryExpired: the Xperia 10 III's factory chain ends in the
// 2016 edition of Google's RSA root, which expired on 2026-05-24 with the
// chain's own intermediates; Google's list serves the 2022 edition of the
// same key. On 2026-06-01, after all of them expired, the chain passes:
// factory dates are not read and the root is matched by its key.
func TestRealFactoryExpired(t *testing.T) {
	const name = "sony-xperia10-iii/sdk33/TEE_EC"
	chain := loadChain(t, name+".pem")
	root, err := x509.ParseCertificate(chain[len(chain)-1])
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	if !now.After(root.NotAfter) || root.NotBefore.Year() != 2016 {
		t.Fatalf("the sample's root is not the expired 2016 edition: %v - %v", root.NotBefore, root.NotAfter)
	}
	for _, g := range GoogleRoots().Certificates() {
		if bytes.Equal(g.Raw, root.Raw) {
			t.Fatal("the 2016 edition is embedded: the test would not show matching by key")
		}
	}
	// The sample's leaf carries device ID attestation tags: it passes
	// every check up to item 14's (verifyButIDs).
	verifyButIDs(t, chain, sampleParams(t, name, now))

	// The same chain, and the parameters each check reads bent one at a time.
	bend := func(reason Reason, f func(p *Params)) {
		t.Helper()
		p := sampleParams(t, name, now)
		f(p)
		wantReasonDER(t, chain, p, reason)
	}
	bend(ReasonRKP, func(p *Params) { p.RKPOnly = true })
	bend(ReasonPatch, func(p *Params) { p.Now = time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC) })
	bend(ReasonApp, func(p *Params) { p.Package = "io.niko" })
	bend(ReasonApp, func(p *Params) { p.MinVersion++ })
	bend(ReasonApp, func(p *Params) { p.SigningCerts = [][32]byte{nikoDigest} })
	bend(ReasonChallenge, func(p *Params) { p.Challenges = [][]byte{theChallenge()} })
	bend(ReasonChain, func(p *Params) { p.Roots = rkpChain().roots() })
	bend(ReasonRevocationList, func(p *Params) { p.Revocations = nil })
	for i, der := range chain {
		c, _ := x509.ParseCertificate(der)
		for _, spelling := range []string{c.SerialNumber.Text(16), c.SerialNumber.Text(10)} {
			bend(ReasonRevoked, func(p *Params) {
				p.Revocations, err = ParseRevocationList(strings.NewReader(`{"entries":{"` + spelling + `":{"status":"REVOKED"}}}`))
				if err != nil {
					t.Fatalf("certificate %d: %v", i, err)
				}
			})
		}
	}
}

// TestRealRefused: the samples that cannot pass, and the check that stops
// each.
func TestRealRefused(t *testing.T) {
	for _, tc := range []struct {
		name string
		want Reason
		now  time.Time // zero: within the chain's dates
	}{
		{"marlin/sdk29/TEE_EC_NONE", ReasonChain, time.Time{}},    // software attestation, 3 certificates
		{"walleye/sdk27/TEE_EC_NONE", ReasonVersion, time.Time{}}, // Keymaster 3: attestation version 2
		{"akita/sdk34/TEE_RSA_NONE", ReasonKey, time.Time{}},      // RSA
		{"tokay/sdk37/TEE_MLDSA_RKP", ReasonKey, time.Time{}},     // ML-DSA
		{"tokay/sdk37/TEE_MLDSA_FACTORY", ReasonKey, time.Time{}},
		// Factory StrongBox on a Pixel 3: the chain, its title=StrongBox
		// and the level pass; its key is RSA. No sample has a factory
		// StrongBox EC key.
		{"blueline/sdk28/SB_RSA_NONE", ReasonKey, time.Time{}},
		{"akita/sdk34/TEE_EC_NONE", ReasonBoot, time.Time{}},    // unlocked, Unverified
		{"blueline/sdk28/TEE_EC_NONE", ReasonBoot, time.Time{}}, // unlocked
		{"tegu/sdk37/TEE_TRUSTED_CONF", ReasonBoot, time.Time{}},
		{"caiman/sdk36/TEE_EC_RKP", ReasonChain, time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)},    // RKP certificates expired
		{"tegu/sdk36/TEE_EC_2026_ROOT", ReasonChain, time.Date(2025, 12, 1, 0, 0, 0, 0, time.UTC)}, // not yet valid
	} {
		t.Run(tc.name, func(t *testing.T) {
			chain := loadChain(t, tc.name+".pem")
			now := tc.now
			if now.IsZero() {
				if len(chain) > 2 {
					now = within(t, chain)
				} else {
					now = testNow
				}
			}
			wantReasonDER(t, chain, sampleParams(t, tc.name, now), tc.want)
		})
	}

	t.Run("a non-DER boolean", func(t *testing.T) {
		// Google's invalid/malformed_rot_device_locked.pem: deviceLocked is
		// 0x01. It reads as true, as in Google's library.
		chain := loadChain(t, "invalid/malformed_rot_device_locked.pem")
		leaf, err := x509.ParseCertificate(chain[0])
		if err != nil {
			t.Fatal(err)
		}
		kd, err := keyDescriptionOf([]*x509.Certificate{leaf})
		if err != nil {
			t.Fatal(err)
		}
		if kd.hw.rootOfTrust == nil || !kd.hw.rootOfTrust.deviceLocked {
			t.Fatal("deviceLocked 0x01 did not read as true")
		}
	})
}

// TestRealChainShapes records the shapes spec §3.5 item 1 rests on, from
// the samples: right under the root, Droid CA2 under either root for RKP
// (also under Key Attestation CA1, where the spec expected Droid CA3),
// SERIALNUMBER for factory; five and four certificates.
func TestRealChainShapes(t *testing.T) {
	for _, name := range samples {
		chain := loadChain(t, name+".pem")
		top, err := x509.ParseCertificate(chain[len(chain)-2])
		if err != nil {
			t.Fatal(err)
		}
		root, _ := x509.ParseCertificate(chain[len(chain)-1])
		rkp := attrIs(top.Subject, oidCommonName, "Droid CA2") && attrIs(top.Subject, oidOrganization, "Google LLC")
		factory := len(attrs(top.Subject, oidSerialNumber)) > 0
		google := GoogleRoots().match(root) != nil
		switch {
		case strings.HasPrefix(name, "marlin/"):
			if google || rkp || factory || len(chain) != 3 {
				t.Errorf("%s: a software chain should match nothing", name)
			}
		case rkp:
			if len(chain) != 5 || !google {
				t.Errorf("%s: RKP of %d certificates", name, len(chain))
			}
			ca3, _ := x509.ParseCertificate(chain[2])
			if !attrIs(ca3.Subject, oidCommonName, "Droid CA3") {
				t.Errorf("%s: no Droid CA3 at index 2", name)
			}
		case factory:
			if len(chain) != 4 || !google {
				t.Errorf("%s: factory of %d certificates", name, len(chain))
			}
		default:
			t.Errorf("%s: neither RKP nor factory", name)
		}
	}
}

// TestRealProvisioningInfo decodes the provisioning info of every RKP
// sample: none carries key 4 or key 6.
func TestRealProvisioningInfo(t *testing.T) {
	for _, name := range samples {
		chain := loadChain(t, name+".pem")
		c, err := x509.ParseCertificate(chain[1])
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range c.Extensions {
			if !e.Id.Equal(oidProvisioning) {
				continue
			}
			pi, err := parseProvisioningInfo(e.Value)
			if err != nil {
				t.Fatalf("%s: %v", name, err)
			}
			if pi.hasEntity || pi.lost {
				t.Errorf("%s: %+v", name, pi)
			}
		}
	}
}

// TestSampleSerialsNotRevoked: no sample certificate is on the snapshot,
// so the tests above do not pass by accident of the list.
func TestSampleSerialsNotRevoked(t *testing.T) {
	l := snapshot(t)
	for _, name := range samples {
		for _, der := range loadChain(t, name+".pem") {
			c, err := x509.ParseCertificate(der)
			if err != nil {
				t.Fatal(err)
			}
			if l.Revoked(c.SerialNumber) {
				t.Errorf("%s: %s is listed", name, c.SerialNumber.Text(16))
			}
		}
	}
}
