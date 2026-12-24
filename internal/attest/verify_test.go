package attest

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"math"
	"math/big"
	"strings"
	"testing"
	"time"
)

// The synthetic chains: each check of spec §3.5 against a chain bent in
// exactly the way that check refuses, built under a test root (the
// verifier takes its roots as input for this). Every case names the
// reason it expects, so a check that is taken out shows here as another
// reason or as a pass.

func mustVerify(t *testing.T, c *tchain, p *Params) *Verdict {
	t.Helper()
	v, err := Verify(c.build(t), p)
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	return v
}

func wantReason(t *testing.T, c *tchain, p *Params, want Reason) {
	t.Helper()
	wantReasonDER(t, c.build(t), p, want)
}

func wantReasonDER(t *testing.T, chain [][]byte, p *Params, want Reason) {
	t.Helper()
	v, err := Verify(chain, p)
	if err == nil {
		t.Fatalf("passed (%+v), want refusal %q", v, want)
	}
	got, ok := ReasonOf(err)
	if !ok {
		t.Fatalf("error %v is not a refusal, want %q", err, want)
	}
	if got != want {
		t.Fatalf("refused %q (%v), want %q", got, err, want)
	}
}

func TestSyntheticPasses(t *testing.T) {
	c := rkpChain()
	v := mustVerify(t, c, goodParams(c.roots()))
	if v.Level != LevelTEE || !v.RKP || v.OSPatchLevel != 202611 || v.VendorPatchLevel != 20261105 || v.Boot != "verified" {
		t.Fatalf("verdict %+v", v)
	}
	if v.KeyID != sha256.Sum256(v.SPKI) {
		t.Fatal("KeyID is not the SHA-256 of SPKI")
	}
	k, err := ParseProofKey(v.SPKI)
	if err != nil {
		t.Fatal(err)
	}
	if k.ID() != v.KeyID {
		t.Fatal("ProofKey.ID differs from the verdict's KeyID")
	}

	f := factoryChain()
	v = mustVerify(t, f, goodParams(f.roots()))
	if v.RKP || v.Level != LevelTEE {
		t.Fatalf("factory verdict %+v", v)
	}
}

func TestParamsRefused(t *testing.T) {
	c := rkpChain()
	for name, mod := range map[string]func(*Params){
		"no time":       func(p *Params) { p.Now = time.Time{} },
		"no roots":      func(p *Params) { p.Roots = nil },
		"patch age 0":   func(p *Params) { p.PatchAgeMonths = 0 },
		"patch age 37":  func(p *Params) { p.PatchAgeMonths = 37 },
		"no challenge":  func(p *Params) { p.Challenges = nil },
		"no package":    func(p *Params) { p.Package = "" },
		"no signatures": func(p *Params) { p.SigningCerts = nil },
	} {
		p := goodParams(c.roots())
		mod(p)
		_, err := Verify(c.build(t), p)
		if !errors.Is(err, errParams) {
			t.Errorf("%s: %v, want a parameter error", name, err)
		}
	}
}

// Item 13.
func TestNoRevocationList(t *testing.T) {
	c := rkpChain()
	p := goodParams(c.roots())
	p.Revocations = nil
	wantReason(t, c, p, ReasonRevocationList)
	p.Revocations = &RevocationList{}
	wantReason(t, c, p, ReasonRevocationList)
	// First of all checks: a chain that is broken too hears about the list.
	wantReasonDER(t, [][]byte{{1, 2, 3}}, p, ReasonRevocationList)
}

// Item 1.
func TestChainShape(t *testing.T) {
	k := keysOnce()
	cases := map[string]func(c *tchain){
		"root key not a root": func(c *tchain) {},
		"neither RKP nor factory": func(c *tchain) {
			c.levels[1].name = name("CN", "Droid CA9", "O", "Google LLC")
		},
		"Droid CA2 of another O": func(c *tchain) {
			c.levels[1].name = name("CN", "Droid CA2", "O", "Google LLC.")
		},
		"Droid CA2 with two CNs": func(c *tchain) {
			c.levels[1].name = name("CN", "Droid CA2", "CN", "Droid CA2", "O", "Google LLC")
		},
		"Droid CA3 right under the root": func(c *tchain) {
			c.levels[1].name = name("O", "Google LLC", "CN", "Droid CA3")
		},
		"both RKP and factory": func(c *tchain) {
			c.levels[1].name = name("CN", "Droid CA2", "O", "Google LLC", "SERIALNUMBER", "1")
		},
		"RKP of four": func(c *tchain) {
			c.levels = append(c.levels[:2], c.levels[3:]...)
			c.leafAt = 3
		},
		"RKP of six, a certificate under the leaf": func(c *tchain) {
			c.levels = append(c.levels, level{name: name("CN", "extension"), key: k.other, serial: 9, from: testNow.AddDate(-1, 0, 0), to: testNow.AddDate(1, 0, 0)})
			c.leafAt = 5
		},
		"issuer name not the parent's": func(c *tchain) {
			n := name("O", "TEE", "CN", "someone else")
			c.at(0).issuer = &n
		},
		"leaf signed by another key": func(c *tchain) { c.at(0).signer = k.other },
		"Droid CA2 signed by another key": func(c *tchain) {
			c.at(3).signer = k.other
		},
		"attestation key expired": func(c *tchain) {
			c.at(1).to = testNow.Add(-time.Minute)
		},
		"attestation key not yet valid": func(c *tchain) {
			c.at(1).from = testNow.Add(time.Minute)
		},
		"Droid CA3 expired": func(c *tchain) { c.at(2).to = testNow.Add(-time.Minute) },
		"Droid CA2 expired": func(c *tchain) { c.at(3).to = testNow.Add(-time.Minute) },
	}
	for name, mod := range cases {
		t.Run(name, func(t *testing.T) {
			c := rkpChain()
			roots := c.roots()
			if name == "root key not a root" {
				other := rkpChain()
				other.levels[0].key = k.other
				roots = other.roots()
			}
			mod(c)
			wantReason(t, c, goodParams(roots), ReasonChain)
		})
	}

	t.Run("factory of five", func(t *testing.T) {
		c := factoryChain()
		roots := c.roots()
		extra := c.levels[2]
		extra.key, extra.serial = k.ca3, 0x7777
		c.levels = append(c.levels[:3], append([]level{extra}, c.levels[3:]...)...)
		c.leafAt = 4
		wantReason(t, c, goodParams(roots), ReasonChain)
	})
	t.Run("factory of three", func(t *testing.T) {
		c := factoryChain()
		roots := c.roots()
		c.levels = append(c.levels[:2], c.levels[3:]...)
		c.leafAt = 2
		wantReason(t, c, goodParams(roots), ReasonChain)
	})
	t.Run("count", func(t *testing.T) {
		c := rkpChain()
		p := goodParams(c.roots())
		wantReasonDER(t, nil, p, ReasonChain)
		ch := c.build(t)
		long := append(append(append([][]byte{}, ch...), ch...), ch[:1]...)
		wantReasonDER(t, long, p, ReasonChain)
		wantReasonDER(t, [][]byte{ch[0], {0x30, 0x03, 1, 2, 3}}, p, ReasonChain)
		wantReasonDER(t, ch[4:], p, ReasonChain) // the root alone
	})
}

// Item 1, what must pass: factory chains and root editions out of their
// dates (the 2016 edition of Google's RSA root expired on 2026-05-24 and
// still ends Pixel StrongBox factory chains), the leaf's own dates, and
// the subject attributes of the attestation key in either order.
func TestChainDatesNotRead(t *testing.T) {
	t.Run("factory expired, root edition expired", func(t *testing.T) {
		c := factoryChain() // root, intermediate and attestation key all end 2026-05-24
		mustVerify(t, c, goodParams(c.roots()))
	})
	t.Run("factory not yet valid", func(t *testing.T) {
		c := factoryChain()
		c.at(1).from = testNow.AddDate(1, 0, 0)
		c.at(1).to = testNow.AddDate(2, 0, 0)
		mustVerify(t, c, goodParams(c.roots()))
	})
	t.Run("RKP under an expired root edition", func(t *testing.T) {
		c := rkpChain()
		c.levels[0].to = testNow.AddDate(0, -1, 0)
		mustVerify(t, c, goodParams(c.roots()))
	})
	t.Run("a root edition other than the embedded one", func(t *testing.T) {
		c := rkpChain()
		embedded := c.rootCert()
		c.levels[0].serial, c.levels[0].to = 0x7999, testNow.AddDate(0, -1, 0) // the same key, reissued
		mustVerify(t, c, goodParams(NewRoots(embedded)))
	})
	t.Run("leaf expired", func(t *testing.T) {
		c := rkpChain()
		c.at(0).from, c.at(0).to = testNow.AddDate(-2, 0, 0), testNow.AddDate(-1, 0, 0)
		mustVerify(t, c, goodParams(c.roots()))
	})
	t.Run("attestation key CN then O", func(t *testing.T) {
		c := rkpChain()
		c.at(1).name = name("CN", "4f47dffaecc3f58346fb7815514e0dcc", "O", "TEE")
		mustVerify(t, c, goodParams(c.roots()))
	})
}

// Item 2.
func TestRevoked(t *testing.T) {
	for _, tc := range []struct {
		name   string
		serial int64
		dec    bool
	}{
		{"leaf hex", 1, false},
		{"attestation key hex", serialAttest, false},
		{"Droid CA3 decimal", serialCA3, true},
		{"Droid CA2 hex", serialTop, false},
		{"root decimal", serialRoot, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := rkpChain()
			key := big.NewInt(tc.serial).Text(16)
			if tc.dec {
				key = big.NewInt(tc.serial).Text(10)
			}
			p := goodParams(c.roots())
			var err error
			p.Revocations, err = ParseRevocationList(strings.NewReader(fmt.Sprintf(`{"entries":{%q:{"status":"SUSPENDED"}}}`, key)))
			if err != nil {
				t.Fatal(err)
			}
			wantReason(t, c, p, ReasonRevoked)
		})
	}
}

// Item 3.
func TestExtension(t *testing.T) {
	cases := map[string]func(c *tchain){
		"none":                        func(c *tchain) { c.kdAt = nil },
		"also in the attestation key": func(c *tchain) { c.kdAt = []int{0, 1} },
		"only in the attestation key": func(c *tchain) { c.kdAt = []int{1} },
		"not DER": func(c *tchain) {
			c.kd.hw = append(c.kd.hw, authEntry{706, []byte{0x02, 0x05, 1}}) // a length past the end
		},
		"a known tag twice": func(c *tchain) {
			c.kd.hw = append(c.kd.hw, authEntry{706, dInt(202612)})
		},
		"a universal element in the list": func(c *tchain) {
			c.kd.sw = append(c.kd.sw, authEntry{-1, dInt(5)})
		},
	}
	for name, mod := range cases {
		t.Run(name, func(t *testing.T) {
			c := rkpChain()
			mod(c)
			wantReason(t, c, goodParams(c.roots()), ReasonExtension)
		})
	}
	// Item 14: any device ID attestation tag, in either list.
	for _, tag := range []int{710, 713, 714, 717, 723} {
		for _, list := range []string{"hw", "sw"} {
			t.Run(fmt.Sprintf("device ID tag %d in %s", tag, list), func(t *testing.T) {
				c := rkpChain()
				e := authEntry{tag, dOct([]byte("358240051111110"))}
				if list == "hw" {
					c.kd.hw = append(c.kd.hw, e)
				} else {
					c.kd.sw = append(c.kd.sw, e)
				}
				wantReason(t, c, goodParams(c.roots()), ReasonExtension)
			})
		}
	}
	t.Run("tags next to the device ID range pass", func(t *testing.T) {
		c := rkpChain()
		c.kd.hw = append(c.kd.hw, authEntry{720, dInt(1)}, authEntry{722, dNull()})
		c.kd.sw = append(c.kd.sw, authEntry{708, dNull()})
		mustVerify(t, c, goodParams(c.roots()))
	})
	t.Run("trailing elements and unknown tags pass", func(t *testing.T) {
		c := rkpChain()
		c.kd.trailing = [][]byte{dInt(7), dOct([]byte("later"))}
		c.kd.hw = append(c.kd.hw, authEntry{9999, dSeq(dInt(1))}, authEntry{40, dNull()})
		c.kd.sw = append(c.kd.sw, authEntry{1000, tlv(classContext, false, 3, []byte{1})})
		mustVerify(t, c, goodParams(c.roots()))
	})
}

// Item 4.
func TestVersion(t *testing.T) {
	for _, v := range []int64{0, 1, 2, 5, 41, 99, -1} {
		c := rkpChain()
		c.kd.version = v
		wantReason(t, c, goodParams(c.roots()), ReasonVersion)
	}
	for _, v := range []int64{3, 4, 100, 200, 300, 400, 500, 600} {
		c := rkpChain()
		c.kd.version = v
		mustVerify(t, c, goodParams(c.roots()))
	}
}

// Item 5.
func TestLevel(t *testing.T) {
	cases := map[string]func(c *tchain){
		"software":             func(c *tchain) { c.kd.attLevel, c.kd.kmLevel = levelSoftware, levelSoftware },
		"levels differ":        func(c *tchain) { c.kd.kmLevel = levelStrongBox },
		"attestation software": func(c *tchain) { c.kd.attLevel = levelSoftware },
		"level 3":              func(c *tchain) { c.kd.attLevel, c.kd.kmLevel = 3, 3 },
		"TEE claims StrongBox": func(c *tchain) { c.kd.attLevel, c.kd.kmLevel = levelStrongBox, levelStrongBox },
		"StrongBox key claims TEE": func(c *tchain) {
			c.at(1).name = name("O", "StrongBox", "CN", "1")
		},
		"attestation key without O": func(c *tchain) { c.at(1).name = name("CN", "1") },
	}
	for name, mod := range cases {
		t.Run(name, func(t *testing.T) {
			c := rkpChain()
			mod(c)
			wantReason(t, c, goodParams(c.roots()), ReasonLevel)
		})
	}
	t.Run("RKP StrongBox passes", func(t *testing.T) {
		c := rkpChain()
		c.at(1).name = name("O", "StrongBox", "CN", "1")
		c.kd.attLevel, c.kd.kmLevel = levelStrongBox, levelStrongBox
		if v := mustVerify(t, c, goodParams(c.roots())); v.Level != LevelStrongBox {
			t.Fatalf("level %q", v.Level)
		}
	})
	t.Run("factory TEE claims StrongBox", func(t *testing.T) {
		c := factoryChain()
		c.kd.attLevel, c.kd.kmLevel = levelStrongBox, levelStrongBox
		wantReason(t, c, goodParams(c.roots()), ReasonLevel)
	})
	t.Run("factory StrongBox claims TEE", func(t *testing.T) {
		c := factoryChain()
		c.at(1).name = name("SERIALNUMBER", "90e8da3cadfc7820", "title", "StrongBox")
		wantReason(t, c, goodParams(c.roots()), ReasonLevel)
	})
	t.Run("factory StrongBox passes", func(t *testing.T) {
		c := factoryChain()
		c.at(2).name = name("SERIALNUMBER", "ccd18b9b608d658e", "title", "StrongBox")
		c.kd.attLevel, c.kd.kmLevel = levelStrongBox, levelStrongBox
		if v := mustVerify(t, c, goodParams(c.roots())); v.Level != LevelStrongBox {
			t.Fatalf("level %q", v.Level)
		}
	})
}

// Item 6.
func TestChallenge(t *testing.T) {
	c := rkpChain()
	p := goodParams(c.roots())
	p.Challenges = [][]byte{make([]byte, 32)}
	wantReason(t, c, p, ReasonChallenge)
	p.Challenges = [][]byte{theChallenge()[:31]}
	wantReason(t, c, p, ReasonChallenge)
	p.Challenges = [][]byte{nil, make([]byte, 32)}
	wantReason(t, c, p, ReasonChallenge)
	c.kd.challenge = nil
	p.Challenges = [][]byte{{}}
	wantReason(t, c, p, ReasonChallenge) // an empty one never matches
	// Any of several, e.g. the current and the previous sub.pin.
	c = rkpChain()
	p.Challenges = [][]byte{make([]byte, 32), theChallenge()}
	mustVerify(t, c, p)
}

// Item 7.
func TestKey(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	p384, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cases := map[string]func(c *tchain){
		"RSA":          func(c *tchain) { c.kd.hw = setEntry(c.kd.hw, 2, dInt(1)) },
		"no algorithm": func(c *tchain) { c.kd.hw = delEntry(c.kd.hw, 2) },
		"algorithm only in softwareEnforced": func(c *tchain) {
			c.kd.hw = delEntry(c.kd.hw, 2)
			c.kd.sw = append(c.kd.sw, authEntry{2, dInt(3)})
		},
		"P-384":          func(c *tchain) { c.kd.hw = setEntry(c.kd.hw, 10, dInt(2)) },
		"no curve":       func(c *tchain) { c.kd.hw = delEntry(c.kd.hw, 10) },
		"imported":       func(c *tchain) { c.kd.hw = setEntry(c.kd.hw, 702, dInt(2)) },
		"no origin":      func(c *tchain) { c.kd.hw = delEntry(c.kd.hw, 702) },
		"no SIGN":        func(c *tchain) { c.kd.hw = setEntry(c.kd.hw, 1, dSet(dInt(3))) },
		"no purpose":     func(c *tchain) { c.kd.hw = delEntry(c.kd.hw, 1) },
		"leaf key RSA":   func(c *tchain) { c.at(0).pub = &rsaKey.PublicKey },
		"leaf key P-384": func(c *tchain) { c.at(0).pub = &p384.PublicKey },
	}
	for name, mod := range cases {
		t.Run(name, func(t *testing.T) {
			c := rkpChain()
			mod(c)
			wantReason(t, c, goodParams(c.roots()), ReasonKey)
		})
	}
}

// Item 8.
func TestApp(t *testing.T) {
	niko := []packageInfo{{[]byte("io.niko"), 100}}
	other := sha256.Sum256([]byte("another channel"))
	app := func(c *tchain, der []byte) { c.kd.sw = setEntry(c.kd.sw, 709, dOct(der)) }
	cases := map[string]func(c *tchain){
		"absent":            func(c *tchain) { c.kd.sw = delEntry(c.kd.sw, 709) },
		"another name":      func(c *tchain) { app(c, appIDDER([]packageInfo{{[]byte("io.nikox"), 100}}, nikoDigest[:])) },
		"older":             func(c *tchain) { app(c, appIDDER([]packageInfo{{[]byte("io.niko"), 99}}, nikoDigest[:])) },
		"two packages":      func(c *tchain) { app(c, appIDDER(append(niko, packageInfo{[]byte("com.x"), 1}), nikoDigest[:])) },
		"no package":        func(c *tchain) { app(c, appIDDER(nil, nikoDigest[:])) },
		"no signature":      func(c *tchain) { app(c, appIDDER(niko)) },
		"two signatures":    func(c *tchain) { app(c, appIDDER(niko, nikoDigest[:], other[:])) },
		"unknown signature": func(c *tchain) { app(c, appIDDER(niko, other[:])) },
		"short signature":   func(c *tchain) { app(c, appIDDER(niko, nikoDigest[:31])) },
		"not DER":           func(c *tchain) { app(c, []byte{0x30, 0x80}) },
		"two that differ": func(c *tchain) {
			c.kd.hw = append(c.kd.hw, authEntry{709, dOct(appIDDER([]packageInfo{{[]byte("io.niko"), 101}}, nikoDigest[:]))})
		},
	}
	for name, mod := range cases {
		t.Run(name, func(t *testing.T) {
			c := rkpChain()
			mod(c)
			wantReason(t, c, goodParams(c.roots()), ReasonApp)
		})
	}
	t.Run("in hardwareEnforced only", func(t *testing.T) {
		c := rkpChain()
		c.kd.sw = delEntry(c.kd.sw, 709)
		c.kd.hw = append(c.kd.hw, authEntry{709, dOct(appIDDER(niko, nikoDigest[:]))})
		mustVerify(t, c, goodParams(c.roots()))
	})
	t.Run("in both, the same", func(t *testing.T) {
		c := rkpChain()
		c.kd.hw = append(c.kd.hw, authEntry{709, dOct(appIDDER(niko, nikoDigest[:]))})
		mustVerify(t, c, goodParams(c.roots()))
	})
	t.Run("another channel's certificate", func(t *testing.T) {
		c := rkpChain()
		app(c, appIDDER(niko, other[:]))
		p := goodParams(c.roots())
		p.SigningCerts = append(p.SigningCerts, other)
		mustVerify(t, c, p)
	})
	t.Run("newer", func(t *testing.T) {
		c := rkpChain()
		app(c, appIDDER([]packageInfo{{[]byte("io.niko"), 1 << 40}}, nikoDigest[:]))
		mustVerify(t, c, goodParams(c.roots()))
	})
}

// Item 9.
func TestBoot(t *testing.T) {
	rot := func(c *tchain, key []byte, locked byte, state int64) {
		c.kd.hw = setEntry(c.kd.hw, 704, rotDER(key, locked, state))
	}
	cases := map[string]func(c *tchain){
		"no rootOfTrust": func(c *tchain) { c.kd.hw = delEntry(c.kd.hw, 704) },
		"rootOfTrust only in softwareEnforced": func(c *tchain) {
			c.kd.hw = delEntry(c.kd.hw, 704)
			c.kd.sw = append(c.kd.sw, authEntry{704, rotDER(make([]byte, 32), 0xff, 0)})
		},
		"unlocked":                            func(c *tchain) { rot(c, make([]byte, 32), 0, bootVerified) },
		"unverified":                          func(c *tchain) { rot(c, make([]byte, 32), 0xff, 2) },
		"failed":                              func(c *tchain) { rot(c, make([]byte, 32), 0xff, 3) },
		"unverified, the administrator's key": func(c *tchain) { rot(c, grapheneKey[:], 0xff, 2) },
		"failed, the administrator's key":     func(c *tchain) { rot(c, grapheneKey[:], 0xff, 3) },
		"self-signed, unknown":                func(c *tchain) { rot(c, make([]byte, 32), 0xff, bootSelfSigned) },
		"self-signed, unlocked":               func(c *tchain) { rot(c, grapheneKey[:], 0, bootSelfSigned) },
		"self-signed, no key":                 func(c *tchain) { rot(c, nil, 0xff, bootSelfSigned) },
		"self-signed, a prefix":               func(c *tchain) { rot(c, grapheneKey[:31], 0xff, bootSelfSigned) },
	}
	for name, mod := range cases {
		t.Run(name, func(t *testing.T) {
			c := rkpChain()
			mod(c)
			p := goodParams(c.roots())
			p.BootKeys = []BootKey{{SHA256: grapheneKey, Name: "GrapheneOS akita"}}
			wantReason(t, c, p, ReasonBoot)
		})
	}
	t.Run("self-signed, the administrator's key", func(t *testing.T) {
		c := rkpChain()
		rot(c, grapheneKey[:], 0xff, bootSelfSigned)
		p := goodParams(c.roots())
		p.BootKeys = []BootKey{{SHA256: [32]byte{1}}, {SHA256: grapheneKey, Name: "GrapheneOS akita"}}
		v := mustVerify(t, c, p)
		if v.Boot != "GrapheneOS akita" || v.BootKey != grapheneKey {
			t.Fatalf("boot %q %x", v.Boot, v.BootKey)
		}
		p.BootKeys = []BootKey{{SHA256: grapheneKey}}
		if v := mustVerify(t, c, p); v.Boot != fmt.Sprintf("%x", grapheneKey) {
			t.Fatalf("unnamed key: boot %q", v.Boot)
		}
	})
	t.Run("self-signed, the key itself rather than its hash", func(t *testing.T) {
		blob := make([]byte, 1032) // an AVB RSA-4096 public key blob
		blob[2], blob[3] = 0x10, 0x00
		c := rkpChain()
		rot(c, blob, 0xff, bootSelfSigned)
		p := goodParams(c.roots())
		p.BootKeys = []BootKey{{SHA256: sha256.Sum256(blob), Name: "blob"}}
		if v := mustVerify(t, c, p); v.Boot != "blob" {
			t.Fatalf("boot %q", v.Boot)
		}
	})
	t.Run("a boolean of 0x01 is true", func(t *testing.T) {
		c := rkpChain()
		rot(c, make([]byte, 32), 0x01, bootVerified)
		mustVerify(t, c, goodParams(c.roots()))
	})
}

// Item 10.
func TestPatch(t *testing.T) {
	cases := map[string]func(c *tchain){
		"no osPatchLevel":     func(c *tchain) { c.kd.hw = delEntry(c.kd.hw, 706) },
		"no vendorPatchLevel": func(c *tchain) { c.kd.hw = delEntry(c.kd.hw, 718) },
		"osPatchLevel only in softwareEnforced": func(c *tchain) {
			c.kd.hw = delEntry(c.kd.hw, 706)
			c.kd.sw = append(c.kd.sw, authEntry{706, dInt(202611)})
		},
		"old os":            func(c *tchain) { c.kd.hw = setEntry(c.kd.hw, 706, dInt(202511)) },
		"old vendor":        func(c *tchain) { c.kd.hw = setEntry(c.kd.hw, 718, dInt(20251130)) },
		"old vendor YYYYMM": func(c *tchain) { c.kd.hw = setEntry(c.kd.hw, 718, dInt(202511)) },
		"month 13":          func(c *tchain) { c.kd.hw = setEntry(c.kd.hw, 706, dInt(202613)) },
		"month 0":           func(c *tchain) { c.kd.hw = setEntry(c.kd.hw, 706, dInt(202600)) },
		"day 32":            func(c *tchain) { c.kd.hw = setEntry(c.kd.hw, 718, dInt(20261232)) },
		"seven digits":      func(c *tchain) { c.kd.hw = setEntry(c.kd.hw, 718, dInt(2026112)) },
		"zero":              func(c *tchain) { c.kd.hw = setEntry(c.kd.hw, 706, dInt(0)) },
	}
	for name, mod := range cases {
		t.Run(name, func(t *testing.T) {
			c := rkpChain()
			mod(c)
			wantReason(t, c, goodParams(c.roots()), ReasonPatch)
		})
	}
	t.Run("the edge", func(t *testing.T) {
		// testNow is 2026-12: with 12 months, 2025-12 passes and 2025-11 does not.
		c := rkpChain()
		c.kd.hw = setEntry(c.kd.hw, 706, dInt(202512))
		c.kd.hw = setEntry(c.kd.hw, 718, dInt(20251200))
		mustVerify(t, c, goodParams(c.roots()))
		p := goodParams(c.roots())
		p.PatchAgeMonths = 11
		wantReason(t, c, p, ReasonPatch)
		p.PatchAgeMonths = 36
		c.kd.hw = setEntry(c.kd.hw, 706, dInt(202312))
		mustVerify(t, c, p)
	})
	t.Run("vendor YYYYMM passes", func(t *testing.T) {
		c := rkpChain()
		c.kd.hw = setEntry(c.kd.hw, 718, dInt(202611))
		if v := mustVerify(t, c, goodParams(c.roots())); v.VendorPatchLevel != 202611 {
			t.Fatalf("vendor %d", v.VendorPatchLevel)
		}
	})
}

// creationDateTime is read and decides nothing: absent, twice, out of its
// type or of any time, the chain passes as it did.
func TestCreated(t *testing.T) {
	const ms = 1765000000000
	at := time.UnixMilli(ms)
	for name, tc := range map[string]struct {
		mod  func(c *tchain)
		want time.Time
		tee  bool
	}{
		"as the OS writes it": {func(*tchain) {}, at, false},
		"absent":              {func(c *tchain) { c.kd.sw = delEntry(c.kd.sw, 701) }, time.Time{}, false},
		"the TEE's": {func(c *tchain) {
			c.kd.hw = append(c.kd.hw, authEntry{701, dInt(ms + 1000)})
		}, at.Add(time.Second), true},
		"twice":         {func(c *tchain) { c.kd.sw = append(c.kd.sw, authEntry{701, dInt(1)}) }, at, false},
		"not a number":  {func(c *tchain) { c.kd.sw = setEntry(c.kd.sw, 701, dOct([]byte("now"))) }, time.Time{}, false},
		"two numbers":   {func(c *tchain) { c.kd.sw = setEntry(c.kd.sw, 701, append(dInt(1), dInt(2)...)) }, time.Time{}, false},
		"empty":         {func(c *tchain) { c.kd.sw = setEntry(c.kd.sw, 701, nil) }, time.Time{}, false},
		"zero":          {func(c *tchain) { c.kd.sw = setEntry(c.kd.sw, 701, dInt(0)) }, time.Time{}, false},
		"before 1970":   {func(c *tchain) { c.kd.sw = setEntry(c.kd.sw, 701, dInt(-5)) }, time.Time{}, false},
		"the end of it": {func(c *tchain) { c.kd.sw = setEntry(c.kd.sw, 701, dInt(math.MaxInt64)) }, time.UnixMilli(math.MaxInt64), false},
	} {
		t.Run(name, func(t *testing.T) {
			c := rkpChain()
			tc.mod(c)
			if v := mustVerify(t, c, goodParams(c.roots())); !v.Created.Equal(tc.want) || v.CreatedTEE != tc.tee {
				t.Fatalf("created %v, by the TEE %v", v.Created, v.CreatedTEE)
			}
		})
	}
}

// Item 11.
func TestRKPOnly(t *testing.T) {
	f := factoryChain()
	p := goodParams(f.roots())
	p.RKPOnly = true
	wantReason(t, f, p, ReasonRKP)
	// A factory leaf may write the provisioning extension itself: it is no
	// sign of RKP.
	f.at(0).exts = []pkix.Extension{{Id: oidProvisioning, Value: []byte{0xa1, 0x01, 0x08}}}
	wantReason(t, f, p, ReasonRKP)
	c := rkpChain()
	p = goodParams(c.roots())
	p.RKPOnly = true
	mustVerify(t, c, p)
}

// Item 12.
func TestLost(t *testing.T) {
	prov := func(c *tchain, cbor []byte) {
		c.at(1).exts = []pkix.Extension{{Id: oidProvisioning, Value: cbor}}
	}
	cases := map[string][]byte{
		"lost":                     {0xa2, 0x01, 0x08, 0x06, 0xf5},
		"STRONG_BOX for a TEE key": append([]byte{0xa2, 0x01, 0x08, 0x04, 0x6a}, "STRONG_BOX"...),
		"tee in lowercase":         append([]byte{0xa2, 0x01, 0x08, 0x04, 0x63}, "tee"...),
		"key 4 not text":           {0xa2, 0x01, 0x08, 0x04, 0x01},
		"key 6 not a boolean":      {0xa2, 0x01, 0x08, 0x06, 0x01},
		"not CBOR":                 {0xa2, 0x01},
		"not a map":                {0x81, 0x01},
		"indefinite map":           {0xbf, 0x01, 0x08, 0xff},
		"trailing bytes":           {0xa1, 0x01, 0x08, 0x00},
	}
	for name, cbor := range cases {
		t.Run(name, func(t *testing.T) {
			c := rkpChain()
			prov(c, cbor)
			wantReason(t, c, goodParams(c.roots()), ReasonLost)
		})
	}
	for name, cbor := range map[string][]byte{
		"absent":                      nil,
		"2024: {1: 8}":                {0xa1, 0x01, 0x08},
		"2026-02: {1: 32, 3: Google}": {0xa2, 0x01, 0x18, 0x20, 0x03, 0x66, 'G', 'o', 'o', 'g', 'l', 'e'},
		"TEE":                         append([]byte{0xa2, 0x04, 0x63}, append([]byte("TEE"), 0x06, 0xf4)...),
		"a nested map, arrays, bytes, tags, floats": {0xa4,
			0x05, 0xa2, 0x01, 0x68, 'A', 'P', 'P', 'R', 'O', 'V', 'E', 'D', 0x02, 0x42, 0x69, 0x7d,
			0x07, 0x82, 0x1a, 0x01, 0x35, 0x2a, 0x45, 0xc1, 0x40,
			0x08, 0xf9, 0x3c, 0x00,
			0x63, 'k', 'e', 'y', 0xf6},
	} {
		t.Run("passes: "+name, func(t *testing.T) {
			c := rkpChain()
			if cbor == nil {
				c.at(1).exts = nil
			} else {
				prov(c, cbor)
			}
			mustVerify(t, c, goodParams(c.roots()))
		})
	}
	t.Run("only cert[1] counts", func(t *testing.T) {
		c := rkpChain()
		c.at(0).exts = []pkix.Extension{{Id: oidProvisioning, Value: []byte{0xa1, 0x06, 0xf5}}}
		c.at(2).exts = []pkix.Extension{{Id: oidProvisioning, Value: []byte{0xa1, 0x06, 0xf5}}}
		mustVerify(t, c, goodParams(c.roots()))
	})
	t.Run("not read in a factory chain", func(t *testing.T) {
		f := factoryChain()
		f.at(1).exts = []pkix.Extension{{Id: oidProvisioning, Value: []byte{0xa1, 0x06, 0xf5}}}
		mustVerify(t, f, goodParams(f.roots()))
	})
	t.Run("StrongBox", func(t *testing.T) {
		c := rkpChain()
		c.at(1).name = name("O", "StrongBox", "CN", "1")
		c.kd.attLevel, c.kd.kmLevel = levelStrongBox, levelStrongBox
		prov(c, append([]byte{0xa1, 0x04, 0x6a}, "STRONG_BOX"...))
		mustVerify(t, c, goodParams(c.roots()))
		prov(c, append([]byte{0xa1, 0x04, 0x63}, "TEE"...))
		wantReason(t, c, goodParams(c.roots()), ReasonLost)
	})
}
