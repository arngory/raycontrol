package provision

import (
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"math/big"
	"slices"
	"testing"
	"time"

	"github.com/arngory/raycontrol/internal/attest"
	"github.com/arngory/raycontrol/internal/attest/attesttest"
	"github.com/arngory/raycontrol/internal/store"
)

// SiteAttestBindings (app-attest-v1 §4.2): binding(1, S) of the pins the
// lines carry now, and of those they carried before the last switch that
// was not forced; none after a forced one, none without pins, none for a
// leaf that is a CA's.
func TestSiteAttestBindings(t *testing.T) {
	cur, next := vectorKey(t, 0x01), vectorKey(t, 0x21)
	chain := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: selfSignedFor(t, cur)})
	curDER, _ := x509.MarshalPKCS8PrivateKey(cur)
	nextDER, _ := x509.MarshalPKCS8PrivateKey(next)
	full := map[string][]byte{SecretTLSChain: chain, SecretTLSKey: curDER, NextSecret(SecretTLSKey): nextDER}
	now := time.Unix(1767225600, 0)
	raw := func(pin string) [32]byte {
		b, err := base64.RawURLEncoding.DecodeString(pin)
		if err != nil || len(b) != 32 {
			t.Fatal(pin)
		}
		return [32]byte(b)
	}
	a, b, c := raw(pinVectors[0].pin), raw(pinVectors[1].pin), raw(pinVectors[2].pin)
	bind := func(set ...[32]byte) [32]byte {
		v, err := attest.Binding(attest.BindingPins, set)
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	site := store.Service{Kind: "site", Name: "site", Settings: `{}`}
	if got := SiteAttestBindings(site, full, now); !slices.Equal(got, [][32]byte{bind(a, b)}) {
		t.Fatalf("no switch yet: %x", got)
	}
	prev := store.Service{Kind: "site", Settings: fmt.Sprintf(`{"tls_next_pin":%q,"tls_prev_pin":%q,"tls_prev_until":%d}`,
		pinVectors[1].pin, pinVectors[2].pin, now.Add(time.Hour).Unix())}
	// In the hour after a switch from c: the lines carry {a, b, c}; before
	// it they carried {c, a}.
	if got := SiteAttestBindings(prev, full, now); !slices.Equal(got, [][32]byte{bind(a, b, c), bind(c, a)}) {
		t.Fatalf("in the hour after the switch: %x", got)
	}
	// After it: {a, b} now; {c, a} for a subscription's life after the
	// switch, {a, b, c} for one after its first hour.
	for _, at := range []time.Duration{time.Hour, 2 * time.Hour, 71 * time.Hour, 72*time.Hour + PinHoldMax - time.Second} {
		if got := SiteAttestBindings(prev, full, now.Add(at)); !slices.Equal(got, [][32]byte{bind(a, b), bind(c, a), bind(a, b, c)}) {
			t.Fatalf("%v after the switch: %x", at, got)
		}
	}
	// {c, a} is taken a hold longer: lines of rayd's first minutes carry it
	// after a switch made in them (SitePinsBefore).
	if got := SiteAttestBindings(prev, full, now.Add(72*time.Hour+PinHoldMax)); !slices.Equal(got, [][32]byte{bind(a, b), bind(a, b, c)}) {
		t.Fatalf("72h and a hold after the switch: %x", got)
	}
	if got := SiteAttestBindings(prev, full, now.Add(73*time.Hour)); !slices.Equal(got, [][32]byte{bind(a, b)}) {
		t.Fatalf("72h after the first hour: %x", got)
	}
	// A phone that took its subscription just before the switch signs
	// binding(1, {c, a}): its proof holds at +2h and +71h, and for one
	// that took it in a hold after the switch up to +72h and the hold; not
	// a minute later.
	d := attesttest.NewDevice()
	key, err := attest.ParseProofKey(d.SPKI)
	if err != nil {
		t.Fatal(err)
	}
	var nonce [32]byte
	node := [16]byte{0xa0}
	frame, err := attest.ParseFrame(d.Frame(nonce, node, bind(c, a)))
	if err != nil {
		t.Fatal(err)
	}
	for at, want := range map[time.Duration]bool{2 * time.Hour: true, 71 * time.Hour: true,
		72*time.Hour + PinHoldMax - time.Second: true, 72*time.Hour + PinHoldMax + time.Minute: false} {
		held := false
		for _, b := range SiteAttestBindings(prev, full, now.Add(at)) {
			held = held || key.Verify(nonce, node, b, frame.Sig)
		}
		if held != want {
			t.Errorf("a proof under the set of before the switch, %v after it: taken %v", at, held)
		}
	}
	// A forced or fresh switch leaves no pin before: the set with the key
	// that leaked is not taken.
	forced := store.Service{Kind: "site", Settings: fmt.Sprintf(`{"tls_next_pin":%q}`, pinVectors[1].pin)}
	if got := SiteAttestBindings(forced, full, now); !slices.Equal(got, [][32]byte{bind(a, b)}) {
		t.Fatalf("after a forced switch: %x", got)
	}
	if got := SiteAttestBindings(store.Service{Kind: "site", Settings: `{"tls_imported":true}`}, full, now); got != nil {
		t.Fatalf("the operator's certificate: %x", got)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), IsCA: true, BasicConstraintsValid: true, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, cur.Public(), cur)
	if err != nil {
		t.Fatal(err)
	}
	caLeaf := map[string][]byte{SecretTLSChain: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), NextSecret(SecretTLSKey): nextDER}
	if got := SiteAttestBindings(site, caLeaf, now); got != nil {
		t.Fatalf("a CA's certificate: %x", got)
	}
}

// SitePinsBefore: {the key left, the key in use} for a switch not forced
// made from since on; nothing for one before since, a forced one, the
// operator's certificate.
func TestSitePinsBefore(t *testing.T) {
	cur, next := vectorKey(t, 0x01), vectorKey(t, 0x21)
	chain := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: selfSignedFor(t, cur)})
	nextDER, _ := x509.MarshalPKCS8PrivateKey(next)
	secrets := map[string][]byte{SecretTLSChain: chain, NextSecret(SecretTLSKey): nextDER}
	start := time.Unix(1767225600, 0)
	at := func(switched time.Time, prev string, imported bool) store.Service {
		return store.Service{Kind: "site", Settings: fmt.Sprintf(`{"tls_next_pin":%q,"tls_prev_pin":%q,"tls_prev_until":%d,"tls_imported":%v}`,
			pinVectors[1].pin, prev, switched.Add(SitePrevPinFor).Unix(), imported)}
	}
	a, c := pinVectors[0].pin, pinVectors[2].pin
	if got := SitePinsBefore(at(start, c, false), secrets, start); !slices.Equal(got, []string{c, a}) {
		t.Fatalf("a switch at the start: %v", got)
	}
	if got := SitePinsBefore(at(start.Add(time.Minute), c, false), secrets, start); !slices.Equal(got, []string{c, a}) {
		t.Fatalf("a switch after the start: %v", got)
	}
	for name, svc := range map[string]store.Service{
		"a switch before the start": at(start.Add(-time.Second), c, false),
		"a forced switch":           at(start.Add(time.Minute), "", false),
		"the operator's":            at(start.Add(time.Minute), c, true),
		"the key left is the leaf":  at(start.Add(time.Minute), a, false),
	} {
		if got := SitePinsBefore(svc, secrets, start); got != nil {
			t.Errorf("%s: %v", name, got)
		}
	}
}
