package attest

import (
	"bytes"
	"crypto/x509"
	"testing"
)

// The parsers that read what a device sends, before any signature has
// vouched for it, under go test -fuzz. The seeds are the real extensions
// of Google's sample chains and the synthetic ones; the property is no
// panic, and for the DER parser that what parses re-reads the same.

func sampleExtensions(f *testing.F, oid []int) [][]byte {
	f.Helper()
	var out [][]byte
	for _, name := range append(samples, "invalid/malformed_rot_device_locked") {
		for _, der := range loadChain(f, name+".pem") {
			c, err := x509.ParseCertificate(der)
			if err != nil {
				f.Fatal(err)
			}
			for _, e := range c.Extensions {
				if e.Id.Equal(oid) {
					out = append(out, e.Value)
				}
			}
		}
	}
	return out
}

func FuzzKeyDescription(f *testing.F) {
	for _, b := range sampleExtensions(f, oidKeyDescription) {
		f.Add(b)
	}
	f.Add(goodKD().encode())
	f.Fuzz(func(t *testing.T, b []byte) {
		kd, err := parseKeyDescription(b)
		if err != nil {
			return
		}
		for _, l := range []*authList{&kd.sw, &kd.hw} {
			if l.has[tagAppID] {
				if id, err := parseAppID(l.appID); err == nil {
					if len(id.packages) > maxPackages || len(id.signatures) > maxSignatures {
						t.Fatal("over the bounds")
					}
				}
			}
			if len(l.purposes) > maxPurposes {
				t.Fatal("too many purposes")
			}
		}
		again, err := parseKeyDescription(bytes.Clone(b))
		if err != nil || again.attestationVersion != kd.attestationVersion || !bytes.Equal(again.challenge, kd.challenge) {
			t.Fatal("not deterministic")
		}
	})
}

func FuzzProvisioningInfo(f *testing.F) {
	for _, b := range sampleExtensions(f, oidProvisioning) {
		f.Add(b)
	}
	f.Add([]byte{0xa2, 0x01, 0x08, 0x06, 0xf5})
	f.Add(append([]byte{0xa2, 0x01, 0x08, 0x04, 0x6a}, "STRONG_BOX"...))
	f.Fuzz(func(t *testing.T, b []byte) {
		_, _ = parseProvisioningInfo(b)
	})
}

func FuzzFrame(f *testing.F) {
	good, _ := AppendFrame(nil, Frame{Sig: make([]byte, 70)})
	f.Add(good)
	f.Add([]byte{1})
	f.Fuzz(func(t *testing.T, b []byte) {
		fr, err := ParseFrame(b)
		if err != nil {
			return
		}
		out, err := AppendFrame(nil, fr)
		if err != nil || !bytes.Equal(out, b) {
			t.Fatal("a parsed frame does not write back the same")
		}
		if _, err := ReadFrame(bytes.NewReader(b)); err != nil {
			t.Fatalf("ReadFrame: %v", err)
		}
	})
}
