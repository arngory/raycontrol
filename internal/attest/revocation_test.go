package attest

import (
	"math/big"
	"os"
	"regexp"
	"strings"
	"testing"
)

const snapshotFile = "testdata/status-2026-12-10.json"

func snapshot(t testing.TB) *RevocationList {
	t.Helper()
	f, err := os.Open(snapshotFile)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	l, err := ParseRevocationList(f)
	if err != nil {
		t.Fatal(err)
	}
	return l
}

// TestSnapshot: the live list of 2026-12-10 parses, and its keys are what
// spec §3.5 item 2 says of them, recounted: some of digits only (17-20
// digits), the rest hex with a letter (30-32 digits). Both kinds are
// found, each in its own spelling of a serial.
func TestSnapshot(t *testing.T) {
	l := snapshot(t)
	digits := regexp.MustCompile(`^[0-9]+$`)
	var nDigits, nHex int
	lens := map[bool]map[int]int{true: {}, false: {}}
	for k := range l.entries {
		d := digits.MatchString(k)
		if d {
			nDigits++
		} else {
			nHex++
		}
		lens[d][len(k)]++
	}
	if l.Len() != 1850 || nDigits != 995 || nHex != 855 {
		t.Fatalf("%d entries, %d digits only, %d hex; want 1850, 995, 855", l.Len(), nDigits, nHex)
	}
	for n := range lens[true] {
		if n < 17 || n > 20 {
			t.Errorf("a digits-only key of %d digits", n)
		}
	}
	for n := range lens[false] {
		if n < 30 || n > 32 {
			t.Errorf("a hex key of %d digits", n)
		}
	}
	// A digits-only entry, as a hex serial (Google's reading) and as a
	// decimal one (the spec's): both are found.
	const d = "6681152659205225093"
	asHex, _ := new(big.Int).SetString(d, 16)
	asDec, _ := new(big.Int).SetString(d, 10)
	if !l.Revoked(asHex) || !l.Revoked(asDec) {
		t.Fatalf("%s: hex %v, decimal %v", d, l.Revoked(asHex), l.Revoked(asDec))
	}
	// A hex entry by its serial.
	for k := range l.entries {
		if !digits.MatchString(k) {
			s, _ := new(big.Int).SetString(k, 16)
			if !l.Revoked(s) {
				t.Fatalf("%s not found", k)
			}
			break
		}
	}
	if l.Revoked(big.NewInt(1)) || l.Revoked(nil) {
		t.Fatal("a serial that is not listed is found")
	}
}

func TestParseRevocationList(t *testing.T) {
	for _, bad := range []string{
		``, `[]`, `{}`, `{"entries":null}`, `{"entries":{"ab":{}}}`, `{"entries":{"xyz":{"status":"REVOKED"}}}`,
		`{"entries":{"-1":{"status":"REVOKED"}}}`, `{"entries":{"ab":{"status":"REVOKED"}}`,
	} {
		if _, err := ParseRevocationList(strings.NewReader(bad)); err == nil {
			t.Errorf("%q parsed", bad)
		}
	}
	big16 := `{"entries":{"` + strings.Repeat("1", MaxRevocationList) + `":{"status":"REVOKED"}}}`
	if _, err := ParseRevocationList(strings.NewReader(big16)); err == nil {
		t.Error("a list over the limit parsed")
	}
	// Upper case and leading zeros spell the same serial; any status counts.
	l, err := ParseRevocationList(strings.NewReader(`{"entries":{"00ABC":{"status":"SUSPENDED"},"de":{"status":"SOMETHING_NEW","reason":"x","expires":"2030-01-01","comment":"c"}}}`))
	if err != nil {
		t.Fatal(err)
	}
	if !l.Revoked(big.NewInt(0xabc)) || !l.Revoked(big.NewInt(0xde)) || l.Revoked(big.NewInt(0xabd)) {
		t.Fatal("lookup")
	}
	var nilList *RevocationList
	if nilList.Revoked(big.NewInt(1)) || nilList.Len() != 0 {
		t.Fatal("nil list")
	}
}
