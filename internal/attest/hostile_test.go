package attest

import (
	"bytes"
	"testing"
	"time"
)

// Hostile inputs the fuzzers might take long to build: each must fail or
// pass in one pass over its bytes.

func TestHostileKeyDescription(t *testing.T) {
	// The largest extension accepted, all of it unknown tags.
	k := goodKD()
	for len(k.encode()) < maxExtension-64 {
		k.sw = append(k.sw, authEntry{1000 + len(k.sw), dNull()})
	}
	start := time.Now()
	for range 100 {
		if _, err := parseKeyDescription(k.encode()); err != nil {
			t.Fatal(err)
		}
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Fatalf("100 parses of a %d-byte list took %v", len(k.encode()), d)
	}
	// Over the limit.
	for len(k.encode()) <= maxExtension {
		k.sw = append(k.sw, authEntry{1000 + len(k.sw), dNull()})
	}
	if _, err := parseKeyDescription(k.encode()); err == nil {
		t.Fatal("an extension over the limit parsed")
	}
	// Too many purposes, packages, signatures.
	k = goodKD()
	var many [][]byte
	for i := range maxPurposes + 1 {
		many = append(many, dInt(int64(i)))
	}
	k.hw = setEntry(k.hw, 1, dSet(many...))
	if _, err := parseKeyDescription(k.encode()); err == nil {
		t.Fatal("17 purposes parsed")
	}
	var pkgs []packageInfo
	for range maxPackages + 1 {
		pkgs = append(pkgs, packageInfo{[]byte("p"), 1})
	}
	if _, err := parseAppID(appIDDER(pkgs)); err == nil {
		t.Fatal("33 packages parsed")
	}
	var sigs [][]byte
	for range maxSignatures + 1 {
		sigs = append(sigs, make([]byte, 32))
	}
	if _, err := parseAppID(appIDDER(nil, sigs...)); err == nil {
		t.Fatal("11 signatures parsed")
	}
	if _, err := parseAppID(appIDDER([]packageInfo{{bytes.Repeat([]byte("a"), maxNameLen+1), 1}})); err == nil {
		t.Fatal("a 257-byte package name parsed")
	}
}

func TestDERReader(t *testing.T) {
	for name, b := range map[string][]byte{
		"empty":                {},
		"tag only":             {0x30},
		"indefinite length":    {0x30, 0x80, 0x00, 0x00},
		"length past the end":  {0x04, 0x05, 1, 2},
		"long form for short":  {0x04, 0x81, 0x01, 0},
		"leading zero length":  {0x04, 0x82, 0x00, 0x81},
		"five length bytes":    {0x04, 0x85, 0, 0, 0, 0, 1},
		"high tag not minimal": {0xbf, 0x80, 0x01, 0x00},
		"high tag for low":     {0xbf, 0x1e, 0x00},
		"high tag, four bytes": {0xbf, 0x81, 0x81, 0x81, 0x01, 0x00},
		"high tag, unfinished": {0xbf, 0x85},
	} {
		r := derReader{b}
		if _, err := r.next(); err == nil {
			t.Errorf("%s: read", name)
		}
	}
	r := derReader{[]byte{0xbf, 0x85, 0x44, 0x00}} // [708] in three bytes
	if e, err := r.next(); err != nil || e.tag != 708 || e.class != classContext {
		t.Errorf("[708]: %+v %v", e, err)
	}
	for name, b := range map[string][]byte{
		"empty":        {},
		"nine bytes":   {1, 2, 3, 4, 5, 6, 7, 8, 9},
		"padded":       {0x00, 0x01},
		"padded minus": {0xff, 0x80},
	} {
		if _, err := int64Of(b); err == nil {
			t.Errorf("int %s parsed", name)
		}
	}
	for _, v := range []int64{0, 1, 127, 128, 255, 256, -1, -128, -129, 1 << 40, -(1 << 62)} {
		got, err := int64Of(intBytes(v))
		if err != nil || got != v {
			t.Errorf("%d: %d %v", v, got, err)
		}
	}
}

func TestHostileCBOR(t *testing.T) {
	deep := bytes.Repeat([]byte{0x81}, maxCBORDepth+2)
	deep = append(deep, 0x00)
	for name, b := range map[string][]byte{
		"too deep":           append([]byte{0xa1, 0x05}, deep...),
		"a huge array count": {0xa1, 0x05, 0x9b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff},
		"a huge map count":   {0xbb, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff},
		"a huge string":      {0xa1, 0x05, 0x7b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff},
		"reserved info":      {0xa1, 0x05, 0x1c},
		"break":              {0xa1, 0x05, 0xff},
		"key 4 twice":        {0xa2, 0x04, 0x61, 'a', 0x04, 0x61, 'a'},
		"key 6 twice":        {0xa2, 0x06, 0xf4, 0x06, 0xf4},
		"empty":              {},
	} {
		if _, err := parseProvisioningInfo(b); err == nil {
			t.Errorf("%s parsed", name)
		}
	}
	// A wide map of small items within its bytes is fine and linear.
	wide := []byte{0xb9, 0x0f, 0xa0} // 4000 pairs
	for i := range 4000 {
		k := i + 10 // past keys 4 and 6
		wide = append(wide, 0x19, byte(k>>8), byte(k), 0xf6)
	}
	if _, err := parseProvisioningInfo(wide); err != nil {
		t.Fatal(err)
	}
}
