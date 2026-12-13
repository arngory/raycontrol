package attest

import (
	"testing"
	"time"
)

// PatchesFresh is item 10 as Verify has it: months, either length of level,
// both levels, the boundary inclusive.
func TestPatchesFresh(t *testing.T) {
	now := time.Date(2026, 12, 31, 23, 0, 0, 0, time.UTC)
	for _, c := range []struct {
		os, vendor int64
		age        int
		want       bool
	}{
		{202612, 20261201, 12, true},
		{202512, 20251201, 12, true},  // exactly 12 months back
		{202511, 20251201, 12, false}, // 13
		{202612, 20251101, 12, false}, // the vendor's alone is old
		{202511, 20261201, 12, false}, // the OS's alone is old
		{202612, 202612, 1, true},     // YYYYMM for the vendor too
		{202611, 20261100, 1, true},   // day 00
		{202610, 20261000, 1, false},
		{0, 20261201, 12, false},
		{202613, 20261201, 12, false},
		{202612, 20261232, 12, false},
		{209912, 20991201, 12, true}, // ahead of the clock is not old
	} {
		if got := PatchesFresh(c.os, c.vendor, now, c.age); got != c.want {
			t.Errorf("%d %d age %d: %v", c.os, c.vendor, c.age, got)
		}
	}
	// The node's clock is read in UTC: 21:00 on 31 December at UTC-5 is
	// already January in UTC, when a patch of December 2025 is 13 months
	// old (in the local December it would be 12).
	edge := time.Date(2026, 12, 31, 21, 0, 0, 0, time.FixedZone("x", -5*3600))
	if edge.UTC().Month() != time.January {
		t.Fatal("the test's instant is not January in UTC")
	}
	if PatchesFresh(202512, 20251201, edge, 12) {
		t.Error("read in the zone's month, not UTC's")
	}
	if !PatchesFresh(202512, 20251201, edge.Add(-3*time.Hour).UTC(), 12) {
		t.Error("the same patch an instant earlier in UTC (December) is fresh")
	}
}

// A registration Verify takes passes PatchesFresh at the same moment and
// age, and only such a one: otherwise the subscription would give it no
// `until` (appattest Hint) and the app would register on every fetch.
func TestPatchesFreshAgreesWithVerify(t *testing.T) {
	levels := []int64{0, 202511, 202512, 202601, 202612, 20251100, 20251201, 20261131, 20261232, 209912}
	for _, now := range []time.Time{
		time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC),
		time.Date(2026, 12, 31, 23, 59, 59, 0, time.UTC),
		time.Date(2027, 1, 1, 0, 30, 0, 0, time.FixedZone("+01", 3600)),
	} {
		for _, age := range []int{1, 12, 36} {
			for _, os := range levels {
				for _, vendor := range levels {
					kd := &keyDescription{hw: authList{
						has:              map[int]bool{tagOSPatchLevel: true, tagVendorPatchLevel: true},
						osPatchLevel:     os,
						vendorPatchLevel: vendor,
					}}
					_, _, err := checkPatch(kd, now, age)
					if fresh := PatchesFresh(os, vendor, now, age); fresh != (err == nil) {
						t.Errorf("%v age %d os %d vendor %d: Verify %v, PatchesFresh %v", now, age, os, vendor, err, fresh)
					}
				}
			}
		}
	}
}
