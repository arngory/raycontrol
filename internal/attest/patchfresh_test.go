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
