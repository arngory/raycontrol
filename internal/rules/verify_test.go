package rules

import (
	"bytes"
	"errors"
	"os"
	"strings"
	"testing"
)

func TestProductionKeys(t *testing.T) {
	k := ProductionKeys()
	if k.Epoch() != 1 || len(k.Keys()) != 1 || k.Keys()[0].ID != "352369B3BF839B6E" {
		t.Fatalf("production keys: epoch %d, %+v", k.Epoch(), k.Keys())
	}
	// The same key as keys/lists.pub of niko-routes.
	pub, err := os.ReadFile("testdata/lists.pub")
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(pub)), "\n")
	if lines[len(lines)-1] != k.Keys()[0].Line {
		t.Fatal("the embedded lists key is not keys/lists.pub")
	}
	// The ID the client pins, and niko-routes names its file by.
	if len(k.mldsa) != 1 || k.mldsa[0].ID() != "78357a365ef136d1" {
		t.Fatalf("the ML-DSA-65 keys: %d", len(k.mldsa))
	}
}

func sigs(r *testRepo, f map[string][]byte) map[string][]byte {
	return map[string][]byte{ManifestKeySig(r.lists.id): f[ManifestKeySig(r.lists.id)]}
}

func TestVerifyManifest(t *testing.T) {
	r := newTestRepo(t, 1)
	keys := r.lists.set(t, 1)
	f := r.files(7, nil)
	mb := f[ManifestName]
	m, by, err := keys.VerifyManifest(mb, sigs(r, f), Accepted{})
	if err != nil {
		t.Fatal(err)
	}
	if m.Version != 7 || by != r.lists.id || len(m.Files) != 10 {
		t.Fatalf("version %d by %s, %d files", m.Version, by, len(m.Files))
	}
	if _, ok := m.Set("zz-inside-only", FormSRS); !ok {
		t.Fatal("no zz-inside-only.srs")
	}
	// The same version and bytes again, and a lower accepted one, pass.
	for _, acc := range []Accepted{{Epoch: 1, Version: 7, SHA256: sum(mb)}, {Epoch: 1, Version: 6}, {Epoch: 2, Version: 99}} {
		if _, _, err := keys.VerifyManifest(mb, sigs(r, f), acc); err != nil {
			t.Fatalf("accepted %+v: %v", acc, err)
		}
	}
	// The timestamp of this manifest.
	r.timestamp(7, mb)
	ts, err := VerifyTimestamp(m, mb, r.stamp[TimestampName], r.stamp[TimestampSig])
	if err != nil {
		t.Fatal(err)
	}
	if ts.Signed != r.signed || ts.Expires != r.signed+FreshnessPeriod || ts.Epoch != 1 {
		t.Fatalf("timestamp %+v", ts)
	}
}

func TestVerifyManifestRefuses(t *testing.T) {
	r := newTestRepo(t, 1)
	keys := r.lists.set(t, 1)
	resign := func(mb []byte, trusted string, legacy bool) map[string][]byte {
		return map[string][]byte{ManifestKeySig(r.lists.id): r.lists.sign(mb, trusted, legacy)}
	}
	f := r.files(7, nil)
	mb := f[ManifestName]
	other := newTestKey(9)
	for _, c := range []struct {
		name string
		mb   []byte
		sigs map[string][]byte
		acc  Accepted
		want string
		is   error
	}{
		{"no signature", mb, map[string][]byte{}, Accepted{}, "no signature", nil},
		// The plain name is a copy for people: readers never use it.
		{"plain minisig only", mb, map[string][]byte{"manifest.json.minisig": f[ManifestKeySig(r.lists.id)]}, Accepted{}, "no signature", nil},
		{"another key", mb, map[string][]byte{ManifestKeySig(r.lists.id): other.sign(mb, ManifestComment(1, 7), false)}, Accepted{}, "minisign key not pinned", nil},
		{"legacy Ed", mb, resign(mb, ManifestComment(1, 7), true), Accepted{}, "not prehashed (ED)", nil},
		{"wrong trusted comment", mb, resign(mb, "niko-routes manifest 7", false), Accepted{}, "trusted comment", nil},
		{"another version's comment", mb, resign(mb, ManifestComment(1, 8), false), Accepted{}, "trusted comment", nil},
		{"another epoch's comment", mb, resign(mb, ManifestComment(2, 7), false), Accepted{}, "trusted comment", nil},
		{"a byte changed", append(bytes.Clone(mb[:len(mb)-1]), ' '), sigs(r, f), Accepted{}, "does not verify", nil},
		{"rollback", mb, sigs(r, f), Accepted{Epoch: 1, Version: 8}, "", ErrRollback},
		{"same version, another hash", mb, sigs(r, f), Accepted{Epoch: 1, Version: 7, SHA256: strings.Repeat("0", 64)}, "", ErrSplitVersion},
		{"oversize", append(bytes.Clone(mb), bytes.Repeat([]byte(" "), MaxManifest)...), sigs(r, f), Accepted{}, "longer", nil},
		{"oversize signature", mb, map[string][]byte{ManifestKeySig(r.lists.id): bytes.Repeat([]byte("x"), MaxSig+1)}, Accepted{}, "longer", nil},
	} {
		_, _, err := keys.VerifyManifest(c.mb, c.sigs, c.acc)
		if err == nil || c.want != "" && !strings.Contains(err.Error(), c.want) || c.is != nil && !errors.Is(err, c.is) {
			t.Errorf("%s: %v", c.name, err)
		}
	}
	// Epoch: a manifest of epoch 1 under a set of epoch 2, and of epoch 0.
	for _, e := range []uint64{0, 2} {
		if _, _, err := r.lists.set(t, e).VerifyManifest(mb, sigs(r, f), Accepted{}); err == nil || !strings.Contains(err.Error(), "epoch") {
			t.Errorf("epoch %d: %v", e, err)
		}
	}
	// The production key set refuses what a test key signed.
	if _, _, err := ProductionKeys().VerifyManifest(mb, sigs(r, f), Accepted{}); err == nil {
		t.Error("the production keys took a test key's manifest")
	}
}

func TestManifestSchema(t *testing.T) {
	r := newTestRepo(t, 1)
	keys := r.lists.set(t, 1)
	try := func(mutate func(map[string]any)) error {
		f := r.files(7, mutate)
		_, _, err := keys.VerifyManifest(f[ManifestName], sigs(r, f), Accepted{})
		return err
	}
	file := func(m map[string]any, name string) map[string]any {
		for _, x := range m["files"].([]any) {
			if f := x.(map[string]any); f["name"] == name {
				return f
			}
		}
		t.Fatalf("no %s", name)
		return nil
	}
	for _, c := range []struct {
		name   string
		mutate func(map[string]any)
		ok     bool
	}{
		{"cdn as srs", func(m map[string]any) {
			f := file(m, "cdn-testcdn.txt")
			f["form"], f["name"] = "srs", "cdn-testcdn.srs"
		}, false},
		{"cdn with country", func(m map[string]any) { file(m, "cdn-testcdn.txt")["country"] = "zz" }, false},
		{"cdn of an unknown form", func(m map[string]any) { file(m, "cdn-testcdn.txt")["form"] = "binary" }, false},
		{"unknown kind skipped", func(m map[string]any) { file(m, "ads.srs")["kind"] = "future" }, true},
		{"unknown form skipped", func(m map[string]any) { file(m, "ads.txt")["form"] = "future" }, true},
		{"unknown key skipped", func(m map[string]any) { m["future_field"] = []any{1, "x"}; file(m, "ads.srs")["future"] = true }, true},
		{"name not its form's", func(m map[string]any) { file(m, "ads.srs")["name"] = "ads.txt.srs" }, false},
		{"name ending .entries", func(m map[string]any) { file(m, "ads.srs")["name"] = "x.entries.srs" }, false},
		{"name with a slash", func(m map[string]any) { file(m, "ads.srs")["name"] = "../ads.srs" }, false},
		{"name twice", func(m map[string]any) {
			f := file(m, "ads.txt")
			f["name"], f["form"], f["srs_version"] = "ads.srs", "srs", 5
		}, false},
		{"upper-case sha256", func(m map[string]any) { f := file(m, "ads.srs"); f["sha256"] = strings.ToUpper(f["sha256"].(string)) }, false},
		{"empty country", func(m map[string]any) { file(m, "zz-blocked.srs")["country"] = "" }, false},
		{"null country", func(m map[string]any) { file(m, "zz-blocked.srs")["country"] = nil }, false},
		{"size above 32 MiB", func(m map[string]any) { file(m, "ads.srs")["size"] = MaxFile + 1 }, false},
		{"srs without srs_version", func(m map[string]any) { delete(file(m, "ads.srs"), "srs_version") }, false},
		{"srs_version 0", func(m map[string]any) { file(m, "ads.srs")["srs_version"] = 0 }, false},
		{"srs_version 256", func(m map[string]any) { file(m, "ads.srs")["srs_version"] = 256 }, false},
		// FORMAT §4: a name ends in its own form's suffix; not skipped, refused.
		{"name of another form", func(m map[string]any) { file(m, "ads.srs")["name"] = "adz.txt" }, false},
		{"tag of 129 bytes skipped", func(m map[string]any) { file(m, "ads.srs")["name"] = strings.Repeat("a", MaxReadTag+1) + ".srs" }, true},
		{"v 2", func(m map[string]any) { m["v"] = 2 }, false},
		{"version 0", func(m map[string]any) { m["version"] = 0 }, false},
		{"version above 2^53", func(m map[string]any) { m["version"] = uint64(MaxVersion) + 1 }, false},
		{"no freshness keys", func(m map[string]any) { m["freshness_keys"] = []string{} }, false},
		{"a bad freshness key", func(m map[string]any) { m["freshness_keys"] = []string{"RWxx"} }, false},
		{"files null", func(m map[string]any) { m["files"] = nil }, false},
		{"epoch a string", func(m map[string]any) { m["epoch"] = "1" }, false},
	} {
		err := try(c.mutate)
		if (err == nil) != c.ok {
			t.Errorf("%s: %v", c.name, err)
		}
	}
	// A skipped file is not a set.
	f := r.files(7, func(m map[string]any) { file(m, "ads.srs")["kind"] = "future" })
	m, _, err := keys.VerifyManifest(f[ManifestName], sigs(r, f), Accepted{})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := m.Set("ads", FormSRS); ok {
		t.Error("a file of an unknown kind is a set")
	}
	// Tags up to 128 bytes are taken, longer ones skipped (FORMAT §6).
	for n, want := range map[int]bool{MaxReadTag: true, MaxReadTag + 1: false} {
		tag := strings.Repeat("a", n)
		f := r.files(7, func(m map[string]any) { file(m, "ads.srs")["name"] = tag + ".srs" })
		m, _, err := keys.VerifyManifest(f[ManifestName], sigs(r, f), Accepted{})
		if err != nil {
			t.Fatal(err)
		}
		if _, ok := m.Set(tag, FormSRS); ok != want {
			t.Errorf("a tag of %d bytes: a set %v, want %v", n, ok, want)
		}
	}
}

func TestTimestampSchema(t *testing.T) {
	sha := strings.Repeat("a", 64)
	base := func() map[string]any {
		return map[string]any{"epoch": 1, "expires": 1767225600 + FreshnessPeriod, "manifest": map[string]any{"sha256": sha, "version": 7}, "signed": 1767225600, "v": 1}
	}
	if _, err := ParseTimestamp(canon(base())); err != nil {
		t.Fatal(err)
	}
	for name, mutate := range map[string]func(map[string]any){
		"no epoch":          func(m map[string]any) { delete(m, "epoch") },
		"v 2":               func(m map[string]any) { m["v"] = 2 },
		"signed 0":          func(m map[string]any) { m["signed"], m["expires"] = 0, FreshnessPeriod },
		"expires 13 days":   func(m map[string]any) { m["expires"] = 1767225600 + FreshnessPeriod - 86400 },
		"expires 15 days":   func(m map[string]any) { m["expires"] = 1767225600 + FreshnessPeriod + 86400 },
		"version 0":         func(m map[string]any) { m["manifest"].(map[string]any)["version"] = 0 },
		"bad sha256":        func(m map[string]any) { m["manifest"].(map[string]any)["sha256"] = "x" },
		"manifest null":     func(m map[string]any) { m["manifest"] = nil },
		"no manifest":       func(m map[string]any) { delete(m, "manifest") },
		"signed a string":   func(m map[string]any) { m["signed"] = "1767225600" },
		"expires above max": func(m map[string]any) { m["expires"] = uint64(MaxVersion) + 1 },
	} {
		m := base()
		mutate(m)
		if _, err := ParseTimestamp(canon(m)); err == nil {
			t.Errorf("%s: taken", name)
		}
	}
}

func TestVerifyTimestampRefuses(t *testing.T) {
	r := newTestRepo(t, 1)
	keys := r.lists.set(t, 1)
	f := r.files(7, nil)
	mb := f[ManifestName]
	m, _, err := keys.VerifyManifest(mb, sigs(r, f), Accepted{})
	if err != nil {
		t.Fatal(err)
	}
	stamp := func(epoch, version uint64, sha string) []byte {
		return canon(map[string]any{"epoch": epoch, "expires": r.signed + FreshnessPeriod,
			"manifest": map[string]any{"sha256": sha, "version": version}, "signed": r.signed, "v": 1})
	}
	good := stamp(1, 7, sum(mb))
	for _, c := range []struct {
		name string
		tb   []byte
		sig  []byte
	}{
		{"the lists key, not a freshness key", good, r.lists.sign(good, TimestampComment(1, 7, r.signed), false)},
		{"legacy Ed", good, r.fresh.sign(good, TimestampComment(1, 7, r.signed), true)},
		{"old trusted comment", good, r.fresh.sign(good, "niko-routes timestamp 1767225600", false)},
		{"another version's comment", good, r.fresh.sign(good, TimestampComment(1, 6, r.signed), false)},
		{"another manifest", stamp(1, 7, strings.Repeat("0", 64)), nil},
		{"another version", stamp(1, 6, sum(mb)), nil},
		{"another epoch", stamp(2, 7, sum(mb)), nil},
	} {
		sig := c.sig
		if sig == nil {
			var ts struct {
				Epoch    uint64 `json:"epoch"`
				Manifest struct {
					Version uint64 `json:"version"`
				} `json:"manifest"`
			}
			_ = decodeLoose(c.tb, &ts)
			sig = r.fresh.sign(c.tb, TimestampComment(ts.Epoch, ts.Manifest.Version, r.signed), false)
		}
		if _, err := VerifyTimestamp(m, mb, c.tb, sig); err == nil {
			t.Errorf("%s: taken", c.name)
		}
	}
	if _, err := VerifyTimestamp(m, mb, good, r.fresh.sign(good, TimestampComment(1, 7, r.signed), false)); err != nil {
		t.Fatal(err)
	}
}

func TestFreshness(t *testing.T) {
	ts := &Timestamp{Signed: 1000_000, Expires: 1000_000 + FreshnessPeriod}
	for _, c := range []struct {
		now  int64
		want Freshness
	}{
		{ts.Signed - MaxAhead, Fresh},
		{ts.Signed - MaxAhead - 1, Unconfirmed},
		{ts.Signed + 86400, Fresh},
		{ts.Expires - EndsSoonBefore, EndsSoon},
		{ts.Expires, Expired},
	} {
		if got := ts.State(c.now); got != c.want {
			t.Errorf("at %d: %s, want %s", c.now, got, c.want)
		}
	}
	if ts.Hurry(ts.Signed+FreshnessPeriod/2-1) || !ts.Hurry(ts.Signed+FreshnessPeriod/2) {
		t.Error("hurry is not at half the period")
	}
	var none *Timestamp
	if none.State(0) != NoTimestamp {
		t.Error("nil is not NoTimestamp")
	}
}
