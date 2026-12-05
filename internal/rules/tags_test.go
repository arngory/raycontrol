package rules

import (
	"os"
	"slices"
	"strings"
	"testing"
)

func refsOf(lines ...string) []byte {
	var b strings.Builder
	b.WriteString(pkt("# service=git-upload-pack\n"))
	b.WriteString("0000")
	for i, l := range lines {
		if i == 0 {
			l = strings.Replace(l, "\n", "\x00multi_ack thin-pack\n", 1)
		}
		b.WriteString(pkt(l))
	}
	b.WriteString("0000")
	return []byte(b.String())
}

func TestParseInfoRefs(t *testing.T) {
	a, c, p := strings.Repeat("a", 40), strings.Repeat("c", 40), strings.Repeat("e", 40)
	refs, err := ParseInfoRefs(refsOf(
		a+" HEAD\n",
		a+" refs/heads/m1.9\n", // a branch named like a tag: never read
		c+" refs/tags/m1.1\n",
		a+" refs/tags/m1.2\n",
		p+" refs/tags/m1.2^{}\n", // annotated: the peeled commit
		c+" refs/tags/m1.08\n",   // false: a leading zero
		c+" refs/tags/m0.50\n",   // another epoch: ignored
		c+" refs/tags/m10.3\n",   // another epoch, not m1.
		c+" refs/tags/m1.9007199254740993\n",
		c+" refs/tags/m1.3\n",
	))
	if err != nil {
		t.Fatal(err)
	}
	tags, bad := VersionTags(refs, 1, 2)
	var got []string
	for _, tg := range tags {
		got = append(got, tg.Name+"@"+tg.Commit[:1])
	}
	if !slices.Equal(got, []string{"m1.3@c", "m1.2@e"}) {
		t.Errorf("tags %v", got)
	}
	if !slices.Equal(bad, []string{"m1.08", "m1.9007199254740993"}) {
		t.Errorf("bad %v", bad)
	}
	// The real listing of github.com, saved on 2026-12-05 (no m tags yet).
	if b, err := os.ReadFile("testdata/info-refs-github"); err == nil {
		refs, err := ParseInfoRefs(b)
		if err != nil || len(refs) == 0 {
			t.Fatalf("github.com's listing: %d refs, %v", len(refs), err)
		}
	}
	for _, in := range []string{"00", "zzzz", "0003", "0010short", pkt("xyz refs/tags/m1.1\n"), pkt(a + " refs/tags/m1.1^{}\n")} {
		if _, err := ParseInfoRefs([]byte(in)); err == nil {
			t.Errorf("%q taken", in)
		}
	}
	if _, err := ParseInfoRefs(make([]byte, MaxInfoRefs+1)); err == nil {
		t.Error("an oversize listing taken")
	}
}

func FuzzParsers(f *testing.F) {
	for _, s := range []string{`{"v":1}`, `{"epoch":1,"files":[],"freshness_keys":["x"],"issued":1,"v":1,"version":1}`,
		`{"epoch":1,"expires":1209601,"manifest":{"sha256":"` + strings.Repeat("a", 64) + `","version":1},"signed":1,"v":1}`,
		string(refsOf(strings.Repeat("a", 40) + " refs/tags/m1.1\n"))} {
		f.Add([]byte(s))
	}
	if b, err := os.ReadFile("testdata/vectors/basic/expected/manifest.json"); err == nil {
		f.Add(b)
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		if m, err := ParseManifest(b); err == nil {
			for _, x := range m.Files {
				if !ValidTag(x.Tag()) || x.Size < 0 || x.Size > MaxFile || x.Kind == KindCDN && (x.Form != FormText || x.Country != "") {
					t.Fatalf("taken: %+v", x)
				}
			}
			if m.Version < 1 || m.Version > MaxVersion {
				t.Fatalf("version %d taken", m.Version)
			}
		}
		if ts, err := ParseTimestamp(b); err == nil && ts.Expires-ts.Signed != FreshnessPeriod {
			t.Fatalf("timestamp %+v taken", ts)
		}
		if refs, err := ParseInfoRefs(b); err == nil {
			tags, _ := VersionTags(refs, 1, 0)
			for _, tg := range tags {
				if tg.Name != TagName(1, tg.Version) {
					t.Fatalf("tag %+v", tg)
				}
			}
		}
	})
}
