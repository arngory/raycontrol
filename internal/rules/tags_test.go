package rules

import (
	"bytes"
	"fmt"
	"io"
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

// refsIn is every reference of a listing with prefix.
func refsIn(b []byte, prefix string) ([]Ref, error) {
	var out []Ref
	err := ParseInfoRefs(bytes.NewReader(b), prefix, func(r Ref) { out = append(out, r) })
	return out, err
}

func TestParseInfoRefs(t *testing.T) {
	a, c, p := strings.Repeat("a", 40), strings.Repeat("c", 40), strings.Repeat("e", 40)
	l, err := VersionTags(bytes.NewReader(refsOf(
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
	)), ParseInfoRefs, 1, 2, 0)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, tg := range l.Tags {
		got = append(got, tg.Name+"@"+tg.Commit[:1])
	}
	if !slices.Equal(got, []string{"m1.3@c", "m1.2@e"}) {
		t.Errorf("tags %v", got)
	}
	if !slices.Equal(l.Bad, []string{"m1.08", "m1.9007199254740993"}) || l.MoreBad != 0 || l.Dropped != 0 {
		t.Errorf("%+v", l)
	}
	// The real listing of github.com, saved on 2026-12-05 (no m tags yet,
	// four refs of pull requests).
	if b, err := os.ReadFile("testdata/info-refs-github"); err == nil {
		refs, err := refsIn(b, "refs/pull/")
		if err != nil || len(refs) != 4 {
			t.Fatalf("github.com's listing: %d refs, %v", len(refs), err)
		}
		if l, err := VersionTags(bytes.NewReader(b), ParseInfoRefs, 1, 0, 0); err != nil || len(l.Tags)+len(l.Bad) != 0 {
			t.Fatalf("github.com's listing: %+v, %v", l, err)
		}
	}
	for _, in := range []string{"", "00", "zzzz", "0003", "0010short", pkt("xyz refs/tags/m1.1\n") + "0000",
		pkt(a+" refs/tags/m1.1^{}\n") + "0000", pkt(a + " refs/tags/m1.1\n") /* no final flush */} {
		if _, err := refsIn([]byte(in), TagPrefix(1)); err == nil {
			t.Errorf("%q taken", in)
		}
	}
	// A peeled line of a reference not kept is skipped; a name too long
	// is cut, a false tag, its peeled line still its own.
	long := "refs/tags/m1." + strings.Repeat("1", 1000)
	refs, err := refsIn(refsOf(a+" refs/tags/v1\n", p+" refs/tags/v1^{}\n", a+" "+long+"\n", p+" "+long+"^{}\n"), TagPrefix(1))
	if err != nil || len(refs) != 1 || len(refs[0].Name) > maxRefName+len("…") || refs[0].Commit() != p {
		t.Fatalf("%+v, %v", refs, err)
	}
	if l, err := VersionTags(bytes.NewReader(refsOf(a+" "+long+"\n")), ParseInfoRefs, 1, 0, 0); err != nil || len(l.Tags) != 0 || len(l.Bad) != 1 {
		t.Fatalf("%+v, %v", l, err)
	}
}

// infoRefs is a listing with pulls pull requests' references, the tags
// m1.1 to m1.<tags> and as many false ones m1.0<N>: protocol v0's
// advertisement, or v2's ls-refs answer when v2 (a server sends no pull
// requests there, but a parser skips them all the same).
func infoRefs(v2 bool, pulls, tags, bad int) io.Reader {
	var b strings.Builder
	if !v2 {
		b.WriteString(pkt("# service=git-upload-pack\n") + "0000")
		b.WriteString(pkt(strings.Repeat("a", 40) + " HEAD\x00multi_ack\n"))
	}
	for i := range pulls {
		b.WriteString(pkt(fmt.Sprintf("%040x refs/pull/%d/head\n", i, i)))
		b.WriteString(pkt(fmt.Sprintf("%040x refs/pull/%d/merge\n", i+1, i)))
	}
	for i := range bad {
		b.WriteString(pkt(fmt.Sprintf("%040x refs/tags/m1.0%d\n", i, i)))
	}
	for i := range tags {
		b.WriteString(pkt(fmt.Sprintf("%040x refs/tags/m1.%d\n", i, i+1)))
	}
	b.WriteString("0000")
	return strings.NewReader(b.String())
}

// Anyone opens pull requests, each a reference in v0's listing: they count
// for nothing but their bytes. Of the version tags the highest are kept,
// and the one asked for; the rest, and false ones past the first few, are
// counted. Only the bytes end a listing. The same by v2's ls-refs.
func TestVersionTagsBounds(t *testing.T) {
	for _, v2 := range []bool{false, true} {
		parse := ParseInfoRefs
		if v2 {
			parse = ParseLsRefs
		}
		l, err := VersionTags(infoRefs(v2, 50000, 3, 0), parse, 1, 0, 0)
		if err != nil || len(l.Tags) != 3 || l.Dropped != 0 {
			t.Fatalf("v2 %v: %+v, %v", v2, l, err)
		}
		l, err = VersionTags(infoRefs(v2, 0, MaxTagRefs+904, 5000), parse, 1, 0, 7)
		if err != nil {
			t.Fatal(err)
		}
		if len(l.Tags) != MaxTagRefs+1 || l.Tags[0].Version != MaxTagRefs+904 || l.Tags[MaxTagRefs-1].Version != 905 ||
			l.Tags[MaxTagRefs].Version != 7 || l.Dropped != 903 {
			t.Fatalf("v2 %v: %d tags %v…%v, dropped %d", v2, len(l.Tags), l.Tags[0], l.Tags[len(l.Tags)-1], l.Dropped)
		}
		if len(l.Bad) != maxNameAlarms || l.MoreBad != 5000-maxNameAlarms {
			t.Fatalf("v2 %v: bad %v, %d more", v2, l.Bad, l.MoreBad)
		}
		// Below min: neither kept nor counted.
		if l, err := VersionTags(infoRefs(v2, 0, 10, 0), parse, 1, 6, 0); err != nil || len(l.Tags) != 5 || l.Dropped != 0 {
			t.Fatalf("v2 %v: %+v, %v", v2, l, err)
		}
		// An endless answer ends at MaxInfoRefs.
		endless := io.MultiReader(strings.NewReader(pkt(strings.Repeat("a", 40)+" refs/tags/m1.1\n")), &endlessPkts{})
		if _, err := VersionTags(endless, parse, 1, 0, 0); err == nil || !strings.Contains(err.Error(), "longer than") {
			t.Fatalf("v2 %v: endless: %v", v2, err)
		}
	}
}

// Protocol v2's ls-refs with peel: an annotated tag's commit is its
// "peeled:" attribute; other attributes and names outside the prefix are
// skipped; a malformed answer is an error, never a partial list.
func TestParseLsRefs(t *testing.T) {
	a, c, p := strings.Repeat("a", 40), strings.Repeat("c", 40), strings.Repeat("e", 40)
	ans := pkt(c+" refs/tags/m1.1\n") +
		pkt(a+" refs/tags/m1.2 peeled:"+p+"\n") +
		pkt(a+" HEAD symref-target:refs/heads/main\n") + // not asked for
		pkt(c+" refs/tags/m1.08\n") +
		pkt(a+" refs/tags/m1.3 symref-target:x peeled:"+c+"\n") +
		"0000"
	l, err := VersionTags(strings.NewReader(ans), ParseLsRefs, 1, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, tg := range l.Tags {
		got = append(got, tg.Name+"@"+tg.Commit[:1])
	}
	if !slices.Equal(got, []string{"m1.3@c", "m1.2@e", "m1.1@c"}) || !slices.Equal(l.Bad, []string{"m1.08"}) {
		t.Fatalf("tags %v, bad %v", got, l.Bad)
	}
	if l, err := VersionTags(strings.NewReader("0000"), ParseLsRefs, 1, 0, 0); err != nil || len(l.Tags) != 0 {
		t.Fatalf("no tags: %+v, %v", l, err)
	}
	for _, in := range []string{"", "0001", pkt(c + " refs/tags/m1.1\n"), "0000" + pkt(c+" refs/tags/m1.1\n"),
		pkt("xyz refs/tags/m1.1\n") + "0000", pkt(c+" refs/tags/m1.1 peeled:xyz\n") + "0000", pkt(c+"\n") + "0000",
		"zzzz", "0010short"} {
		if _, err := VersionTags(strings.NewReader(in), ParseLsRefs, 1, 0, 0); err == nil {
			t.Errorf("%q taken", in)
		}
	}
}

// endlessPkts is a flush-less stream of pull requests' references.
type endlessPkts struct{ off int }

var endlessLine = pkt(strings.Repeat("b", 40) + " refs/pull/1/head\n")

func (e *endlessPkts) Read(p []byte) (int, error) {
	n := 0
	for n < len(p) {
		c := copy(p[n:], endlessLine[e.off:])
		n += c
		e.off = (e.off + c) % len(endlessLine)
	}
	return n, nil
}

func FuzzParsers(f *testing.F) {
	for _, s := range []string{`{"v":1}`, `{"epoch":1,"files":[],"freshness_keys":["x"],"issued":1,"v":1,"version":1}`,
		`{"epoch":1,"expires":1209601,"manifest":{"sha256":"` + strings.Repeat("a", 64) + `","version":1},"signed":1,"v":1}`,
		string(refsOf(strings.Repeat("a", 40) + " refs/tags/m1.1\n")),
		pkt(strings.Repeat("a", 40)+" refs/tags/m1.1 peeled:"+strings.Repeat("b", 40)+"\n") + "0000"} {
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
		for _, parse := range []RefsParser{ParseInfoRefs, ParseLsRefs} {
			if l, err := VersionTags(bytes.NewReader(b), parse, 1, 0, 0); err == nil {
				if len(l.Tags) > MaxTagRefs || len(l.Bad) > maxNameAlarms {
					t.Fatalf("%d tags, %d false", len(l.Tags), len(l.Bad))
				}
				for _, tg := range l.Tags {
					if tg.Name != TagName(1, tg.Version) {
						t.Fatalf("tag %+v", tg)
					}
				}
			}
		}
	})
}
