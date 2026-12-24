package rules

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/arngory/raycontrol/internal/appmirror"
	"github.com/arngory/raycontrol/internal/backup"
	"github.com/arngory/raycontrol/internal/store"
)

// The text form of an own set is read as strictly as the lists' (§2.3,
// FORMAT §6): the whole file is refused for any line out of form; no error
// quotes the text, for the audit keeps the error.
func TestParseText(t *testing.T) {
	good := []string{
		"",
		"cidr:10.0.0.0/24\nsuffix:bank.example\n",
		"cidr:2001:db8::/32\ncidr:203.0.113.0/24\nsuffix:a.b.example\nsuffix:xn--80ak6aa92e.com\n",
	}
	for _, g := range good {
		if _, err := ParseText([]byte(g)); err != nil {
			t.Errorf("%q: %v", g, err)
		}
	}
	bad := map[string]string{
		"no LF at the end":          "suffix:bank.example",
		"an empty line":             "suffix:a.example\n\nsuffix:b.example\n",
		"a comment":                 "# x\nsuffix:a.example\n",
		"unknown prefix":            "domain:a.example\n",
		"out of order":              "suffix:b.example\nsuffix:a.example\n",
		"cidr after suffix":         "suffix:a.example\ncidr:10.0.0.0/8\n",
		"repeated":                  "suffix:a.example\nsuffix:a.example\n",
		"one label":                 "suffix:example\n",
		"upper case":                "suffix:Bank.example\n",
		"trailing dot":              "suffix:bank.example.\n",
		"a U-label":                 "suffix:банк.example\n",
		"a bad A-label":             "suffix:xn--a.example\n",
		"a label of 64":             "suffix:" + strings.Repeat("a", 64) + ".example\n",
		"a name of 254":             "suffix:" + strings.Repeat("a.", 126) + "ab\n",
		"host bits":                 "cidr:10.0.0.1/24\n",
		"a v4-in-v6 prefix":         "cidr:::ffff:10.0.0.0/104\n",
		"a zone":                    "cidr:fe80::%eth0/64\n",
		"an address, not a prefix":  "cidr:10.0.0.1\n",
		"CR before LF":              "suffix:a.example\r\n",
		"a NUL":                     "suffix:a.example\x00\n",
		"more than 256 KiB":         strings.Repeat("a", MaxOwnSize) + "\n",
		"more than 10000 lines":     tenThousandAndOne(),
		"valid lines, 256 KiB over": longDomains(1100),
		"a space":                   "suffix:a .example\n",
		"a line of the other order": "suffix:a.example\ncidr:10.0.0.0/8\nsuffix:b.example\n",
	}
	for name, text := range bad {
		_, err := ParseText([]byte(text))
		if err == nil {
			t.Errorf("%s: taken", name)
			continue
		}
		if strings.Contains(err.Error(), "example") || strings.Contains(err.Error(), "10.0.0") {
			t.Errorf("%s: the error quotes the text: %v", name, err)
		}
	}
	// The size bound is the bound too: valid lines, just under it.
	if len(longDomains(1100)) <= MaxOwnSize {
		t.Fatalf("test text of %d bytes is not over %d", len(longDomains(1100)), MaxOwnSize)
	}
	if _, err := ParseText([]byte(longDomains(1000))); err != nil {
		t.Errorf("1000 long lines: %v", err)
	}
	// The line bound is the bound, not one past it.
	if n, err := ParseText(listText(0, MaxOwnLines)); err != nil || n != MaxOwnLines {
		t.Errorf("10000 lines: %d %v", n, err)
	}
}

// longDomains is n sorted suffix lines of about 250 bytes each, all valid.
func longDomains(n int) string {
	var b strings.Builder
	l := strings.Repeat("a", 60)
	for i := range n {
		fmt.Fprintf(&b, "suffix:%04d%s.%s.%s.%s.example\n", i, l[4:], l, l, l)
	}
	return b.String()
}

// tenThousandAndOne is MaxOwnLines+1 sorted cidr lines.
func tenThousandAndOne() string { return string(listText(0, MaxOwnLines+1)) }

func TestValidOwnTag(t *testing.T) {
	for _, ok := range []string{"own:a", "own:0", "own:office", "own:a-b", "own:" + strings.Repeat("a", 32)} {
		if !ValidOwnTag(ok) {
			t.Errorf("%q refused", ok)
		}
	}
	for _, bad := range []string{"", "own:", "office", "own:-a", "own:A", "own:a_b", "own:a.b", "own:a:b", "own:" + strings.Repeat("a", 33), "own:a/b", "own:ё"} {
		if ValidOwnTag(bad) {
			t.Errorf("%q taken", bad)
		}
	}
}

// listText is n sorted cidr lines starting at i (bytewise, as the text
// form wants: 10.0.10.0 comes before 10.0.2.0).
func listText(i, n int) []byte {
	lines := make([]string, 0, n)
	for ; n > 0; n, i = n-1, i+1 {
		lines = append(lines, fmt.Sprintf("cidr:10.%d.%d.0/24\n", i/256, i%256))
	}
	slices.Sort(lines)
	return []byte(strings.Join(lines, ""))
}

// A node's own sets (§5, §8): what AddOwn takes and refuses, what the
// subscription says of them, what the device gets.
func TestOwnSets(t *testing.T) {
	ctx := context.Background()
	r := newTestRepo(t, 1)
	r.publish(3)
	m, st := testMirror(t, r, "ads", "zz-blocked")
	m.Now = time.Now

	// Before a manifest: kept, not published, and a rule cannot go on it.
	if _, err := m.AddOwn(ctx, "own:office", []byte("suffix:office.example\n")); err != nil {
		t.Fatal(err)
	}
	if fd := m.Field(ctx); fd != nil {
		t.Fatalf("a field before a manifest: %+v", fd)
	}
	if _, err := m.AddRule(ctx, Rule{Set: "own:office", Action: ActionBlock}, 0, false); err == nil || !strings.Contains(err.Error(), "no manifest") {
		t.Fatalf("a rule before a manifest: %v", err)
	}
	if info, _ := m.OwnInfos(ctx); len(info) != 1 || !strings.Contains(info[0].NotPublished, "no manifest") {
		t.Fatalf("info %+v", info)
	}
	// An enabled set's name is taken before any manifest says so.
	if _, err := m.AddOwn(ctx, "own:ads", nil); err == nil {
		t.Fatal("own:ads taken while ads is enabled")
	}
	// The text is not served before a manifest either.
	h0 := m.Handler(func(*http.Request) (string, error) { return "dev1", nil })
	w0 := httptest.NewRecorder()
	h0.ServeHTTP(w0, httptest.NewRequest("GET", Path+sum([]byte("suffix:office.example\n"))+".txt", nil))
	if w0.Code != 404 {
		t.Fatalf("served before a manifest: %d", w0.Code)
	}
	syncOK(t, m)

	// The refusals.
	for name, c := range map[string]struct {
		tag  string
		text string
	}{
		"no prefix":         {"office", ""},
		"a bad name":        {"own:Office", ""},
		"a long name":       {"own:" + strings.Repeat("a", 33), ""},
		"a set of the list": {"own:zz-inside-only", ""},
		"an enabled set":    {"own:ads", ""},
		"unsorted text":     {"own:x", "suffix:b.example\nsuffix:a.example\n"},
		"too large":         {"own:x", string(listText(0, 12000))},
	} {
		if _, err := m.AddOwn(ctx, c.tag, []byte(c.text)); err == nil {
			t.Errorf("%s: taken", name)
		}
	}
	if sets, _ := m.OwnSets(ctx); len(sets) != 1 {
		t.Fatalf("a refusal changed the sets: %d", len(sets))
	}

	// An empty set is a set (§5).
	if _, err := m.AddOwn(ctx, "own:empty", nil); err != nil {
		t.Fatalf("an empty set: %v", err)
	}

	fd := m.Field(ctx)
	if fd == nil {
		t.Fatal("no field")
	}
	var office, empty *FieldSet
	for i := range fd.Sets {
		switch fd.Sets[i].Tag {
		case "own:office":
			office = &fd.Sets[i]
		case "own:empty":
			empty = &fd.Sets[i]
		}
	}
	text := []byte("suffix:office.example\n")
	if office == nil || !office.Own || office.Size != int64(len(text)) || office.SHA256 != sum(text) || office.Path != Path+sum(text)+".txt" {
		t.Fatalf("office %+v", office)
	}
	if empty == nil || !empty.Own || empty.Size != 0 || empty.Path != Path+sum(nil)+".txt" {
		t.Fatalf("empty %+v", empty)
	}
	b, _ := json.Marshal(fd)
	if !strings.Contains(string(b), `{"tag":"own:empty","own":true,"sha256":"`+sum(nil)+`","size":0,"path":"`) {
		t.Fatalf("the empty set's element: %s", b)
	}

	// The device gets the text, from the path in the field, nothing else.
	h := m.Handler(func(*http.Request) (string, error) { return "dev1", nil })
	get := func(method, p string, hdr ...string) (*http.Response, string) {
		req := httptest.NewRequest(method, p, nil)
		for i := 0; i+1 < len(hdr); i += 2 {
			req.Header.Set(hdr[i], hdr[i+1])
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		b, _ := io.ReadAll(w.Result().Body)
		return w.Result(), string(b)
	}
	if res, body := get("GET", office.Path); res.StatusCode != 200 || body != string(text) || res.Header.Get("ETag") != `"`+sum(text)+`"` ||
		res.Header.Get("Content-Length") != "22" || res.Header.Get("Content-Encoding") != "" {
		t.Fatalf("office: %d %q %v", res.StatusCode, body, res.Header)
	}
	if res, body := get("GET", office.Path, "Range", "bytes=7-12"); res.StatusCode != 206 || body != "office" {
		t.Fatalf("range: %d %q", res.StatusCode, body)
	}
	if res, body := get("GET", empty.Path); res.StatusCode != 200 || body != "" {
		t.Fatalf("empty: %d %q", res.StatusCode, body)
	}
	if res, _ := get("GET", Path+sum([]byte("nothing"))+".txt"); res.StatusCode != 404 {
		t.Fatalf("an unknown hash: %d", res.StatusCode)
	}
	if res, _ := get("GET", Path+sum(text)+".srs"); res.StatusCode != 404 {
		t.Fatalf("the hash as .srs: %d", res.StatusCode)
	}
	if res, _ := get("GET", Path+sum(r.files(3, nil)["ads.txt"])+".txt"); res.StatusCode != 404 {
		t.Fatalf("a set of the lists as text: %d", res.StatusCode)
	}

	// Rules: block, node and direct; never relay.
	if _, err := m.AddRule(ctx, Rule{Set: "own:office", Action: ActionRelay}, 0, false); err == nil {
		t.Fatal("relay on an own set")
	}
	if _, err := m.AddRule(ctx, Rule{Set: "own:nothing", Action: ActionBlock}, 0, false); err == nil || !strings.Contains(err.Error(), "no such own set") {
		t.Fatalf("a rule on an own set that is not there: %v", err)
	}
	for _, x := range []struct {
		r   Rule
		yes bool
	}{{Rule{Set: "own:office", Action: ActionBlock}, false}, {Rule{Set: "own:empty", Action: ActionDirect}, true}} {
		if _, err := m.AddRule(ctx, x.r, 0, x.yes); err != nil {
			t.Fatal(err)
		}
	}
	if got := ruleSets(m.Field(ctx).Enforce); !slices.Equal(got, []string{"block own:office", "direct own:empty"}) {
		t.Fatalf("published %v", got)
	}
	// An own set a rule names stays; a replaced one keeps its rule.
	if err := m.RemoveOwn(ctx, "own:office"); err == nil || !strings.Contains(err.Error(), "enforce remove 1 first") {
		t.Fatalf("remove under a rule: %v", err)
	}
	if _, err := m.AddOwn(ctx, "own:office", []byte("suffix:office.example\nsuffix:z.example\n")); err != nil {
		t.Fatal(err)
	}
	if got := ruleSets(m.Field(ctx).Enforce); len(got) != 2 {
		t.Fatalf("a replaced set lost its rule: %v", got)
	}
	if res, _ := get("GET", office.Path); res.StatusCode != 404 {
		t.Fatalf("the replaced text is still served: %d", res.StatusCode)
	}

	// A new manifest that takes the name: the set and its rules are
	// left out, status says why, and the device is not served the file.
	f4 := r.files(4, func(man map[string]any) {
		man["files"] = append(man["files"].([]any), map[string]any{"form": FormSRS, "kind": KindAds, "license": "CC0-1.0",
			"name": "office.srs", "sha256": sum([]byte("o")), "size": 1, "srs_version": 5})
	})
	r.release(4, f4)
	r.timestamp(4, f4[ManifestName])
	syncOK(t, m)
	if m.Current().Version != 4 {
		t.Fatal("version 4 not taken")
	}
	for _, s := range m.Field(ctx).Sets {
		if s.Tag == "own:office" {
			t.Fatal("an own set under the name of a set of the manifest")
		}
	}
	if res, _ := get("GET", Path+sum([]byte("suffix:office.example\nsuffix:z.example\n"))+".txt"); res.StatusCode != 404 {
		t.Fatalf("the set the manifest took the name of is served: %d", res.StatusCode)
	}
	// The block above is left out, so the direct below it waits (§6.1).
	if got := ruleSets(m.Field(ctx).Enforce); len(got) != 0 {
		t.Fatalf("published %v", got)
	}
	w := strings.Join(m.RuleWarnings(ctx), "\n")
	if !strings.Contains(w, "rules: own set own:office is not published: its name is a set of manifest 4") ||
		!strings.Contains(w, "rules: enforce block on own:office is not published: its name is a set of manifest 4") ||
		!strings.Contains(w, "rules: enforce direct on own:empty is not published: "+HeldDirect) {
		t.Fatalf("warnings %s", w)
	}
	if strings.Contains(w, "office.example") {
		t.Fatalf("the warnings carry the text: %s", w)
	}
	if _, err := RemoveRule(ctx, st, 1); err != nil {
		t.Fatal(err)
	}
	if got := ruleSets(m.Field(ctx).Enforce); !slices.Equal(got, []string{"direct own:empty"}) {
		t.Fatalf("published %v", got)
	}
	// Off: no field, the sets stay for the next time.
	if err := m.SetEnabled(ctx, false); err != nil {
		t.Fatal(err)
	}
	if fd := m.Field(ctx); fd != nil {
		t.Fatalf("a field while off: %+v", fd)
	}
	if sets, _ := m.OwnSets(ctx); len(sets) != 2 {
		t.Fatalf("off lost own sets: %d", len(sets))
	}
	if res, _ := get("GET", empty.Path); res.StatusCode != 404 {
		t.Fatalf("served while off: %d", res.StatusCode)
	}
}

// The bounds of the own sets: 16 sets, 256 KiB each, 1 MiB in all (§5), and
// the field with them stays under the client's bounds (TestFieldBound).
func TestOwnBounds(t *testing.T) {
	ctx := context.Background()
	r := newTestRepo(t, 1)
	r.publish(3)
	m, st := testMirror(t, r)
	syncOK(t, m)

	// One set of the most lines it may have: under 256 KiB.
	if n, err := ParseText(listText(0, MaxOwnLines)); err != nil || n != MaxOwnLines || len(listText(0, MaxOwnLines)) > MaxOwnSize {
		t.Fatalf("the largest line count: %d %v", n, err)
	}
	// 16 sets, with a name of 32 bytes, as near 64 KiB each as lines go:
	// 1 MiB in all, at most.
	per := MaxOwnTotal / MaxOwnSets
	text := listText(0, per/19)
	for len(text) > per {
		text = listText(0, len(text)/19-1)
	}
	for i := range MaxOwnSets {
		tag := OwnPrefix + fmt.Sprintf("%02d", i) + strings.Repeat("o", 30)
		if _, err := m.AddOwn(ctx, tag, text); err != nil {
			t.Fatalf("set %d: %v", i, err)
		}
	}
	if _, err := m.AddOwn(ctx, "own:one-more", nil); err == nil || !strings.Contains(err.Error(), "16 own sets already") {
		t.Fatalf("the 17th: %v", err)
	}
	// Replacing one with a set that takes the whole past the total is
	// refused; the sets stay as they were.
	tag0 := OwnPrefix + "00" + strings.Repeat("o", 30)
	if _, err := m.AddOwn(ctx, tag0, listText(0, MaxOwnLines)); err == nil || !strings.Contains(err.Error(), "in all") {
		t.Fatalf("over the total: %v", err)
	}
	if sets, _ := m.OwnSets(ctx); len(sets) != MaxOwnSets || string(sets[0].Text) != string(text) {
		t.Fatalf("a refusal changed the sets")
	}
	// What the node can publish of them fits the client's field.
	fd := m.Field(ctx)
	if fd == nil || len(fd.Sets) != MaxOwnSets {
		t.Fatalf("field %+v", fd)
	}
	rs := make([]Rule, 0, MaxRules)
	for _, s := range fd.Sets {
		rs = append(rs, Rule{Set: s.Tag, Action: ActionDirect})
	}
	if err := saveRules(ctx, st, rs); err != nil {
		t.Fatal(err)
	}
	fd = m.Field(ctx)
	b, err := json.Marshal(fd)
	if err != nil {
		t.Fatal(err)
	}
	if len(b) > MaxFieldSize || len(fd.Sets) > 512 || len(fd.Enforce) != MaxOwnSets {
		t.Fatalf("%d bytes, %d sets, %d rules", len(b), len(fd.Sets), len(fd.Enforce))
	}
	// An own set's element is no larger than the one TestFieldBound builds
	// its worst case of; the worst case holds MaxOwnSets of them.
	worst := len(fmt.Sprintf(`{"tag":%q,"own":true,"sha256":%q,"size":%d,"path":%q},`, OwnPrefix+strings.Repeat("o", 32),
		strings.Repeat("f", 64), MaxOwnSize, Path+strings.Repeat("f", 64)+".txt"))
	for _, s := range fd.Sets {
		e, _ := json.Marshal(s)
		if len(e)+1 > worst {
			t.Errorf("an own set's element of %d bytes, TestFieldBound allows %d", len(e)+1, worst)
		}
	}
}

// §9: the backup carries the own sets with the settings; the node that
// comes back from it, with a new process and a new database file, serves
// them and keeps its rules. A backup that was changed is refused, and an own
// set a database holds wrongly is not published.
func TestOwnBackup(t *testing.T) {
	ctx := context.Background()
	r := newTestRepo(t, 1)
	r.publish(3)
	m, st := testMirror(t, r, "ads")
	syncOK(t, m)
	text := []byte("cidr:10.0.0.0/24\nsuffix:office.example\n")
	if _, err := m.AddOwn(ctx, "own:office", text); err != nil {
		t.Fatal(err)
	}
	if _, err := m.AddRule(ctx, Rule{Set: "own:office", Action: ActionNode}, 0, false); err != nil {
		t.Fatal(err)
	}
	snap, err := st.Snapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	const pass = "correct horse battery"
	file, err := backup.Pack(backup.Meta{NodeID: "n", Version: "test", CreatedAt: time.Now()}, snap, pass)
	if err != nil {
		t.Fatal(err)
	}

	// Changed in any byte: refused, nothing opened.
	for _, at := range []int{len(backup.Magic) + 40, len(file) / 2, len(file) - 1} {
		bad := slices.Clone(file)
		bad[at] ^= 1
		if _, _, err := backup.Unpack(bad, pass); err == nil {
			t.Errorf("a backup changed at %d was opened", at)
		}
	}
	if _, _, err := backup.Unpack(file, "another passphrase"); err == nil {
		t.Error("opened with another passphrase")
	}

	// Restored: a database file of its own, a mirror that never ran.
	_, db, err := backup.Unpack(file, pass)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "rayd.db")
	if err := os.WriteFile(path, db, 0o600); err != nil {
		t.Fatal(err)
	}
	st2, err := store.Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st2.Close() })
	m2 := &Mirror{Store: st2, Dir: filepath.Join(t.TempDir(), "rules"), Keys: m.Keys, Source: m.Source, HTTP: m.HTTP}
	if got, err := m2.OwnSets(ctx); err != nil || len(got) != 1 || got[0].Tag != "own:office" || string(got[0].Text) != string(text) {
		t.Fatalf("restored own sets %+v %v", got, err)
	}
	if rs, _ := Rules(ctx, st2); len(rs) != 1 || rs[0].Set != "own:office" {
		t.Fatalf("restored rules %+v", rs)
	}
	syncOK(t, m2) // the lists are fetched again: the backup holds no file of them
	fd := m2.Field(ctx)
	if fd == nil || ruleSets(fd.Enforce)[0] != "node own:office" {
		t.Fatalf("restored field %+v", fd)
	}
	var found bool
	for _, s := range fd.Sets {
		found = found || s.Tag == "own:office" && s.SHA256 == sum(text) && s.Own
	}
	if !found {
		t.Fatalf("restored sets %+v", fd.Sets)
	}
	h := m2.Handler(func(*http.Request) (string, error) { return "d", nil })
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest("GET", Path+sum(text)+".txt", nil))
	if body, _ := io.ReadAll(w.Result().Body); w.Code != 200 || string(body) != string(text) {
		t.Fatalf("restored text: %d %q", w.Code, body)
	}

	// A database that holds an own set wrongly (a bug, a hand's edit, an
	// older rayd): the others stay, that one is left out and named, and the
	// log never has its text.
	for name, raw := range map[string]string{
		"text":  `{"own:office":"cidr:10.0.0.0/24\nsuffix:office.example\n","own:broken":"suffix:b.example\nsuffix:a.example\n"}`,
		"tag":   `{"own:office":"cidr:10.0.0.0/24\nsuffix:office.example\n","OWN:x":"suffix:a.example\n"}`,
		"large": `{"own:office":"cidr:10.0.0.0/24\nsuffix:office.example\n","own:big":"` + strings.Repeat("a", MaxOwnSize+1) + `"}`,
	} {
		if err := st2.SetSetting(ctx, settingOwn, []byte(raw)); err != nil {
			t.Fatal(err)
		}
		m2.reloadOwn(ctx) // as a start of rayd does
		sets, bad, err := loadOwn(ctx, st2)
		if err != nil || len(sets) != 1 || sets[0].Tag != "own:office" || len(bad) != 1 {
			t.Fatalf("%s: %+v %+v %v", name, sets, bad, err)
		}
		if _, err := m2.AddOwn(ctx, "own:new", nil); err == nil || !strings.Contains(err.Error(), "not as they must be") {
			t.Fatalf("%s: a set added over a wrong one: %v", name, err)
		}
		ws := strings.Join(m2.RuleWarnings(ctx), "\n")
		if !strings.Contains(ws, "is not published: not as it must be") || strings.Contains(ws, "a.example") || strings.Contains(ws, "aaaa") {
			t.Fatalf("%s: warnings %q", name, ws)
		}
		if err := m2.RemoveOwn(ctx, bad[0].Tag); err != nil {
			t.Fatalf("%s: removing the wrong one: %v", name, err)
		}
		if _, bad, _ := loadOwn(ctx, st2); len(bad) != 0 {
			t.Fatalf("%s: still wrong: %+v", name, bad)
		}
	}
	// Not a map at all, or more than the setting may hold: nothing is
	// published, and removing any tag clears it.
	for name, raw := range map[string]string{
		"not json": `[1]`,
		"huge":     `{"own:a":"` + strings.Repeat("a", ownStoreMax) + `"}`,
	} {
		if err := st2.SetSetting(ctx, settingOwn, []byte(raw)); err != nil {
			t.Fatal(err)
		}
		m2.reloadOwn(ctx)
		if sets, _, err := loadOwn(ctx, st2); err == nil || sets != nil {
			t.Fatalf("%s: %v %v", name, sets, err)
		}
		if fd := m2.Field(ctx); fd != nil {
			for _, s := range fd.Sets {
				if s.Own {
					t.Fatalf("%s: published %+v", name, s)
				}
			}
		}
		if err := m2.RemoveOwn(ctx, "own:a"); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if sets, _, err := loadOwn(ctx, st2); err != nil || len(sets) != 0 {
			t.Fatalf("%s: after the removal %v %v", name, sets, err)
		}
	}
	// Together over the bounds (16 sets, 1 MiB): none is published.
	over := map[string]string{}
	for i := range MaxOwnSets + 1 {
		over[fmt.Sprintf("own:s%02d", i)] = ""
	}
	b, _ := json.Marshal(over)
	if err := st2.SetSetting(ctx, settingOwn, b); err != nil {
		t.Fatal(err)
	}
	m2.reloadOwn(ctx)
	if sets, bad, err := loadOwn(ctx, st2); err != nil || len(sets) != 0 || len(bad) != MaxOwnSets+1 {
		t.Fatalf("17 sets: %d %d %v", len(sets), len(bad), err)
	}
}

// A rule on an own set is never relay, and none is published when it is
// stored (§6.2): Blocked says so apart from the refusal of every relay rule
// before relay-entry-v1.
func TestBlockedOwnRelay(t *testing.T) {
	r := newTestRepo(t, 1)
	man, err := ParseManifest(r.files(3, nil)[ManifestName])
	if err != nil {
		t.Fatal(err)
	}
	own := []string{"own:x"}
	if why := Blocked(man, own, Rule{Set: "own:x", Action: ActionRelay}); !strings.Contains(why, "never on an own set") {
		t.Fatalf("relay on an own set: %q", why)
	}
	if why := Blocked(man, own, Rule{Set: "own:x", Action: ActionBlock}); why != "" {
		t.Fatalf("block on an own set: %q", why)
	}
	if why := Blocked(man, own, Rule{Set: "own:y", Action: ActionBlock}); !strings.Contains(why, "no such own set") {
		t.Fatalf("an own set that is not there: %q", why)
	}
	if why := Blocked(nil, own, Rule{Set: "own:x", Action: ActionBlock}); !strings.Contains(why, "no manifest") {
		t.Fatalf("no manifest: %q", why)
	}
}

// blockedWriter is a response whose body does not leave until release: a
// download that holds its place.
type blockedWriter struct {
	http.ResponseWriter
	started chan struct{}
	release chan struct{}
	once    sync.Once
}

func (b *blockedWriter) Write(p []byte) (int, error) {
	b.once.Do(func() { close(b.started) })
	<-b.release
	return b.ResponseWriter.Write(p)
}

// An own set is downloaded through the same place as a list's file (§4.3):
// while a device's download in the family is under way on its connection,
// its next, of an own set or of a list, gets 429 and the node does not hold
// a second place for it.
func TestOwnSharesDownloadPlace(t *testing.T) {
	ctx := context.Background()
	r := newTestRepo(t, 1)
	r.publish(3)
	m, _ := testMirror(t, r, "ads")
	m.Downloads = &appmirror.Mirror{}
	syncOK(t, m)
	text := []byte("suffix:office.example\n")
	if _, err := m.AddOwn(ctx, "own:office", text); err != nil {
		t.Fatal(err)
	}
	fd := m.Field(ctx)
	var ownPath, listPath string
	for _, s := range fd.Sets {
		if s.Own {
			ownPath = s.Path
		} else {
			listPath = s.Path
		}
	}
	h := m.Handler(func(r *http.Request) (string, error) { return r.Header.Get("X-Dev"), nil })
	do := func(p, dev string) *httptest.ResponseRecorder {
		req := httptest.NewRequest("GET", p, nil)
		req.Header.Set("X-Dev", dev)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		return w
	}
	for _, first := range []string{listPath, ownPath} {
		for _, second := range []string{listPath, ownPath} {
			bw := &blockedWriter{ResponseWriter: httptest.NewRecorder(), started: make(chan struct{}), release: make(chan struct{})}
			req := httptest.NewRequest("GET", first, nil)
			req.Header.Set("X-Dev", "d1")
			done := make(chan struct{})
			go func() { defer close(done); h.ServeHTTP(bw, req) }()
			<-bw.started
			if w := do(second, "d1"); w.Code != 429 || w.Header().Get("Retry-After") == "" {
				t.Errorf("%s during %s: %d", second, first, w.Code)
			}
			if w := do(second, "d2"); w.Code != 200 {
				t.Errorf("another device's %s during %s: %d", second, first, w.Code)
			}
			close(bw.release)
			<-done
			if w := do(second, "d1"); w.Code != 200 {
				t.Errorf("%s after %s: %d", second, first, w.Code)
			}
		}
	}
	// Still the current text only, and Range as before.
	if w := do(ownPath, "d1"); w.Body.String() != string(text) {
		t.Fatalf("body %q", w.Body)
	}
	if _, err := m.AddOwn(ctx, "own:office", []byte("suffix:other.example\n")); err != nil {
		t.Fatal(err)
	}
	if w := do(ownPath, "d1"); w.Code != 404 {
		t.Fatalf("a replaced text: %d", w.Code)
	}
}

// A request never reads the setting (§5): the own sets are an index in the
// mirror, made at its start and by AddOwn and RemoveOwn. The setting is
// changed behind rayd's back here, to a content a read would show: every
// answer stays the index's, so no field and no GET, of a known hash or of a
// thousand unknown ones, reached the store for it.
func TestOwnIndexNoStoreRead(t *testing.T) {
	ctx := context.Background()
	r := newTestRepo(t, 1)
	r.publish(3)
	m, st := testMirror(t, r)
	syncOK(t, m)
	for _, tag := range []string{"own:a", "own:b", "own:c"} {
		if _, err := m.AddOwn(ctx, tag, []byte("suffix:"+tag[4:]+".example\n")); err != nil {
			t.Fatal(err)
		}
	}
	h := m.Handler(func(*http.Request) (string, error) { return "d", nil })
	get := func(h http.Handler, p string) int {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest("GET", p, nil))
		return w.Code
	}
	if err := st.SetSetting(ctx, settingOwn, []byte(`{"own:z":"suffix:z.example\n"}`)); err != nil {
		t.Fatal(err)
	}
	for i := range 50 {
		if fd := m.Field(ctx); len(fd.Sets) != 3 || fd.Sets[0].Tag != "own:a" {
			t.Fatalf("the field read the setting: %+v", fd.Sets)
		}
		if get(h, Path+sum([]byte(fmt.Sprintf("nothing%d", i)))+".txt") != 404 {
			t.Fatal("an unknown hash")
		}
	}
	if get(h, Path+sum([]byte("suffix:a.example\n"))+".txt") != 200 {
		t.Fatal("a known hash is not served from the index")
	}
	if get(h, Path+sum([]byte("suffix:z.example\n"))+".txt") != 404 {
		t.Fatal("the text of the edited setting was served")
	}
	// A restart (a new mirror on the same store: what a restore also is)
	// reads the setting, and sees the edit.
	m2 := &Mirror{Store: st, Dir: filepath.Join(t.TempDir(), "rules"), Keys: m.Keys, Source: m.Source, HTTP: m.HTTP}
	syncOK(t, m2)
	if fd := m2.Field(ctx); len(fd.Sets) != 1 || fd.Sets[0].Tag != "own:z" {
		t.Fatalf("a started mirror: %+v", fd.Sets)
	}
	if get(m2.Handler(func(*http.Request) (string, error) { return "d", nil }), Path+sum([]byte("suffix:z.example\n"))+".txt") != 200 {
		t.Fatal("a started mirror does not serve the text it read")
	}
}

// The index follows every change made through the mirror, AddOwn, a
// replacement, RemoveOwn, and the text of a restored database at the start.
func TestOwnIndexFollowsChanges(t *testing.T) {
	ctx := context.Background()
	r := newTestRepo(t, 1)
	r.publish(3)
	m, st := testMirror(t, r)
	syncOK(t, m)
	h := m.Handler(func(*http.Request) (string, error) { return "d", nil })
	get := func(text string) int {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest("GET", Path+sum([]byte(text))+".txt", nil))
		return w.Code
	}
	tags := func() []string {
		var out []string
		for _, s := range m.Field(ctx).Sets {
			if s.Own {
				out = append(out, s.Tag)
			}
		}
		return out
	}
	const a, b = "suffix:a.example\n", "suffix:b.example\n"
	if _, err := m.AddOwn(ctx, "own:x", []byte(a)); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(tags(), []string{"own:x"}) || get(a) != 200 {
		t.Fatalf("after AddOwn: %v %d", tags(), get(a))
	}
	if _, err := m.AddOwn(ctx, "own:x", []byte(b)); err != nil {
		t.Fatal(err)
	}
	if get(a) != 404 || get(b) != 200 {
		t.Fatalf("after a replacement: old %d new %d", get(a), get(b))
	}
	if err := m.RemoveOwn(ctx, "own:x"); err != nil {
		t.Fatal(err)
	}
	if len(tags()) != 0 || get(b) != 404 {
		t.Fatalf("after RemoveOwn: %v %d", tags(), get(b))
	}
	// A refused AddOwn leaves the index as it was.
	if _, err := m.AddOwn(ctx, "own:y", []byte(a)); err != nil {
		t.Fatal(err)
	}
	if _, err := m.AddOwn(ctx, "own:y", []byte("not a set")); err == nil {
		t.Fatal("taken")
	}
	if !slices.Equal(tags(), []string{"own:y"}) || get(a) != 200 {
		t.Fatalf("after a refusal: %v %d", tags(), get(a))
	}
	// A restore: the database file of a backup under a mirror that starts.
	m2 := &Mirror{Store: st, Dir: filepath.Join(t.TempDir(), "rules"), Keys: m.Keys, Source: m.Source, HTTP: m.HTTP}
	syncOK(t, m2)
	if fd := m2.Field(ctx); len(fd.Sets) != 1 || fd.Sets[0].Tag != "own:y" {
		t.Fatalf("a started mirror: %+v", fd.Sets)
	}
}

// A key of the setting that is no tag, and longer than any tag RemoveOwn
// takes, is shown by a handle that RemoveOwn takes: AddOwn, which refuses
// while one is there, is not stuck for good.
func TestOwnMalformedLongKeyRemovable(t *testing.T) {
	ctx := context.Background()
	r := newTestRepo(t, 1)
	r.publish(3)
	m, st := testMirror(t, r)
	syncOK(t, m)
	long := "own:" + strings.Repeat("x", 100) // 104 bytes
	ctl := "own:a\nb"                         // a control byte: not shown as it is
	raw, _ := json.Marshal(map[string]string{
		"own:office": "suffix:office.example\n",
		long:         "suffix:a.example\n",
		ctl:          "suffix:a.example\n",
	})
	if err := st.SetSetting(ctx, settingOwn, raw); err != nil {
		t.Fatal(err)
	}
	m.reloadOwn(ctx) // a start
	_, err := m.AddOwn(ctx, "own:new", nil)
	if err == nil || !strings.Contains(err.Error(), "remove them first") {
		t.Fatalf("add over wrong ones: %v", err)
	}
	infos, _ := m.OwnInfos(ctx)
	var handles []string
	for _, o := range infos {
		if len(o.Tag) > 64 || strings.ContainsFunc(o.Tag, func(r rune) bool { return r < ' ' }) {
			t.Fatalf("a name not bounded or not plain: %q", o.Tag)
		}
		if strings.HasPrefix(o.Tag, "bad:") {
			handles = append(handles, o.Tag)
		}
	}
	if len(handles) != 2 || handles[0] != badHandle(long) && handles[1] != badHandle(long) {
		t.Fatalf("handles %v in %+v", handles, infos)
	}
	for _, w := range m.RuleWarnings(ctx) {
		if len(w) > 300 {
			t.Fatalf("an unbounded warning: %q", w)
		}
	}
	// The key itself is too long for RemoveOwn, and a made-up handle is not
	// a set.
	if err := m.RemoveOwn(ctx, long); err == nil {
		t.Fatal("a key over 64 bytes removed")
	}
	if err := m.RemoveOwn(ctx, "bad:0000000000000000"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("an unknown handle: %v", err)
	}
	// The handle of a valid set is no way around its name.
	if err := m.RemoveOwn(ctx, badHandle("own:office")); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("the handle of a valid tag: %v", err)
	}
	for _, h := range handles {
		if err := m.RemoveOwn(ctx, h); err != nil {
			t.Fatalf("remove %s: %v", h, err)
		}
	}
	if _, bad, err := loadOwn(ctx, st); err != nil || len(bad) != 0 {
		t.Fatalf("still wrong: %+v %v", bad, err)
	}
	if _, err := m.AddOwn(ctx, "own:new", nil); err != nil {
		t.Fatalf("add after the removal: %v", err)
	}
	if sets, _ := m.OwnSets(ctx); len(sets) != 2 {
		t.Fatalf("sets %+v", sets)
	}
}

// The first read of the index (a mirror that has not started, or one whose
// last read of the store failed) holds a setting it read before a change:
// the change's index must not be overwritten by it, and a rule must not be
// put on the set that has just gone.
func TestOwnIndexFirstReadRace(t *testing.T) {
	ctx := context.Background()
	r := newTestRepo(t, 1)
	r.publish(3)
	m, _ := testMirror(t, r)
	syncOK(t, m)
	if _, err := m.AddOwn(ctx, "own:x", nil); err != nil {
		t.Fatal(err)
	}
	m.ownIdx.Store(nil) // the index not made yet
	read, release := make(chan struct{}), make(chan struct{})
	var first atomic.Bool
	m.afterOwnLoad = func() {
		if first.CompareAndSwap(false, true) { // only the first read waits
			close(read)
			<-release
		}
	}
	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); m.Field(ctx) }() // reads {own:x}, then waits
	<-read
	go func() { defer wg.Done(); _ = m.RemoveOwn(ctx, "own:x") }()
	time.Sleep(50 * time.Millisecond) // RemoveOwn is at the store, or waits for the index
	close(release)
	wg.Wait()
	if sets, _ := m.OwnSets(ctx); len(sets) != 0 {
		t.Fatalf("a removed set is back in the index: %+v", sets)
	}
	for _, s := range m.Field(ctx).Sets {
		if s.Own {
			t.Fatalf("a removed set is published: %+v", s)
		}
	}
	if _, err := m.AddRule(ctx, Rule{Set: "own:x", Action: ActionBlock}, 0, false); err == nil {
		t.Fatal("a rule on a set that is gone")
	}
}

// A short key without the own: prefix ("office", "OWN:x", " own:x") is named
// by its handle: rayctl puts own: before a name that has neither own: nor
// bad:, so the key itself, shown, could never be removed.
func TestOwnMalformedShortKeyRemovable(t *testing.T) {
	ctx := context.Background()
	r := newTestRepo(t, 1)
	r.publish(3)
	m, st := testMirror(t, r)
	syncOK(t, m)
	// rayctl's ownTag.
	ownTag := func(s string) string {
		if strings.HasPrefix(s, OwnPrefix) || strings.HasPrefix(s, "bad:") {
			return s
		}
		return OwnPrefix + s
	}
	keys := []string{"office", "OWN:x", " own:x", "own:Bad", "own:x\u200b", "own:x ", "own:x\ufeff", "own:\u202ex", "own:x$y", "own:x\\", "own:x'", "own:x;", "own:x&", "own:x*", "own:x\"\""}
	raw := map[string]string{"own:x": "suffix:b.example\n"}
	for _, k := range keys {
		raw[k] = "suffix:a.example\n"
	}
	b, _ := json.Marshal(raw)
	if err := st.SetSetting(ctx, settingOwn, b); err != nil {
		t.Fatal(err)
	}
	m.reloadOwn(ctx)
	if _, err := m.AddOwn(ctx, "own:new", nil); err == nil {
		t.Fatal("add over wrong ones")
	}
	infos, _ := m.OwnInfos(ctx)
	if len(infos) != len(keys)+1 {
		t.Fatalf("infos %+v", infos)
	}
	for _, o := range infos {
		if o.Tag == "own:x" {
			continue // the working set
		}
		for _, k := range keys {
			if o.Tag == k && k != "own:Bad" {
				t.Fatalf("a key shown as it is, not removable through rayctl or printed like another: %q", o.Tag)
			}
		}
		if err := m.RemoveOwn(ctx, ownTag(o.Tag)); err != nil {
			t.Fatalf("remove %q: %v", o.Tag, err)
		}
	}
	if _, err := m.AddOwn(ctx, "own:new", nil); err != nil {
		t.Fatalf("add after the removals: %v", err)
	}
	// The working own:x is still there: no shown name took it.
	sets, err := m.OwnSets(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var tags []string
	for _, o := range sets {
		tags = append(tags, o.Tag)
	}
	if !slices.Contains(tags, "own:x") {
		t.Fatalf("own:x was removed through a look-alike name: %v", tags)
	}
}

// A key "" of the setting is a malformed set like any other, and goes by its
// handle.
func TestOwnEmptyKeyRemovable(t *testing.T) {
	ctx := context.Background()
	r := newTestRepo(t, 1)
	r.publish(3)
	m, st := testMirror(t, r)
	syncOK(t, m)
	if err := st.SetSetting(ctx, settingOwn, []byte(`{"":"suffix:a.example\n"}`)); err != nil {
		t.Fatal(err)
	}
	m.reloadOwn(ctx)
	infos, _ := m.OwnInfos(ctx)
	if len(infos) != 1 || infos[0].Tag != badHandle("") {
		t.Fatalf("infos %+v", infos)
	}
	if _, err := m.AddOwn(ctx, "own:new", nil); err == nil {
		t.Fatal("add over an empty key")
	}
	if err := m.RemoveOwn(ctx, infos[0].Tag); err != nil {
		t.Fatalf("remove by handle: %v", err)
	}
	if _, err := m.AddOwn(ctx, "own:new", nil); err != nil {
		t.Fatal(err)
	}
}

// A rule goes on an own set and the set goes, at once: the rule check of
// RemoveOwn and AddRule's look at the set are atomic against each other, so
// no rule is left on a set that is not there (§8).
func TestOwnRuleRemoveRace(t *testing.T) {
	ctx := context.Background()
	r := newTestRepo(t, 1)
	r.publish(3)
	m, st := testMirror(t, r)
	syncOK(t, m)
	for i := range 300 {
		if _, err := m.AddOwn(ctx, "own:x", nil); err != nil {
			t.Fatal(err)
		}
		var wg sync.WaitGroup
		wg.Add(2)
		go func() { defer wg.Done(); _, _ = m.AddRule(ctx, Rule{Set: "own:x", Action: ActionBlock}, 0, false) }()
		go func() { defer wg.Done(); _ = m.RemoveOwn(ctx, "own:x") }()
		wg.Wait()
		rs, _ := Rules(ctx, st)
		sets, _ := m.OwnSets(ctx)
		if len(rs) > 0 && len(sets) == 0 {
			t.Fatalf("round %d: a rule on an own set that is gone", i)
		}
		if len(rs) > 0 {
			if _, err := RemoveRule(ctx, st, 1); err != nil {
				t.Fatal(err)
			}
		}
	}
}

// A rule goes on a set and the set is disabled, at once: AddRule's look at
// the served sets and SetSets's look at the rules are atomic against each
// other, so no rule is left on a set the node does not serve.
func TestSetSetsRuleRace(t *testing.T) {
	ctx := context.Background()
	r := newTestRepo(t, 1)
	r.publish(3)
	m, st := testMirror(t, r, "ads")
	syncOK(t, m)
	for i := range 300 {
		if _, err := m.SetSets(ctx, []string{"ads"}, nil); err != nil {
			t.Fatal(err)
		}
		var wg sync.WaitGroup
		wg.Add(2)
		go func() { defer wg.Done(); _, _ = m.AddRule(ctx, Rule{Set: "ads", Action: ActionBlock}, 0, false) }()
		go func() { defer wg.Done(); _, _ = m.SetSets(ctx, nil, []string{"ads"}) }()
		wg.Wait()
		rs, _ := Rules(ctx, st)
		tags, _ := EnabledSets(ctx, st)
		if len(rs) > 0 && len(tags) == 0 {
			t.Fatalf("round %d: a rule on a set that is not served", i)
		}
		if len(rs) > 0 {
			if _, err := RemoveRule(ctx, st, 1); err != nil {
				t.Fatal(err)
			}
		}
	}
}
