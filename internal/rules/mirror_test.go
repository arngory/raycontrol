package rules

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

func syncOK(t *testing.T, m *Mirror) {
	t.Helper()
	if err := m.Sync(context.Background()); err != nil {
		t.Fatal(err)
	}
}

func TestMirrorAccepts(t *testing.T) {
	ctx := context.Background()
	r := newTestRepo(t, 1)
	f := r.publish(3)
	m, _ := testMirror(t, r, "ads", "zz-inside-only")
	syncOK(t, m)
	st := m.Status(ctx)
	if st.Manifest == nil || st.Manifest.Version != 3 || st.Timestamp == nil || st.Fetched.IsZero() || len(st.Alarms) != 0 {
		t.Fatalf("status %+v", st)
	}
	acc, _ := m.accepted(ctx)
	if acc.Version != 3 || acc.SHA256 != sum(f[ManifestName]) {
		t.Fatalf("accepted %+v", acc)
	}
	// Only the enabled sets' client files: srs and entries, never text.
	for name, b := range f {
		_, err := os.Stat(m.filePath(sum(b)))
		want := name == "ads.srs" || name == "ads.entries.json" || name == "zz-inside-only.srs" || name == "zz-inside-only.entries.json"
		if (err == nil) != want {
			t.Errorf("%s on the disk: %v", name, err == nil)
		}
	}
	fd := m.Field(ctx)
	if fd == nil || fd.Manifest.Version != 3 || len(fd.Sets) != 2 || fd.Sets[0].Tag != "ads" ||
		fd.Manifest.Sig != Path+"m/3.json."+r.lists.id+".minisig" {
		t.Fatalf("field %+v", fd)
	}
	// Enabling a set later fetches its files on the next look.
	if _, err := m.SetSets(ctx, []string{"zz-blocked"}, nil); err != nil {
		t.Fatal(err)
	}
	syncOK(t, m)
	if fd := m.Field(ctx); len(fd.Sets) != 3 {
		t.Fatalf("sets %+v", fd.Sets)
	}
	// cdn and unknown tags are not enabled.
	for _, tag := range []string{"cdn-testcdn", "nope", "Bad.Tag"} {
		if _, err := m.SetSets(ctx, []string{tag}, nil); err == nil {
			t.Errorf("%s enabled", tag)
		}
	}
	// A second look with nothing new fetches no file again.
	r.hits = map[string]int{}
	syncOK(t, m)
	for p, n := range r.hits {
		if strings.HasSuffix(p, ".srs") || strings.HasSuffix(p, ".entries.json") || strings.HasSuffix(p, "manifest.json") {
			t.Errorf("%s fetched again (%d)", p, n)
		}
	}
}

func TestMirrorNeverBackwards(t *testing.T) {
	ctx := context.Background()
	r := newTestRepo(t, 1)
	old := r.publish(3)
	m, st := testMirror(t, r, "ads")
	r.publish(4)
	syncOK(t, m)
	if v := m.Current().Version; v != 4 {
		t.Fatalf("version %d", v)
	}
	// The timestamp goes back to version 3 (a freshness key that keeps an
	// old version alive): the node stays on 4, alarmed.
	r.timestamp(3, old[ManifestName])
	_ = m.Sync(ctx)
	if v := m.Current().Version; v != 4 {
		t.Fatalf("went back to %d", v)
	}
	// The look is not done (no timestamp for 4), and its alarm shows.
	if a := strings.Join(m.Status(ctx).Alarms, "\n"); !strings.Contains(a, "release m1.4 is newer than timestamp.json names (m1.3)") {
		t.Fatalf("alarms %q", a)
	}
	// Off drops the files, keeps the accepted version; a repository that
	// offers only version 3 then is refused.
	if err := m.SetEnabled(ctx, false); err != nil {
		t.Fatal(err)
	}
	m.clear(ctx)
	if _, err := os.Stat(m.dir()); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("off left the files")
	}
	if m.Field(ctx) != nil {
		t.Fatal("a field while off")
	}
	r2 := newTestRepo(t, 1)
	r2.publish(3)
	m2, _ := testMirror(t, r2, "ads")
	m2.Store = st
	if err := st.SetSetting(ctx, settingMirror, []byte("on")); err != nil {
		t.Fatal(err)
	}
	_ = m2.Sync(ctx)
	if m2.Current() != nil {
		t.Fatalf("version %d installed below the accepted 4", m2.Current().Version)
	}
}

func TestMirrorTagChecks(t *testing.T) {
	ctx := context.Background()
	r := newTestRepo(t, 1)
	r.publish(3)
	// A newer release whose timestamp is not signed yet: installed, and an
	// alarm (§3.5).
	r.release(5, r.files(5, nil))
	// A false tag: m1.9 on a commit whose manifest is version 4.
	f4 := r.files(4, nil)
	c4 := r.release(4, f4)
	r.tags["m1.9"] = c4
	// A tag with a leading zero.
	r.tags["m1.07"] = c4
	m, _ := testMirror(t, r, "ads")
	_ = m.Sync(ctx)
	if v := m.Current().Version; v != 5 {
		t.Fatalf("version %d, want 5", v)
	}
	// The timestamp names 3, below the current 5: no timestamp for 5, the
	// look not done, and its alarms show. A timestamp for 5 completes it.
	al := strings.Join(m.Status(ctx).Alarms, "\n")
	for _, want := range []string{"tag m1.9", "m1.07", "release m1.5 is newer than timestamp.json names (m1.3)"} {
		if !strings.Contains(al, want) {
			t.Errorf("no alarm on %s before a done look: %s", want, al)
		}
	}
	f5 := r.commits[r.tags["m1.5"]]
	r.timestamp(5, f5[ManifestName])
	r.tags["m1.6"] = c4 // false: version 4's manifest
	syncOK(t, m)
	al = strings.Join(m.Status(ctx).Alarms, "\n")
	for _, want := range []string{"tag m1.9", "tag m1.6", "m1.07"} {
		if !strings.Contains(al, want) {
			t.Errorf("no alarm on %s: %s", want, al)
		}
	}
	// The done look's alarms replace the last ones: 5 has its timestamp.
	if strings.Contains(al, "is newer than timestamp.json") {
		t.Errorf("an alarm of the look not done stays: %s", al)
	}
	// The alarm is the last done look's: the false tags deleted, it goes.
	delete(r.tags, "m1.9")
	delete(r.tags, "m1.6")
	delete(r.tags, "m1.07")
	syncOK(t, m)
	if a := m.Status(ctx).Alarms; len(a) != 0 {
		t.Errorf("alarms stay: %v", a)
	}
}

// The version timestamp.json names, signed by a key this build does not
// trust: refused, and rayctl status says so (§4.4), with or without a
// version in place.
func TestMirrorRefusesNamedVersion(t *testing.T) {
	ctx := context.Background()
	untrusted := func(r *testRepo, v uint64) {
		f := r.files(v, nil)
		f[ManifestKeySig(r.lists.id)] = newTestKey(9).sign(f[ManifestName], ManifestComment(r.epoch, v), false)
		r.release(v, f)
		r.timestamp(v, f[ManifestName])
	}
	r := newTestRepo(t, 1)
	untrusted(r, 1)
	m, _ := testMirror(t, r, "ads")
	err := m.Sync(ctx)
	if err == nil || !strings.Contains(err.Error(), "version m1.1 refused") {
		t.Fatalf("sync: %v", err)
	}
	if m.Current() != nil {
		t.Fatal("installed")
	}
	if w := strings.Join(m.Warnings(ctx), "\n"); !strings.Contains(w, "version m1.1 refused") {
		t.Fatalf("warnings %q", w)
	}

	r = newTestRepo(t, 1)
	r.publish(4)
	m, _ = testMirror(t, r, "ads")
	syncOK(t, m)
	untrusted(r, 5)
	if err := m.Sync(ctx); err == nil || !strings.Contains(err.Error(), "version m1.5 refused") {
		t.Fatalf("sync: %v", err)
	}
	if v := m.Current().Version; v != 4 {
		t.Fatalf("version %d", v)
	}
	w := strings.Join(m.Warnings(ctx), "\n")
	for _, want := range []string{"version m1.5 refused", "tag m1.5"} {
		if !strings.Contains(w, want) {
			t.Errorf("no %q in warnings %q", want, w)
		}
	}
}

// Alarms are bounded and ordered: a flood of false tag names is a few
// lines after the alarms that matter, a long name is cut, a look made to
// fail clears no alarm, and a look not done that read everything replaces
// the alarms of the last (the repository names the tags).
func TestMirrorAlarmsBounded(t *testing.T) {
	ctx := context.Background()
	r := newTestRepo(t, 1)
	r.publish(3)
	c4 := r.release(4, r.files(4, nil)) // newer than the timestamp: no look is done
	for i := range 40 {
		r.tags["m1.a"+strconv.Itoa(i)] = c4
	}
	// Sorts first among the names, so it is one of those shown.
	r.tags["m1.0"+strings.Repeat("x", 300)] = c4
	m, _ := testMirror(t, r, "ads")
	_ = m.Sync(ctx)
	al := m.Status(ctx).Alarms
	if len(al) != 1+maxNameAlarms+1 || !strings.HasPrefix(al[0], "release m1.4 is newer than timestamp.json names (m1.3)") ||
		al[len(al)-1] != moreNames {
		t.Fatalf("%d alarms: %q", len(al), al)
	}
	cut := false
	for _, a := range al {
		if strings.Contains(a, "m1.0x") {
			cut = strings.Contains(a, "…") && len(a) < maxAlarmTag+100
		}
	}
	if !cut {
		t.Errorf("the long name is not shown cut: %q", al)
	}
	// A look that fails (GitHub down, or made to look so) keeps them.
	r.status = http.StatusBadGateway
	_ = m.Sync(ctx)
	r.status = 0
	if a := m.Status(ctx).Alarms; !slices.Equal(a, al) {
		t.Fatalf("a failed look changed the alarms: %q", a)
	}
	// Other false tags in the next look not done that read everything: the
	// first ones go.
	for name := range r.tags {
		if strings.HasPrefix(name, "m1.a") || strings.HasPrefix(name, "m1.x") {
			delete(r.tags, name)
		}
	}
	r.tags["m1.b1"] = c4
	_ = m.Sync(ctx)
	a := strings.Join(m.Status(ctx).Alarms, "\n")
	if strings.Contains(a, "m1.a") || strings.Contains(a, moreNames) || !strings.Contains(a, "m1.b1") ||
		!strings.Contains(a, "release m1.4 is newer") {
		t.Fatalf("alarms %q", a)
	}
}

// A false tag's alarm stays while its manifest cannot be fetched: a look
// without a verdict on it, done or not, clears no alarm (§2.6).
func TestMirrorAlarmsNeedVerdict(t *testing.T) {
	ctx := context.Background()
	r := newTestRepo(t, 1)
	r.publish(3)
	f4 := r.files(4, nil)
	c4 := r.release(4, f4) // newer than the timestamp: no look is done
	m, _ := testMirror(t, r, "ads")
	_ = m.Sync(ctx)
	r.tags["m1.9"] = c4 // false: version 4's manifest
	_ = m.Sync(ctx)
	has := func(when string) {
		t.Helper()
		if a := strings.Join(m.Status(ctx).Alarms, "\n"); !strings.Contains(a, "tag m1.9") {
			t.Fatalf("%s: alarms %q", when, a)
		}
	}
	has("false tag")
	r.failSuffix = "/" + ManifestName
	if err := m.Sync(ctx); err == nil {
		t.Fatal("no error with the manifest unreachable")
	}
	has("a look not done, the manifest unreachable")
	r.timestamp(4, f4[ManifestName]) // the look is done now
	_ = m.Sync(ctx)
	has("a done look, the manifest unreachable")
	r.failSuffix = ""
	syncOK(t, m)
	has("a done look with the tag")
	delete(r.tags, "m1.9")
	syncOK(t, m)
	if a := m.Status(ctx).Alarms; len(a) != 0 {
		t.Fatalf("alarms stay: %q", a)
	}
}

// A done look without a verdict on some manifest leaves the alarms of the
// looks not done where they are: the next look that sees everything, done
// or not, replaces them (§2.6).
func TestMirrorAlarmsDoneWithoutVerdict(t *testing.T) {
	ctx := context.Background()
	r := newTestRepo(t, 1)
	r.publish(3)
	m, _ := testMirror(t, r, "ads")
	syncOK(t, m)
	// X: the timestamp unreachable, a false tag (version 4's manifest).
	c4 := r.release(4, r.files(4, nil))
	delete(r.tags, "m1.4")
	r.tags["m1.9"] = c4
	r.failSuffix = "/" + TimestampName
	_ = m.Sync(ctx)
	if a := strings.Join(m.Status(ctx).Alarms, "\n"); !strings.Contains(a, "tag m1.9") {
		t.Fatalf("X: alarms %q", a)
	}
	// D: done (the timestamp names the current 3), the false tag gone,
	// another one, a new version's manifest unreachable. D's alarm shows
	// first.
	delete(r.tags, "m1.9")
	r.tags["m1.7"] = c4
	c5 := r.release(5, r.files(5, nil))
	r.failSuffix = c5 + "/" + ManifestName
	_ = m.Sync(ctx)
	if a := m.Status(ctx).Alarms; len(a) != 2 || !strings.HasPrefix(a[0], "tag m1.7") || !strings.HasPrefix(a[1], "tag m1.9") {
		t.Fatalf("D: alarms %q", a)
	}
	delete(r.tags, "m1.7")
	// F: version 5 comes, newer than the timestamp names: not done, but it
	// sees everything.
	r.failSuffix = ""
	_ = m.Sync(ctx)
	a := strings.Join(m.Status(ctx).Alarms, "\n")
	if strings.Contains(a, "m1.9") || strings.Contains(a, "m1.7") || !strings.Contains(a, "release m1.5 is newer than timestamp.json names (m1.3)") {
		t.Fatalf("F: alarms %q", a)
	}
}

func TestBoundAlarms(t *testing.T) {
	var in []string
	for i := range maxAlarms + 3 {
		in = append(in, "release m1."+strconv.Itoa(i))
	}
	in = append(in, fmt.Sprintf(nameAlarm, "m1.x"), in[0])
	out := boundAlarms(in)
	if len(out) != maxAlarms+2 || out[maxAlarms] != moreAlarms || out[0] != in[0] || !isNameAlarm(out[maxAlarms+1]) {
		t.Fatalf("%q", out)
	}
	// Bounding again keeps the lines that stand for the dropped ones.
	if again := boundAlarms(append([]string{"new"}, out...)); again[maxAlarms] != moreAlarms || again[0] != "new" {
		t.Fatalf("%q", again)
	}
}

func TestMirrorRefusesBadFile(t *testing.T) {
	ctx := context.Background()
	r := newTestRepo(t, 1)
	r.publish(3)
	m, _ := testMirror(t, r, "ads")
	syncOK(t, m)
	f := r.publish(4)
	f["ads.srs"] = []byte("tampered")
	err := m.Sync(ctx)
	if err == nil || !strings.Contains(err.Error(), "refused") || m.Current().Version != 3 {
		t.Fatalf("version %d, %v", m.Current().Version, err)
	}
	if !strings.Contains(strings.Join(m.Warnings(ctx), "\n"), "refused") {
		t.Errorf("warnings %v", m.Warnings(ctx))
	}
}

// A look that fails part-way keeps the files it fetched of the version: the
// next fetches only the rest (§4.2), after a restart too.
func TestMirrorPartialKeeps(t *testing.T) {
	ctx := context.Background()
	for _, restart := range []bool{false, true} {
		r := newTestRepo(t, 1)
		r.publish(3)
		m, st := testMirror(t, r, "ads", "zz-blocked", "zz-inside-only")
		syncOK(t, m)
		r.publish(4)
		c4 := r.tags[TagName(1, 4)]
		// Files come in the order of the tags, srs then entries: the
		// third, zz-blocked.srs, fails (the network).
		r.edit(func() { r.failSuffix = "/zz-blocked.srs" })
		r.hitsOf()
		if err := m.Sync(ctx); err == nil || strings.Contains(err.Error(), "refused") || m.Current().Version != 3 {
			t.Fatalf("restart %v: version %d, %v", restart, m.Current().Version, err)
		}
		h := r.hitsOf()
		for _, name := range []string{"ads.srs", "ads.entries.json"} {
			if n := h["/"+c4+"/"+name]; n != 1 {
				t.Fatalf("restart %v: %s fetched %d times", restart, name, n)
			}
		}
		if restart {
			m = &Mirror{Store: st, Dir: m.Dir, Keys: m.Keys, Source: m.Source, HTTP: m.HTTP}
			m.load(ctx)
		}
		r.edit(func() { r.failSuffix = "" })
		syncOK(t, m)
		if v := m.Current().Version; v != 4 {
			t.Fatalf("restart %v: version %d", restart, v)
		}
		h = r.hitsOf()
		for name, want := range map[string]int{"ads.srs": 0, "ads.entries.json": 0, "zz-blocked.srs": 1, "zz-inside-only.srs": 1} {
			if n := h["/"+c4+"/"+name]; n != want {
				t.Errorf("restart %v: %s fetched %d times, want %d", restart, name, n, want)
			}
		}
		if m.Status(ctx).Err != "" || m.st.Pending != nil {
			t.Errorf("restart %v: %q, pending %+v", restart, m.Status(ctx).Err, m.st.Pending)
		}
	}
}

// A newer pending version keeps its files through a look that the network
// kept from its manifest, though an older one is installed in it.
func TestMirrorPendingNewerStays(t *testing.T) {
	ctx := context.Background()
	r := newTestRepo(t, 1)
	r.publish(3)
	m, _ := testMirror(t, r, "ads", "zz-blocked")
	syncOK(t, m)
	r.release(4, r.files(4, nil))
	r.publish(5)
	c5 := r.tags[TagName(1, 5)]
	r.edit(func() { r.failSuffix = "/zz-blocked.srs" })
	_ = m.Sync(ctx)
	r.edit(func() { r.failSuffix = c5 + "/" + ManifestName })
	_ = m.Sync(ctx)
	if v := m.Current().Version; v != 4 {
		t.Fatalf("version %d", v)
	}
	r.hitsOf()
	r.edit(func() { r.failSuffix = "" })
	syncOK(t, m)
	if v := m.Current().Version; v != 5 {
		t.Fatalf("version %d", v)
	}
	if n := r.hitsOf()["/"+c5+"/ads.srs"]; n != 0 {
		t.Errorf("ads.srs of version 5 fetched again (%d)", n)
	}
}

// A version with a file that does not verify is refused once: while its tag
// names the same commit no look fetches its files again for RefuseFor, and
// each says why, after a restart too. Another commit for the tag is tried
// at once, and the files that verified are not fetched again.
func TestMirrorRefusalStands(t *testing.T) {
	ctx := context.Background()
	r := newTestRepo(t, 1)
	r.publish(3)
	m, st := testMirror(t, r, "ads", "zz-blocked")
	clock := time.Unix(r.signed, 0).Add(time.Hour)
	m.Now = func() time.Time { return clock }
	syncOK(t, m)
	f := r.publish(4)
	c4 := r.tags[TagName(1, 4)]
	r.edit(func() { f["zz-blocked.srs"] = tampered(f["zz-blocked.srs"]) })
	if err := m.Sync(ctx); err == nil || !strings.Contains(err.Error(), "version m1.4 refused") {
		t.Fatalf("sync: %v", err)
	}
	for i := range 2 {
		if i == 1 {
			m = &Mirror{Store: st, Dir: m.Dir, Keys: m.Keys, Source: m.Source, HTTP: m.HTTP, Now: m.Now}
			m.load(ctx)
		}
		r.hitsOf()
		err := m.Sync(ctx)
		if err == nil || !strings.Contains(err.Error(), "version m1.4 refused") || !strings.Contains(err.Error(), "zz-blocked.srs") {
			t.Fatalf("look %d: %v", i, err)
		}
		for p, n := range r.hitsOf() {
			if strings.HasPrefix(p, "/"+c4+"/") && !strings.Contains(p, ManifestName) {
				t.Errorf("look %d: %s fetched again (%d)", i, p, n)
			}
		}
		if v := m.Current().Version; v != 3 {
			t.Fatalf("look %d: version %d", i, v)
		}
		if s := m.Status(ctx); !strings.Contains(s.Err, "version m1.4 refused") {
			t.Errorf("look %d: status %q", i, s.Err)
		}
		if w := strings.Join(m.Warnings(ctx), "\n"); !strings.Contains(w, "version m1.4 refused") {
			t.Errorf("look %d: warnings %q", i, w)
		}
	}
	// After RefuseFor it is tried again, the commit the same: only the file
	// that did not verify is fetched, refused again, and held anew.
	for i, tc := range []struct {
		wait time.Duration
		hits int
	}{{RefuseFor - time.Minute, 0}, {2 * time.Minute, 1}, {RefuseFor - time.Minute, 0}} {
		clock = clock.Add(tc.wait)
		r.hitsOf()
		if err := m.Sync(ctx); err == nil || !strings.Contains(err.Error(), "version m1.4 refused") {
			t.Fatalf("after %d: %v", i, err)
		}
		h := r.hitsOf()
		if h["/"+c4+"/zz-blocked.srs"] != tc.hits || h["/"+c4+"/ads.srs"] != 0 {
			t.Fatalf("after %d: hits %v", i, h)
		}
	}
	// The same manifest in another commit: tried, and only the file that
	// did not verify is fetched.
	c4b := r.release(4, r.files(4, nil))
	syncOK(t, m)
	if v := m.Current().Version; v != 4 || m.Status(ctx).Err != "" {
		t.Fatalf("version %d, %q", v, m.Status(ctx).Err)
	}
	h := r.hitsOf()
	for name, want := range map[string]int{"ads.srs": 0, "ads.entries.json": 0, "zz-blocked.srs": 1} {
		if n := h["/"+c4b+"/"+name]; n != want {
			t.Errorf("%s fetched %d times, want %d", name, n, want)
		}
	}
}

// A download cut midway is the network's, not the version's: the next look
// fetches the file again, and only it.
func TestMirrorCutRetried(t *testing.T) {
	ctx := context.Background()
	r := newTestRepo(t, 1)
	r.publish(3)
	m, _ := testMirror(t, r, "ads", "zz-blocked")
	syncOK(t, m)
	r.publish(4)
	c4 := r.tags[TagName(1, 4)]
	r.edit(func() { r.cutSuffix = "/zz-blocked.srs" })
	if err := m.Sync(ctx); err == nil || strings.Contains(err.Error(), "refused") {
		t.Fatalf("sync: %v", err)
	}
	r.hitsOf()
	r.edit(func() { r.cutSuffix = "" })
	syncOK(t, m)
	if v := m.Current().Version; v != 4 {
		t.Fatalf("version %d", v)
	}
	h := r.hitsOf()
	for name, want := range map[string]int{"ads.srs": 0, "zz-blocked.srs": 1} {
		if n := h["/"+c4+"/"+name]; n != want {
			t.Errorf("%s fetched %d times, want %d", name, n, want)
		}
	}
}

// A file that comes whole but shorter than its manifest says is the
// commit's: refused, and not fetched again.
func TestMirrorShortFileRefused(t *testing.T) {
	ctx := context.Background()
	r := newTestRepo(t, 1)
	r.publish(3)
	m, _ := testMirror(t, r, "ads")
	syncOK(t, m)
	f := r.publish(4)
	c4 := r.tags[TagName(1, 4)]
	r.edit(func() { f["ads.srs"] = f["ads.srs"][:len(f["ads.srs"])-3] })
	for i := range 2 {
		r.hitsOf()
		if err := m.Sync(ctx); err == nil || !strings.Contains(err.Error(), "version m1.4 refused") {
			t.Fatalf("look %d: %v", i, err)
		}
		if n, want := r.hitsOf()["/"+c4+"/ads.srs"], 1-i; n != want {
			t.Errorf("look %d: ads.srs fetched %d times, want %d", i, n, want)
		}
	}
}

// A node with no version yet keeps what a first download fetched, and a
// refusal, through a restart.
func TestMirrorPendingFirst(t *testing.T) {
	ctx := context.Background()
	restart := func(m *Mirror) *Mirror {
		m2 := &Mirror{Store: m.Store, Dir: m.Dir, Keys: m.Keys, Source: m.Source, HTTP: m.HTTP}
		m2.load(ctx)
		return m2
	}
	r := newTestRepo(t, 1)
	r.publish(3)
	c3 := r.tags[TagName(1, 3)]
	m, _ := testMirror(t, r, "ads", "zz-blocked")
	r.edit(func() { r.failSuffix = "/zz-blocked.srs" })
	if err := m.Sync(ctx); err == nil || m.Current() != nil {
		t.Fatalf("sync: %v", err)
	}
	m = restart(m)
	r.hitsOf()
	r.edit(func() { r.failSuffix = "" })
	syncOK(t, m)
	h := r.hitsOf()
	if m.Current() == nil || h["/"+c3+"/ads.srs"] != 0 || h["/"+c3+"/zz-blocked.srs"] != 1 {
		t.Fatalf("installed %v, hits %v", m.Current() != nil, h)
	}

	r = newTestRepo(t, 1)
	f := r.publish(3)
	c3 = r.tags[TagName(1, 3)]
	r.edit(func() { f["zz-blocked.srs"] = tampered(f["zz-blocked.srs"]) })
	m, _ = testMirror(t, r, "ads", "zz-blocked")
	if err := m.Sync(ctx); err == nil || !strings.Contains(err.Error(), "version m1.3 refused") {
		t.Fatalf("sync: %v", err)
	}
	m = restart(m)
	r.hitsOf()
	if err := m.Sync(ctx); err == nil || !strings.Contains(err.Error(), "version m1.3 refused") {
		t.Fatalf("after a restart: %v", err)
	}
	for p, n := range r.hitsOf() {
		if strings.HasPrefix(p, "/"+c3+"/") && !strings.Contains(p, ManifestName) {
			t.Errorf("%s fetched again (%d)", p, n)
		}
	}
}

// A flood of pull requests' references, of version tags and of false ones
// is an alarm line each and hides not the version timestamp.json names,
// however many tags are above it; the look is done. By protocol v2 and by
// v0, which reads them all as a stream.
func TestMirrorTagListFlood(t *testing.T) {
	ctx := context.Background()
	for _, v2Status := range []int{0, http.StatusBadRequest} {
		r := newTestRepo(t, 1)
		r.v2Status = v2Status
		r.publish(3)
		m, _ := testMirror(t, r, "ads")
		syncOK(t, m)
		fetched := m.Status(ctx).Fetched
		r.edit(func() {
			r.pulls = 50000 // two refs each: some 6 MiB
			c3 := r.tags[TagName(1, 3)]
			for i := range 5000 {
				r.tags[TagName(1, uint64(10+i))] = c3 // version 3's manifest: false
				r.tags["m1.0"+strconv.Itoa(i)] = c3
			}
		})
		r.publish(7)
		syncOK(t, m)
		st := m.Status(ctx)
		if st.Manifest == nil || st.Manifest.Version != 7 || !st.Fetched.After(fetched) {
			t.Fatalf("v2 status %d: version %v, fetched %v (was %v)", v2Status, st.Manifest, st.Fetched, fetched)
		}
		n := 0
		for _, a := range st.Alarms {
			if strings.Contains(a, "not looked at") {
				n++
				if !strings.HasPrefix(a, fmt.Sprintf("%d version tags below the %d highest", 5000+1-MaxTagRefs, MaxTagRefs)) {
					t.Errorf("v2 status %d: alarm %q", v2Status, a)
				}
			}
		}
		if n != 1 || !slices.Contains(st.Alarms, moreNames) {
			t.Fatalf("v2 status %d: alarms %q", v2Status, st.Alarms)
		}
	}
}

// The tags come by protocol v2's ls-refs, with an annotated tag's commit
// peeled; when v2 fails (a status, another type, a malformed answer) by v0
// in the same look. GitHub's 403/429 is not asked again by v0.
func TestMirrorTagsV2(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name     string
		status   int
		ctype    string
		body     string
		infoRefs int
	}{
		{"v2", 0, "", "", 0},
		{"400", http.StatusBadRequest, "", "", 1},
		{"malformed", 0, "", pkt("garbage\n") + "0000", 1},
		{"torn", 0, "", pkt(strings.Repeat("a", 40) + " refs/tags/m1.3\n"), 1},
		{"another type", 0, "text/plain; charset=utf-8", "", 1},
		{"a parameter", 0, "application/x-git-upload-pack-result; charset=utf-8", "", 0},
	} {
		r := newTestRepo(t, 1)
		r.publish(3)
		r.annotated[TagName(1, 3)] = true
		r.v2Status, r.v2Type, r.v2Body = tc.status, tc.ctype, tc.body
		m, _ := testMirror(t, r, "ads")
		r.hitsOf()
		syncOK(t, m)
		if m.Current() == nil || m.Current().Version != 3 {
			t.Fatalf("%s: not installed", tc.name)
		}
		if h := r.hitsOf(); h["/git-upload-pack"] != 1 || h["/info/refs"] != tc.infoRefs {
			t.Errorf("%s: hits %v", tc.name, h)
		}
	}
	r := newTestRepo(t, 1)
	r.publish(3)
	m, _ := testMirror(t, r, "ads")
	r.v2Status = http.StatusTooManyRequests
	r.hitsOf()
	if err := m.Sync(ctx); err == nil || !strings.Contains(err.Error(), "403/429") {
		t.Fatalf("sync: %v", err)
	}
	if h := r.hitsOf(); h["/info/refs"] != 0 {
		t.Errorf("v0 asked after a 429: %v", h)
	}
}

// tampered is b with its first byte changed: the size it had, another
// SHA-256.
func tampered(b []byte) []byte {
	b = slices.Clone(b)
	b[0] ^= 1
	return b
}

func TestMirrorRestart(t *testing.T) {
	ctx := context.Background()
	r := newTestRepo(t, 1)
	f := r.publish(3)
	m, st := testMirror(t, r, "ads")
	syncOK(t, m)
	// A torn file: the next rayd drops it and fetches it again.
	p := m.filePath(sum(f["ads.srs"]))
	if err := os.WriteFile(p, []byte("torn"), 0o600); err != nil {
		t.Fatal(err)
	}
	m2 := &Mirror{Store: st, Dir: m.Dir, Keys: m.Keys, Source: m.Source, HTTP: m.HTTP}
	m2.load(ctx)
	if m2.Current() == nil || m2.Current().Version != 3 || m2.Status(ctx).Timestamp == nil {
		t.Fatal("the version was not loaded")
	}
	if _, err := os.Stat(p); err == nil {
		t.Fatal("the torn file stayed")
	}
	syncOK(t, m2)
	if b, err := os.ReadFile(p); err != nil || string(b) != string(f["ads.srs"]) {
		t.Fatalf("not fetched again: %v", err)
	}
	// A manifest changed on the disk: everything goes.
	if err := os.WriteFile(filepath.Join(m.versionDir(3), ManifestName), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	m3 := &Mirror{Store: st, Dir: m.Dir, Keys: m.Keys}
	m3.load(ctx)
	if m3.Current() != nil {
		t.Fatal("a changed manifest loaded")
	}
	// Another key set (a build of epoch 2) loads nothing either.
	m5 := &Mirror{Store: st, Dir: m.Dir, Keys: m.Keys, Source: m.Source, HTTP: m.HTTP}
	syncOK(t, m5)
	if m5.Current() == nil {
		t.Fatal("the accepted version itself was not taken again")
	}
	m4 := &Mirror{Store: st, Dir: m.Dir, Keys: newTestKey(7).set(t, 2)}
	m4.load(ctx)
	if m4.Current() != nil {
		t.Fatal("loaded under another key set")
	}
}

func TestMirrorLimited(t *testing.T) {
	ctx := context.Background()
	r := newTestRepo(t, 1)
	r.publish(3)
	m, _ := testMirror(t, r)
	now := time.Unix(r.signed+3600, 0)
	m.Now = func() time.Time { return now }
	// No timestamp yet, so the mirror hurries: hourly.
	if w := m.nextWait(nil); w != HurryInterval {
		t.Fatalf("before: wait %s", w)
	}
	r.status = http.StatusTooManyRequests
	look := func(want bool) {
		t.Helper()
		err := m.Sync(ctx)
		if failed := err != nil && strings.Contains(err.Error(), "403/429 on 3 days"); failed != want {
			t.Fatalf("at %s: %v", now.UTC(), err)
		}
		// After a limited look the next is a day on, however hurried.
		if w := m.nextWait(nil); w != Interval {
			t.Fatalf("after a limited look: wait %s", w)
		}
	}
	// Many looks on one day are one day of the streak.
	for range 5 {
		look(false)
		now = now.Add(time.Hour)
	}
	now = now.Add(Interval)
	look(false)
	now = now.Add(Interval)
	look(true)
	r.status = 0
	syncOK(t, m)
	// Days in a row, with nothing else between: a day of 429, three of
	// another failure, two of 429 are no failed check; a third is.
	day := func(status int) error {
		now = now.Add(Interval)
		r.status = status
		return m.Sync(ctx)
	}
	if err := day(http.StatusTooManyRequests); err == nil || strings.Contains(err.Error(), "403/429 on") {
		t.Fatalf("day 1: %v", err)
	}
	for i := 2; i <= 4; i++ {
		if err := day(http.StatusInternalServerError); err == nil {
			t.Fatalf("day %d: no failure", i)
		}
	}
	for i := 5; i <= 6; i++ {
		if err := day(http.StatusForbidden); err == nil || strings.Contains(err.Error(), "403/429 on") {
			t.Fatalf("day %d: %v", i, err)
		}
	}
	if err := day(http.StatusForbidden); err == nil || !strings.Contains(err.Error(), "403/429 on 3 days") {
		t.Fatalf("day 7: %v", err)
	}
	// Another failure on the same day as a 429 ends the streak too.
	now = now.Add(Interval)
	r.status = http.StatusForbidden
	_ = m.Sync(ctx)
	now = now.Add(time.Hour) // the same UTC day
	r.status = http.StatusInternalServerError
	if err := m.Sync(ctx); err == nil {
		t.Fatal("no failure")
	}
	for i := 2; i <= 3; i++ {
		if err := day(http.StatusForbidden); err == nil || strings.Contains(err.Error(), "403/429 on") {
			t.Fatalf("day %d after a 500: %v", i, err)
		}
	}
	// A day skipped starts the streak anew.
	now = now.Add(Interval)
	if err := day(http.StatusForbidden); err == nil || strings.Contains(err.Error(), "403/429 on") {
		t.Fatalf("after a day without a look: %v", err)
	}
	r.status = 0
	syncOK(t, m)
	if m.limitedDays != 0 || m.lastLimited {
		t.Fatal("a done look did not end the streak")
	}
}

func TestMirrorTimestamps(t *testing.T) {
	ctx := context.Background()
	r := newTestRepo(t, 1)
	f := r.publish(3)
	m, _ := testMirror(t, r, "ads")
	now := time.Unix(r.signed+86400, 0)
	m.Now = func() time.Time { return now }
	syncOK(t, m)
	if s := m.Status(ctx); s.Freshness != Fresh || m.nextWait(nil) != Interval {
		t.Fatalf("freshness %s, wait %s", s.Freshness, m.nextWait(nil))
	}
	// A later signature of the same manifest takes the place; the earlier
	// one's files stay served for Keep.
	first := r.signed
	r.signed += 86400
	r.timestamp(3, f[ManifestName])
	syncOK(t, m)
	if m.Status(ctx).Timestamp.Signed != r.signed {
		t.Fatal("the later signature did not count")
	}
	if _, ok := m.lookup("t/" + itoa(first) + ".json"); !ok {
		t.Fatal("the earlier timestamp is no longer served")
	}
	// One signed more than 2 days ahead is not taken.
	r.signed = now.Unix() + MaxAhead + 3600
	r.timestamp(3, f[ManifestName])
	if err := m.Sync(ctx); err == nil || !strings.Contains(err.Error(), "ahead") {
		t.Fatalf("a timestamp from the future: %v", err)
	}
	// Half the period gone: hourly.
	now = time.Unix(first+86400+FreshnessPeriod/2, 0)
	if m.nextWait(nil) != HurryInterval {
		t.Fatal("not hourly past half the period")
	}
	now = time.Unix(first+86400+FreshnessPeriod-86400, 0)
	if w := strings.Join(m.Warnings(ctx), "\n"); !strings.Contains(w, "freshness ends") {
		t.Errorf("warnings %q", w)
	}
	// After Keep the earlier timestamp goes.
	now = now.Add(Keep)
	m.prune(ctx)
	m.reindex(ctx)
	if _, ok := m.lookup("t/" + itoa(first) + ".json"); ok {
		t.Fatal("the earlier timestamp served past Keep")
	}
}

func itoa(n int64) string { return strconv.FormatInt(n, 10) }

func TestServe(t *testing.T) {
	ctx := context.Background()
	r := newTestRepo(t, 1)
	f3 := r.publish(3)
	m, st := testMirror(t, r, "ads")
	now := time.Now()
	m.Now = func() time.Time { return now }
	syncOK(t, m)
	devOK := true
	h := m.Handler(func(*http.Request) (string, error) {
		if !devOK {
			return "", errors.New("auth")
		}
		return "dev1", nil
	})
	get := func(method, p string) (int, string) {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest(method, p, nil))
		b, _ := io.ReadAll(w.Result().Body)
		return w.Code, string(b)
	}
	fd := m.Field(ctx)
	for _, p := range []string{fd.Manifest.Path, fd.Manifest.Sig, fd.Timestamp.Path, fd.Timestamp.Sig, fd.Sets[0].Path, Path + sum(f3["ads.entries.json"]) + ".json"} {
		if code, _ := get("GET", p); code != 200 {
			t.Errorf("%s: %d", p, code)
		}
	}
	if code, body := get("GET", Path+sum(f3["ads.srs"])+".srs"); code != 200 || body != string(f3["ads.srs"]) {
		t.Errorf("ads.srs: %d %q", code, body)
	}
	for _, p := range []string{
		Path + sum(f3["zz-blocked.srs"]) + ".srs", // not enabled
		Path + sum(f3["ads.txt"]) + ".txt",        // text is the relay's
		Path + sum(f3["ads.srs"]) + ".json",       // not its form
		Path + "m/3.json.minisig",                 // the plain name is not served
		Path + "m/../state.json",
		Path + "state.json",
	} {
		if code, _ := get("GET", p); code != 404 {
			t.Errorf("%s: %d", p, code)
		}
	}
	if code, _ := get("POST", fd.Manifest.Path); code != 404 {
		t.Error("POST served")
	}
	devOK = false
	if code, _ := get("GET", fd.Manifest.Path); code != 404 {
		t.Error("served without auth")
	}
	devOK = true
	// A new version: the previous one's files for Keep, then 404.
	r.publish(4)
	syncOK(t, m)
	if code, _ := get("GET", Path+"m/3.json"); code != 200 {
		t.Error("the previous manifest is not served")
	}
	if code, _ := get("GET", Path+sum(f3["ads.srs"])+".srs"); code != 200 {
		t.Error("the previous version's set is not served")
	}
	now = now.Add(Keep + time.Minute)
	if code, _ := get("GET", Path+"m/3.json"); code != 404 {
		t.Error("the previous manifest served past Keep")
	}
	// Disabled: 404 at once.
	if _, err := m.SetSets(ctx, nil, []string{"ads"}); err != nil {
		t.Fatal(err)
	}
	if code, _ := get("GET", m.Field(ctx).Manifest.Path); code != 200 {
		t.Error("the manifest is not served")
	}
	if fd := m.Field(ctx); len(fd.Sets) != 0 {
		t.Errorf("sets %+v", fd.Sets)
	}
	// Off: everything 404.
	if err := st.SetSetting(ctx, settingMirror, []byte("off")); err != nil {
		t.Fatal(err)
	}
	if code, _ := get("GET", Path+"m/4.json"); code != 404 {
		t.Error("served while off")
	}
}

// logBuf is a log sink a test reads while the mirror writes.
type logBuf struct {
	mu sync.Mutex
	b  strings.Builder
}

func (l *logBuf) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *logBuf) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

// The lines of rayctl status reach the journal (§4.4): the freshness that
// ended once an hour, not once a look.
func TestMirrorLogsExpired(t *testing.T) {
	ctx := context.Background()
	r := newTestRepo(t, 1)
	r.publish(3)
	m, _ := testMirror(t, r, "ads")
	buf := &logBuf{}
	m.Log = slog.New(slog.NewTextHandler(buf, nil))
	now := time.Unix(r.signed, 0).Add(time.Hour)
	m.Now = func() time.Time { return now }
	syncOK(t, m)
	now = time.Unix(r.signed+FreshnessPeriod, 0).Add(24 * time.Hour)
	for range 3 {
		m.look(ctx, ctx, nil)
		now = now.Add(time.Minute)
	}
	if n := strings.Count(buf.String(), "the lists expired"); n != 1 {
		t.Fatalf("%d lines in an hour:\n%s", n, buf.String())
	}
	now = now.Add(time.Hour)
	m.look(ctx, ctx, nil)
	if n := strings.Count(buf.String(), "the lists expired"); n != 2 {
		t.Fatalf("%d lines after an hour:\n%s", n, buf.String())
	}
}

// A release newer than timestamp.json names, the freeze alarm, is logged.
func TestMirrorLogsFreeze(t *testing.T) {
	ctx := context.Background()
	r := newTestRepo(t, 1)
	old := r.publish(3)
	m, _ := testMirror(t, r, "ads")
	buf := &logBuf{}
	m.Log = slog.New(slog.NewTextHandler(buf, nil))
	r.publish(4)
	syncOK(t, m)
	r.timestamp(3, old[ManifestName])
	m.look(ctx, ctx, nil)
	if !strings.Contains(buf.String(), "release m1.4 is newer than timestamp.json names (m1.3)") {
		t.Fatalf("log:\n%s", buf.String())
	}
}

// recLog keeps the messages of the records it gets.
type recLog struct {
	mu   *sync.Mutex
	msgs *[]string
}

func (h recLog) Enabled(context.Context, slog.Level) bool { return true }
func (h recLog) Handle(_ context.Context, r slog.Record) error {
	h.mu.Lock()
	*h.msgs = append(*h.msgs, r.Message)
	h.mu.Unlock()
	return nil
}
func (h recLog) WithAttrs([]slog.Attr) slog.Handler { return h }
func (h recLog) WithGroup(string) slog.Handler      { return h }

// What a look logs itself (a failed look, a refused version, a false tag)
// is not logged a second time as a line of rayctl status (§4.4).
func TestMirrorLogsOnce(t *testing.T) {
	ctx := context.Background()
	r := newTestRepo(t, 1)
	r.publish(3)
	m, _ := testMirror(t, r, "ads", "zz-blocked")
	var msgs []string
	m.Log = slog.New(recLog{mu: &sync.Mutex{}, msgs: &msgs})
	clock := time.Unix(r.signed, 0).Add(time.Hour)
	m.Now = func() time.Time { return clock }
	syncOK(t, m)
	f := r.publish(4)
	c4 := r.tags[TagName(1, 4)]
	r.edit(func() { f["zz-blocked.srs"] = tampered(f["zz-blocked.srs"]) })
	r.tags["m1.9"] = c4
	msgs = nil
	m.look(ctx, ctx, nil)
	// The status has all three; the log has each once, as the look wrote it.
	errLine := "rules: " + m.Status(ctx).Err
	ws := strings.Join(m.Warnings(ctx), "\n")
	if !strings.Contains(ws, "version m1.4 refused") || !strings.Contains(ws, "rules: tag m1.9") {
		t.Fatalf("status lacks the refusal or the false tag:\n%s", ws)
	}
	count := func(want string) (n int) {
		for _, s := range msgs {
			if s == want {
				n++
			}
		}
		return n
	}
	for _, want := range []string{"rules: the lists were not fetched", "rules: a version refused", "rules: a false version tag"} {
		if n := count(want); n != 1 {
			t.Errorf("%q logged %d times: %q", want, n, msgs)
		}
	}
	for _, s := range msgs {
		if s == errLine || strings.HasPrefix(s, "rules: tag m") {
			t.Errorf("a status line logged again: %q", s)
		}
	}
}

// A rule's line under the next manifest is the same line: one key, so one
// log line an hour (§4.4).
func TestWarnKeyManifestNumber(t *testing.T) {
	a := warnKey("rules: enforce block on zz-old is not published: not a set of manifest 5")
	b := warnKey("rules: enforce block on zz-old is not published: not a set of manifest 6")
	if a != b {
		t.Fatalf("two keys for one line: %q, %q", a, b)
	}
	if c := warnKey("rules: enforce block on zz-new is not published: not a set of manifest 6"); c == b {
		t.Fatalf("another set's line has the same key %q", c)
	}
}

// event keeps no key past its hour: lines of past versions do not pile up.
func TestEventDropsOldKeys(t *testing.T) {
	r := newTestRepo(t, 1)
	m, _ := testMirror(t, r, "ads")
	m.Log = slog.New(slog.NewTextHandler(&logBuf{}, nil))
	now := time.Unix(r.signed, 0)
	m.Now = func() time.Time { return now }
	for i := range 50 {
		m.event(fmt.Sprintf("k%d", i), "line")
	}
	now = now.Add(logEvery)
	m.event("last", "line")
	m.mu.Lock()
	n := len(m.logged)
	m.mu.Unlock()
	if n != 1 {
		t.Fatalf("%d keys kept after an hour", n)
	}
}
