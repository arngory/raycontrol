package nodeapply

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestRequestCheck(t *testing.T) {
	now := time.Now()
	ok := Request{ID: NewID(), By: "alice/phone (remote)", At: now.Add(-time.Second)}
	if err := ok.Check(now); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		r            func(Request) Request
		want, reason string
	}{
		{func(r Request) Request { r.ID = ""; return r }, "no id", ReasonRequest},
		{func(r Request) Request { r.ID = "../../x"; return r }, "no id", ReasonRequest},
		{func(r Request) Request { r.ID = strings.Repeat("a", 33); return r }, "no id", ReasonRequest},
		{func(r Request) Request { r.By = ""; return r }, "no one", ReasonRequest},
		{func(r Request) Request { r.By = "alice\nremote apply done"; return r }, "no one", ReasonRequest},
		{func(r Request) Request { r.By = strings.Repeat("a", 129); return r }, "no one", ReasonRequest},
		{func(r Request) Request { r.At = now.Add(-RequestStale - time.Second); return r }, "too old", ReasonStale},
		{func(r Request) Request { r.At = now.Add(2 * time.Minute); return r }, "too old", ReasonStale},
	} {
		err := c.r(ok).Check(now)
		if err == nil || !strings.Contains(err.Error(), c.want) || ReasonOf(err) != c.reason {
			t.Errorf("%+v: %v (%q), want %q (%q)", c.r(ok), err, ReasonOf(err), c.want, c.reason)
		}
	}
}

// rayd writes, root reads: one request at a time, a stale one replaced,
// nothing taken through a link.
func TestRequestFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "apply-request")
	now := time.Now()
	r := Request{ID: NewID(), By: "alice/phone (remote)", At: now}
	if _, ok, err := ReadRequest(path); ok || err != nil {
		t.Fatalf("none: %v %v", ok, err)
	}
	if err := WriteRequest(path, r, now); err != nil {
		t.Fatal(err)
	}
	if st, _ := os.Stat(path); st.Mode().Perm() != 0o640 {
		t.Errorf("mode %v", st.Mode())
	}
	other := Request{ID: NewID(), By: "bob/phone (remote)", At: now}
	if err := WriteRequest(path, other, now); !errors.Is(err, ErrWaiting) {
		t.Fatalf("a second request: %v", err)
	}
	if got, ok, err := ReadRequest(path); !ok || err != nil || got.ID != r.ID {
		t.Fatalf("read %+v %v %v", got, ok, err)
	}
	// A request older than RequestStale: replaced.
	if err := WriteRequest(path, other, now.Add(RequestStale)); err != nil {
		t.Fatal(err)
	}
	if got, _ := PeekRequest(path); got.ID != other.ID {
		t.Fatalf("not replaced: %+v", got)
	}
	// rayd's directory: a link in place of the request is something, not a
	// request, and is removed whole.
	secret := filepath.Join(dir, "secret")
	os.WriteFile(secret, []byte(`{"id":"ab","by":"x","at":"2026-01-01T00:00:00Z"}`), 0o600)
	os.Remove(path)
	os.Symlink(secret, path)
	if _, ok, err := ReadRequest(path); !ok || err == nil || ReasonOf(err) != ReasonRequest {
		t.Fatalf("a link: %v %v", ok, err)
	}
	if err := RemoveRequest(path); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(secret); err != nil {
		t.Fatalf("the link's target went: %v", err)
	}
	os.Mkdir(path, 0o755)
	if _, ok, err := ReadRequest(path); !ok || err == nil {
		t.Fatalf("a directory: %v %v", ok, err)
	}
	if err := RemoveRequest(path); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(path, []byte(strings.Repeat("x", maxFile+1)), 0o640)
	if _, ok, err := ReadRequest(path); !ok || err == nil {
		t.Fatalf("too large: %v %v", ok, err)
	}
}

// The status is root's: whatever its fields held, rayd reads it back, and
// nothing in it acts on a terminal.
func TestStatusFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "d", "status.json")
	if s := ReadStatus(path); s.State != Idle {
		t.Fatalf("none: %+v", s)
	}
	var ws []string
	for range 40 {
		ws = append(ws, "a\x1b[2Jwarning "+strings.Repeat("ж", 400))
	}
	now := time.Now().UTC()
	s := Status{ID: "ab", State: Failed, By: "x\ny", Error: strings.Repeat("e", 2000), Reason: "Not A Code", Warnings: ws, Started: now, LastRun: now}
	if err := WriteStatus(path, s); err != nil {
		t.Fatal(err)
	}
	if st, _ := os.Stat(path); st.Mode().Perm() != 0o644 {
		t.Errorf("mode %v", st.Mode())
	}
	got := ReadStatus(path)
	if got.State != Failed || got.By != "x?y" || len(got.Error) > maxError+len("…") || got.Reason != "" || len(got.Warnings) != maxWarnings ||
		!strings.Contains(got.Warnings[maxWarnings-1], "more warnings") || !got.LastRun.Equal(now) {
		t.Fatalf("read back %+v", got)
	}
	for _, w := range got.Warnings {
		if strings.ContainsRune(w, 0x1b) || len(w) > maxError+len("…") {
			t.Fatalf("warning %q", w)
		}
	}
	b, _ := os.ReadFile(path)
	if len(b) > maxStatus {
		t.Fatalf("%d bytes: ReadStatus would not take it", len(b))
	}
}

// Root's option: off unless root's file says on; the runner takes it only
// from a regular file of root's that no one else writes.
func TestPolicy(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "policy.json")
	me := os.Getuid()
	if p := ReadPolicy(path); p.On() {
		t.Fatal("no file: on")
	}
	if p, err := ReadRootPolicy(path, me); p.On() || !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("no file: %v %v", p, err)
	}
	if err := WritePolicy(path, Policy{Remote: "yes"}); err == nil {
		t.Fatal("remote yes written")
	}
	if err := WritePolicy(path, Policy{Remote: "on"}); err != nil {
		t.Fatal(err)
	}
	if p := ReadPolicy(path); !p.On() {
		t.Fatal("on: off")
	}
	if p, err := ReadRootPolicy(path, me); !p.On() || err != nil {
		t.Fatalf("the owner's: %v %v", p, err)
	}
	// Another owner (rayd's file, where root's should be): off.
	if p, err := ReadRootPolicy(path, me+1); p.On() || err == nil || !strings.Contains(err.Error(), "not root's") {
		t.Fatalf("another owner's: %v %v", p, err)
	}
	// Others may write it: off.
	os.Chmod(path, 0o664)
	if p, err := ReadRootPolicy(path, me); p.On() || err == nil {
		t.Fatalf("group-writable: %v %v", p, err)
	}
	os.Chmod(path, 0o646)
	if p, err := ReadRootPolicy(path, me); p.On() || err == nil {
		t.Fatalf("world-writable: %v %v", p, err)
	}
	os.Chmod(path, 0o644)
	// A link to a file that says on: off, for root and rayd.
	link := filepath.Join(dir, "link.json")
	os.Symlink(path, link)
	if p, err := ReadRootPolicy(link, me); p.On() || err == nil {
		t.Fatalf("a link: %v %v", p, err)
	}
	if ReadPolicy(link).On() {
		t.Fatal("a link: on for rayd")
	}
	for _, bad := range []string{`{"remote":"ON"}`, `{"remote":1}`, `on`, ``} {
		os.WriteFile(path, []byte(bad), 0o644)
		if p, _ := ReadRootPolicy(path, me); p.On() || ReadPolicy(path).On() {
			t.Errorf("%q: on", bad)
		}
	}
}

func TestNextAtAndSettled(t *testing.T) {
	now := time.Now()
	if !NextAt(Status{}, now).IsZero() {
		t.Error("none ran: wait")
	}
	if got := NextAt(Status{LastRun: now.Add(-20 * time.Second)}, now); !got.Equal(now.Add(40 * time.Second)) {
		t.Errorf("20 s after: %v", got.Sub(now))
	}
	if !NextAt(Status{LastRun: now.Add(-MinInterval)}, now).IsZero() {
		t.Error("a minute after: wait")
	}
	// A refused attempt that took the lock: AttemptInterval, the later of
	// the two limits.
	if got := NextAt(Status{LastAttempt: now.Add(-5 * time.Second)}, now); !got.Equal(now.Add(AttemptInterval - 5*time.Second)) {
		t.Errorf("an attempt 5 s ago: %v", got.Sub(now))
	}
	if got := NextAt(Status{LastRun: now.Add(-50 * time.Second), LastAttempt: now.Add(-5 * time.Second)}, now); !got.Equal(now.Add(AttemptInterval - 5*time.Second)) {
		t.Errorf("a run 50 s ago, an attempt 5 s ago: %v", got.Sub(now))
	}
	if got := NextAt(Status{LastRun: now.Add(-20 * time.Second), LastAttempt: now.Add(-14 * time.Second)}, now); !got.Equal(now.Add(40 * time.Second)) {
		t.Errorf("a run 20 s ago: %v", got.Sub(now))
	}
	if !NextAt(Status{LastRun: now.Add(-2 * MinInterval), LastAttempt: now.Add(-AttemptInterval)}, now).IsZero() {
		t.Error("both past: wait")
	}
	run := Status{State: Running, Started: now.Add(-RunStale + time.Second)}
	if Settled(run, now).State != Running {
		t.Error("a fresh run settled")
	}
	run.Started = now.Add(-RunStale)
	if s := Settled(run, now); s.State != Failed || s.Reason != ReasonKilled || !strings.Contains(s.Error, "interrupted") {
		t.Errorf("a dead run: %+v", s)
	}
}
