// Package nodeapply is the remote apply (docs/spec/remote-apply-v1.md): an
// admin's request over the API that root on the node run rayctl apply,
// once root allowed it (rayctl apply remote on). rayd runs without
// privileges: it writes a request, a root unit (raycontrol-apply.path)
// sees it and runs rayctl apply -request, which checks it against root's
// own option file, applies as rayctl apply does (the plan built and
// checked by root from rayd's checked inputs, spec/apply-plan-v1.md) and
// writes the outcome to a status file rayd reads. Nothing here is held in
// memory: rayd restarts during an apply that changes its unit.
package nodeapply

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/arngory/raycontrol/internal/nodeupdate"
)

const (
	// RequestFile is rayd's: in its state directory, watched by PathUnit.
	RequestFile = "/var/lib/raycontrol/apply-request"
	// Dir is root's (0755): rayd reads what is in it, nobody but root
	// writes it.
	Dir = "/var/lib/raycontrol-apply"
	// PolicyFile is root's (rayctl apply remote on|off): rayd cannot turn
	// the remote apply on.
	PolicyFile = Dir + "/policy.json"
	// StatusFile is the last remote apply's, or the one under way.
	StatusFile = Dir + "/status.json"
	// PathUnit and ServiceUnit run the requests (deploy.Build).
	PathUnit    = "raycontrol-apply.path"
	ServiceUnit = "raycontrol-apply.service"

	// MinInterval: one run a minute at most, counted from the start of
	// the last one.
	MinInterval = time.Minute
	// AttemptInterval: a run that took the lock and was refused on what
	// rayd answered (its inputs, its services, an older rayd) is not a
	// full run, but it cost root the lock, two or three calls to rayd and
	// a plan built: one every 15 s at most, so that a rayd that lies, or a
	// device that asks again and again, cannot keep root busy. Short
	// enough that the admin, once root fixed what was missing, asks again
	// within seconds, not a minute; four a minute stays under systemd's
	// start limit (5 in 10 s).
	AttemptInterval = 15 * time.Second
	// RequestStale: a request older than this is not run, and rayd takes
	// it as not taken (the path unit does not run).
	RequestStale = 10 * time.Minute
	// RunStale: a run with no outcome after this is taken as dead; the
	// unit's own limit is 15 min.
	RunStale = 30 * time.Minute

	maxFile     = 4 << 10  // a request, the policy
	maxStatus   = 16 << 10 // the status
	maxField    = 128
	maxError    = 512
	maxWarnings = 16
)

// States of a remote apply.
const (
	Idle      = "idle"
	Requested = "requested" // rayd wrote the request, root has not taken it yet
	Running   = "running"
	Done      = "done"
	Failed    = "failed" // refused, or failed on the way
)

// Reasons, codes for why a remote apply did not run or did not end well,
// for a program to act on; the error says it for a person.
const (
	ReasonPolicy   = "policy"  // root: the remote apply is off (rayctl apply remote on)
	ReasonRequest  = "request" // root: the request is not well formed
	ReasonStale    = "stale"   // root: the request is older than RequestStale
	ReasonRate     = "rate"    // root: within MinInterval of the last run, or AttemptInterval of the last attempt
	ReasonBusy     = "busy"    // root: an update, a rollback or an apply holds the lock
	ReasonHuman    = "human"   // root: it needs root on the node (a binary missing, misnamed services, an old rayd)
	ReasonApply    = "apply"   // the apply failed on the way; the node may be part changed
	ReasonKilled   = "interrupted"
	ReasonNotTaken = "not_taken" // rayd's: no root unit took the request within RequestStale
)

// ErrWaiting: a request waits already.
var ErrWaiting = errors.New("a remote apply is requested already")

// Request is a remote apply asked for: by whom, when. It carries nothing
// else: root builds the plan itself.
type Request struct {
	ID string    `json:"id"`
	By string    `json:"by"` // "alice/phone (remote)"
	At time.Time `json:"at"`
}

// Status is a remote apply's outcome, or its progress.
type Status struct {
	ID       string   `json:"id"`
	State    string   `json:"state"`
	By       string   `json:"by"`
	Error    string   `json:"error,omitempty"`
	Reason   string   `json:"reason,omitempty"`
	Warnings []string `json:"warnings,omitempty"` // what apply warned of, each line whole
	// Untouched: refused or failed before anything on the node changed.
	Untouched bool      `json:"untouched,omitempty"`
	Requested time.Time `json:"requested"`
	Started   time.Time `json:"started"`
	Ended     time.Time `json:"ended"`
	// LastRun is when the last apply that ran began, carried from status
	// to status: the rate limit counts from it, a refusal does not move it.
	LastRun time.Time `json:"last_run"`
	// LastAttempt is when the last run that took the lock began, whether
	// it went on to apply or was refused on rayd's answers; carried as
	// LastRun. Refusals root decides alone, before the lock (the option,
	// the request, the rate itself), do not move it.
	LastAttempt time.Time `json:"last_attempt,omitempty"`
}

// Policy is root's: whether admins may ask for an apply.
type Policy struct {
	Remote string `json:"remote"` // "on" or "off"
}

// DefaultPolicy is the policy of a node whose root set none: off.
func DefaultPolicy() Policy { return Policy{Remote: "off"} }

// On reports whether p lets admins ask for an apply.
func (p Policy) On() bool { return p.Remote == "on" }

// Check reports a policy root may not set.
func (p Policy) Check() error {
	if p.Remote != "on" && p.Remote != "off" {
		return fmt.Errorf("remote %q: on or off", p.Remote)
	}
	return nil
}

// NewID names a request.
func NewID() string {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// refusal is a check that failed, with the reason code for it.
type refusal struct {
	reason string
	err    error
}

func (e refusal) Error() string { return e.err.Error() }
func (e refusal) Unwrap() error { return e.err }

// Refused is err with a reason code (ReasonPolicy, …).
func Refused(reason string, err error) error { return refusal{reason, err} }

// ReasonOf is the reason code err carries, "" when none.
func ReasonOf(err error) string {
	var r refusal
	if errors.As(err, &r) {
		return r.reason
	}
	return ""
}

var reasonRe = regexp.MustCompile(`^[a-z][a-z_]{0,31}$`)

// Check is a request as root takes it at now: well formed and fresh.
func (r Request) Check(now time.Time) error {
	switch {
	case r.ID == "" || len(r.ID) > 32 || strings.Trim(r.ID, "0123456789abcdef") != "":
		return Refused(ReasonRequest, errors.New("the request has no id"))
	case r.By == "" || len(r.By) > maxField || nodeupdate.Printable(r.By) != r.By:
		return Refused(ReasonRequest, fmt.Errorf("the request names no one who asked (%q)", nodeupdate.Printable(r.By)))
	case now.Sub(r.At) > RequestStale || r.At.Sub(now) > time.Minute:
		return Refused(ReasonStale, fmt.Errorf("the request is from %s: too old to run now", r.At.UTC().Format(time.RFC3339)))
	}
	return nil
}

// NextAt is the first moment a new run may start after s: MinInterval
// after the last that applied, AttemptInterval after the last that took
// the lock, whichever is later; zero when that is past or none ran.
func NextAt(s Status, now time.Time) time.Time {
	var next time.Time
	if !s.LastRun.IsZero() {
		next = s.LastRun.Add(MinInterval)
	}
	if !s.LastAttempt.IsZero() && s.LastAttempt.Add(AttemptInterval).After(next) {
		next = s.LastAttempt.Add(AttemptInterval)
	}
	if !next.After(now) {
		return time.Time{}
	}
	return next
}

// Settled is s as it stands at now: a run with no outcome after RunStale
// (its runner killed with no word: a power cut) failed.
func Settled(s Status, now time.Time) Status {
	if s.State == Running && now.Sub(s.Started) >= RunStale {
		s.State, s.Reason = Failed, ReasonKilled
		s.Error = "interrupted: no outcome within " + RunStale.String() + " (journalctl -u " + ServiceUnit + ")"
	}
	return s
}

// WriteRequest is rayd's: the request in place at once (a temporary file
// linked in), for the path unit to see, unless one waits already
// (ErrWaiting); a stale one is replaced.
func WriteRequest(path string, r Request, now time.Time) error {
	b, err := json.Marshal(r)
	if err != nil {
		return err
	}
	tmp, err := writeTemp(path, b, 0o640)
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(tmp) }()
	if err := os.Link(tmp, path); !errors.Is(err, os.ErrExist) {
		return err
	}
	if w, ok := PeekRequest(path); ok && now.Sub(w.At) < RequestStale {
		return ErrWaiting
	}
	return os.Rename(tmp, path)
}

// ReadRequest is root's: the request, read without following a link (the
// directory is rayd's). ok is false when there is none; with ok and an
// error there is something the path unit sees but no request.
func ReadRequest(path string) (r Request, ok bool, err error) {
	b, err := readLimit(path, maxFile)
	if errors.Is(err, os.ErrNotExist) {
		return r, false, nil
	}
	if err != nil {
		return r, true, Refused(ReasonRequest, err)
	}
	if err := json.Unmarshal(b, &r); err != nil {
		return r, true, Refused(ReasonRequest, fmt.Errorf("the request: %w", err))
	}
	return r, true, nil
}

// RemoveRequest is root's: whatever is at path goes, a directory too (no
// link followed), so that the path unit does not fire again.
func RemoveRequest(path string) error { return os.RemoveAll(path) }

// PeekRequest is rayd's: the request waiting, if any.
func PeekRequest(path string) (Request, bool) {
	var r Request
	b, err := readLimit(path, maxFile)
	if err != nil || json.Unmarshal(b, &r) != nil {
		return r, false
	}
	return r, true
}

// WriteStatus is root's, in its own directory, 0644: rayd reads it.
// Fields are made printable and cut, so that ReadStatus takes the file
// back whatever they held.
func WriteStatus(path string, s Status) error {
	for _, f := range []*string{&s.ID, &s.State, &s.By} {
		*f = clip(nodeupdate.Printable(*f), maxField)
	}
	s.Error = clip(nodeupdate.Printable(s.Error), maxError)
	if s.Reason != "" && !reasonRe.MatchString(s.Reason) {
		s.Reason = ""
	}
	if len(s.Warnings) > maxWarnings {
		s.Warnings = append(slices.Clone(s.Warnings[:maxWarnings-1]), fmt.Sprintf("%d more warnings: journalctl -u %s", len(s.Warnings)-maxWarnings+1, ServiceUnit))
	}
	ws := make([]string, 0, len(s.Warnings))
	for _, w := range s.Warnings {
		ws = append(ws, clip(nodeupdate.Printable(w), maxError))
	}
	s.Warnings = ws
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(s); err != nil {
		return err
	}
	return writeRoot(path, b.Bytes())
}

// ReadStatus is the last status, Idle when there is none.
func ReadStatus(path string) Status {
	var s Status
	b, err := readLimit(path, maxStatus)
	if err != nil || json.Unmarshal(b, &s) != nil || s.State == "" {
		return Status{State: Idle}
	}
	return s
}

// ReadPolicy is root's policy as anyone reads it (rayd, to answer); off
// when there is none or it cannot be read.
func ReadPolicy(path string) Policy {
	p, _ := readPolicy(path, -1)
	return p
}

// ReadRootPolicy is the policy as root's runner takes it: only a regular
// file of owner (root: 0) that no one else may write, else off, and why.
func ReadRootPolicy(path string, owner int) (Policy, error) {
	return readPolicy(path, owner)
}

func readPolicy(path string, owner int) (Policy, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0) //nolint:gosec // G304: a fixed path
	if err != nil {
		return DefaultPolicy(), err
	}
	defer func() { _ = f.Close() }()
	st, err := f.Stat()
	if err != nil {
		return DefaultPolicy(), err
	}
	if !st.Mode().IsRegular() {
		return DefaultPolicy(), fmt.Errorf("%s: not a regular file", path)
	}
	if owner >= 0 {
		sys, ok := st.Sys().(*syscall.Stat_t)
		if !ok || int(sys.Uid) != owner {
			return DefaultPolicy(), fmt.Errorf("%s: not root's", path)
		}
		if st.Mode().Perm()&0o022 != 0 {
			return DefaultPolicy(), fmt.Errorf("%s: others may write it (mode %v)", path, st.Mode().Perm())
		}
	}
	b, err := io.ReadAll(io.LimitReader(f, maxFile+1))
	if err == nil && len(b) > maxFile {
		err = fmt.Errorf("%s: larger than %d bytes", path, maxFile)
	}
	var p Policy
	if err == nil {
		err = json.Unmarshal(b, &p)
	}
	if err == nil {
		err = p.Check()
	}
	if err != nil {
		return DefaultPolicy(), err
	}
	return p, nil
}

// WritePolicy is root's.
func WritePolicy(path string, p Policy) error {
	if err := p.Check(); err != nil {
		return err
	}
	b, err := json.MarshalIndent(p, "", "  ")
	if err != nil {
		return err
	}
	return writeRoot(path, append(b, '\n'))
}

// clip cuts s to at most n bytes, on a rune boundary.
func clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && s[n]&0xc0 == 0x80 {
		n--
	}
	return s[:n] + "…"
}

func writeRoot(path string, b []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil { //nolint:gosec // G301: rayd reads the status and the policy
		return err
	}
	tmp, err := writeTemp(path, b, 0o644)
	if err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil { // replaces a link, does not follow it
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

func writeTemp(path string, b []byte, mode os.FileMode) (string, error) {
	f, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".*")
	if err != nil {
		return "", err
	}
	tmp := f.Name()
	_, err = f.Write(b)
	if err == nil {
		err = f.Chmod(mode)
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		_ = os.Remove(tmp)
		return "", err
	}
	return tmp, nil
}

func readLimit(path string, limit int) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0) //nolint:gosec // G304: fixed paths
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	if st, err := f.Stat(); err != nil || !st.Mode().IsRegular() {
		return nil, fmt.Errorf("%s: not a regular file", path)
	}
	b, err := io.ReadAll(io.LimitReader(f, int64(limit)+1))
	if err == nil && len(b) > limit {
		err = fmt.Errorf("%s: larger than %d bytes", path, limit)
	}
	return b, err
}
