package rules

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/arngory/raycontrol/internal/store"
)

// The node's bounds on what it publishes (§5, 2026-12-05), so the field
// never reaches the client's (256 KiB, 512 sets[] and enforce[] elements,
// paths of 256 bytes): TestFieldBound builds the largest.
const (
	MaxSets      = 256       // enabled sets of the lists
	MaxTag       = 128       // bytes of the tag of a set served (the client reads no longer one)
	MaxReadTag   = 128       // a file of the manifest with a longer tag is skipped (FORMAT §6)
	MaxOwnSets   = 16        // the node's own sets
	MaxOwnSize   = 256 << 10 // bytes of one own set
	MaxOwnLines  = 10000     // lines of one own set
	MaxOwnTotal  = 1 << 20   // bytes of all own sets
	MaxFieldSize = 256 << 10 // the client's bound on the field
)

const (
	// DefaultDir is under rayd's state directory (§9).
	DefaultDir = "/var/lib/raycontrol/rules"
	// MinFree is the room rayctl rules mirror on asks for (§4.1).
	MinFree = 256 << 20
	// Interval between looks at timestamp.json, with up to Jitter more;
	// HurryInterval when less than half of its period is left (§4.2).
	Interval      = 24 * time.Hour
	Jitter        = time.Hour
	HurryInterval = time.Hour
	// Keep is how long a replaced version's files stay served: the life of
	// a subscription (§4.3).
	Keep = 72 * time.Hour
	// RefuseFor: a version whose files did not verify is tried again after
	// it, its tag's commit the same (§4.2): a body served wrong once must
	// not keep a release out for good, and a fetch a day is bounded.
	RefuseFor = 24 * time.Hour
	// logEvery bounds the journal: an event's line at most once an hour
	// (§4.4).
	logEvery = time.Hour

	settingMirror   = "rules_mirror"
	settingSets     = "rules_sets"
	settingPreset   = "rules_preset"
	settingAccepted = "rules_accepted"
	stateName       = "state.json"
	// spare is the room left beside the files being fetched.
	spare = 64 << 20
)

// Presets the subscription may hint at (§5, client's D-RULES-05).
var Presets = []string{"ru", "cn", "ir"}

// sigFile is a signature file of a version as the node keeps it.
type sigFile struct {
	Name   string `json:"name"` // manifest.json.<ID>.minisig or .mldsa65
	SHA256 string `json:"sha256"`
	Size   int64  `json:"size"`
}

// version is a manifest the node accepted, with what it serves of it.
type version struct {
	Version uint64 `json:"version"`
	Commit  string `json:"commit"` // "" when it came from the exit
	SHA256  string `json:"sha256"`
	Size    int64  `json:"size"`
	// Sigs are the signatures the node got of the version: the one that
	// verified first, then the others by name, the ML-DSA-65 ones too. A
	// key with none here may still have signed it: its 404 says only that
	// this node has none.
	Sigs []sigFile `json:"sigs"`
	// Replaced is when a newer version took its place; zero for the
	// current one. Its files stay served for Keep after it.
	Replaced time.Time `json:"replaced,omitzero"`
	// Served are the set files it served when it was replaced, by name.
	Served []string `json:"served,omitempty"`

	manifest *Manifest
}

// stamp is a timestamp the node verified and keeps.
type stamp struct {
	Signed   int64     `json:"signed"`
	Version  uint64    `json:"version"` // of the manifest it names
	SHA256   string    `json:"sha256"`
	Size     int64     `json:"size"`
	SigSHA   string    `json:"sig_sha256"`
	SigSize  int64     `json:"sig_size"`
	Replaced time.Time `json:"replaced,omitzero"`

	ts *Timestamp
}

// pending is the newest version whose manifest verified and that is not
// installed, one at most (§4.2: a file with the same SHA-256 is not fetched
// twice). Its files on the disk stay between looks, so a look that fails
// part-way leaves the next only the rest to fetch; a newer one verified or
// its install drops it. Refused is why its files did not verify, at
// RefusedAt: while the tag names the same commit and manifest, they are not
// fetched again for RefuseFor and each look says so; another commit or
// manifest is tried at once.
type pending struct {
	Tag       string    `json:"tag"`
	Version   uint64    `json:"version"`
	Commit    string    `json:"commit"`
	SHA256    string    `json:"sha256"` // of its manifest.json
	Files     []string  `json:"files"`  // SHA-256 of the files it fetches for the enabled sets
	Refused   string    `json:"refused,omitempty"`
	RefusedAt time.Time `json:"refused_at,omitzero"`
}

// state is state.json: what is on the disk, verified again at start.
type state struct {
	Versions []*version `json:"versions"` // the current one last
	Stamps   []*stamp   `json:"stamps"`   // the current one last
	Pending  *pending   `json:"pending,omitempty"`
}

// Mirror keeps the accepted version of the lists on the node and serves it
// (rules-v1 §4).
type Mirror struct {
	Store Settings
	Dir   string // DefaultDir when empty
	// Keys: DefaultKeys() when it has none. Source: DefaultSource() when
	// empty. Both are test seams; rayd sets neither.
	Keys   KeySet
	Source Source
	// Want, when set, names the files of a manifest the mirror keeps, in
	// place of the enabled tags' sets and records: on a relay host, the
	// texts its entry reads (relay-entry-v1 §8). Nil on a node.
	Want func(man *Manifest) []File
	// Relays, when set, says what the node keeps for its relays beside the
	// enabled sets (relay-entry-v1 §8). Nil: nothing.
	Relays func(ctx context.Context) (RelayNeed, error)
	// Exit, when set, is asked when a look at GitHub failed: a relay
	// host's, its exit's mirror (§8). Nil on a node.
	Exit ExitFetch
	HTTP *http.Client // with timeouts and the node's roots when nil
	// Downloads serves a file to a device with the app mirror's places,
	// Range, ETag and the cut of a slow download (§4.3); nil serves it
	// plainly (a test).
	Downloads Downloads
	Log       *slog.Logger
	Now       func() time.Time // time.Now when nil

	mu      sync.Mutex
	st      state
	checked time.Time // the last look, whatever came of it
	fetched time.Time // the last look that reached GitHub
	lastErr string
	// second are the last manifests refused for a second signature that
	// does not hold, by SHA-256: an exit that knows no such signature does
	// not bring them in (verifyFrom).
	second []string
	// alarms are the last done look's that saw everything (the timestamp,
	// the whole tag list, a verdict on every manifest). looseAlarms are
	// those of the looks from the last that saw everything on, when it was
	// not done, newest first: a release newer than timestamp.json names
	// leaves every look not done. §2.6; see sync.
	alarms      []string
	looseAlarms []string
	// The streak of looks GitHub answered 403/429 on UTC days in a row,
	// with no other look between: how many days, the last of them, and
	// whether the last look was one of it (then the next waits Interval,
	// never less).
	limitedDays int
	limitedDay  string
	lastLimited bool
	// A relay's looks at its exit (Exit): the last one that verified, that
	// the last failed, that the last look asked the exit alone, when
	// GitHub's turn is, and what GitHub's last look said.
	exitFetched time.Time
	exitFailed  bool
	exitOnly    bool
	githubAt    time.Time
	githubErr   error
	kick        chan struct{}
	stop        context.CancelFunc
	logged      map[string]time.Time
	index       map[string]served // URL path below Path → file
	// ownIdx is the node's own sets as published (own.go): made at the
	// start of the mirror and by every change, read by every request.
	ownIdx   atomic.Pointer[ownIndex]
	ownBuild sync.Mutex
	// afterOwnLoad is a test seam: called after the index's read of the
	// store, before its swap.
	afterOwnLoad func()
	clientMu     sync.Once
	client       *http.Client
}

func (m *Mirror) dir() string {
	if m.Dir != "" {
		return m.Dir
	}
	return DefaultDir
}

func (m *Mirror) keys() KeySet {
	if len(m.Keys.keys) == 0 {
		return DefaultKeys()
	}
	return m.Keys
}

func (m *Mirror) source() Source {
	if m.Source.Raw == "" {
		return DefaultSource()
	}
	return m.Source
}

func (m *Mirror) now() time.Time {
	if m.Now != nil {
		return m.Now()
	}
	return time.Now()
}

func (m *Mirror) log() *slog.Logger {
	if m.Log != nil {
		return m.Log
	}
	return slog.New(slog.DiscardHandler)
}

// Enabled says whether the administrator turned the mirror on.
func Enabled(ctx context.Context, st Settings) bool {
	on, err := enabled(ctx, st)
	return err == nil && on
}

func enabled(ctx context.Context, st Settings) (bool, error) {
	v, err := st.GetSetting(ctx, settingMirror)
	if errors.Is(err, store.ErrNotFound) {
		return false, nil
	}
	return string(v) == "on", err
}

// SetEnabled turns the mirror on, with MinFree in its directory, or off;
// the loop follows (Kick) and drops the files when it is off (§4.1). The
// accepted version stays: off and on again never goes backwards.
func (m *Mirror) SetEnabled(ctx context.Context, on bool) error {
	if !on {
		if err := m.Store.SetSetting(ctx, settingMirror, []byte("off")); err != nil {
			return err
		}
		m.mu.Lock()
		if m.stop != nil {
			m.stop()
		}
		m.mu.Unlock()
		return nil
	}
	free, err := freeBytes(m.dir())
	if err != nil {
		return err
	}
	if free < MinFree {
		return fmt.Errorf("%w: %d MiB free in %s, the lists' mirror wants %d MiB",
			store.ErrInvalid, free>>20, m.dir(), MinFree>>20)
	}
	return m.Store.SetSetting(ctx, settingMirror, []byte("on"))
}

// EnabledSets are the tags the administrator chose to serve, sorted.
func EnabledSets(ctx context.Context, st Settings) ([]string, error) {
	b, err := st.GetSetting(ctx, settingSets)
	if errors.Is(err, store.ErrNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var tags []string
	if err := json.Unmarshal(b, &tags); err != nil {
		return nil, fmt.Errorf("setting %s: %w", settingSets, err)
	}
	return tags, nil
}

// SetSets enables and disables tags (§4.1). A tag to enable must be a set
// of the accepted manifest in the client's form (srs) and not kind cdn,
// when there is one; with none accepted yet, any well-formed tag is taken
// and waits for the manifest. Disabling a tag the node does not serve is
// no error.
func (m *Mirror) SetSets(ctx context.Context, enable, disable []string) ([]string, error) {
	cur := m.Current()
	for _, t := range enable {
		if !ValidTag(t) {
			return nil, fmt.Errorf("%w: %q is not a tag of the lists", store.ErrInvalid, Short(t))
		}
		if len(t) > MaxTag {
			return nil, fmt.Errorf("%w: %q: a tag of more than %d bytes, which the client does not read", store.ErrInvalid, Short(t), MaxTag)
		}
		if cur == nil {
			continue
		}
		f, ok := cur.Set(t, FormSRS)
		switch {
		case !ok:
			return nil, fmt.Errorf("%w: %q is not a set of manifest %d (rayctl rules sets)", store.ErrInvalid, Short(t), cur.Version)
		case f.Kind == KindCDN:
			return nil, fmt.Errorf("%w: %q is a CDN's ranges, for the relay's check only", store.ErrInvalid, Short(t))
		}
	}
	tags, err := m.setSetsLocked(ctx, enable, disable)
	if err != nil {
		return nil, err
	}
	m.reindex(ctx)
	return tags, nil
}

// setSetsLocked reads the enabled tags, the rules on the ones to disable and
// writes the new list under editMu: AddRule's check that a set is served and
// this check that no rule is on a set to disable are then atomic against
// each other.
func (m *Mirror) setSetsLocked(ctx context.Context, enable, disable []string) ([]string, error) {
	editMu.Lock()
	defer editMu.Unlock()
	tags, err := EnabledSets(ctx, m.Store)
	if err != nil {
		return nil, err
	}
	for _, t := range enable {
		if !slices.Contains(tags, t) {
			tags = append(tags, t)
		}
	}
	if len(disable) > 0 {
		rs, err := Rules(ctx, m.Store)
		if err != nil {
			return nil, err
		}
		for i, r := range rs {
			if slices.Contains(disable, r.Set) {
				return nil, fmt.Errorf("%w: rule %d (%s %s) is on %s: rayctl rules enforce remove %d first",
					store.ErrInvalid, i+1, r.Action, r.Set, r.Set, i+1)
			}
		}
	}
	tags = slices.DeleteFunc(tags, func(t string) bool { return slices.Contains(disable, t) })
	if len(tags) > MaxSets {
		return nil, fmt.Errorf("%w: %d sets enabled, more than the %d a node serves", store.ErrInvalid, len(tags), MaxSets)
	}
	sort.Strings(tags)
	b, err := json.Marshal(tags)
	if err != nil {
		return nil, err
	}
	if err := m.Store.SetSetting(ctx, settingSets, b); err != nil {
		return nil, err
	}
	return tags, nil
}

// Preset is the hint of a country preset, "" for none (§5).
func Preset(ctx context.Context, st Settings) string {
	b, err := st.GetSetting(ctx, settingPreset)
	if err != nil || !slices.Contains(Presets, string(b)) {
		return ""
	}
	return string(b)
}

// SetPreset sets the hint: one of Presets, or "" / "off" for none.
func SetPreset(ctx context.Context, st Settings, p string) error {
	if p == "off" {
		p = ""
	}
	if p != "" && !slices.Contains(Presets, p) {
		return fmt.Errorf("%w: preset %q: want ru, cn, ir or off", store.ErrInvalid, p)
	}
	return st.SetSetting(ctx, settingPreset, []byte(p))
}

// accepted is the version the node accepted last, kept in the store apart
// from the files (§4.2): off drops the files, not this.
func (m *Mirror) accepted(ctx context.Context) (Accepted, error) {
	var a Accepted
	b, err := m.Store.GetSetting(ctx, settingAccepted)
	if errors.Is(err, store.ErrNotFound) {
		return a, nil
	}
	if err != nil {
		return a, err
	}
	return a, json.Unmarshal(b, &a)
}

func (m *Mirror) setAccepted(ctx context.Context, a Accepted) error {
	b, err := json.Marshal(a)
	if err != nil {
		return err
	}
	return m.Store.SetSetting(ctx, settingAccepted, b)
}

// Current is the accepted manifest, nil when none.
func (m *Mirror) Current() *Manifest {
	m.mu.Lock()
	defer m.mu.Unlock()
	if v := m.cur(); v != nil {
		return v.manifest
	}
	return nil
}

// cur is the current version; m.mu held.
func (m *Mirror) cur() *version {
	if n := len(m.st.Versions); n > 0 {
		return m.st.Versions[n-1]
	}
	return nil
}

// curStamp is the timestamp of the current version, nil when none; m.mu
// held.
func (m *Mirror) curStamp() *stamp {
	v := m.cur()
	if v == nil {
		return nil
	}
	for i := len(m.st.Stamps) - 1; i >= 0; i-- {
		if s := m.st.Stamps[i]; s.Version == v.Version && s.Replaced.IsZero() {
			return s
		}
	}
	return nil
}

// Kick makes the loop look at once.
func (m *Mirror) Kick() {
	m.mu.Lock()
	k := m.kick
	m.mu.Unlock()
	if k != nil {
		select {
		case k <- struct{}{}:
		default:
		}
	}
}

// Run keeps the mirror while ctx lasts: a look at once and then daily
// (hourly when the freshness runs low) while it is on, the files dropped
// when it is off.
func (m *Mirror) Run(ctx context.Context, jitter func() time.Duration) {
	m.mu.Lock()
	if m.kick == nil {
		m.kick = make(chan struct{}, 1)
	}
	kick := m.kick
	m.mu.Unlock()
	editMu.Lock()
	m.reloadOwn(ctx)
	editMu.Unlock()
	m.load(ctx)
	for {
		sctx, stop := context.WithCancel(ctx)
		m.mu.Lock()
		m.stop = stop
		m.mu.Unlock()
		wait := m.look(ctx, sctx, jitter)
		m.mu.Lock()
		m.stop = nil
		m.mu.Unlock()
		stop()
		select {
		case <-ctx.Done():
		case <-kick:
		case <-time.After(wait):
		}
		if ctx.Err() != nil {
			return
		}
	}
}

// look is one round of the loop: a Sync and its lines for the journal when
// the mirror is on, the files dropped when it is off. It returns how long
// to wait for the next.
func (m *Mirror) look(ctx, sctx context.Context, jitter func() time.Duration) time.Duration {
	wait := time.Hour
	switch on, err := enabled(sctx, m.Store); {
	case err != nil:
		wait = time.Minute
	case on:
		if err := m.Sync(sctx); err != nil && sctx.Err() == nil {
			m.event("sync", "rules: the lists were not fetched", "err", err)
		}
		m.logWarnings(sctx)
		wait = m.nextWait(jitter)
		if m.Exit != nil {
			wait = m.exitWait(wait)
		}
	default:
		m.clear(ctx)
	}
	return wait
}

// logWarnings puts the lines of rayctl status into the journal (§4.4): the
// freshness that ends or ended, the alarms, the rules and own sets not
// published, the direct rules in force. Through event, so a line is at most
// once an hour per kind (warnKey), not once a look. What Sync already
// logs (a failed look, a refused version, a false tag) is left out.
func (m *Mirror) logWarnings(ctx context.Context) {
	lines := slices.Concat(m.Warnings(ctx), m.RuleWarnings(ctx))
	errLine := "rules: " + m.Status(ctx).Err
	for _, l := range lines {
		if l == errLine || strings.HasPrefix(l, "rules: tag m") {
			continue
		}
		m.event("warn "+warnKey(l), l)
	}
}

// warnKey names the kind of a status line, so that a date or a version in
// it does not make each look a new event.
func warnKey(l string) string {
	t := strings.TrimPrefix(l, "rules: ")
	for _, k := range []struct{ prefix, key string }{
		{"the lists' freshness ends", "ends"},
		{"the lists expired", "expired"},
		{"the lists' timestamp is signed", "clock"},
		{"release ", "newer"},
		{"timestamp.json names ", "no-tag"},
		{"tag \"", "tag-names"},
		{"and other tags", "tag-names"},
		{"and other alarms", "more"},
	} {
		if strings.HasPrefix(t, k.prefix) {
			return k.key
		}
	}
	if strings.Contains(t, " version tags below the ") {
		return "dropped"
	}
	// A rule's or own set's line names the manifest it was checked against:
	// the same line under the next version is not a new one (§4.4).
	return manifestNum.ReplaceAllString(t, "manifest N")
}

var manifestNum = regexp.MustCompile(`manifest [0-9]+`)

// nextWait is Interval with jitter, or HurryInterval when less than half
// of the current timestamp's period is left or none verified (§4.2).
func (m *Mirror) nextWait(jitter func() time.Duration) time.Duration {
	m.mu.Lock()
	s, limited := m.curStamp(), m.lastLimited
	m.mu.Unlock()
	// After GitHub's 403/429 the next look is the next day's (§2.6): an
	// address GitHub limits is not knocked on hourly.
	if !limited && (s == nil || s.ts.Hurry(m.now().Unix())) {
		return HurryInterval
	}
	w := Interval
	if jitter != nil {
		w += jitter()
	}
	return w
}

// event logs a line at most once per logEvery for its key (§4.4).
func (m *Mirror) event(key, msg string, args ...any) {
	m.mu.Lock()
	if m.logged == nil {
		m.logged = map[string]time.Time{}
	}
	now := m.now()
	last, ok := m.logged[key]
	if ok && now.Sub(last) < logEvery {
		m.mu.Unlock()
		return
	}
	// A key past its hour holds nothing back any more: dropped, so that
	// lines of past versions and sets do not pile up until rayd restarts.
	for k, t := range m.logged {
		if now.Sub(t) >= logEvery {
			delete(m.logged, k)
		}
	}
	m.logged[key] = now
	m.mu.Unlock()
	m.log().Warn(msg, args...)
}

// clear drops the files (the mirror was turned off); the accepted version
// stays in the store.
func (m *Mirror) clear(ctx context.Context) {
	m.mu.Lock()
	had := len(m.st.Versions) > 0
	m.st = state{}
	m.lastErr, m.alarms, m.looseAlarms = "", nil, nil
	m.mu.Unlock()
	if had {
		m.log().Info("rules: the lists are no longer mirrored")
	}
	_ = os.RemoveAll(m.dir())
	m.reindex(ctx)
}

// Status is what rayctl rules shows.
type Status struct {
	Enabled   bool
	Preset    string
	Manifest  *Manifest // nil: none accepted
	SHA256    string
	Timestamp *Timestamp // of the current manifest; nil: none
	Freshness Freshness
	Checked   time.Time
	Fetched   time.Time
	// ExitFetched: the last look at the exit that verified (a relay).
	ExitFetched time.Time
	Err         string
	Alarms      []string
	Sets        []SetStatus
}

// SetStatus is an enabled tag and what the node does with it.
type SetStatus struct {
	Tag   string
	State string // served, downloading, not in the manifest
	File  File   // the srs form, when in the manifest
}

// Status reports the mirror.
func (m *Mirror) Status(ctx context.Context) Status {
	s := Status{Enabled: Enabled(ctx, m.Store), Preset: Preset(ctx, m.Store)}
	tags, _ := EnabledSets(ctx, m.Store)
	m.mu.Lock()
	defer m.mu.Unlock()
	s.Checked, s.Fetched, s.ExitFetched, s.Err = m.checked, m.fetched, m.exitFetched, m.lastErr
	s.Alarms = boundAlarms(slices.Concat(m.looseAlarms, m.alarms))
	if v := m.cur(); v != nil {
		s.Manifest, s.SHA256 = v.manifest, v.SHA256
	}
	if st := m.curStamp(); st != nil {
		s.Timestamp = st.ts
	}
	s.Freshness = s.Timestamp.State(m.now().Unix())
	for _, t := range tags {
		ss := SetStatus{Tag: t, State: "not in the manifest"}
		if s.Manifest != nil {
			if f, ok := s.Manifest.Set(t, FormSRS); ok && f.Kind != KindCDN {
				ss.File, ss.State = f, "downloading"
				if m.haveFile(f) {
					ss.State = "served"
				}
			}
		} else {
			ss.State = "waiting for a manifest"
		}
		s.Sets = append(s.Sets, ss)
	}
	return s
}

// Warnings are the lines of rayctl status (§4.4): the freshness that ends
// or ended, a refused version, the alarms. None while the mirror is off.
func (m *Mirror) Warnings(ctx context.Context) []string {
	if m == nil || !Enabled(ctx, m.Store) {
		return nil
	}
	s := m.Status(ctx)
	var out []string
	day := func(t time.Time) string { return t.UTC().Format("2006-01-02") }
	fetched := "never"
	if !s.Fetched.IsZero() {
		fetched = day(s.Fetched)
	}
	if s.Timestamp != nil {
		exp := time.Unix(s.Timestamp.Expires, 0)
		switch s.Freshness {
		case EndsSoon:
			out = append(out, fmt.Sprintf("rules: the lists' freshness ends %s; last fetched from GitHub %s", day(exp), fetched))
		case Expired:
			out = append(out, fmt.Sprintf("rules: the lists expired %s; last fetched from GitHub %s", day(exp), fetched))
		case Unconfirmed:
			out = append(out, "rules: the lists' timestamp is signed more than 2 days ahead of the node's clock; check the clock")
		}
	}
	if s.Err != "" {
		out = append(out, "rules: "+s.Err)
	}
	for _, a := range s.Alarms {
		out = append(out, "rules: "+a)
	}
	return out
}

// statePath is state.json.
func (m *Mirror) statePath() string { return filepath.Join(m.dir(), stateName) }

func (m *Mirror) versionDir(v uint64) string {
	return filepath.Join(m.dir(), "m", strconv.FormatUint(v, 10))
}

func (m *Mirror) stampDir(signed int64) string {
	return filepath.Join(m.dir(), "t", strconv.FormatInt(signed, 10))
}

func (m *Mirror) filePath(sha string) string { return filepath.Join(m.dir(), "f", sha) }

// haveFile says whether a file of the manifest is on the disk, as verified
// when it was put there (load checks it again at start).
func (m *Mirror) haveFile(f File) bool {
	st, err := os.Stat(m.filePath(f.SHA256))
	return err == nil && st.Mode().IsRegular() && st.Size() == f.Size
}
