package rules

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

// ErrNoFile is a file the source does not have: GitHub's 404, or the
// exit's NotFound.
var ErrNoFile = errors.New("not found")

// ErrNotKept is a file of the lists the exit's mirror names but does not
// have on its disk (OpenRelayFile).
var ErrNotKept = fmt.Errorf("not kept here yet: %w", ErrNoFile)

// errExitLater is a file the exit does not have: it may bring it for the
// relay (RelayNeed), so the relay asks again.
var errExitLater = errors.New("the exit does not have it (yet)")

// ExitRetry is how soon a relay whose exit did not give the lists asks it
// again; GitHub is not asked sooner for it.
const ExitRetry = 5 * time.Minute

// ExitFetch writes a file of the lists the exit accepted to w
// (relay-entry-v1 §8, FetchRules): version 0 is the exit's current one.
// ErrNoFile when the exit does not have it. An error of w's ends it.
type ExitFetch func(ctx context.Context, name string, version uint64, w io.Writer) error

// RelayNeed says what a node keeps of the lists for the relays whose entry
// it lets run (relay-entry-v1 §8), beside its own sets. The zero value:
// nothing.
type RelayNeed struct {
	// All: a relay has not said its country, or asked for a file not
	// kept. Everything a relay may need, since a relay installs a version
	// whole or not at all, and says its country only from one installed.
	All bool
	// Countries are the relays' otherwise: each one's text, its
	// inside-only sets and the CDNs' texts their records name.
	Countries []string
}

// keeping is what decides the files a mirror keeps: the enabled tags and
// the relays' need.
type keeping struct {
	tags   []string
	relays RelayNeed
}

func (m *Mirror) keeping(ctx context.Context) (keeping, error) {
	var k keeping
	var err error
	if k.tags, err = EnabledSets(ctx, m.Store); err != nil {
		return keeping{}, err
	}
	if m.Relays != nil {
		if k.relays, err = m.Relays(ctx); err != nil {
			return keeping{}, fmt.Errorf("the relays' need of the lists: %w", err)
		}
	}
	return k, nil
}

// relayForm: a file of a kind and form some relay may need (§8).
func relayForm(f File) bool {
	switch f.Kind {
	case KindCountry, KindCDN:
		return f.Form == FormText
	case KindInsideOnly:
		return f.Form == FormText || f.Form == FormEntries
	}
	return false
}

// relayFiles are the files of man the relays need.
func (m *Mirror) relayFiles(man *Manifest, need RelayNeed) []File {
	var out []File
	if need.All {
		for _, f := range man.Files {
			if relayForm(f) {
				out = append(out, f)
			}
		}
		return out
	}
	for _, cc := range need.Countries {
		out = append(out, m.countryFiles(man, cc)...)
	}
	return out
}

// Lacks says whether a file kept for the relays by the current version is
// not on the disk, so that a look would bring it. Not after GitHub's
// 403/429: the next look is then the next day's.
func (m *Mirror) Lacks(ctx context.Context) bool {
	if !Enabled(ctx, m.Store) {
		return false
	}
	k, err := m.keeping(ctx)
	if err != nil {
		return false
	}
	m.mu.Lock()
	v, limited := m.cur(), m.lastLimited
	m.mu.Unlock()
	return v != nil && !limited && slices.ContainsFunc(m.relayFiles(v.manifest, k.relays), func(f File) bool { return !m.haveFile(f) })
}

// OpenRelayFile opens a file of the accepted lists for a relay
// (relay-entry-v1 §8, FetchRules): the manifest, a signature of it, the
// timestamp with its signature, or a file of a kind and form relays need.
// Version 0 is the current one; a replaced one is there for Keep. A name is
// only looked up among those: no path comes of it. ErrNotKept for a file
// the manifest names that is not on the disk, ErrNoFile for the rest.
func (m *Mirror) OpenRelayFile(ctx context.Context, name string, number uint64) (io.ReadCloser, error) {
	if !Enabled(ctx, m.Store) {
		return nil, fmt.Errorf("no lists are kept here: %w", ErrNoFile)
	}
	path, err := m.relayFilePath(name, number)
	if err != nil {
		return nil, err
	}
	f, err := os.Open(path) //nolint:gosec // G304: a path of the mirror's own state, never the name asked for
	if errors.Is(err, os.ErrNotExist) && !strings.HasPrefix(name, ManifestName+".") {
		return nil, ErrNotKept
	}
	// A signature the state names and the disk has not is a failure, not
	// "none": without one of the two the relay would go by the other.
	return f, err
}

func (m *Mirror) relayFilePath(name string, number uint64) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	cur := m.cur()
	if cur == nil {
		return "", fmt.Errorf("no lists accepted yet: %w", ErrNoFile)
	}
	v := cur
	if number != 0 {
		i := slices.IndexFunc(m.st.Versions, func(x *version) bool { return x.Version == number })
		if i < 0 {
			return "", ErrNoFile
		}
		v = m.st.Versions[i]
		if u := until(v.Replaced); !u.IsZero() && m.now().After(u) {
			return "", ErrNoFile
		}
	}
	switch name {
	case ManifestName:
		return filepath.Join(m.versionDir(v.Version), ManifestName), nil
	case TimestampName, TimestampSig:
		s := m.curStamp()
		if v != cur || s == nil {
			return "", ErrNoFile
		}
		return filepath.Join(m.stampDir(s.Signed), name), nil
	}
	for _, s := range v.Sigs {
		if s.Name == name {
			return filepath.Join(m.versionDir(v.Version), s.Name), nil
		}
	}
	for _, f := range v.manifest.Files {
		if f.Name == name && relayForm(f) {
			if !m.haveFile(f) {
				return "", ErrNotKept
			}
			return m.filePath(f.SHA256), nil
		}
	}
	return "", ErrNoFile
}

// origin is where a version's files come from: its commit on GitHub, or
// the exit.
type origin struct {
	commit string // "" from the exit
	exit   bool
	// get writes at most limit bytes of a file to w; more is
	// errUnverified, a file it does not have ErrNoFile.
	get func(ctx context.Context, name string, limit int64, w io.Writer) error
}

func (o origin) small(ctx context.Context, name string, limit int64) ([]byte, error) {
	var b bytes.Buffer
	if err := o.get(ctx, name, limit, &b); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}

// fromGitHub takes a version's files by its commit's SHA (FORMAT §1),
// never by the tag's name.
func (m *Mirror) fromGitHub(commit string) origin {
	return origin{commit: commit, get: func(ctx context.Context, name string, limit int64, w io.Writer) error {
		return m.get(ctx, m.fileURL(commit, name), limit, w)
	}}
}

// fromExit takes a version's files from the exit.
func (m *Mirror) fromExit(version uint64) origin {
	return origin{exit: true, get: func(ctx context.Context, name string, limit int64, w io.Writer) error {
		return m.Exit(ctx, name, version, &limitWriter{w: w, left: limit})
	}}
}

// limitWriter refuses what goes past left bytes.
type limitWriter struct {
	w    io.Writer
	left int64
}

func (l *limitWriter) Write(p []byte) (int, error) {
	if int64(len(p)) > l.left {
		return 0, fmt.Errorf("%w: longer than it may be", errUnverified)
	}
	n, err := l.w.Write(p)
	l.left -= int64(n)
	return n, err
}

// syncExit takes the lists from the exit when GitHub did not give them
// (relay-entry-v1 §8): its accepted manifest, with a signature of a lists
// key this build has, the files, the timestamp with its own. The exit is
// trusted with none of it: each is checked as GitHub's is, and a version
// below the accepted one is not taken. Nil when the relay's current
// version is the exit's, whole, and its timestamp verified.
func (m *Mirror) syncExit(ctx context.Context) error {
	keys := m.keys()
	epoch := keys.Epoch()
	acc, err := m.accepted(ctx)
	if err != nil {
		return err
	}
	if acc.Epoch != epoch {
		acc = Accepted{Epoch: epoch}
	}
	mb, err := m.fromExit(0).small(ctx, ManifestName, MaxManifest)
	if errors.Is(err, ErrNoFile) {
		err = errExitLater
	}
	if err != nil {
		return fmt.Errorf("%s: %w", ManifestName, err)
	}
	// Without trust: which version it says it is, to ask for the rest of
	// that one, whatever the exit accepts meanwhile.
	peek, err := ParseManifest(mb)
	if err != nil {
		return err
	}
	if peek.Epoch != epoch {
		return fmt.Errorf("its lists are of epoch %d, this relay's %d", peek.Epoch, epoch)
	}
	from := m.fromExit(peek.Version)
	m.mu.Lock()
	cur, pend := m.cur(), m.st.Pending
	m.mu.Unlock()
	floor := acc.Version
	if cur != nil {
		floor = max(floor, cur.Version)
	}
	if peek.Version < floor {
		return fmt.Errorf("its lists are version %d, older than %d here", peek.Version, floor)
	}
	if cur == nil || peek.Version > cur.Version {
		c, err := m.verifyFrom(ctx, keys, from, mb, acc)
		if err != nil {
			return err
		}
		c.tag = TagRef{Name: TagName(epoch, c.m.Version), Version: c.m.Version}
		// A newer version GitHub gave in part stays pending.
		var newer []string
		if pend != nil {
			newer = append(newer, pend.Tag)
		}
		if err := m.take(ctx, c, from, newer); err != nil {
			return err
		}
	} else if err := m.fetchSets(ctx, from, cur.manifest); err != nil {
		return err
	}
	defer m.prune(ctx)

	tb, err := from.small(ctx, TimestampName, MaxTimestamp)
	var tsig []byte
	if err == nil {
		tsig, err = from.small(ctx, TimestampSig, MaxSig)
	}
	if errors.Is(err, ErrNoFile) {
		err = errExitLater
	}
	if err == nil {
		err = m.stampCurrent(ctx, tb, tsig)
	}
	if err != nil {
		return fmt.Errorf("%s: %w", TimestampName, err)
	}
	return nil
}

// stampCurrent keeps a timestamp of the current version (putStamp).
func (m *Mirror) stampCurrent(ctx context.Context, tb, tsig []byte) error {
	m.mu.Lock()
	cur := m.cur()
	m.mu.Unlock()
	if cur == nil {
		return errors.New("no lists accepted yet")
	}
	mb, err := os.ReadFile(filepath.Join(m.versionDir(cur.Version), ManifestName))
	if err != nil {
		return err
	}
	return m.putStamp(ctx, cur, mb, tb, tsig)
}

// exitWait is how long a relay waits for its next look, github being the
// wait GitHub's schedule asks for: ExitRetry while the exit did not give
// the lists either, with GitHub left alone until its own time (Sync).
func (m *Mirror) exitWait(github time.Duration) time.Duration {
	now := m.now()
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.exitOnly {
		m.githubAt = now.Add(github)
	}
	wait := m.githubAt.Sub(now)
	if m.exitFailed {
		wait = min(wait, ExitRetry)
	}
	return max(wait, time.Minute)
}
