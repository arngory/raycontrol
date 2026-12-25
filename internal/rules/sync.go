package rules

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/arngory/raycontrol/internal/hybridsig"
)

// maxTagTries: manifests of the highest tags above the accepted version
// fetched in one look, besides the one timestamp.json names (§2.6).
const maxTagTries = 4

// maxNameAlarms: tags not named as a version's that the alarms list; the
// rest are one line. The tag list is the repository's: a flood of such
// names must not push out the alarms that matter (a release newer than the
// timestamp names, a version that does not verify), which come first and
// are few (maxTagTries+1 tags, the timestamp's).
const maxNameAlarms = 8

// maxAlarms bounds the other alarms (a look raises at most maxTagTries+3;
// looks that cannot replace them add theirs): the rest are one line.
const maxAlarms = 16

// maxAlarmTag: bytes of a false tag's name an alarm quotes.
const maxAlarmTag = 64

// nameAlarm and moreNames are the alarms on tags not named as a version's;
// moreAlarms stands for the other alarms boundAlarms drops.
const (
	nameAlarm = "tag %q is not a version's tag (m<epoch>.<version>, no leading zeros)"
	// droppedAlarm: version tags past MaxTagRefs, below the ones looked at.
	droppedAlarm = "%d version tags below the %d highest not looked at"
	moreNames    = "and other tags that are not a version's tag"
	moreAlarms   = "and other alarms"
)

// isNameAlarm: an alarm on a tag's name, which boundAlarms caps.
func isNameAlarm(a string) bool {
	return a == moreNames || strings.HasPrefix(a, "tag \"")
}

// boundAlarms orders and bounds a list of alarms, kept in the order given
// (the newest first): the ones that matter, at most maxAlarms and one line
// for the rest; then at most maxNameAlarms names and one line for the
// rest; no line twice.
func boundAlarms(in []string) []string {
	var main, names []string
	moreMain, moreName := false, false
	for _, a := range in {
		switch {
		case a == moreAlarms:
			moreMain = true
		case a == moreNames:
			moreName = true
		case isNameAlarm(a):
			if !slices.Contains(names, a) {
				names = append(names, a)
			}
		case !slices.Contains(main, a):
			main = append(main, a)
		}
	}
	if len(main) > maxAlarms {
		main, moreMain = main[:maxAlarms], true
	}
	if len(names) > maxNameAlarms {
		names, moreName = names[:maxNameAlarms], true
	}
	out := main
	if moreMain {
		out = append(out, moreAlarms)
	}
	out = append(out, names...)
	if moreName {
		out = append(out, moreNames)
	}
	return out
}

// limitedFail: GitHub's 403/429 on so many UTC days of one streak is a
// failed look (§2.6); the looks of the streak are a day apart (nextWait).
const limitedFail = 3

// candidate is a version fetched and verified, not yet installed.
type candidate struct {
	tag   TagRef
	mb    []byte
	m     *Manifest
	keyID string            // the key that verified it
	sigs  map[string][]byte // the signatures the commit has, by name (KeySet.signatures)
}

// Sync looks at GitHub once (§4.2): the timestamp, the tag list, the
// manifests of newer versions, the enabled sets' files; installs the
// newest version that verifies, whole, and the timestamp of the current
// one.
func (m *Mirror) Sync(ctx context.Context) error {
	defer m.httpClient().CloseIdleConnections()
	var err error
	if m.Exit == nil {
		err = m.sync(ctx)
	} else {
		err = m.syncRelay(ctx)
	}
	m.mu.Lock()
	m.checked = m.now()
	m.lastErr = ""
	if err != nil {
		m.lastErr = err.Error()
	}
	m.mu.Unlock()
	m.reindex(ctx)
	return err
}

// syncRelay is a relay's look (relay-entry-v1 §8): GitHub first, then,
// when that look failed in any part, the exit. While the exit fails too it
// is asked again every ExitRetry, and GitHub only when its own turn comes
// (exitWait).
func (m *Mirror) syncRelay(ctx context.Context) error {
	m.mu.Lock()
	only := m.exitFailed && m.now().Before(m.githubAt)
	gerr := m.githubErr
	m.mu.Unlock()
	if !only {
		gerr = m.sync(ctx)
	}
	var xerr error
	if gerr != nil {
		if ctx.Err() != nil {
			return gerr
		}
		xerr = m.syncExit(ctx)
	}
	m.mu.Lock()
	m.exitOnly, m.githubErr, m.exitFailed = only, gerr, xerr != nil
	if gerr != nil && xerr == nil {
		m.exitFetched = m.now()
	}
	m.mu.Unlock()
	switch {
	case gerr == nil:
		return nil
	case xerr != nil:
		return fmt.Errorf("%w; from the exit: %w", gerr, xerr)
	}
	m.event("exit", "rules: GitHub did not give the lists; they were checked at the exit", "err", gerr)
	return nil
}

func (m *Mirror) sync(ctx context.Context) error {
	keys := m.keys()
	epoch := keys.Epoch()
	acc, err := m.accepted(ctx)
	if err != nil {
		return err
	}
	if acc.Epoch != epoch {
		// A build of another epoch starts from zero (§3.4).
		acc = Accepted{Epoch: epoch}
	}
	var errs []error
	limited := false
	note := func(err error) {
		if errors.Is(err, errLimited) {
			limited = true
		}
		errs = append(errs, err)
	}

	// 1. timestamp.json, without trust: which manifest it names.
	var ts *Timestamp
	tb, err := m.small(ctx, m.timestampURL(TimestampName), MaxTimestamp)
	var tsig []byte
	if err == nil {
		tsig, err = m.small(ctx, m.timestampURL(TimestampSig), MaxSig)
	}
	if err == nil {
		ts, err = ParseTimestamp(tb)
	}
	if err == nil && ts.Epoch != epoch {
		ts, err = nil, fmt.Errorf("epoch %d, this node's is %d", ts.Epoch, epoch)
	}
	if err != nil {
		note(fmt.Errorf("timestamp.json: %w", err))
	}

	// 2. The tag list, whole, and the manifests worth a look: the four
	// highest tags above the accepted version, and the one the timestamp
	// names.
	// The tag timestamp.json names is kept, however many are above it.
	var keep uint64
	if ts != nil {
		keep = ts.Manifest.Version
	}
	list, rerr := m.refs(ctx, acc.Version, keep)
	if rerr != nil {
		note(rerr)
	}
	var alarms []string
	tags := list.Tags
	if rerr == nil {
		if list.Dropped > 0 {
			alarms = append(alarms, fmt.Sprintf(droppedAlarm, list.Dropped, MaxTagRefs))
		}
		for _, b := range list.Bad {
			if len(b) > maxAlarmTag {
				b = b[:maxAlarmTag] + "…"
			}
			alarms = append(alarms, fmt.Sprintf(nameAlarm, b))
		}
		if list.MoreBad > 0 {
			alarms = append(alarms, moreNames)
		}
	}
	m.mu.Lock()
	cur := m.cur()
	m.mu.Unlock()
	var curVersion uint64
	if cur != nil {
		curVersion = cur.Version
	}
	var want []TagRef
	for _, t := range tags {
		if t.Version > acc.Version && t.Version > curVersion && len(want) < maxTagTries {
			want = append(want, t)
		}
	}
	if ts != nil && ts.Manifest.Version > curVersion && ts.Manifest.Version >= acc.Version &&
		!slices.ContainsFunc(want, func(t TagRef) bool { return t.Version == ts.Manifest.Version }) && rerr == nil {
		i := slices.IndexFunc(tags, func(t TagRef) bool { return t.Version == ts.Manifest.Version })
		if i < 0 {
			alarms = append(alarms, fmt.Sprintf("timestamp.json names %s, which has no tag", TagName(epoch, ts.Manifest.Version)))
		} else {
			want = append(want, tags[i])
		}
	}
	var best *candidate
	var noVerdict []string // tags whose manifest the network failed to bring
	manOK := true          // every manifest worth a look came to a verdict
	for _, t := range want {
		c, err := m.fetchManifest(ctx, keys, t, acc)
		switch {
		case errors.Is(err, errUnverified):
			// A false tag: an alarm, and it hides no real version (§2.6).
			alarms = append(alarms, fmt.Sprintf("tag %s: %v", t.Name, err))
			m.event("tag "+t.Name, "rules: a false version tag", "tag", t.Name, "err", err)
			if ts != nil && t.Version == ts.Manifest.Version {
				// The version timestamp.json names is refused, too (§4.4):
				// a key this build does not trust, a manifest that does
				// not verify. The look's error says so.
				note(fmt.Errorf("version %s refused: %w", t.Name, err))
			}
		case err != nil:
			note(fmt.Errorf("%s: %w", t.Name, err))
			noVerdict = append(noVerdict, t.Name)
			manOK = false
		case best == nil || c.m.Version > best.m.Version:
			best = c
		}
	}

	// 3. The newest version that verified, with the enabled sets' files,
	// in place at once (§3.5 step 6: whatever the clock says).
	// It is pending until installed: its files stay between looks, and a
	// refusal of them stands while the tag names the same commit (§4.2).
	if best != nil {
		if err := m.take(ctx, best, m.fromGitHub(best.tag.Commit), noVerdict); err != nil {
			note(err)
		}
	}

	// 4. The timestamp of the current version (§3.5 steps 3, 4, 7).
	m.mu.Lock()
	cur = m.cur()
	m.mu.Unlock()
	tsOK := false
	if ts != nil && cur != nil {
		switch {
		case ts.Manifest.Version == cur.Version:
			if err := m.stampCurrent(ctx, tb, tsig); err != nil {
				note(fmt.Errorf("timestamp.json: %w", err))
			} else {
				tsOK = true
			}
		case ts.Manifest.Version < cur.Version:
			// A release newer than the timestamp names: a freshness key
			// that keeps an old version alive, or a timestamp not yet
			// signed for the new one (§3.5).
			alarms = append(alarms, fmt.Sprintf("release %s is newer than timestamp.json names (%s)",
				TagName(epoch, cur.Version), TagName(epoch, ts.Manifest.Version)))
		}
	}

	// 5. Sets enabled since the version came.
	if cur != nil {
		commit := cur.Commit
		if i := slices.IndexFunc(tags, func(t TagRef) bool { return t.Version == cur.Version }); commit == "" && i >= 0 {
			// It came from the exit, which names no commit: its tag's.
			commit = tags[i].Commit
		}
		if err := m.fetchSets(ctx, m.fromGitHub(commit), cur.manifest); err != nil {
			note(err)
		}
		if err := m.fetchRelays(ctx, m.fromGitHub(commit), cur.manifest); err != nil {
			note(err)
		}
	}
	m.prune(ctx)

	alarms = boundAlarms(alarms)

	// A look is done only when the timestamp verified and the tag list was
	// read whole in it (§2.6). The alarms shown are those of the last done
	// look that saw all an alarm comes from — the timestamp, the tag list, a
	// verdict on every manifest it looked at — and, before them, those of
	// the looks from the last that saw everything on, newest first (a
	// release newer than the timestamp names leaves the look not done by
	// itself). Only a look that saw everything replaces them; any other puts
	// its own before them, so a look made to fail clears no alarm.
	full := ts != nil && rerr == nil && manOK
	done := tsOK && rerr == nil
	m.mu.Lock()
	m.lastLimited = limited
	switch {
	case done && full:
		m.alarms, m.looseAlarms = alarms, nil
	case full:
		m.looseAlarms = alarms
	default:
		// Done or not, a look that did not see everything adds its own,
		// first; the next look that sees everything replaces them.
		m.looseAlarms = boundAlarms(slices.Concat(alarms, m.looseAlarms))
	}
	switch {
	case tsOK && rerr == nil:
		m.fetched = m.now()
		m.limitedDays, m.limitedDay = 0, ""
	case limited:
		// Days in a row: the day after the streak's last goes on with it,
		// another starts it anew.
		now := m.now().UTC()
		switch day := now.Format(time.DateOnly); {
		case day == m.limitedDay:
		case now.AddDate(0, 0, -1).Format(time.DateOnly) == m.limitedDay:
			m.limitedDays, m.limitedDay = m.limitedDays+1, day
		default:
			m.limitedDays, m.limitedDay = 1, day
		}
	default:
		// A look that failed otherwise ends the streak.
		m.limitedDays, m.limitedDay = 0, ""
	}
	n := m.limitedDays
	m.mu.Unlock()
	if limited && n >= limitedFail {
		errs = append([]error{fmt.Errorf("GitHub answered 403/429 on %d days running: the lists could not be checked", n)}, errs...)
	}
	return errors.Join(errs...)
}

// fetchManifest takes a tag's manifest and its signatures by the commit's
// SHA and verifies them (§3.5 step 2); the tag's name must be the
// manifest's m<epoch>.<version> byte for byte (§2.6).
func (m *Mirror) fetchManifest(ctx context.Context, keys KeySet, t TagRef, acc Accepted) (*candidate, error) {
	from := m.fromGitHub(t.Commit)
	mb, err := from.small(ctx, ManifestName, MaxManifest)
	if errors.Is(err, ErrNoFile) {
		return nil, fmt.Errorf("%w: no manifest.json in its commit", errUnverified)
	}
	if err != nil {
		return nil, err
	}
	c, err := m.verifyFrom(ctx, keys, from, mb, acc)
	if err != nil {
		return nil, err
	}
	if TagName(c.m.Epoch, c.m.Version) != t.Name {
		return nil, fmt.Errorf("%w: the manifest is %s", errUnverified, TagName(c.m.Epoch, c.m.Version))
	}
	c.tag = t
	return c, nil
}

// verifyFrom takes a manifest's signatures from where the manifest came
// from and verifies it (§3.5 step 2); the caller sets the tag.
func (m *Mirror) verifyFrom(ctx context.Context, keys KeySet, from origin, mb []byte, acc Accepted) (*candidate, error) {
	c := &candidate{mb: mb, sigs: map[string][]byte{}}
	var err error
	for _, s := range keys.signatures() {
		b, err := from.small(ctx, s.name, s.max)
		switch {
		case errors.Is(err, ErrNoFile):
			continue
		case err != nil:
			return nil, fmt.Errorf("%s: %w", s.name, err)
		}
		c.sigs[s.name] = b
	}
	c.m, c.keyID, err = keys.VerifyManifest(mb, c.sigs, acc)
	sum := SHA256(mb)
	m.mu.Lock()
	defer m.mu.Unlock()
	switch {
	case errors.Is(err, errSecond):
		if !slices.Contains(m.second, sum) {
			m.second = append(m.second[max(0, len(m.second)-7):], sum)
		}
	case err == nil && from.exit && !c.second() && slices.Contains(m.second, sum):
		err = fmt.Errorf("%w where this relay took it from before; the exit has none", errSecond)
	}
	if err != nil {
		return nil, fmt.Errorf("%w: %w", errUnverified, err)
	}
	return c, nil
}

// second reports whether the candidate has a second signature, ML-DSA-65:
// verified with the rest (VerifyManifest).
func (c *candidate) second() bool {
	for name := range c.sigs {
		if strings.HasSuffix(name, hybridsig.Extension) {
			return true
		}
	}
	return false
}

// take installs a verified version with its files from where it came from
// (§3.5 step 6), or says why not. It is pending until installed: its files
// stay between looks, and a refusal of them stands while the tag names the
// same commit (§4.2).
func (m *Mirror) take(ctx context.Context, c *candidate, from origin, noVerdict []string) error {
	p, err := m.setPending(ctx, c, noVerdict)
	if err != nil {
		return err
	}
	if p.Refused != "" {
		m.event("refused "+c.tag.Name, "rules: a version refused", "tag", c.tag.Name, "err", p.Refused)
		return fmt.Errorf("version %s refused: %s", c.tag.Name, p.Refused)
	}
	if err := m.fetchSets(ctx, from, c.m); err != nil {
		if errors.Is(err, errUnverified) {
			m.event("refused "+c.tag.Name, "rules: a version refused", "tag", c.tag.Name, "err", err)
			rerr := m.refuse(p, err.Error())
			err = errors.Join(rerr, fmt.Errorf("version %s refused: %w", c.tag.Name, err))
		}
		return err
	}
	if err := m.install(ctx, c); err != nil {
		return err
	}
	m.log().Info("rules: lists version accepted", "tag", c.tag.Name, "files", len(c.m.Files), "mldsa", c.second(), "from_exit", from.exit)
	return nil
}

// ownFiles are the files a version is installed with, all or none: Want's
// on a relay host, nodeFiles on a node.
func (m *Mirror) ownFiles(man *Manifest, k keeping) []File {
	if m.Want != nil {
		return m.Want(man)
	}
	return nodeFiles(man, k.tags)
}

// keptFiles are the files of a manifest the mirror keeps: ownFiles, and on
// a node what its relays need, which no version waits for (fetchRelays).
func (m *Mirror) keptFiles(man *Manifest, k keeping) []File {
	if m.Want != nil {
		return m.Want(man)
	}
	return append(nodeFiles(man, k.tags), m.relayFiles(man, k.relays)...)
}

// nodeFiles are the files a node serves for its enabled tags: the
// client's form (srs) and the records (entries), never kind cdn.
func nodeFiles(man *Manifest, tags []string) []File {
	var out []File
	for _, t := range tags {
		srs, ok := man.Set(t, FormSRS)
		if !ok || srs.Kind == KindCDN {
			continue
		}
		out = append(out, srs)
		if e, ok := man.Set(t, FormEntries); ok {
			out = append(out, e)
		}
	}
	return out
}

// fetchSets brings the files of the enabled tags a version lists, those
// not on the disk yet, with room for them. A relay host's follow from what
// came (its country from the country texts, then the cdn texts its records
// name): it fetches again while that grows, so that a version is installed
// with all of its files or not at all.
func (m *Mirror) fetchSets(ctx context.Context, from origin, man *Manifest) error {
	k, err := m.keeping(ctx)
	if err != nil {
		return err
	}
	for range 4 {
		if err := m.fetchFiles(ctx, from, man, m.ownFiles(man, k), false); err != nil {
			return err
		}
		if !slices.ContainsFunc(m.ownFiles(man, k), func(f File) bool { return !m.haveFile(f) }) {
			return nil
		}
	}
	return fmt.Errorf("lists version %d: the relay's files did not settle", man.Version)
}

// fetchRelays brings what the node's relays need of the current version
// (RelayNeed). It comes after the version is in place and refuses none: a
// file only a relay needs must not keep the lists from the node's own
// devices. A relay asks again for what is not here yet.
func (m *Mirror) fetchRelays(ctx context.Context, from origin, man *Manifest) error {
	if m.Want != nil || m.Relays == nil {
		return nil
	}
	k, err := m.keeping(ctx)
	if err != nil {
		return err
	}
	// Twice: the cdn texts follow from a country's records.
	for range 2 {
		err = m.fetchFiles(ctx, from, man, m.relayFiles(man, k.relays), true)
		if err != nil && !errors.Is(err, errUnverified) {
			break
		}
	}
	if err != nil {
		return fmt.Errorf("for the relays: %w", err)
	}
	return nil
}

// fetchFiles brings those of files not on the disk yet, with room for
// them. goOn: one that does not verify does not stop the rest.
func (m *Mirror) fetchFiles(ctx context.Context, from origin, man *Manifest, files []File, goOn bool) error {
	var need []File
	var total int64
	for _, f := range files {
		if !m.haveFile(f) && !slices.ContainsFunc(need, func(x File) bool { return x.SHA256 == f.SHA256 }) {
			need = append(need, f)
			total += f.Size
		}
	}
	if len(need) == 0 {
		return nil
	}
	if !from.exit && from.commit == "" {
		return fmt.Errorf("lists version %d came from the exit, and GitHub names no commit of it: %d files wait", man.Version, len(need))
	}
	if err := os.MkdirAll(m.dir(), 0o700); err != nil {
		return err
	}
	if free, err := freeBytes(m.dir()); err != nil {
		return err
	} else if free < uint64(total)+spare {
		return fmt.Errorf("%d MiB free in %s, the sets take %d MiB", free>>20, m.dir(), total>>20)
	}
	var bad error
	for _, f := range need {
		if err := m.download(ctx, from, f); err != nil {
			if !goOn || !errors.Is(err, errUnverified) {
				return err
			}
			if bad == nil {
				bad = err // the first says it: a list may have hundreds
			}
		}
	}
	return bad
}

// setPending makes c the pending version, with the files of the enabled
// sets; a refusal stays while c is the same tag, commit and manifest, for
// RefuseFor. A
// newer pending one stays when only the network kept its manifest from
// this look (noVerdict): c is then returned, not kept.
func (m *Mirror) setPending(ctx context.Context, c *candidate, noVerdict []string) (*pending, error) {
	k, err := m.keeping(ctx)
	if err != nil {
		return nil, err
	}
	p := &pending{Tag: c.tag.Name, Version: c.m.Version, Commit: c.tag.Commit, SHA256: SHA256(c.mb)}
	for _, f := range m.ownFiles(c.m, k) {
		if !slices.Contains(p.Files, f.SHA256) {
			p.Files = append(p.Files, f.SHA256)
		}
	}
	m.mu.Lock()
	old := m.st.Pending
	m.mu.Unlock()
	switch {
	case old == nil:
	case old.Version > p.Version && slices.Contains(noVerdict, old.Tag):
		return p, nil
	case old.Tag == p.Tag && old.Commit == p.Commit && old.SHA256 == p.SHA256:
		// A refusal holds for RefuseFor (a clock set back ends it too).
		if d := m.now().Sub(old.RefusedAt); old.Refused != "" && d >= 0 && d < RefuseFor {
			p.Refused, p.RefusedAt = old.Refused, old.RefusedAt
		}
		if slices.Equal(old.Files, p.Files) && p.Refused == old.Refused {
			return old, nil
		}
	}
	return p, m.putPending(p)
}

// refuse keeps why p's files did not verify, when p is the pending version.
func (m *Mirror) refuse(p *pending, why string) error {
	m.mu.Lock()
	is := m.st.Pending == p
	m.mu.Unlock()
	if !is {
		return nil
	}
	q := *p
	q.Refused, q.RefusedAt = why, m.now()
	return m.putPending(&q)
}

// putPending replaces the pending version in state.json, so its files
// outlive a restart too.
func (m *Mirror) putPending(p *pending) error {
	m.mu.Lock()
	next := m.st
	next.Pending = p
	m.mu.Unlock()
	if err := m.saveState(next); err != nil {
		return err
	}
	m.mu.Lock()
	m.st = next
	m.mu.Unlock()
	return nil
}

// install puts a verified version in place: its manifest and signatures in
// a directory of their own, built aside and renamed, then state.json
// replaced whole, then the accepted version. The previous version is kept
// for Keep with the files it served (§4.3).
func (m *Mirror) install(ctx context.Context, c *candidate) error {
	base := filepath.Join(m.dir(), "m")
	if err := os.MkdirAll(base, 0o700); err != nil {
		return err
	}
	stage, err := os.MkdirTemp(base, ".stage-")
	if err != nil {
		return err
	}
	defer func() { _ = os.RemoveAll(stage) }()
	v := &version{Version: c.m.Version, Commit: c.tag.Commit, SHA256: SHA256(c.mb), Size: int64(len(c.mb)), manifest: c.m}
	if err := writeSynced(filepath.Join(stage, ManifestName), c.mb); err != nil {
		return err
	}
	// The signature that verified first: the subscription names it.
	names := []string{ManifestKeySig(c.keyID)}
	for n := range c.sigs {
		if n != names[0] {
			names = append(names, n)
		}
	}
	slices.Sort(names[1:])
	for _, n := range names {
		b := c.sigs[n]
		if err := writeSynced(filepath.Join(stage, n), b); err != nil {
			return err
		}
		v.Sigs = append(v.Sigs, sigFile{Name: n, SHA256: SHA256(b), Size: int64(len(b))})
	}
	if err := syncDir(stage); err != nil {
		return err
	}
	final := m.versionDir(v.Version)
	if err := os.RemoveAll(final); err != nil {
		return err
	}
	if err := os.Rename(stage, final); err != nil {
		return err
	}
	if err := syncDir(base); err != nil {
		return err
	}
	k, err := m.keeping(ctx)
	if err != nil {
		return err
	}
	now := m.now()
	m.mu.Lock()
	// The version installed is the pending one, or one below it (sync).
	next := state{Versions: slices.Clone(m.st.Versions), Stamps: slices.Clone(m.st.Stamps)}
	if p := m.st.Pending; p != nil && p.Version > v.Version {
		next.Pending = p
	}
	if old := m.cur(); old != nil {
		o := *old
		o.Replaced = now
		o.Served = nil
		for _, f := range m.keptFiles(old.manifest, k) {
			o.Served = append(o.Served, f.Name)
		}
		next.Versions[len(next.Versions)-1] = &o
	}
	for i, s := range next.Stamps {
		if s.Replaced.IsZero() {
			x := *s
			x.Replaced = now
			next.Stamps[i] = &x
		}
	}
	next.Versions = append(next.Versions, v)
	m.mu.Unlock()
	if err := m.saveState(next); err != nil {
		return err
	}
	m.mu.Lock()
	m.st = next
	m.mu.Unlock()
	return m.setAccepted(ctx, Accepted{Epoch: c.m.Epoch, Version: v.Version, SHA256: v.SHA256})
}

// putStamp verifies a timestamp against the current version and keeps it
// when it counts more than the one held: of one manifest's confirmed
// signatures the greatest expires (§3.5 step 7). One signed more than 2
// days ahead of the node's clock is not confirmed and not kept.
func (m *Mirror) putStamp(ctx context.Context, cur *version, mb, tb, tsig []byte) error {
	t, err := VerifyTimestamp(cur.manifest, mb, tb, tsig)
	if err != nil {
		return err
	}
	now := m.now()
	if !t.Confirmed(now.Unix()) {
		return errors.New("signed more than 2 days ahead of the node's clock; not taken")
	}
	m.mu.Lock()
	held := m.curStamp()
	m.mu.Unlock()
	if held != nil && held.ts.Expires >= t.Expires {
		return nil
	}
	dir := m.stampDir(t.Signed)
	base := filepath.Dir(dir)
	if err := os.MkdirAll(base, 0o700); err != nil {
		return err
	}
	stage, err := os.MkdirTemp(base, ".stage-")
	if err != nil {
		return err
	}
	defer func() { _ = os.RemoveAll(stage) }()
	if err := writeSynced(filepath.Join(stage, TimestampName), tb); err != nil {
		return err
	}
	if err := writeSynced(filepath.Join(stage, TimestampSig), tsig); err != nil {
		return err
	}
	if err := syncDir(stage); err != nil {
		return err
	}
	if err := os.RemoveAll(dir); err != nil {
		return err
	}
	if err := os.Rename(stage, dir); err != nil {
		return err
	}
	s := &stamp{Signed: t.Signed, Version: cur.Version, SHA256: SHA256(tb), Size: int64(len(tb)),
		SigSHA: SHA256(tsig), SigSize: int64(len(tsig)), ts: t}
	m.mu.Lock()
	next := state{Versions: slices.Clone(m.st.Versions), Pending: m.st.Pending}
	for _, x := range m.st.Stamps {
		if x.Signed == t.Signed {
			continue
		}
		if x.Replaced.IsZero() {
			y := *x
			y.Replaced = now
			x = &y
		}
		next.Stamps = append(next.Stamps, x)
	}
	next.Stamps = append(next.Stamps, s)
	m.mu.Unlock()
	if err := m.saveState(next); err != nil {
		return err
	}
	m.mu.Lock()
	m.st = next
	m.mu.Unlock()
	m.reindex(ctx)
	return nil
}

// saveState replaces state.json whole.
func (m *Mirror) saveState(st state) error {
	b, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(m.dir(), 0o700); err != nil {
		return err
	}
	tmp := m.statePath() + ".tmp"
	_ = os.Remove(tmp)
	if err := writeSynced(tmp, b); err != nil {
		return err
	}
	if err := os.Rename(tmp, m.statePath()); err != nil {
		return err
	}
	return syncDir(m.dir())
}

// prune drops replaced versions and timestamps past Keep, a pending version
// not above the current one, and every file, directory and stage nothing
// refers to.
func (m *Mirror) prune(ctx context.Context) {
	k, err := m.keeping(ctx)
	if err != nil {
		return
	}
	now := m.now()
	m.mu.Lock()
	next := state{}
	for _, v := range m.st.Versions {
		if v.Replaced.IsZero() || now.Sub(v.Replaced) < Keep {
			next.Versions = append(next.Versions, v)
		}
	}
	for _, s := range m.st.Stamps {
		if s.Replaced.IsZero() || now.Sub(s.Replaced) < Keep {
			next.Stamps = append(next.Stamps, s)
		}
	}
	if p := m.st.Pending; p != nil && (len(next.Versions) == 0 || p.Version > next.Versions[len(next.Versions)-1].Version) {
		next.Pending = p
	}
	changed := len(next.Versions) != len(m.st.Versions) || len(next.Stamps) != len(m.st.Stamps) || next.Pending != m.st.Pending
	keepV, keepT, keepF := map[string]bool{}, map[string]bool{}, map[string]bool{}
	if next.Pending != nil {
		for _, sha := range next.Pending.Files {
			keepF[sha] = true
		}
	}
	for i, v := range next.Versions {
		keepV[strconv.FormatUint(v.Version, 10)] = true
		files := m.keptFiles(v.manifest, k)
		if i < len(next.Versions)-1 {
			files = servedOf(v, files)
		}
		for _, f := range files {
			keepF[f.SHA256] = true
		}
	}
	for _, s := range next.Stamps {
		keepT[strconv.FormatInt(s.Signed, 10)] = true
	}
	m.mu.Unlock()
	if changed {
		if err := m.saveState(next); err != nil {
			return
		}
		m.mu.Lock()
		m.st = next
		m.mu.Unlock()
	}
	for sub, keep := range map[string]map[string]bool{"m": keepV, "t": keepT, "f": keepF} {
		entries, err := os.ReadDir(filepath.Join(m.dir(), sub))
		if err != nil {
			continue
		}
		for _, e := range entries {
			// A stage or a fetch under way is another look's: only this
			// loop fetches, and it is here, so any left is a crash's.
			if !keep[e.Name()] || strings.HasPrefix(e.Name(), ".") {
				_ = os.RemoveAll(filepath.Join(m.dir(), sub, e.Name()))
			}
		}
	}
}

// servedOf are those of files, a replaced version's still kept, that it
// served.
func servedOf(v *version, files []File) []File {
	return slices.DeleteFunc(files, func(f File) bool { return !slices.Contains(v.Served, f.Name) })
}

// load takes what a previous rayd left (§4.2: at start rayd checks what is
// on the disk): every version's manifest under the keys, its timestamps,
// every file's SHA-256. What does not verify goes; a current version below
// the accepted one drops everything.
func (m *Mirror) load(ctx context.Context) {
	defer m.reindex(ctx)
	b, err := os.ReadFile(m.statePath())
	if err != nil {
		return
	}
	var st state
	drop := func(why string, args ...any) {
		m.log().Info("rules: the mirrored lists dropped: "+why, args...)
		_ = os.RemoveAll(m.dir())
	}
	if err := json.Unmarshal(b, &st); err != nil {
		drop("state.json", "err", err)
		return
	}
	keys := m.keys()
	var vs []*version
	for _, v := range st.Versions {
		if err := m.checkVersion(keys, v); err != nil {
			m.log().Info("rules: a mirrored version dropped", "version", v.Version, "err", err)
			continue
		}
		vs = append(vs, v)
	}
	// With no version installed yet, state.json holds only the pending
	// one (its files of a first download): nothing else to check.
	if len(st.Versions) > 0 {
		if len(vs) == 0 || vs[len(vs)-1] != st.Versions[len(st.Versions)-1] {
			drop("the current version does not verify")
			return
		}
		acc, err := m.accepted(ctx)
		if err != nil {
			return
		}
		if cur := vs[len(vs)-1]; acc.Epoch == keys.Epoch() && (cur.Version < acc.Version || cur.Version == acc.Version && cur.SHA256 != acc.SHA256) {
			drop("below the accepted version", "version", cur.Version, "accepted", acc.Version)
			return
		}
	}
	st.Versions = vs
	var stamps []*stamp
	for _, s := range st.Stamps {
		if err := m.checkStamp(st.Versions, s); err != nil {
			m.log().Info("rules: a mirrored timestamp dropped", "signed", s.Signed, "err", err)
			continue
		}
		stamps = append(stamps, s)
	}
	st.Stamps = stamps
	if p := st.Pending; p != nil && !p.valid(keys.Epoch()) {
		m.log().Info("rules: the pending version dropped", "tag", p.Tag)
		st.Pending = nil
	}
	// Files: each by its SHA-256 (a crash may have left one torn).
	if entries, err := os.ReadDir(filepath.Join(m.dir(), "f")); err == nil {
		for _, e := range entries {
			p := filepath.Join(m.dir(), "f", e.Name())
			if got, err := hashFile(p); err != nil || got != e.Name() {
				_ = os.Remove(p)
			}
		}
	}
	m.mu.Lock()
	m.st = st
	m.mu.Unlock()
	if err := m.saveState(st); err != nil {
		m.log().Warn("rules: state not saved", "err", err)
	}
	m.prune(ctx)
}

func (m *Mirror) checkVersion(keys KeySet, v *version) error {
	dir := m.versionDir(v.Version)
	mb, err := os.ReadFile(filepath.Join(dir, ManifestName)) //nolint:gosec // G304: rayd's own directory
	if err != nil {
		return err
	}
	if SHA256(mb) != v.SHA256 || int64(len(mb)) != v.Size || len(v.Sigs) == 0 {
		return errors.New("manifest.json is not as installed")
	}
	sigs := map[string][]byte{}
	for _, s := range v.Sigs {
		if !strings.HasPrefix(s.Name, "manifest.json.") || strings.ContainsAny(s.Name, "/\\") {
			return fmt.Errorf("signature %q", s.Name)
		}
		b, err := os.ReadFile(filepath.Join(dir, s.Name)) //nolint:gosec // G304: a checked name in rayd's own directory
		if err != nil || SHA256(b) != s.SHA256 || int64(len(b)) != s.Size {
			return fmt.Errorf("%s is not as installed", s.Name)
		}
		sigs[s.Name] = b
	}
	man, keyID, err := keys.VerifyManifest(mb, sigs, Accepted{})
	if err != nil {
		return err
	}
	if man.Version != v.Version || ManifestKeySig(keyID) != v.Sigs[0].Name || !commitOK(v.Commit) {
		return errors.New("not as installed")
	}
	v.manifest = man
	return nil
}

// maxPendingFiles bounds the files of a pending version: the enabled sets'
// two forms, and what relays may need.
const maxPendingFiles = 2*MaxSets + 2048

// commitOK: a commit's SHA, or none (a version from the exit).
func commitOK(c string) bool { return c == "" || reObject.MatchString(c) }

// valid: a pending version as sync writes it, of this epoch; prune drops
// one not above the current version.
func (p *pending) valid(epoch uint64) bool {
	if p.Tag != TagName(epoch, p.Version) || !commitOK(p.Commit) || !reSHA256.MatchString(p.SHA256) ||
		len(p.Files) > maxPendingFiles {
		return false
	}
	for _, f := range p.Files {
		if !reSHA256.MatchString(f) {
			return false
		}
	}
	return true
}

func (m *Mirror) checkStamp(vs []*version, s *stamp) error {
	i := slices.IndexFunc(vs, func(v *version) bool { return v.Version == s.Version })
	if i < 0 {
		return errors.New("its version is gone")
	}
	dir := m.stampDir(s.Signed)
	tb, err := os.ReadFile(filepath.Join(dir, TimestampName)) //nolint:gosec // G304: rayd's own directory
	if err != nil {
		return err
	}
	tsig, err := os.ReadFile(filepath.Join(dir, TimestampSig)) //nolint:gosec // G304: rayd's own directory
	if err != nil {
		return err
	}
	if SHA256(tb) != s.SHA256 || SHA256(tsig) != s.SigSHA {
		return errors.New("not as kept")
	}
	mb, err := os.ReadFile(filepath.Join(m.versionDir(s.Version), ManifestName))
	if err != nil {
		return err
	}
	t, err := VerifyTimestamp(vs[i].manifest, mb, tb, tsig)
	if err != nil {
		return err
	}
	if t.Signed != s.Signed {
		return errors.New("not as kept")
	}
	s.ts = t
	return nil
}

// stampUntil and versionUntil: a replaced one's files are served for Keep.
func until(replaced time.Time) time.Time {
	if replaced.IsZero() {
		return time.Time{}
	}
	return replaced.Add(Keep)
}
