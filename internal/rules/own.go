package rules

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"

	"golang.org/x/net/idna"

	"github.com/arngory/raycontrol/internal/store"
)

// The node's own sets (§5, §8): text the administrator gives, kept in the
// database with the node's other settings, so that the backup (R4-13)
// carries them and no file of the mirror holds them (§9). A set of the
// lists is a file the node fetches again; these it cannot.
const settingOwn = "rules_own"

// ownStoreMax bounds what the setting may hold when it is read: the sets'
// text is ASCII, a line's LF is two bytes in JSON, and the tags and quotes
// of 16 sets are far less than the margin.
const ownStoreMax = 2*MaxOwnTotal + 4096

// editMu serializes every change to the own sets and to the rules: each
// reads the whole and writes it back, and a rule's set must still be there
// when the rule is saved (AddRule) and a set's rules must be none when it
// goes (RemoveOwn). One mutex for both, so neither check is overtaken.
var editMu sync.Mutex

// Short is s cut to 64 bytes, for a message that carries what a caller sent:
// the audit keeps the message, and a request may be a megabyte.
func Short(s string) string {
	if len(s) <= 64 {
		return s
	}
	return strings.ToValidUTF8(s[:64], "") + "..."
}

// ownParses counts the texts loadOwn parsed: the test of the cache.
var ownParses atomic.Int64

// ownCache is the last setting loadOwn parsed, by the SHA-256 of its bytes:
// a field or a GET reads the setting, not the text again.
var ownCache struct {
	sync.Mutex
	key  [sha256.Size]byte
	ok   bool
	sets []OwnSet
	bad  []ownProblem
}

// ValidOwnTag reports whether tag is the tag of a node's own set:
// own:[a-z0-9][a-z0-9-]{0,31} (§5).
func ValidOwnTag(tag string) bool {
	name, ok := strings.CutPrefix(tag, OwnPrefix)
	if !ok || name == "" || len(name) > 32 || name[0] == '-' {
		return false
	}
	for i := range len(name) {
		if c := name[i]; (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' {
			return false
		}
	}
	return true
}

// OwnSet is a node's own set: its tag and its text, which the device gets
// as it is.
type OwnSet struct {
	Tag    string
	Text   []byte
	SHA256 string
	Lines  int
}

// Size is the file's size: what the subscription's size says.
func (o OwnSet) Size() int64 { return int64(len(o.Text)) }

// ParseText reads the text form of a set as strictly as the lists' builder
// and the client do (§2.3, FORMAT §6): lines suffix:<domain> and
// cidr:<prefix>, sorted bytewise, no repeat, no empty line, no comment, LF
// ending every line. The empty text is the empty set. It refuses more than
// MaxOwnSize bytes and MaxOwnLines lines first, and no error quotes the
// text: they reach the audit.
func ParseText(b []byte) (lines int, err error) {
	if len(b) > MaxOwnSize {
		return 0, fmt.Errorf("%d bytes, more than the %d of an own set", len(b), MaxOwnSize)
	}
	if len(b) == 0 {
		return 0, nil
	}
	if b[len(b)-1] != '\n' {
		return 0, errors.New("no LF at the end")
	}
	if n := bytes.Count(b, []byte{'\n'}); n > MaxOwnLines {
		return 0, fmt.Errorf("%d lines, more than the %d of an own set", n, MaxOwnLines)
	}
	prev := ""
	for i, line := range strings.Split(string(b[:len(b)-1]), "\n") {
		if i > 0 && line <= prev {
			return 0, fmt.Errorf("line %d: out of order or repeated (sorted bytewise, no repeats)", i+1)
		}
		prev = line
		switch {
		case strings.HasPrefix(line, "suffix:"):
			if err := canonDomain(line[len("suffix:"):]); err != nil {
				return 0, fmt.Errorf("line %d: %w", i+1, err)
			}
		case strings.HasPrefix(line, "cidr:"):
			if err := canonPrefix(line[len("cidr:"):]); err != nil {
				return 0, fmt.Errorf("line %d: %w", i+1, err)
			}
		default:
			return 0, fmt.Errorf("line %d: not suffix:<domain> or cidr:<prefix>", i+1)
		}
		lines++
	}
	return lines, nil
}

// canonDomain: lower-case ASCII, IDNs as A-labels, at least two labels, no
// trailing dot, no empty label, at most 253 bytes (FORMAT §6, as the
// builder's own check).
func canonDomain(d string) error {
	if d == "" || len(d) > 253 {
		return errors.New("a domain empty or longer than 253 bytes")
	}
	labels := strings.Split(d, ".")
	if len(labels) < 2 {
		return errors.New("a domain of one label")
	}
	for _, l := range labels {
		if l == "" || len(l) > 63 || l[0] == '-' || l[len(l)-1] == '-' {
			return errors.New("a domain with a bad label")
		}
		for i := range len(l) {
			if c := l[i]; (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' {
				return errors.New("a domain not in a-z, 0-9 and - (lower case, IDNs as A-labels)")
			}
		}
	}
	// An A-label must decode, and encode back to itself.
	if a, err := idna.Lookup.ToASCII(d); err != nil || a != d {
		return errors.New("a domain that is not a valid IDNA name")
	}
	return nil
}

// canonPrefix: a prefix with its host bits zero, as netip.Prefix.Masked
// writes it.
func canonPrefix(p string) error {
	x, err := netip.ParsePrefix(p)
	if err != nil {
		return errors.New("not a prefix")
	}
	if x.Addr().Zone() != "" || x.Addr().Is4In6() || x.Masked().String() != p {
		return errors.New("a prefix that is not canonical (host bits zero)")
	}
	return nil
}

// ownProblem is an own set the setting holds that is not as it must be.
type ownProblem struct{ Tag, Why string }

// loadOwn reads the own sets and checks each as AddOwn does: the setting is
// the database's, and a database comes back from a backup or an older
// rayd. A set that does not hold is left out and named (tag and reason,
// never the text); the bounds on the whole (count, total) leave out every
// set, as the client does. The sets are sorted by tag.
func loadOwn(ctx context.Context, st *store.Store) ([]OwnSet, []ownProblem, error) {
	b, err := st.GetSetting(ctx, settingOwn)
	if errors.Is(err, store.ErrNotFound) {
		return nil, nil, nil
	}
	if err != nil {
		return nil, nil, err
	}
	if len(b) > ownStoreMax {
		return nil, nil, fmt.Errorf("setting %s: %d bytes, more than %d; rayctl rules own remove any own set clears it", settingOwn, len(b), ownStoreMax)
	}
	key := sha256.Sum256(b)
	ownCache.Lock()
	if ownCache.ok && ownCache.key == key {
		sets, bad := slices.Clone(ownCache.sets), slices.Clone(ownCache.bad)
		ownCache.Unlock()
		return sets, bad, nil
	}
	ownCache.Unlock()
	var raw map[string]string
	if err := json.Unmarshal(b, &raw); err != nil {
		return nil, nil, fmt.Errorf("setting %s: not a map of tag to text; rayctl rules own remove any own set clears it", settingOwn)
	}
	ownParses.Add(1)
	var out []OwnSet
	var bad []ownProblem
	var total int64
	for tag, text := range raw {
		o, err := newOwn(tag, []byte(text))
		if err != nil {
			bad = append(bad, ownProblem{Short(tag), err.Error()})
			continue
		}
		out = append(out, o)
		total += o.Size()
	}
	slices.SortFunc(out, func(a, b OwnSet) int { return strings.Compare(a.Tag, b.Tag) })
	slices.SortFunc(bad, func(a, b ownProblem) int { return strings.Compare(a.Tag, b.Tag) })
	if len(out) > MaxOwnSets || total > MaxOwnTotal {
		for _, o := range out {
			bad = append(bad, ownProblem{o.Tag, "the own sets together are over their bounds"})
		}
		out = nil
	}
	ownCache.Lock()
	ownCache.key, ownCache.ok, ownCache.sets, ownCache.bad = key, true, slices.Clone(out), slices.Clone(bad)
	ownCache.Unlock()
	return out, bad, nil
}

// newOwn checks one set: its tag, its size and its text.
func newOwn(tag string, text []byte) (OwnSet, error) {
	if !ValidOwnTag(tag) {
		return OwnSet{}, errors.New("not own:[a-z0-9][a-z0-9-]{0,31}")
	}
	n, err := ParseText(text)
	if err != nil {
		return OwnSet{}, err
	}
	h := sha256.Sum256(text)
	return OwnSet{Tag: tag, Text: text, SHA256: hex.EncodeToString(h[:]), Lines: n}, nil
}

// OwnSets are the node's own sets that hold, sorted by tag.
func OwnSets(ctx context.Context, st *store.Store) ([]OwnSet, error) {
	out, _, err := loadOwn(ctx, st)
	return out, err
}

// OwnTags are the tags of sets.
func OwnTags(sets []OwnSet) []string {
	tags := make([]string, len(sets))
	for i, o := range sets {
		tags[i] = o.Tag
	}
	return tags
}

func saveOwn(ctx context.Context, st *store.Store, sets []OwnSet) error {
	raw := make(map[string]string, len(sets))
	for _, o := range sets {
		raw[o.Tag] = string(o.Text)
	}
	b, err := json.Marshal(raw)
	if err != nil {
		return err
	}
	return st.SetSetting(ctx, settingOwn, b)
}

// HasTag reports whether any file of the manifest, in any form, has the tag.
func (m *Manifest) HasTag(tag string) bool {
	return m != nil && slices.ContainsFunc(m.Files, func(f File) bool { return f.Tag() == tag })
}

// ownClash is why an own set cannot be published under a manifest, "" when
// it can: its name after the prefix is a tag of the manifest, and the
// client drops such a set (§5).
func ownClash(man *Manifest, tag string) string {
	if man.HasTag(strings.TrimPrefix(tag, OwnPrefix)) {
		return fmt.Sprintf("its name is a set of manifest %d", man.Version)
	}
	return ""
}

// AddOwn puts a node's own set, as rayctl rules own add does (§8): the tag
// own:[a-z0-9][a-z0-9-]{0,31} whose name is no tag of the accepted manifest
// nor of an enabled set, the text strictly parsed, at most MaxOwnSets sets of
// MaxOwnSize bytes and MaxOwnTotal in all. A tag the node has already is
// replaced, and the rules on it stay.
func (m *Mirror) AddOwn(ctx context.Context, tag string, text []byte) (OwnSet, error) {
	if !ValidOwnTag(tag) {
		return OwnSet{}, fmt.Errorf("%w: %q: want own:[a-z0-9][a-z0-9-]{0,31}", store.ErrInvalid, Short(tag))
	}
	editMu.Lock()
	defer editMu.Unlock()
	name := strings.TrimPrefix(tag, OwnPrefix)
	if m.Current().HasTag(name) {
		return OwnSet{}, fmt.Errorf("%w: %s: %s is a set of the lists", store.ErrInvalid, tag, name)
	}
	enabled, err := EnabledSets(ctx, m.Store)
	if err != nil {
		return OwnSet{}, err
	}
	if slices.Contains(enabled, name) {
		return OwnSet{}, fmt.Errorf("%w: %s: %s is a set of the lists", store.ErrInvalid, tag, name)
	}
	o, err := newOwn(tag, text)
	if err != nil {
		return OwnSet{}, fmt.Errorf("%w: %s: %w", store.ErrInvalid, tag, err)
	}
	sets, bad, err := loadOwn(ctx, m.Store)
	if err != nil {
		return OwnSet{}, err
	}
	if len(bad) > 0 {
		return OwnSet{}, fmt.Errorf("%w: the own sets in the database are not as they must be (%s: %s): rayctl rules own remove them first",
			store.ErrInvalid, bad[0].Tag, bad[0].Why)
	}
	i := slices.IndexFunc(sets, func(x OwnSet) bool { return x.Tag == tag })
	total := o.Size()
	for j, x := range sets {
		if j != i {
			total += x.Size()
		}
	}
	switch {
	case i < 0 && len(sets) >= MaxOwnSets:
		return OwnSet{}, fmt.Errorf("%w: %d own sets already, the most a node keeps", store.ErrInvalid, MaxOwnSets)
	case total > MaxOwnTotal:
		return OwnSet{}, fmt.Errorf("%w: %d bytes of own sets in all, more than the %d a node keeps", store.ErrInvalid, total, MaxOwnTotal)
	case i >= 0:
		sets[i] = o
	default:
		sets = append(sets, o)
	}
	return o, saveOwn(ctx, m.Store, sets)
}

// RemoveOwn removes a node's own set; while a rule names it, it stays (§8).
// A set the database holds in a form that does not hold is removed too:
// that is how an administrator gets rid of it.
func RemoveOwn(ctx context.Context, st *store.Store, tag string) error {
	// Not ValidOwnTag: a tag the database holds wrongly must go too.
	if tag == "" || len(tag) > 64 {
		return fmt.Errorf("%w: an own set's tag is at most %d bytes", store.ErrInvalid, 64)
	}
	editMu.Lock()
	defer editMu.Unlock()
	rs, err := Rules(ctx, st)
	if err != nil {
		return err
	}
	for i, r := range rs {
		if r.Set == tag {
			return fmt.Errorf("%w: rule %d (%s %s) is on %s: rayctl rules enforce remove %d first",
				store.ErrInvalid, i+1, r.Action, r.Set, tag, i+1)
		}
	}
	b, err := st.GetSetting(ctx, settingOwn)
	if errors.Is(err, store.ErrNotFound) {
		return fmt.Errorf("%w: no own set %s", store.ErrNotFound, tag)
	}
	if err != nil {
		return err
	}
	if len(b) > ownStoreMax {
		return st.DeleteSetting(ctx, settingOwn)
	}
	var raw map[string]string
	if err := json.Unmarshal(b, &raw); err != nil {
		return st.DeleteSetting(ctx, settingOwn)
	}
	if _, ok := raw[tag]; !ok {
		return fmt.Errorf("%w: no own set %s", store.ErrNotFound, tag)
	}
	delete(raw, tag)
	b, err = json.Marshal(raw)
	if err != nil {
		return err
	}
	return st.SetSetting(ctx, settingOwn, b)
}

// OwnInfo is an own set as rayctl rules shows it.
type OwnInfo struct {
	Tag          string
	Size         int64
	Lines        int
	SHA256       string
	NotPublished string // why the subscription leaves it out; "" it carries it
}

// publishedOwn are the own sets the subscription carries under man: none
// without a manifest (the field is then the hint alone, §5), and none whose
// name is a set of it.
func publishedOwn(sets []OwnSet, man *Manifest) []OwnSet {
	if man == nil {
		return nil
	}
	return slices.DeleteFunc(slices.Clone(sets), func(o OwnSet) bool { return ownClash(man, o.Tag) != "" })
}

// OwnInfos lists the own sets and the problem sets of the database with
// why each is not published.
func (m *Mirror) OwnInfos(ctx context.Context) ([]OwnInfo, error) {
	sets, bad, err := loadOwn(ctx, m.Store)
	if err != nil {
		// One broken setting must not fail what shows the rest.
		return []OwnInfo{{Tag: "(setting)", NotPublished: "not readable: " + err.Error()}}, nil
	}
	var man *Manifest
	if Enabled(ctx, m.Store) {
		man = m.Current()
	}
	var out []OwnInfo
	for _, o := range sets {
		why := ""
		switch {
		case !Enabled(ctx, m.Store):
			why = "the mirror is off (rayctl rules mirror on)"
		case man == nil:
			why = "no manifest accepted yet"
		default:
			why = ownClash(man, o.Tag)
		}
		out = append(out, OwnInfo{o.Tag, o.Size(), o.Lines, o.SHA256, why})
	}
	for _, p := range bad {
		out = append(out, OwnInfo{Tag: p.Tag, NotPublished: "not as it must be: " + p.Why})
	}
	slices.SortFunc(out, func(a, b OwnInfo) int { return strings.Compare(a.Tag, b.Tag) })
	return out, nil
}
