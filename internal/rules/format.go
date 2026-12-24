// Package rules is the node's side of the signed rule sets (spec/rules-v1.md):
// it reads and verifies what arngory/niko-routes publishes, byte for byte as
// that repository's docs/FORMAT.md says, keeps the verified version on the
// disk (the mirror, §4), serves it on the subscription's port (§4.3) and
// names it in the subscription's rules field (§5). Everything is off until
// the administrator turns the mirror on.
package rules

import (
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"github.com/arngory/raycontrol/internal/rules/strictjson"
)

// Limits (rules-v1 §3.1, §3.2; FORMAT §7): a reader reads no further and
// refuses what is longer.
const (
	MaxManifest  = 1 << 20
	MaxFile      = 32 << 20
	MaxTimestamp = 4 << 10
	MaxSig       = 4 << 10
	// MaxVersion bounds a manifest's version and epoch, in the JSON and in
	// the check (§3.4): 2^53, the largest integer every JSON reader keeps.
	MaxVersion = 1 << 53
	// FreshnessPeriod is the longest a timestamp may hold: expires − signed
	// beyond it voids the signature (§3.5 step 7).
	FreshnessPeriod = 14 * 24 * 3600
	// MaxAhead is how far a timestamp's signed may be ahead of the node's
	// clock and still be confirmed (§3.5 step 7).
	MaxAhead = 2 * 24 * 3600
)

// Kinds and forms of a manifest's files (§3.1).
const (
	KindInsideOnly = "inside-only"
	KindBlocked    = "blocked"
	KindAds        = "ads"
	KindCountry    = "country"
	KindCDN        = "cdn"

	FormSRS     = "srs"
	FormText    = "text"
	FormEntries = "entries"

	ExtSRS     = ".srs"
	ExtText    = ".txt"
	ExtEntries = ".entries.json"
)

// The names of a version's files at the root of its commit (FORMAT §1, §2).
const (
	ManifestName  = "manifest.json"
	TimestampName = "timestamp.json"
	TimestampSig  = "timestamp.json.minisig"
)

// ManifestKeySig is the name of a manifest's signature by one lists key,
// the only name a reader uses (§3.1): manifest.json.<key ID>.minisig.
func ManifestKeySig(keyID string) string { return "manifest.json." + keyID + ".minisig" }

// ManifestMLDSASig is the name of its second signature, by one ML-DSA-65
// lists key (hybrid-sig-v1 §2), the key's own ID in it.
func ManifestMLDSASig(keyID string) string { return "manifest.json." + keyID + ".mldsa65" }

// ManifestComment and TimestampComment are the trusted comments, exactly
// (§3.1, §3.2): the version's tag, m<epoch>.<version>, binds the signature
// to one version of one epoch.
func ManifestComment(epoch, version uint64) string {
	return "niko-routes manifest " + TagName(epoch, version)
}
func TimestampComment(epoch, version uint64, signed int64) string {
	return "niko-routes timestamp " + TagName(epoch, version) + " " + strconv.FormatInt(signed, 10)
}

// TimestampBranch is the branch of an epoch's timestamp.json (§2.6).
func TimestampBranch(epoch uint64) string { return "timestamp-e" + strconv.FormatUint(epoch, 10) }

var (
	reTag     = regexp.MustCompile(`^[a-z0-9-]+(\.[a-z0-9-]+)*$`)
	reSHA256  = regexp.MustCompile(`^[0-9a-f]{64}$`)
	reCountry = regexp.MustCompile(`^[a-z]{2}$`)
)

// ValidTag reports whether tag is a set's tag: [a-z0-9-] with dots inside,
// not ending in .entries, .srs or .txt (§3.1, FORMAT §6). FORMAT bounds no
// length, nor does this: what the node serves is bounded by MaxTag.
func ValidTag(tag string) bool {
	return reTag.MatchString(tag) && !strings.HasSuffix(tag, ".entries") &&
		!strings.HasSuffix(tag, ".srs") && !strings.HasSuffix(tag, ".txt")
}

// extOf is the file name suffix of a form; "" for a form this node does not
// know.
func extOf(form string) string {
	switch form {
	case FormSRS:
		return ExtSRS
	case FormText:
		return ExtText
	case FormEntries:
		return ExtEntries
	}
	return ""
}

func knownKind(kind string) bool {
	switch kind {
	case KindInsideOnly, KindBlocked, KindAds, KindCountry, KindCDN:
		return true
	}
	return false
}

// File is one of a manifest's files (§3.1).
type File struct {
	Name       string `json:"name"`
	SHA256     string `json:"sha256"`
	Size       int64  `json:"size"`
	Kind       string `json:"kind"`
	Country    string `json:"country,omitempty"`
	Form       string `json:"form"`
	License    string `json:"license"`
	SRSVersion int    `json:"srs_version,omitempty"`
}

// Tag is the set the file belongs to: its name without the form's suffix.
func (f File) Tag() string { return strings.TrimSuffix(f.Name, extOf(f.Form)) }

// Manifest is a parsed manifest.json. Files holds only those of a kind and
// form this node knows (§3.1: the others are skipped, the manifest stays
// valid), in the manifest's order.
type Manifest struct {
	Epoch         uint64
	Version       uint64
	Issued        int64
	FreshnessKeys []string
	Files         []File
}

// File finds a file by name.
func (m *Manifest) File(name string) (File, bool) {
	for _, f := range m.Files {
		if f.Name == name {
			return f, true
		}
	}
	return File{}, false
}

// Set is the file of a tag in a form.
func (m *Manifest) Set(tag, form string) (File, bool) {
	ext := extOf(form)
	if ext == "" {
		return File{}, false
	}
	return m.File(tag + ext)
}

// errFormat marks bytes that are not a manifest or timestamp of rules-v1.
var errFormat = errors.New("not as rules-v1 says")

func formatErr(what, format string, a ...any) error {
	return fmt.Errorf("%w: %s: %s", errFormat, what, fmt.Sprintf(format, a...))
}

// ParseManifest reads a manifest's bytes strictly (§3, "strict reading";
// FORMAT §4, §6): v 1; version 1 … 2^53; freshness keys present and well
// formed; every file of a known kind and form well named (its tag, then
// exactly its form's suffix), with a lower-case hex SHA-256 and a size
// within MaxFile, once; kind cdn text only and without country, or the
// whole manifest is refused. Files of an unknown kind or form are skipped.
// It checks no signature and not the epoch: VerifyManifest does.
func ParseManifest(b []byte) (*Manifest, error) {
	if len(b) > MaxManifest {
		return nil, formatErr(ManifestName, "longer than %d bytes", MaxManifest)
	}
	m, err := parseManifest(b)
	if err != nil {
		return nil, formatErr(ManifestName, "%v", err)
	}
	return m, nil
}

func parseManifest(b []byte) (*Manifest, error) {
	root, err := strictjson.Parse(b)
	if err != nil {
		return nil, err
	}
	o, ok := asObject(root)
	if !ok {
		return nil, errors.New("not an object")
	}
	v, _, err := o.uint("v", true)
	if err != nil {
		return nil, err
	}
	if v != 1 {
		return nil, fmt.Errorf("v %d", v)
	}
	m := &Manifest{}
	if m.Epoch, _, err = o.uint("epoch", true); err != nil {
		return nil, err
	}
	if m.Version, _, err = o.uint("version", true); err != nil {
		return nil, err
	}
	if m.Version < 1 {
		return nil, errors.New("version 0")
	}
	issued, _, err := o.uint("issued", true)
	if err != nil {
		return nil, err
	}
	m.Issued = int64(issued)
	keys, err := o.arr("freshness_keys")
	if err != nil {
		return nil, err
	}
	if len(keys) == 0 {
		return nil, errors.New("freshness_keys is empty")
	}
	for _, k := range keys {
		s, ok := k.(string)
		if !ok {
			return nil, errors.New("freshness_keys holds a non-string")
		}
		if _, err := KeyID(s); err != nil || s != strings.TrimSpace(s) {
			return nil, fmt.Errorf("freshness key %q is not a minisign public key", s)
		}
		m.FreshnessKeys = append(m.FreshnessKeys, s)
	}
	files, err := o.arr("files")
	if err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	for i, x := range files {
		fo, ok := asObject(x)
		if !ok {
			return nil, fmt.Errorf("files[%d] is not an object", i)
		}
		f, keep, err := parseFile(fo)
		if err != nil {
			return nil, fmt.Errorf("files[%d]: %w", i, err)
		}
		// One name, one file, whatever its kind or form.
		if seen[f.Name] {
			return nil, fmt.Errorf("%q twice", f.Name)
		}
		seen[f.Name] = true
		if keep {
			m.Files = append(m.Files, f)
		}
	}
	return m, nil
}

// parseFile reads one of files[] in the order of niko-routes' reader
// (internal/routes/verify.go at c4feec2), so the two take and refuse the
// same entries: every key of every entry is checked, then an entry of a
// kind or form this node does not know is left out (keep false).
func parseFile(o object) (f File, keep bool, err error) {
	if f.Name, _, err = o.str("name", true); err != nil {
		return f, false, err
	}
	if f.SHA256, _, err = o.str("sha256", true); err != nil {
		return f, false, err
	}
	size, _, err := o.uint("size", true)
	if err != nil {
		return f, false, err
	}
	if f.Kind, _, err = o.str("kind", true); err != nil {
		return f, false, err
	}
	if f.Form, _, err = o.str("form", true); err != nil {
		return f, false, err
	}
	if f.License, _, err = o.str("license", true); err != nil {
		return f, false, err
	}
	country, hasCountry, err := o.str("country", false)
	if err != nil {
		return f, false, err
	}
	srs, hasSRS, err := o.uint("srs_version", false)
	if err != nil {
		return f, false, err
	}
	switch {
	case !validFileName(f.Name):
		return f, false, fmt.Errorf("name %q is not <tag>.srs, <tag>.txt or <tag>.entries.json", f.Name)
	// A name ends in its own form's suffix (FORMAT §4): ads.txt is never srs.
	case extOf(f.Form) != "" && !strings.HasSuffix(f.Name, extOf(f.Form)):
		return f, false, fmt.Errorf("%q: not <tag> and the suffix of form %s", f.Name, f.Form)
	case !reSHA256.MatchString(f.SHA256):
		return f, false, fmt.Errorf("%q: sha256 is not 64 lower-case hex", f.Name)
	case hasCountry && !reCountry.MatchString(country):
		return f, false, fmt.Errorf("%q: country %q is not [a-z]{2}", f.Name, country)
	case size > MaxFile:
		return f, false, fmt.Errorf("%q: size %d above %d", f.Name, size, MaxFile)
	// The cdn exception holds whatever else: a cdn file other than text,
	// or with a country, refuses the manifest (§3.1).
	case f.Kind == KindCDN && (f.Form != FormText || hasCountry):
		return f, false, fmt.Errorf("%q: kind cdn is text only, without country", f.Name)
	case f.Form == FormSRS && (!hasSRS || srs < 1 || srs > 255):
		return f, false, fmt.Errorf("%q: form srs without a valid srs_version", f.Name)
	case f.Form != FormSRS && hasSRS:
		return f, false, fmt.Errorf("%q: srs_version on a form other than srs", f.Name)
	}
	f.Size, f.Country, f.SRSVersion = int64(size), country, int(srs)
	// Skipped, the manifest valid: a kind or form this node does not know,
	// a tag longer than readers take (FORMAT §6).
	if !knownKind(f.Kind) || extOf(f.Form) == "" || len(f.Tag()) > MaxReadTag {
		return f, false, nil
	}
	return f, true, nil
}

// validFileName: a tag and exactly one of the three suffixes (§3.1).
func validFileName(name string) bool {
	for _, ext := range []string{ExtSRS, ExtText, ExtEntries} {
		if tag, ok := strings.CutSuffix(name, ext); ok && tag != "" && ValidTag(tag) {
			return true
		}
	}
	return false
}

// TimestampManifest is what a timestamp names.
type TimestampManifest struct {
	Version uint64
	SHA256  string
}

// Timestamp is a parsed timestamp.json (§3.2).
type Timestamp struct {
	Epoch    uint64
	Signed   int64
	Expires  int64
	Manifest TimestampManifest
}

// ParseTimestamp reads a timestamp's bytes strictly (§3.2, FORMAT §5): v 1,
// its epoch, the manifest it names, signed from 1 and expires exactly
// FreshnessPeriod after it. Without trust: step 1 of §3.5 reads it so to
// learn which manifest to fetch, and VerifyTimestamp checks its signature.
func ParseTimestamp(b []byte) (*Timestamp, error) {
	if len(b) > MaxTimestamp {
		return nil, formatErr(TimestampName, "longer than %d bytes", MaxTimestamp)
	}
	t, err := parseTimestamp(b)
	if err != nil {
		return nil, formatErr(TimestampName, "%v", err)
	}
	return t, nil
}

func parseTimestamp(b []byte) (*Timestamp, error) {
	root, err := strictjson.Parse(b)
	if err != nil {
		return nil, err
	}
	o, ok := asObject(root)
	if !ok {
		return nil, errors.New("not an object")
	}
	v, _, err := o.uint("v", true)
	if err != nil {
		return nil, err
	}
	if v != 1 {
		return nil, fmt.Errorf("v %d", v)
	}
	t := &Timestamp{}
	if t.Epoch, _, err = o.uint("epoch", true); err != nil {
		return nil, err
	}
	signed, _, err := o.uint("signed", true)
	if err != nil {
		return nil, err
	}
	expires, _, err := o.uint("expires", true)
	if err != nil {
		return nil, err
	}
	if signed < 1 {
		return nil, errors.New("signed below 1")
	}
	if expires != signed+FreshnessPeriod {
		return nil, errors.New("expires is not signed + 14 days exactly")
	}
	t.Signed, t.Expires = int64(signed), int64(expires)
	mo, err := o.obj("manifest")
	if err != nil {
		return nil, err
	}
	if t.Manifest.Version, _, err = mo.uint("version", true); err != nil {
		return nil, fmt.Errorf("manifest: %w", err)
	}
	if t.Manifest.Version < 1 {
		return nil, errors.New("manifest.version 0")
	}
	if t.Manifest.SHA256, _, err = mo.str("sha256", true); err != nil {
		return nil, fmt.Errorf("manifest: %w", err)
	}
	if !reSHA256.MatchString(t.Manifest.SHA256) {
		return nil, errors.New("manifest.sha256 is not 64 lower-case hex")
	}
	return t, nil
}
