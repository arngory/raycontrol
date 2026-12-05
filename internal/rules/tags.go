package rules

import (
	"bytes"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// MaxInfoRefs bounds the git smart-HTTP listing of the lists' references
// (§2.6): a longer one is a look that did not complete.
const MaxInfoRefs = 2 << 20

// Ref is a reference of a git smart-HTTP listing: its full name and the
// object it names. Peeled is the commit of an annotated tag (its "^{}"
// line), empty for a lightweight one.
type Ref struct {
	Name   string
	Object string
	Peeled string
}

// Commit is the commit a reference stands for.
func (r Ref) Commit() string {
	if r.Peeled != "" {
		return r.Peeled
	}
	return r.Object
}

var reObject = regexp.MustCompile(`^([0-9a-f]{40}|[0-9a-f]{64})$`)

// ParseInfoRefs reads the answer of GET info/refs?service=git-upload-pack
// (git's smart-HTTP protocol v0): pkt-lines, a "# service=" line and a
// flush, then "<object> <name>" lines, the first with the capabilities
// after a NUL, and "<object> <name>^{}" after an annotated tag.
func ParseInfoRefs(b []byte) ([]Ref, error) {
	if len(b) > MaxInfoRefs {
		return nil, fmt.Errorf("info/refs: longer than %d bytes", MaxInfoRefs)
	}
	var out []Ref
	first := true
	for len(b) > 0 {
		if len(b) < 4 {
			return nil, errors.New("info/refs: a torn pkt-line")
		}
		n, err := strconv.ParseUint(string(b[:4]), 16, 16)
		if err != nil {
			return nil, errors.New("info/refs: a bad pkt-line length")
		}
		if n == 0 { // flush
			b = b[4:]
			continue
		}
		if n < 4 || int(n) > len(b) {
			return nil, errors.New("info/refs: a bad pkt-line length")
		}
		line := string(bytes.TrimSuffix(b[4:n], []byte("\n")))
		b = b[n:]
		if first {
			first = false
			if strings.HasPrefix(line, "# service=") {
				continue
			}
		}
		line, _, _ = strings.Cut(line, "\x00")
		obj, name, ok := strings.Cut(line, " ")
		if !ok || !reObject.MatchString(obj) || name == "" {
			return nil, fmt.Errorf("info/refs: line %q", line)
		}
		if base, ok := strings.CutSuffix(name, "^{}"); ok {
			if len(out) == 0 || out[len(out)-1].Name != base {
				return nil, fmt.Errorf("info/refs: %s peeled without its tag", base)
			}
			out[len(out)-1].Peeled = obj
			continue
		}
		out = append(out, Ref{Name: name, Object: obj})
	}
	return out, nil
}

// TagRef is a version tag m<E>.<N> of the node's epoch (§2.6).
type TagRef struct {
	Name    string // m1.1042
	Version uint64
	Commit  string
}

// TagName is the tag of a manifest: "m" + epoch + "." + version.
func TagName(epoch, version uint64) string {
	return "m" + strconv.FormatUint(epoch, 10) + "." + strconv.FormatUint(version, 10)
}

// VersionTags picks from a listing the tags of epoch at or above min (§2.6):
// refs/tags only, never a branch of the same name; tags of other epochs are
// not looked at. A tag of this epoch whose name is not canonical (a leading
// zero, a number above 2^53) is false: it goes to bad, an alarm, and hides
// nothing. Newest first.
func VersionTags(refs []Ref, epoch, min uint64) (tags []TagRef, bad []string) {
	prefix := "refs/tags/m" + strconv.FormatUint(epoch, 10) + "."
	for _, r := range refs {
		rest, ok := strings.CutPrefix(r.Name, prefix)
		if !ok {
			continue
		}
		v, err := strconv.ParseUint(rest, 10, 64)
		if err != nil || v == 0 || v > MaxVersion || strconv.FormatUint(v, 10) != rest {
			bad = append(bad, strings.TrimPrefix(r.Name, "refs/tags/"))
			continue
		}
		if v < min {
			continue
		}
		tags = append(tags, TagRef{Name: TagName(epoch, v), Version: v, Commit: r.Commit()})
	}
	slices.SortFunc(tags, func(a, b TagRef) int {
		switch {
		case a.Version > b.Version:
			return -1
		case a.Version < b.Version:
			return 1
		}
		return 0
	})
	return tags, bad
}
