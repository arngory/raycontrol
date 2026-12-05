package rules

import (
	"bufio"
	"bytes"
	"cmp"
	"container/heap"
	"errors"
	"fmt"
	"io"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// The git smart-HTTP listing of the lists' references is read as a stream
// (§2.6): every reference of the repository is in it, refs/pull/<N>/head
// too, which anyone makes by opening a pull request, so only the tags of
// the node's epoch are looked at. Of the version tags at most MaxTagRefs
// are kept, the highest, and the one timestamp.json names beside them; the
// others, and the false ones past the first maxNameAlarms, are only
// counted: an alarm, never a look not done. More than MaxInfoRefs bytes in
// all is a look not done. A name longer than maxRefName is cut, so it
// stays a false tag and takes no more room. The relay and the client read
// the tags with the same numbers.
const (
	MaxInfoRefs = 64 << 20
	MaxTagRefs  = 4096
	maxRefName  = 256
)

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

// TagPrefix is the reference prefix of an epoch's version tags (§2.6):
// refs/tags only, never a branch of the same name.
func TagPrefix(epoch uint64) string {
	return "refs/tags/m" + strconv.FormatUint(epoch, 10) + "."
}

// ParseInfoRefs reads the answer of GET info/refs?service=git-upload-pack
// (git's smart-HTTP protocol v0) as it comes: pkt-lines, a "# service="
// line and a flush, then "<object> <name>" lines, the first with the
// capabilities after a NUL, and "<object> <name>^{}" after an annotated
// tag, then a flush. Each reference whose name starts with prefix goes to
// each, with its peeled commit; nothing is held. It reads at most
// MaxInfoRefs bytes.
func ParseInfoRefs(r io.Reader, prefix string, each func(Ref)) error {
	lr := &io.LimitedReader{R: r, N: MaxInfoRefs + 1}
	br := bufio.NewReader(lr)
	var head [4]byte
	buf := make([]byte, 0xffff)
	first := true
	last := ""       // the reference before, for its peeled line
	var held *Ref    // the reference kept before, until its peeled line may come
	flushed := false // the last pkt-line was a flush
	give := func() {
		if held != nil {
			each(*held)
			held = nil
		}
	}
	torn := func(err error) error {
		switch {
		case lr.N <= 0:
			return fmt.Errorf("info/refs: longer than %d bytes", MaxInfoRefs)
		case errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF):
			return errors.New("info/refs: a torn pkt-line or no final flush")
		}
		return err
	}
	for {
		if _, err := io.ReadFull(br, head[:]); err != nil {
			if errors.Is(err, io.EOF) && flushed && lr.N > 0 {
				give()
				return nil
			}
			return torn(err)
		}
		n, err := strconv.ParseUint(string(head[:]), 16, 16)
		if err != nil {
			return errors.New("info/refs: a bad pkt-line length")
		}
		if n == 0 { // flush
			flushed = true
			continue
		}
		flushed = false
		if n < 4 {
			return errors.New("info/refs: a bad pkt-line length")
		}
		b := buf[:n-4]
		if _, err := io.ReadFull(br, b); err != nil {
			return torn(err)
		}
		b = bytes.TrimSuffix(b, []byte("\n"))
		if first {
			first = false
			if bytes.HasPrefix(b, []byte("# service=")) {
				continue
			}
		}
		b, _, _ = bytes.Cut(b, []byte{0})
		obj, name, ok := bytes.Cut(b, []byte(" "))
		if !ok || !reObject.Match(obj) || len(name) == 0 {
			return fmt.Errorf("info/refs: line %.80q", b)
		}
		if base, ok := bytes.CutSuffix(name, []byte("^{}")); ok {
			if cutRefName(base) != last {
				return fmt.Errorf("info/refs: %.80q peeled without its tag", base)
			}
			if held != nil {
				held.Peeled = string(obj)
			}
			continue
		}
		give()
		// A reference of another kind costs nothing but its line's read.
		last = cutRefName(name)
		if strings.HasPrefix(last, prefix) {
			held = &Ref{Name: last, Object: string(obj)}
		}
	}
}

// cutRefName is a reference's name, cut at maxRefName bytes with "…" after:
// a cut name is never a version's tag.
func cutRefName(b []byte) string {
	if len(b) > maxRefName {
		return string(b[:maxRefName]) + "…"
	}
	return string(b)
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

// TagList is what a listing holds of an epoch's version tags (§2.6).
type TagList struct {
	Tags    []TagRef // the highest at or above the least asked, at most MaxTagRefs, and the one kept; newest first
	Bad     []string // false tags, the first maxNameAlarms, without "refs/tags/"
	MoreBad int      // false tags past Bad
	Dropped int      // version tags below the MaxTagRefs highest, not kept
}

// VersionTags reads a listing (ParseInfoRefs) for the tags of epoch at or
// above min (§2.6): refs/tags only, never a branch of the same name; tags of
// other epochs are not looked at. A tag of this epoch whose name is not
// canonical (a leading zero, a number above 2^53) is false: an alarm, and
// it hides nothing. Of the others it keeps the MaxTagRefs highest, and the
// tag of version keep (the one timestamp.json names; 0: none) whatever its
// rank, so a flood of tags above it hides it not.
func VersionTags(r io.Reader, epoch, min, keep uint64) (TagList, error) {
	var l TagList
	var low tagHeap // the kept, lowest first
	var kept *TagRef
	err := ParseInfoRefs(r, TagPrefix(epoch), func(ref Ref) {
		rest := strings.TrimPrefix(ref.Name, TagPrefix(epoch))
		v, err := strconv.ParseUint(rest, 10, 64)
		if err != nil || v == 0 || v > MaxVersion || strconv.FormatUint(v, 10) != rest {
			if len(l.Bad) < maxNameAlarms {
				l.Bad = append(l.Bad, strings.TrimPrefix(ref.Name, "refs/tags/"))
			} else {
				l.MoreBad++
			}
			return
		}
		t := TagRef{Name: TagName(epoch, v), Version: v, Commit: ref.Commit()}
		switch {
		case v < min:
		case v == keep:
			kept = &t
		case len(low) < MaxTagRefs:
			heap.Push(&low, t)
		case v > low[0].Version:
			low[0] = t
			heap.Fix(&low, 0)
			l.Dropped++
		default:
			l.Dropped++
		}
	})
	if err != nil {
		return TagList{}, err
	}
	l.Tags = low
	if kept != nil {
		l.Tags = append(l.Tags, *kept)
	}
	slices.SortFunc(l.Tags, func(a, b TagRef) int { return cmp.Compare(b.Version, a.Version) })
	return l, nil
}

// tagHeap is a min-heap of tags by version.
type tagHeap []TagRef

func (h tagHeap) Len() int           { return len(h) }
func (h tagHeap) Less(i, j int) bool { return h[i].Version < h[j].Version }
func (h tagHeap) Swap(i, j int)      { h[i], h[j] = h[j], h[i] }
func (h *tagHeap) Push(x any)        { *h = append(*h, x.(TagRef)) }
func (h *tagHeap) Pop() any {
	old := *h
	x := old[len(old)-1]
	*h = old[:len(old)-1]
	return x
}
