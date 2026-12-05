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

// pktReader reads git's pkt-lines (gitprotocol-common), at most
// MaxInfoRefs bytes in all; what names the listing in its errors.
type pktReader struct {
	what string
	lr   *io.LimitedReader
	br   *bufio.Reader
	buf  []byte
}

func newPktReader(r io.Reader, what string) *pktReader {
	lr := &io.LimitedReader{R: r, N: MaxInfoRefs + 1}
	return &pktReader{what: what, lr: lr, br: bufio.NewReader(lr), buf: make([]byte, 0xffff)}
}

// next is the next line without its LF, valid until the next call, or a
// flush (nil, true); io.EOF only at the end between two lines. A delimiter
// (0001) or another special length is an error: neither listing has one.
func (p *pktReader) next() ([]byte, bool, error) {
	var head [4]byte
	if _, err := io.ReadFull(p.br, head[:]); err != nil {
		if errors.Is(err, io.EOF) && p.lr.N > 0 {
			return nil, false, io.EOF
		}
		return nil, false, p.torn(err)
	}
	n, err := strconv.ParseUint(string(head[:]), 16, 16)
	if err != nil {
		return nil, false, fmt.Errorf("%s: a bad pkt-line length", p.what)
	}
	if n == 0 {
		return nil, true, nil
	}
	if n < 4 {
		return nil, false, fmt.Errorf("%s: a bad pkt-line length", p.what)
	}
	b := p.buf[:n-4]
	if _, err := io.ReadFull(p.br, b); err != nil {
		return nil, false, p.torn(err)
	}
	return bytes.TrimSuffix(b, []byte("\n")), false, nil
}

func (p *pktReader) torn(err error) error {
	switch {
	case p.lr.N <= 0:
		return fmt.Errorf("%s: longer than %d bytes", p.what, MaxInfoRefs)
	case errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF):
		return fmt.Errorf("%s: a torn pkt-line", p.what)
	}
	return err
}

// A RefsParser reads a listing of references as it comes and gives each
// whose name starts with prefix, with its peeled commit; it holds none.
type RefsParser func(r io.Reader, prefix string, each func(Ref)) error

// ParseInfoRefs reads the answer of GET info/refs?service=git-upload-pack
// (git's smart-HTTP protocol v0): pkt-lines, a "# service=" line and a
// flush, then "<object> <name>" lines, the first with the capabilities
// after a NUL, and "<object> <name>^{}" after an annotated tag, then a
// flush.
func ParseInfoRefs(r io.Reader, prefix string, each func(Ref)) error {
	pr := newPktReader(r, "info/refs")
	first := true
	last := ""       // the reference before, for its peeled line
	var held *Ref    // the reference kept before, until its peeled line may come
	flushed := false // the last pkt-line was a flush
	for {
		b, flush, err := pr.next()
		switch {
		case errors.Is(err, io.EOF):
			if !flushed {
				return errors.New("info/refs: no final flush")
			}
			if held != nil {
				each(*held)
			}
			return nil
		case err != nil:
			return err
		case flush:
			flushed = true
			continue
		}
		flushed = false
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
		if held != nil {
			each(*held)
			held = nil
		}
		// A reference of another kind costs nothing but its line's read.
		last = cutRefName(name)
		if strings.HasPrefix(last, prefix) {
			held = &Ref{Name: last, Object: string(obj)}
		}
	}
}

// ParseLsRefs reads the answer of protocol v2's ls-refs with peel
// (gitprotocol-v2): "<object> <name>" lines, each with attributes after a
// space ("peeled:<object>" for an annotated tag, "symref-target:<name>"),
// then a flush and nothing after it. The server was asked only for prefix;
// a name outside it is skipped all the same.
func ParseLsRefs(r io.Reader, prefix string, each func(Ref)) error {
	pr := newPktReader(r, "ls-refs")
	flushed := false
	for {
		b, flush, err := pr.next()
		switch {
		case errors.Is(err, io.EOF):
			if !flushed {
				return errors.New("ls-refs: no final flush")
			}
			return nil
		case err != nil:
			return err
		case flushed:
			return errors.New("ls-refs: more after the final flush")
		case flush:
			flushed = true
			continue
		}
		obj, rest, ok := bytes.Cut(b, []byte(" "))
		name, attrs, _ := bytes.Cut(rest, []byte(" "))
		if !ok || len(name) == 0 {
			return fmt.Errorf("ls-refs: line %.80q", b)
		}
		ref := Ref{Name: cutRefName(name)}
		if !strings.HasPrefix(ref.Name, prefix) {
			continue
		}
		if !reObject.Match(obj) {
			return fmt.Errorf("ls-refs: line %.80q", b)
		}
		ref.Object = string(obj)
		for a := range bytes.SplitSeq(attrs, []byte(" ")) {
			if peeled, ok := bytes.CutPrefix(a, []byte("peeled:")); ok {
				if !reObject.Match(peeled) {
					return fmt.Errorf("ls-refs: line %.80q", b)
				}
				ref.Peeled = string(peeled)
			}
		}
		each(ref)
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

// VersionTags reads a listing (ParseLsRefs or ParseInfoRefs) for the tags
// of epoch at or above min (§2.6): refs/tags only, never a branch of the
// same name; tags of other epochs are not looked at. A tag of this epoch
// whose name is not canonical (a leading zero, a number above 2^53) is false: an alarm, and
// it hides nothing. Of the others it keeps the MaxTagRefs highest, and the
// tag of version keep (the one timestamp.json names; 0: none) whatever its
// rank, so a flood of tags above it hides it not.
func VersionTags(r io.Reader, parse RefsParser, epoch, min, keep uint64) (TagList, error) {
	var l TagList
	var low tagHeap // the kept, lowest first
	var kept *TagRef
	err := parse(r, TagPrefix(epoch), func(ref Ref) {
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
