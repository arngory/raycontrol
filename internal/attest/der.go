package attest

import "errors"

// A small DER reader for the KeyDescription. encoding/asn1 cannot skip an
// element it has no field for, and cryptobyte takes no tag above 30, while
// an AuthorizationList is a list of [n] EXPLICIT elements with n up to 724
// and more in later KeyMint versions: unknown ones must be stepped over,
// not refused. The reader never allocates: every value is a subslice of
// the input, and every length is checked against what is left, so a
// hostile extension costs at most one pass over its own bytes.

var errDER = errors.New("malformed DER")

const (
	classUniversal = 0
	classContext   = 2

	tagBoolean     = 1
	tagInteger     = 2
	tagOctetString = 4
	tagEnumerated  = 10
	tagSequence    = 16
	tagSet         = 17
)

// element is one TLV: its class, whether it is constructed, its tag number
// and its contents.
type element struct {
	class       int
	constructed bool
	tag         int
	body        []byte
}

// derReader walks the elements of one level, in order.
type derReader struct{ b []byte }

func (r *derReader) empty() bool { return len(r.b) == 0 }

// next reads one element. A tag number takes at most three bytes in the
// high-tag form (up to 2^21-1: KeyMint's tags stay below 1024), a length
// at most four (DER's minimal form), so nothing here can overflow.
func (r *derReader) next() (element, error) {
	b := r.b
	if len(b) < 2 {
		return element{}, errDER
	}
	e := element{class: int(b[0] >> 6), constructed: b[0]&0x20 != 0, tag: int(b[0] & 0x1f)}
	i := 1
	if e.tag == 0x1f {
		e.tag = 0
		for n := 0; ; n++ {
			if i >= len(b) || n == 3 {
				return element{}, errDER
			}
			c := b[i]
			i++
			if n == 0 && c == 0x80 { // a leading zero group is not minimal
				return element{}, errDER
			}
			e.tag = e.tag<<7 | int(c&0x7f)
			if c&0x80 == 0 {
				break
			}
		}
		if e.tag < 0x1f {
			return element{}, errDER
		}
	}
	if i >= len(b) {
		return element{}, errDER
	}
	l := int(b[i])
	i++
	if l&0x80 != 0 {
		n := l & 0x7f
		if n == 0 || n > 4 { // indefinite, or a length no extension needs
			return element{}, errDER
		}
		if len(b)-i < n || b[i] == 0 {
			return element{}, errDER
		}
		l = 0
		for k := 0; k < n; k++ {
			l = l<<8 | int(b[i+k])
		}
		i += n
		if l < 0x80 {
			return element{}, errDER
		}
	}
	if l > len(b)-i {
		return element{}, errDER
	}
	e.body = b[i : i+l]
	r.b = b[i+l:]
	return e, nil
}

// expect reads one universal element with the given tag.
func (r *derReader) expect(tag int) ([]byte, error) {
	e, err := r.next()
	if err != nil {
		return nil, err
	}
	if e.class != classUniversal || e.tag != tag || e.constructed != (tag == tagSequence || tag == tagSet) {
		return nil, errDER
	}
	return e.body, nil
}

// int64Of is a DER INTEGER or ENUMERATED in minimal form that fits int64.
func int64Of(b []byte) (int64, error) {
	if len(b) == 0 || len(b) > 8 {
		return 0, errDER
	}
	if len(b) > 1 && (b[0] == 0 && b[1]&0x80 == 0 || b[0] == 0xff && b[1]&0x80 != 0) {
		return 0, errDER
	}
	v := int64(int8(b[0]))
	for _, c := range b[1:] {
		v = v<<8 | int64(c)
	}
	return v, nil
}

func (r *derReader) int64(tag int) (int64, error) {
	b, err := r.expect(tag)
	if err != nil {
		return 0, err
	}
	return int64Of(b)
}

// one reads the only element of b with the given universal tag: the
// contents of an [n] EXPLICIT wrapper.
func one(b []byte, tag int) ([]byte, error) {
	r := derReader{b}
	v, err := r.expect(tag)
	if err != nil {
		return nil, err
	}
	if !r.empty() {
		return nil, errDER
	}
	return v, nil
}

func oneInt(b []byte, tag int) (int64, error) {
	v, err := one(b, tag)
	if err != nil {
		return 0, err
	}
	return int64Of(v)
}
