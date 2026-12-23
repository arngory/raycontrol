package attest

import (
	"errors"
	"fmt"
)

// The provisioning-info extension (OID 1.3.6.1.4.1.11129.2.1.30) is a
// CBOR map the RKP server writes into the attestation-key certificate.
// source.android.com documents keys 1 (certs_issued), 4
// (validated_attested_entity: "TEE" or "STRONG_BOX"), 6 (is_lost_device),
// 7 and 8, "unversioned, new optional fields may be added"; the maps on
// Google's own sample chains hold keys 1, 3 and 5 (a nested map), and
// neither 4 nor 6. So this decoder reads keys 4 and 6 when they are there
// and steps over everything else, nested maps and arrays included. It
// takes definite lengths only (the RKP server writes canonical CBOR),
// nests at most maxCBORDepth deep and refuses a count larger than the
// bytes left, so its work is one pass over the input.

const maxCBORDepth = 8

var errCBOR = errors.New("malformed CBOR")

// provisioningInfo is what the lost-device check (spec §3.5 item 12)
// reads.
type provisioningInfo struct {
	entity    string // key 4, "" when absent
	hasEntity bool
	lost      bool // key 6
}

type cborReader struct{ b []byte }

// head reads an item's initial byte and argument.
func (r *cborReader) head() (major byte, info byte, arg uint64, err error) {
	if len(r.b) == 0 {
		return 0, 0, 0, errCBOR
	}
	major, info = r.b[0]>>5, r.b[0]&0x1f
	r.b = r.b[1:]
	var n int
	switch {
	case info < 24:
		return major, info, uint64(info), nil
	case info == 24:
		n = 1
	case info == 25:
		n = 2
	case info == 26:
		n = 4
	case info == 27:
		n = 8
	default: // 28-30 reserved, 31 indefinite length or break
		return 0, 0, 0, errCBOR
	}
	if len(r.b) < n {
		return 0, 0, 0, errCBOR
	}
	for _, c := range r.b[:n] {
		arg = arg<<8 | uint64(c)
	}
	r.b = r.b[n:]
	return major, info, arg, nil
}

// bytesOf takes n bytes, for a byte or text string.
func (r *cborReader) bytesOf(n uint64) ([]byte, error) {
	if n > uint64(len(r.b)) {
		return nil, errCBOR
	}
	v := r.b[:n]
	r.b = r.b[n:]
	return v, nil
}

// skip steps over one item of any type.
func (r *cborReader) skip(depth int) error {
	if depth > maxCBORDepth {
		return errCBOR
	}
	major, _, arg, err := r.head()
	if err != nil {
		return err
	}
	switch major {
	case 0, 1, 7: // integers, simple values and floats: the head is all
		return nil
	case 2, 3:
		_, err = r.bytesOf(arg)
		return err
	case 4, 5:
		items := arg
		if major == 5 {
			if items > uint64(len(r.b))/2 {
				return errCBOR
			}
			items *= 2
		}
		if items > uint64(len(r.b)) { // each item takes a byte at least
			return errCBOR
		}
		for range items {
			if err := r.skip(depth + 1); err != nil {
				return err
			}
		}
		return nil
	case 6: // a tag, then its item
		return r.skip(depth + 1)
	}
	return errCBOR
}

// parseProvisioningInfo reads the extension's value: one map, nothing
// after it. Key 4 must be a text string and key 6 a boolean when present,
// each at most once.
func parseProvisioningInfo(b []byte) (provisioningInfo, error) {
	var pi provisioningInfo
	r := cborReader{b}
	major, _, n, err := r.head()
	if err != nil {
		return pi, err
	}
	if major != 5 || n > uint64(len(r.b))/2 {
		return pi, errCBOR
	}
	seen6 := false
	for range n {
		// Keys are integers in the documented map; a key of another type
		// is stepped over with its value.
		save := r
		km, _, key, err := r.head()
		if err != nil {
			return pi, err
		}
		if km != 0 || key != 4 && key != 6 {
			r = save
			if err := r.skip(1); err != nil {
				return pi, err
			}
			if err := r.skip(1); err != nil {
				return pi, err
			}
			continue
		}
		vm, vinfo, arg, err := r.head()
		if err != nil {
			return pi, err
		}
		switch key {
		case 4:
			if pi.hasEntity || vm != 3 {
				return pi, fmt.Errorf("%w: key 4", errCBOR)
			}
			s, err := r.bytesOf(arg)
			if err != nil {
				return pi, err
			}
			pi.entity, pi.hasEntity = string(s), true
		case 6:
			if seen6 || vm != 7 || vinfo != 20 && vinfo != 21 {
				return pi, fmt.Errorf("%w: key 6", errCBOR)
			}
			seen6 = true
			pi.lost = vinfo == 21
		}
	}
	if len(r.b) != 0 {
		return pi, errCBOR
	}
	return pi, nil
}
