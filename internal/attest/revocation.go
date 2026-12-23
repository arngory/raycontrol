package attest

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"strings"
)

// MaxRevocationList is the largest list ParseRevocationList reads (spec
// §3.6). The list of 2026-12-10 is 189 KB.
const MaxRevocationList = 16 << 20

const hexDigits = "0123456789abcdef"

// RevocationList is Google's attestation status list
// (https://android.googleapis.com/attestation/status), parsed. The zero
// value and nil are "no list": Verify refuses every chain with
// ReasonRevocationList until the node has one (spec §3.5 item 13).
type RevocationList struct {
	entries map[string]string // serial as written (lowercased, no leading zeros) → status
}

// ParseRevocationList reads the list's JSON from r, at most
// MaxRevocationList bytes. A list that does not follow Google's schema
// (no "entries", an entry without "status", a key that is not a number)
// is an error, so the caller keeps the list it had rather than trusting
// a broken one.
func ParseRevocationList(r io.Reader) (*RevocationList, error) {
	b, err := io.ReadAll(io.LimitReader(r, MaxRevocationList+1))
	if err != nil {
		return nil, err
	}
	if len(b) > MaxRevocationList {
		return nil, fmt.Errorf("attest: revocation list over %d bytes", MaxRevocationList)
	}
	var doc struct {
		Entries map[string]struct {
			Status *string `json:"status"`
		} `json:"entries"`
	}
	if err := json.Unmarshal(b, &doc); err != nil {
		return nil, fmt.Errorf("attest: revocation list: %w", err)
	}
	if doc.Entries == nil {
		return nil, errors.New(`attest: revocation list: no "entries"`)
	}
	l := &RevocationList{entries: make(map[string]string, len(doc.Entries))}
	for k, e := range doc.Entries {
		if e.Status == nil {
			return nil, errors.New("attest: revocation list: an entry without status")
		}
		serial := strings.TrimLeft(strings.ToLower(k), "0")
		if serial == "" {
			serial = "0"
		}
		if strings.Trim(serial, hexDigits) != "" {
			return nil, errors.New("attest: revocation list: an entry is not a serial number")
		}
		l.entries[serial] = *e.Status
	}
	return l, nil
}

// Len is the number of entries.
func (l *RevocationList) Len() int {
	if l == nil {
		return 0
	}
	return len(l.entries)
}

// Revoked says whether a certificate with this serial number is listed.
// Google's schema writes the serial in lowercase hex, and its library
// looks up only that; the live list also holds 17-20-digit keys of
// digits only, which spec §3.5 item 2 reads as decimal while Google's
// page says they are hex serials that happen to have no letter. Both
// spellings are looked up: a miss in either direction would let a
// revoked key through, a false hit costs one device a registration.
//
// Every listed entry counts, whatever its status: the schema has REVOKED
// and SUSPENDED, both refused, and a status added later is not known to
// be harmless.
func (l *RevocationList) Revoked(serial *big.Int) bool {
	if l == nil || serial == nil {
		return false
	}
	if _, ok := l.entries[serial.Text(16)]; ok {
		return true
	}
	_, ok := l.entries[serial.Text(10)]
	return ok
}
