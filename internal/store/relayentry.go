package store

import (
	"context"
	"encoding/json"
	"errors"
)

// RelayEntryReportKey prefixes a relay's name in the settings table: the
// last report of its entry (relay-entry-v1 §11.3), JSON (RelayEntryReport).
const RelayEntryReportKey = "relay-entry/"

// RelayEntryCertSet is a set of a relay entry's certificates the exit has
// taken for relays[].local.certs (relay-entry-v1 §4.2): since when, and
// until when once replaced (0: the current one).
type RelayEntryCertSet struct {
	Certs [][]byte `json:"certs"`
	Since int64    `json:"since"`
	Until int64    `json:"until,omitempty"`
}

// RelayEntryReport is a relay's last report of its entry, as the exit keeps
// it: the relay's word within its bounds (the API checks them), when it
// came, and the certificate sets taken from report to report.
type RelayEntryReport struct {
	State             string   `json:"state"`
	Reason            string   `json:"reason,omitempty"`
	Port              uint32   `json:"port,omitempty"`
	Certs             [][]byte `json:"certs,omitempty"`
	Country           string   `json:"country,omitempty"`
	ListsVersion      uint64   `json:"lists_version,omitempty"`
	TimestampSigned   int64    `json:"timestamp_signed,omitempty"`
	TimestampExpires  int64    `json:"timestamp_expires,omitempty"`
	ListsFetched      int64    `json:"lists_fetched,omitempty"`
	VerifiesChains    bool     `json:"verifies_chains,omitempty"`
	RevocationFetched int64    `json:"revocation_fetched,omitempty"`
	Unattested        bool     `json:"unattested,omitempty"`  // it carries class 2 (v0.38.0)
	At                int64    `json:"at,omitempty"`          // the relay's clock
	ReceivedAt        int64    `json:"received_at,omitempty"` // the exit's
	// Sets are the certificate sets taken, the current first.
	Sets []RelayEntryCertSet `json:"sets,omitempty"`
}

// RelayEntryReport is relay name's last report of its entry; ok false:
// none, or one that does not read.
func (s *Store) RelayEntryReport(ctx context.Context, name string) (rec RelayEntryReport, ok bool, err error) {
	b, err := s.GetSetting(ctx, RelayEntryReportKey+name)
	if errors.Is(err, ErrNotFound) {
		return rec, false, nil
	}
	if err != nil {
		return rec, false, err
	}
	if json.Unmarshal(b, &rec) != nil {
		return RelayEntryReport{}, false, nil
	}
	return rec, true, nil
}

// PutRelayEntryReport keeps relay name's report.
func (s *Store) PutRelayEntryReport(ctx context.Context, name string, rec RelayEntryReport) error {
	b, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	return s.SetSetting(ctx, RelayEntryReportKey+name, b)
}

// DeleteRelayEntryReport forgets relay name's report: with the relay.
func (s *Store) DeleteRelayEntryReport(ctx context.Context, name string) error {
	return s.DeleteSetting(ctx, RelayEntryReportKey+name)
}
