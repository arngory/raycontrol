// Package relayentry is what the exit and a relay share of the relay's
// entry (docs/spec/relay-entry-v1.md): how a relay's password is derived.
package relayentry

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
)

// passwordLabel heads the message of a relay's password (relay-entry-v1 §5).
const passwordLabel = "relay-entry-v1" //nolint:gosec // G101: a label of the HMAC's message, not a credential

// Password is a user's password at one relay's entry (relay-entry-v1 §5):
// base64url (no padding) of HMAC-SHA256 under the user's secret of the
// entries over "relay-entry-v1" || 0x00 || the relay's node_id || its
// name. A relay's password tells nothing of the secret or of another
// relay's; a new bundle (a new node_id) makes new ones, under the same
// name too.
func Password(secret string, relayNodeID [16]byte, relayName string) string {
	m := hmac.New(sha256.New, []byte(secret))
	m.Write([]byte(passwordLabel))
	m.Write([]byte{0})
	m.Write(relayNodeID[:])
	m.Write([]byte(relayName))
	return base64.RawURLEncoding.EncodeToString(m.Sum(nil))
}
