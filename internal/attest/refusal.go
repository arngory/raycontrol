package attest

import "errors"

// Reason is why a registration was refused: the spec's names (§3.4), which
// go to the device as they are.
type Reason string

// The reasons, in the order of the checks of spec §3.5.
const (
	ReasonChain          Reason = "chain"           // item 1: shape, signatures, names, root, validity
	ReasonRevoked        Reason = "revoked"         // item 2
	ReasonExtension      Reason = "extension"       // items 3 and 14: KeyDescription missing, misplaced or unreadable; device IDs in it
	ReasonVersion        Reason = "version"         // item 4
	ReasonLevel          Reason = "level"           // item 5
	ReasonChallenge      Reason = "challenge"       // item 6
	ReasonKey            Reason = "key"             // item 7
	ReasonApp            Reason = "app"             // item 8
	ReasonBoot           Reason = "boot"            // item 9
	ReasonPatch          Reason = "patch"           // item 10
	ReasonRKP            Reason = "rkp"             // item 11
	ReasonLost           Reason = "lost"            // item 12
	ReasonRevocationList Reason = "revocation-list" // item 13: no list yet
)

// Reasons are all of them, in that order.
var Reasons = []Reason{ReasonChain, ReasonRevoked, ReasonExtension, ReasonVersion, ReasonLevel,
	ReasonChallenge, ReasonKey, ReasonApp, ReasonBoot, ReasonPatch, ReasonRKP, ReasonLost, ReasonRevocationList}

// Refusal is the error of a chain that did not pass. Detail says which
// part of the check failed, for a test or a debugger; it holds no serial
// number, package name or key, so a caller may log it with the reason
// (spec §8: the reason and the user, never the chain).
type Refusal struct {
	Reason Reason
	Detail string
}

func (r *Refusal) Error() string {
	if r.Detail == "" {
		return "attest: refused: " + string(r.Reason)
	}
	return "attest: refused: " + string(r.Reason) + ": " + r.Detail
}

func refuse(r Reason, detail string) *Refusal { return &Refusal{Reason: r, Detail: detail} }

// ReasonOf is the reason of a refusal anywhere in err's chain.
func ReasonOf(err error) (Reason, bool) {
	var r *Refusal
	if errors.As(err, &r) {
		return r.Reason, true
	}
	return "", false
}
