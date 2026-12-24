package rules

import (
	"crypto/sha256"
	_ "embed"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"

	"github.com/arngory/raycontrol/internal/hybridsig"
	"github.com/arngory/raycontrol/internal/release"
)

// Key is a minisign public key the node trusts: the base64 line of its .pub
// file ("RW…") and its key ID as minisign prints it.
type Key struct {
	ID   string
	Line string
}

// KeySet is the lists keys built into this rayd and their epoch (§3.4):
// the set changes only with a release of raycontrol, and an epoch with it.
// A manifest of another epoch is refused, and the accepted version is kept
// per epoch.
type KeySet struct {
	epoch uint64
	keys  []Key
	// mldsa are the ML-DSA-65 lists keys, for the second signature
	// (hybrid-sig-v1); none: none is fetched or read.
	mldsa []hybridsig.PublicKey
}

// Epoch is the build's epoch.
func (k KeySet) Epoch() uint64 { return k.epoch }

// Keys are the trusted lists keys.
func (k KeySet) Keys() []Key { return append([]Key(nil), k.keys...) }

// Epoch 1, the lists key the owner made on 2026-11-16 (rules-v1 §3.3;
// keys/lists.pub of niko-routes). When a key changes, the next release lists
// the new one beside it; when one leaks, the release without it raises the
// epoch (§3.4).
const (
	productionEpoch = 1
	listsLine1      = "RWRum4O/s2kjNe/TKJoxUXh8thDtnftKOq9cD46bast5FWEukFYO1Ofc"
)

// The ML-DSA-65 lists key of epoch 1, listsLine1's pair, which the owner
// made too (keys/lists.mldsa65.pub of niko-routes; its ID is
// 78357a365ef136d1).
//
//go:embed lists-epoch1.mldsa65.pub
var listsMLDSA1 string

// ProductionKeys is the key set of a release build.
func ProductionKeys() KeySet {
	k, err := newKeySet(productionEpoch, listsLine1)
	if err == nil {
		k, err = k.withMLDSA(listsMLDSA1)
	}
	if err != nil {
		panic(err) // a constant
	}
	return k
}

// withMLDSA is k with these ML-DSA-65 keys (a .pub file's text each).
func (k KeySet) withMLDSA(pubs ...string) (KeySet, error) {
	k.mldsa = nil
	for _, p := range pubs {
		key, err := hybridsig.ParsePublicKey(p)
		if err != nil {
			return KeySet{}, err
		}
		k.mldsa = append(k.mldsa, key)
	}
	return k, nil
}

// signature is a manifest's signature file a reader asks for.
type signature struct {
	name string
	max  int64
}

// signatures are those of k's keys, by both schemes.
func (k KeySet) signatures() []signature {
	var out []signature
	for _, key := range k.keys {
		out = append(out, signature{ManifestKeySig(key.ID), MaxSig})
	}
	for _, key := range k.mldsa {
		out = append(out, signature{ManifestMLDSASig(key.ID()), hybridsig.MaxFile})
	}
	return out
}

// newKeySet makes a key set. Epoch 0 belongs to the vectors of niko-routes
// (FORMAT §8): only tests and a rulesvector build make one.
func newKeySet(epoch uint64, lines ...string) (KeySet, error) {
	if epoch > MaxVersion || len(lines) == 0 {
		return KeySet{}, errors.New("rules: a key set needs an epoch and a key")
	}
	k := KeySet{epoch: epoch}
	for _, l := range lines {
		id, err := KeyID(l)
		if err != nil {
			return KeySet{}, err
		}
		k.keys = append(k.keys, Key{ID: id, Line: l})
	}
	return k, nil
}

// KeyID is a public key's ID: its key number as a little-endian 64-bit
// integer, in 16 upper-case hex digits (FORMAT §2).
func KeyID(line string) (string, error) {
	b, err := base64.StdEncoding.DecodeString(strings.TrimSpace(line))
	if err != nil || len(b) != 42 || string(b[:2]) != "Ed" {
		return "", errors.New("minisign: bad public key")
	}
	return fmt.Sprintf("%016X", binary.LittleEndian.Uint64(b[2:10])), nil
}

// verifyED checks a minisign signature in the prehashed form only (FORMAT
// §2): the legacy form, Ed25519 over the file itself, is refused, so there
// is one way to make a signature pass. The rest is internal/release's
// verifier, the one that checks raycontrol's own releases.
func verifyED(msg, sigFile []byte, keyLine string) (string, error) {
	if len(sigFile) > MaxSig {
		return "", fmt.Errorf("minisign: signature longer than %d bytes", MaxSig)
	}
	lines := strings.Split(strings.ReplaceAll(string(sigFile), "\r\n", "\n"), "\n")
	if len(lines) < 4 {
		return "", errors.New("minisign: short signature file")
	}
	b, err := base64.StdEncoding.DecodeString(strings.TrimSpace(lines[1]))
	if err != nil || len(b) != 74 {
		return "", errors.New("minisign: bad signature")
	}
	if string(b[:2]) != "ED" {
		return "", errors.New("minisign: not a prehashed (ED) signature")
	}
	return release.Verify(msg, sigFile, keyLine)
}

// Accepted is the manifest the node accepted last: its epoch, version and
// SHA-256. A version only grows within an epoch (§3.4, §4.2).
type Accepted struct {
	Epoch   uint64 `json:"epoch"`
	Version uint64 `json:"version"`
	SHA256  string `json:"sha256"`
}

// ErrRollback is a manifest below the accepted version; ErrSplitVersion one
// with the accepted version and another SHA-256, an event (§3.5: one
// version, one manifest).
var (
	ErrRollback     = errors.New("version below the accepted one")
	ErrSplitVersion = errors.New("the accepted version with another SHA-256")
)

// VerifyManifest is step 2 of §3.5: any one signature of a key of the set
// over the manifest's bytes (sigs maps manifest.json.<key ID>.minisig to
// their bytes, as fetched; no other name counts), its trusted comment, the
// build's epoch, and a version not below the accepted one in this epoch.
// An ML-DSA-65 signature of a key of the set, when there is one
// (manifest.json.<key ID>.mldsa65), must hold too, over the same trusted
// comment (step 1 of hybrid-sig-v1 §5: without one, minisign decides).
// It returns the manifest and the ID of the minisign key that verified it.
func (k KeySet) VerifyManifest(mb []byte, sigs map[string][]byte, acc Accepted) (*Manifest, string, error) {
	if len(mb) > MaxManifest {
		return nil, "", formatErr(ManifestName, "longer than %d bytes", MaxManifest)
	}
	var trusted, by, line string
	var errs []error
	for _, key := range k.keys {
		name := ManifestKeySig(key.ID)
		sig, ok := sigs[name]
		if !ok {
			continue
		}
		t, err := verifyED(mb, sig, key.Line)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", name, err))
			continue
		}
		trusted, by, line = t, key.ID, key.Line
		break
	}
	if by == "" {
		if len(errs) == 0 {
			errs = append(errs, errors.New("no signature of a lists key this node trusts"))
		}
		return nil, "", fmt.Errorf("manifest signature: %w", errors.Join(errs...))
	}
	for _, key := range k.mldsa {
		name := ManifestMLDSASig(key.ID())
		sig, ok := sigs[name]
		if !ok {
			continue
		}
		if sig == nil {
			sig = []byte{} // an empty file is there, and refused
		}
		s := hybridsig.Signer{Minisign: []string{line}, MLDSA: []hybridsig.PublicKey{key}}
		if _, err := s.Verify(mb, sigs[ManifestKeySig(by)], sig); err != nil {
			return nil, "", fmt.Errorf("manifest signature: %s: %w", name, err)
		}
	}
	m, err := ParseManifest(mb)
	if err != nil {
		return nil, "", err
	}
	if want := ManifestComment(m.Epoch, m.Version); trusted != want {
		return nil, "", fmt.Errorf("manifest: trusted comment %q, want %q", trusted, want)
	}
	if m.Epoch != k.epoch {
		return nil, "", fmt.Errorf("manifest: epoch %d, this node's is %d", m.Epoch, k.epoch)
	}
	if acc.Epoch == k.epoch {
		switch {
		case m.Version < acc.Version:
			return nil, "", fmt.Errorf("manifest %d: %w %d", m.Version, ErrRollback, acc.Version)
		case m.Version == acc.Version && SHA256(mb) != acc.SHA256:
			return nil, "", fmt.Errorf("manifest %d: %w", m.Version, ErrSplitVersion)
		}
	}
	return m, by, nil
}

// VerifyTimestamp is steps 3 and 4 of §3.5: the timestamp's signature
// under a freshness key of this manifest (never one of another), its
// trusted comment, and that it names this manifest's epoch, version and
// bytes.
func VerifyTimestamp(m *Manifest, mb, tb, tsig []byte) (*Timestamp, error) {
	t, err := ParseTimestamp(tb)
	if err != nil {
		return nil, err
	}
	var trusted string
	for _, line := range m.FreshnessKeys {
		if trusted, err = verifyED(tb, tsig, line); err == nil {
			break
		}
		trusted = ""
	}
	if trusted == "" {
		return nil, errors.New("timestamp: no freshness key of the manifest verifies it")
	}
	if want := TimestampComment(t.Epoch, t.Manifest.Version, t.Signed); trusted != want {
		return nil, fmt.Errorf("timestamp: trusted comment %q, want %q", trusted, want)
	}
	if t.Epoch != m.Epoch {
		return nil, fmt.Errorf("timestamp: epoch %d, the manifest's is %d", t.Epoch, m.Epoch)
	}
	if t.Manifest.Version != m.Version || t.Manifest.SHA256 != SHA256(mb) {
		return nil, errors.New("timestamp: does not name this manifest")
	}
	return t, nil
}

// SHA256 is the lower-case hex SHA-256 of b.
func SHA256(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

// Freshness is the state of a timestamp against the node's own clock (§3.5
// step 7, §4.4).
type Freshness int

const (
	// NoTimestamp: none verified.
	NoTimestamp Freshness = iota
	// Fresh: confirmed and more than EndsSoon before expires.
	Fresh
	// EndsSoon: confirmed, at most EndsSoonBefore before expires.
	EndsSoon
	// Expired: expires has passed. The node serves it all the same: the
	// client decides (§4.4).
	Expired
	// Unconfirmed: signed more than MaxAhead ahead of the node's clock.
	Unconfirmed
)

// EndsSoonBefore is when rayctl status starts to say the lists' freshness
// ends (§4.4).
const EndsSoonBefore = 3 * 24 * 3600

func (f Freshness) String() string {
	switch f {
	case Fresh:
		return "fresh"
	case EndsSoon:
		return "ends soon"
	case Expired:
		return "expired"
	case Unconfirmed:
		return "unconfirmed"
	}
	return "none"
}

// State is t's freshness at now (unix seconds), the node's own clock.
func (t *Timestamp) State(now int64) Freshness {
	switch {
	case t == nil:
		return NoTimestamp
	case t.Signed > now+MaxAhead:
		return Unconfirmed
	case now >= t.Expires:
		return Expired
	case t.Expires-now <= EndsSoonBefore:
		return EndsSoon
	}
	return Fresh
}

// Confirmed says whether t's signed is at most MaxAhead ahead of now.
func (t *Timestamp) Confirmed(now int64) bool { return t != nil && t.Signed <= now+MaxAhead }

// Hurry says whether less than half of t's period is left: the mirror then
// looks every hour, not every day (§4.2).
func (t *Timestamp) Hurry(now int64) bool {
	return t != nil && now >= t.Signed+(t.Expires-t.Signed)/2
}
