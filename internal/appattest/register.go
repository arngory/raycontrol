package appattest

import (
	"crypto/rand"
	"slices"
	"time"

	"github.com/arngory/raycontrol/internal/attest"
)

// What the node takes of the app (spec §3.5 item 8): Niko's package, its
// lowest versionCode, and the SHA-256 of the certificate of each build
// channel's signature. A new signing key or a higher minimum comes with a
// release.
const (
	NikoPackage = "io.niko"
	// NikoMinVersion is the lowest versionCode taken: Niko 1.71.0's, the
	// first with app-attest (the client, 2026-12-11). Niko's versionCode
	// is its VERSION_CODE times 5, with no offset per ABI. No earlier
	// release registers, so a lower floor would only widen what a forged
	// claim may name. Raised by a release when an older one must no longer
	// pass.
	NikoMinVersion = 3550
)

// NikoSigningCerts are the digests of the certificates Niko's channels are
// signed with: oss's, given by the client on 2026-11-16 (spec §3.5 item 8).
var NikoSigningCerts = [][32]byte{
	{0xf4, 0xac, 0x83, 0x65, 0x5f, 0x2e, 0x6b, 0xe3, 0x62, 0x35, 0x70, 0x63, 0x03, 0xbc, 0x4e, 0x4a,
		0x1d, 0xd7, 0xbb, 0x36, 0xfc, 0xc2, 0x28, 0x5d, 0xc5, 0x26, 0xf9, 0xdf, 0x56, 0x36, 0xc1, 0x3f},
}

// The bounds of registration (spec §3.2, §3.4).
const (
	// ChallengeLife is how long a challenge lives.
	ChallengeLife = 10 * time.Minute
	// MaxChallenges and MaxRegistrations are a device's in 24 hours.
	MaxChallenges    = 24
	MaxRegistrations = 24
	callWindow       = 24 * time.Hour
	// maxCallers bounds the devices whose calls are kept in memory: past
	// it the ones with nothing in the window go first.
	maxCallers = 100_000
)

// caller is what the node keeps of a device's calls, in memory only: a
// restart forgets the challenge (§3.2), and the client takes a new one.
type caller struct {
	challenges    []time.Time // in the last 24 h
	registrations []time.Time
	challenge     [32]byte
	expires       time.Time // zero: none outstanding
}

// window drops the times past 24 hours; retry is how long until the
// oldest left goes, when there are limit of them.
func window(ts []time.Time, now time.Time, limit int) ([]time.Time, time.Duration) {
	i := 0
	for i < len(ts) && now.Sub(ts[i]) >= callWindow {
		i++
	}
	ts = ts[i:]
	if len(ts) >= limit {
		return ts, ts[0].Add(callWindow).Sub(now)
	}
	return ts, 0
}

func (s *Service) callerOf(device string) *caller {
	if s.callers == nil {
		s.callers = map[string]*caller{}
	}
	c := s.callers[device]
	if c == nil {
		if len(s.callers) >= maxCallers {
			s.pruneCallers()
		}
		c = &caller{}
		s.callers[device] = c
	}
	return c
}

// pruneCallers drops the devices with no call in the window and no
// challenge outstanding.
func (s *Service) pruneCallers() {
	now := s.now()
	for id, c := range s.callers {
		c.challenges, _ = window(c.challenges, now, MaxChallenges)
		c.registrations, _ = window(c.registrations, now, MaxRegistrations)
		if len(c.challenges) == 0 && len(c.registrations) == 0 && !now.Before(c.expires) {
			delete(s.callers, id)
		}
	}
}

// Challenge gives a device a new challenge (§3.2), which replaces the one
// before. retry > 0: the device asked MaxChallenges times in 24 hours, and
// may again after retry.
func (s *Service) Challenge(device string) (value [32]byte, expires time.Time, retry time.Duration) {
	now := s.now()
	s.regMu.Lock()
	defer s.regMu.Unlock()
	c := s.callerOf(device)
	if c.challenges, retry = window(c.challenges, now, MaxChallenges); retry > 0 {
		return value, time.Time{}, retry
	}
	_, _ = rand.Read(value[:])
	c.challenges = append(c.challenges, now)
	c.challenge, c.expires = value, now.Add(ChallengeLife)
	return value, c.expires, 0
}

// TakeChallenge counts a device's registration and takes its challenge,
// which serves once: ok false for none outstanding (none given, expired,
// used, or given before rayd started). retry > 0: the device registered
// MaxRegistrations times in 24 hours, and nothing is taken.
func (s *Service) TakeChallenge(device string) (value [32]byte, ok bool, retry time.Duration) {
	now := s.now()
	s.regMu.Lock()
	defer s.regMu.Unlock()
	c := s.callerOf(device)
	if c.registrations, retry = window(c.registrations, now, MaxRegistrations); retry > 0 {
		return value, false, retry
	}
	c.registrations = append(c.registrations, now)
	if !now.Before(c.expires) {
		return value, false, 0
	}
	value, ok = c.challenge, true
	c.challenge, c.expires = [32]byte{}, time.Time{}
	return value, ok, 0
}

// Verify checks a registration's chain (spec §3.5) under the node's
// settings, for the challenge the device was given, the node's node_id
// and the subscription port's pin it was given over. roots nil: Google's;
// any other is a test's.
func (s *Service) Verify(chain [][]byte, challenge [32]byte, nodeID [16]byte, subPin [32]byte, roots *attest.Roots) (*attest.Verdict, error) {
	b, err := attest.Binding(attest.BindingRegister, [][32]byte{subPin})
	if err != nil {
		return nil, err
	}
	c := attest.RegisterChallenge(challenge, nodeID, b)
	p := s.Params(attest.Params{Roots: roots, Challenges: [][]byte{c[:]}, Package: NikoPackage, MinVersion: NikoMinVersion,
		SigningCerts: slices.Clone(NikoSigningCerts)})
	return attest.Verify(chain, &p)
}
