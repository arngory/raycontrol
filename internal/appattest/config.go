// Package appattest is the node's state and the administrator's side of
// app-attest-v1 (docs/spec/app-attest-v1.md): the switches of §2, the
// registered keys of §3.7, Google's revocation list of §3.6 and the
// events of §12. internal/attest is its pure core (the chain's check, the
// proof's signature); this package keeps what the node decided and
// remembers, and what naive's attest.niko.arpa stream and the /attest/v1
// endpoints ask of it.
//
// Nothing here changes what the node does while the mode is off: no
// request leaves, no line is added to rayctl status, no metric appears.
package appattest

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/arngory/raycontrol/internal/attest"
	"github.com/arngory/raycontrol/internal/rules"
	"github.com/arngory/raycontrol/internal/store"
)

// Mode is what the node does with the tags of a confirmed connection
// (spec §2).
type Mode string

// The modes.
const (
	ModeOff      Mode = "off" // the default
	ModeConsider Mode = "consider"
	ModeStrict   Mode = "strict"
)

// Valid reports whether m is one of the three.
func (m Mode) Valid() bool { return m == ModeOff || m == ModeConsider || m == ModeStrict }

// Defaults and bounds of the settings.
const (
	DefaultPatchAge = 12
	MinPatchAge     = 1
	MaxPatchAge     = 36
	// MaxAllow bounds the allowed tags: the sets a node serves and its own
	// (rules.MaxSets, rules.MaxOwnSets).
	MaxAllow = rules.MaxSets + rules.MaxOwnSets
	// MaxBootKeys bounds the administrator's verified-boot keys: a handful
	// of device models is what GrapheneOS and the like come to.
	MaxBootKeys = 64
	maxBootName = 64
	// MaxExempt bounds the users one call exempts.
	MaxExempt = 1000

	// TagNiko is the tag of Niko's own traffic, which strict always lets
	// through (spec §5).
	TagNiko = "niko"

	settingKey = "attest_settings"
)

// Config is the settings as one immutable value: a reader takes it from
// Service.Config with one atomic load and holds it as long as it wants;
// a change makes another. Nothing in it is to be modified.
type Config struct {
	Mode Mode
	// UnattestedDeny: a CONNECT in an unconfirmed connection is refused
	// (consider's switch, spec §2); strict refuses it anyway.
	UnattestedDeny bool
	// RKPOnly: only chains of Remote Key Provisioning register.
	RKPOnly bool
	// PatchAge is the months an osPatchLevel and a vendorPatchLevel may
	// lag, 1-36.
	PatchAge int
	// Allow are the tags strict lets through, sorted.
	Allow []string
	// BootKeys are the administrator's verified-boot keys, sorted by key.
	BootKeys []attest.BootKey
	// Exempt are the users the administrator trusts without attestation,
	// by name; they are the node's decision for a user, not a device (the
	// naive password is the user's). Use Exempts to ask about one.
	Exempt []store.AttestExemptUser

	allow  map[string]struct{}
	exempt map[int64]struct{}
}

// Exempts says whether a user needs no attestation: exempt, and the mode
// on. It reads an immutable value, no lock and no store: the hot path of
// every CONNECT may call it. While the mode is off an exemption means
// nothing.
func (c *Config) Exempts(userID int64) bool {
	if c.Mode == ModeOff {
		return false
	}
	_, ok := c.exempt[userID]
	return ok
}

// Enabled is a mode that does something.
func (c *Config) Enabled() bool { return c.Mode != ModeOff }

// Allows reports whether strict lets a tag through: an allowed one, or
// Niko's own (TagNiko).
func (c *Config) Allows(tag string) bool {
	if tag == TagNiko {
		return true
	}
	_, ok := c.allow[tag]
	return ok
}

// VerdictOK says whether a key registered under other switches still suits
// these (spec §4.2, status 0x03): rkp-only turned on after a chain that
// is not an RKP one, a patch age lowered below the levels the key carries
// (or the days passing), a verified-boot key of the administrator that is
// gone. The registration is not touched: the client registers again and
// the node checks the new chain by the switches then.
func (c *Config) VerdictOK(v *attest.Verdict, now time.Time) bool {
	if c.RKPOnly && !v.RKP {
		return false
	}
	if v.BootKey != ([32]byte{}) && !slices.ContainsFunc(c.BootKeys, func(k attest.BootKey) bool { return k.SHA256 == v.BootKey }) {
		return false
	}
	return attest.PatchesFresh(v.OSPatchLevel, v.VendorPatchLevel, now, c.PatchAge)
}

func newConfig(st stored, exempt []store.AttestExemptUser) *Config {
	c := &Config{Mode: st.Mode, UnattestedDeny: st.UnattestedDeny, RKPOnly: st.RKPOnly, PatchAge: st.PatchAge,
		Allow: slices.Clone(st.Allow), allow: make(map[string]struct{}, len(st.Allow)),
		Exempt: slices.Clone(exempt), exempt: make(map[int64]struct{}, len(exempt))}
	for _, u := range exempt {
		c.exempt[u.ID] = struct{}{}
	}
	for _, t := range c.Allow {
		c.allow[t] = struct{}{}
	}
	for _, k := range st.BootKeys {
		c.BootKeys = append(c.BootKeys, attest.BootKey{SHA256: k.key, Name: k.Name})
	}
	return c
}

// withExempt is c with another list of exempt users; the rest is shared,
// as nothing changes a Config once it is made.
func (c *Config) withExempt(exempt []store.AttestExemptUser) *Config {
	n := *c
	n.Exempt = slices.Clone(exempt)
	n.exempt = make(map[int64]struct{}, len(exempt))
	for _, u := range exempt {
		n.exempt[u.ID] = struct{}{}
	}
	return &n
}

// stored is the setting as the database keeps it, one JSON value, so that
// a change is one write and a read is one consistent view.
type stored struct {
	Mode           Mode      `json:"mode"`
	UnattestedDeny bool      `json:"unattested_deny,omitempty"`
	RKPOnly        bool      `json:"rkp_only,omitempty"`
	PatchAge       int       `json:"patch_age,omitempty"`
	Allow          []string  `json:"allow,omitempty"` // sorted
	BootKeys       []bootKey `json:"boot_keys,omitempty"`
}

type bootKey struct {
	SHA256 string `json:"sha256"` // hex
	Name   string `json:"name,omitempty"`
	key    [32]byte
}

func defaults() stored { return stored{Mode: ModeOff, PatchAge: DefaultPatchAge} }

// readStored reads the setting; a database that never had it gives the
// defaults, one with a setting that does not hold gives an error and the
// node stays off (Service.Load).
func readStored(ctx context.Context, st *store.Store) (stored, error) {
	b, err := st.GetSetting(ctx, settingKey)
	if errors.Is(err, store.ErrNotFound) {
		return defaults(), nil
	}
	if err != nil {
		return defaults(), err
	}
	var s stored
	if err := json.Unmarshal(b, &s); err != nil {
		return defaults(), fmt.Errorf("setting %s: %w", settingKey, err)
	}
	if s.PatchAge == 0 {
		s.PatchAge = DefaultPatchAge
	}
	if !s.Mode.Valid() || s.PatchAge < MinPatchAge || s.PatchAge > MaxPatchAge {
		return defaults(), fmt.Errorf("setting %s: a mode or a patch age that is none", settingKey)
	}
	for i := range s.BootKeys {
		k, err := parseBootKey(s.BootKeys[i].SHA256)
		if err != nil {
			return defaults(), fmt.Errorf("setting %s: a boot key that is none", settingKey)
		}
		s.BootKeys[i].key = k
	}
	return s, nil
}

func (s *stored) sort() {
	slices.Sort(s.Allow)
	slices.SortFunc(s.BootKeys, func(a, b bootKey) int { return strings.Compare(a.SHA256, b.SHA256) })
}

func (s stored) write(ctx context.Context, st *store.Store) error {
	b, err := json.Marshal(s)
	if err != nil {
		return err
	}
	return st.SetSetting(ctx, settingKey, b)
}

// ParseBootKey reads a verified-boot key as GrapheneOS publishes it: 64 hex
// digits, either case.
func ParseBootKey(s string) ([32]byte, error) { return parseBootKey(s) }

func parseBootKey(s string) ([32]byte, error) {
	var k [32]byte
	b, err := hex.DecodeString(strings.ToLower(s))
	if err != nil || len(b) != 32 {
		return k, fmt.Errorf("%w: a verified-boot key is the 64 hex digits of its SHA-256", store.ErrInvalid)
	}
	copy(k[:], b)
	return k, nil
}

// BootKeyID is a key's short name for the audit and the status: the first
// 8 hex digits of its SHA-256. The key itself is public, but a line that
// names it whole says nothing more.
func BootKeyID(k [32]byte) string { return hex.EncodeToString(k[:4]) }

// ValidTag reports whether tag is one the administrator may allow: a tag
// of a set of the lists or of the node's own (rules-v1 §3.1, §5).
func ValidTag(tag string) bool {
	return len(tag) <= rules.MaxTag && (rules.ValidTag(tag) || rules.ValidOwnTag(tag))
}

// RefusesUnattested says whether a stream with no tag in a connection with
// no proof is refused (spec §2, §7.1): strict does, and so does "unattested
// deny" while the mode is on. It is about naive only: the modes leave the
// profiles of other kinds as they are.
func (c *Config) RefusesUnattested() bool {
	return c.Mode == ModeStrict || c.Mode != ModeOff && c.UnattestedDeny
}

// otherKinds are the data profiles with no place for the proof (spec §6):
// REALITY, Hysteria2, the DNS tunnels, Yggdrasil, and the other tunnels
// the node knows. naive is the one that proves; doh is a resolver, not a
// way out. The modes do not touch them (spec §2).
var otherKinds = []string{"reality", "xhttp-reality", "xhttp-cdn", "hy2-masq", "hy2-obfs", "yggdrasil",
	"dnstt", "masterdns", "slipstream", "olcrtc", "openflux"}

// Profile is a user's service of a kind other than naive.
type Profile struct {
	User, Service, Kind string
}

// OtherProfiles are the profiles of the enabled users, on their enabled
// services of kinds other than naive that carry a user's traffic, sorted by
// user and service. strict and "unattested deny" leave them as they are
// (spec §2); rayctl reminds of them.
func OtherProfiles(users []store.User, services []store.Service) []Profile {
	byID := make(map[int64]store.Service, len(services))
	for _, svc := range services {
		if svc.Enabled && slices.Contains(otherKinds, svc.Kind) {
			byID[svc.ID] = svc
		}
	}
	var out []Profile
	for _, u := range users {
		if !u.Enabled {
			continue
		}
		for _, id := range u.Services {
			if svc, ok := byID[id]; ok {
				out = append(out, Profile{User: u.Name, Service: svc.Name, Kind: svc.Kind})
			}
		}
	}
	slices.SortFunc(out, func(a, b Profile) int {
		if c := strings.Compare(a.User, b.User); c != 0 {
			return c
		}
		return strings.Compare(a.Service, b.Service)
	})
	return out
}
