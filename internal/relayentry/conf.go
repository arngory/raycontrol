package relayentry

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/arngory/raycontrol/internal/asn"
	"github.com/arngory/raycontrol/internal/attest"
	"github.com/arngory/raycontrol/internal/provision"
)

const (
	// ConfVersion is the version of Conf's file; another is not read.
	ConfVersion = 1
	// MaxPublished is how many certificates the entry publishes at most
	// (relay-entry-v1 §4.2): the current, the spare, and in a rotation the
	// new spare or the one taken off.
	MaxPublished = 3
	// MaxRevoked bounds the certificates root took back (Conf.Revoked):
	// the last ones, enough that no exported copy of a leaked key comes
	// back. MaxRevokedReport is how many of them, the last, a report
	// carries: the exit holds two sets of at most three.
	MaxRevoked       = 64
	MaxRevokedReport = 8
	// MaxBootKeys bounds root's verified-boot keys, as a node's.
	MaxBootKeys = 64
	// MaxPatchAge is the oldest patch level root may let through, months.
	MaxPatchAge = 36
	// maxConf bounds the file: three certificates and the keys are a few
	// kilobytes.
	maxConf = 64 << 10
	// maxBootKeyName bounds a boot key's name.
	maxBootKeyName = 64
)

// Conf is what root on the relay says of its entry (relay-entry-v1 §17.1),
// one file of root's: rayctl relay entry writes it, and the entry, its
// helper and rayd relay each read a copy put in for them at their start.
// It holds no key: the certificates in it are public.
type Conf struct {
	V  int  `json:"v"`
	On bool `json:"on"`
	// Port is the entry's, TCP and UDP (§4.1).
	Port uint16 `json:"port,omitempty"`
	// PublicAddr is the relay's public IPv4 address as root named it
	// (-public-addr); "" the one on its interfaces.
	PublicAddr string `json:"public_addr,omitempty"`
	// Certs are the certificates as published (§4.2): the current one, the
	// spare, and in a rotation the new spare or the one taken off.
	Certs []ConfCert `json:"certs,omitempty"`
	// Revoked are the SHA-256 of certificates whose key leaked
	// (rotate-key -now): no set with one of them holds, at the exit and at
	// the helper, from now on.
	Revoked []Digest `json:"revoked,omitempty"`
	// PatchAge and BootKeys are the relay's own settings of its check of
	// the phones' chains (app-attest-v1 §7.2): 0 is
	// entryattest.DefaultPatchAge. The helper reads them from root, not
	// from rayd relay: a compromised one cannot widen what passes.
	PatchAge int           `json:"patch_age,omitempty"`
	BootKeys []ConfBootKey `json:"boot_keys,omitempty"`
	// ListImported is the SHA-256 of the revocation list root imported
	// last (status-list import): while it is the one in use, the list is
	// the file's, not Google's by the relay's own fetch.
	ListImported *Digest `json:"list_imported,omitempty"`
}

// ConfCert is a published certificate.
type ConfCert struct {
	DER []byte `json:"der"`
	// Until, unix seconds: one taken off in a planned rotation is
	// published until then, as long as a subscription with it lives.
	Until int64 `json:"until,omitempty"`
}

// ConfBootKey is a verified-boot key root lets through (SelfSigned).
type ConfBootKey struct {
	SHA256 Digest `json:"sha256"`
	Name   string `json:"name,omitempty"`
}

// Digest is a SHA-256, in hexadecimal in the file.
type Digest [32]byte

// MarshalText is encoding.TextMarshaler.
func (d Digest) MarshalText() ([]byte, error) { return []byte(hex.EncodeToString(d[:])), nil }

// UnmarshalText is encoding.TextUnmarshaler.
func (d *Digest) UnmarshalText(b []byte) error {
	p, err := ParseDigest(string(b))
	if err != nil {
		return err
	}
	*d = p
	return nil
}

func (d Digest) String() string { return hex.EncodeToString(d[:]) }

// ParseDigest reads a SHA-256 in hexadecimal, 64 digits.
func ParseDigest(s string) (Digest, error) {
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != len(Digest{}) {
		return Digest{}, errors.New("not a SHA-256: 64 hexadecimal digits")
	}
	return Digest(b), nil
}

// ReportRevoked are the last of d, as many as a report to the exit takes.
func ReportRevoked(d []Digest) [][]byte {
	var out [][]byte
	for _, x := range d[max(0, len(d)-MaxRevokedReport):] {
		out = append(out, x[:])
	}
	return out
}

// CertDigest is a certificate's in Conf.Revoked.
func CertDigest(der []byte) Digest { return sha256.Sum256(der) }

// Check says what is wrong with c. An entry that is on has its port and
// its current certificate; every certificate is one CheckCertificate lets
// through, none twice, none revoked.
func (c *Conf) Check() error {
	if c.V != ConfVersion {
		return fmt.Errorf("version %d, not %d", c.V, ConfVersion)
	}
	if c.On {
		if c.Port == 0 || provision.RelayEntryPortTaken(c.Port) {
			return fmt.Errorf("port %d: 1-65535, not 443 or 80, which the relay forwards to the exit", c.Port)
		}
		if len(c.Certs) == 0 || c.Certs[0].Until != 0 {
			return errors.New("on without a current certificate")
		}
	}
	if c.PublicAddr != "" {
		if _, err := PublicAddr(c.PublicAddr, nil); err != nil {
			return err
		}
	}
	if len(c.Certs) > MaxPublished {
		return fmt.Errorf("%d certificates, at most %d", len(c.Certs), MaxPublished)
	}
	seen := map[Digest]bool{}
	for _, x := range c.Certs {
		crt, err := x509.ParseCertificate(x.DER)
		if err == nil {
			err = CheckCertificate(crt)
		}
		if err != nil {
			return fmt.Errorf("a certificate: %w", err)
		}
		d := CertDigest(x.DER)
		if seen[d] || slices.Contains(c.Revoked, d) || x.Until < 0 {
			return errors.New("a certificate twice, revoked, or with a time before 1970")
		}
		seen[d] = true
	}
	if len(c.Revoked) > MaxRevoked {
		return fmt.Errorf("%d revoked certificates, at most %d", len(c.Revoked), MaxRevoked)
	}
	if c.PatchAge < 0 || c.PatchAge > MaxPatchAge {
		return fmt.Errorf("patch age %d: 1-%d months", c.PatchAge, MaxPatchAge)
	}
	if len(c.BootKeys) > MaxBootKeys {
		return fmt.Errorf("%d verified-boot keys, at most %d", len(c.BootKeys), MaxBootKeys)
	}
	for _, k := range c.BootKeys {
		if err := CheckBootKeyName(k.Name); err != nil {
			return err
		}
	}
	return nil
}

// CheckBootKeyName: printable ASCII, at most 64 bytes; empty is none.
func CheckBootKeyName(name string) error {
	if len(name) > maxBootKeyName || slices.ContainsFunc([]byte(name), func(b byte) bool { return b < ' ' || b > '~' }) {
		return fmt.Errorf("a boot key's name is printable ASCII, at most %d bytes", maxBootKeyName)
	}
	return nil
}

// Published are the certificates the entry publishes at now, the current
// first: one taken off goes once its time is over.
func (c *Conf) Published(now time.Time) [][]byte {
	var out [][]byte
	for _, x := range c.Certs {
		if x.Until == 0 || x.Until > now.Unix() {
			out = append(out, x.DER)
		}
	}
	return out
}

// AttestBootKeys are BootKeys as the check of the chains takes them.
func (c *Conf) AttestBootKeys() []attest.BootKey {
	var out []attest.BootKey
	for _, k := range c.BootKeys {
		out = append(out, attest.BootKey{SHA256: k.SHA256, Name: k.Name})
	}
	return out
}

// ReadConf reads and checks the file.
func ReadConf(path string) (*Conf, error) {
	b, err := readBounded(path, maxConf)
	if err != nil {
		return nil, err
	}
	var c Conf
	if err := json.Unmarshal(b, &c); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if err := c.Check(); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return &c, nil
}

// readBounded reads a file of at most limit bytes.
func readBounded(path string, limit int64) ([]byte, error) {
	f, err := os.Open(path) //nolint:gosec // G304: a flag of root's, or a fixed path
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > limit {
		return nil, fmt.Errorf("%s: over %d bytes", path, limit)
	}
	return b, nil
}

// WriteConf checks c and replaces the file whole, 0600: root's.
func WriteConf(path string, c *Conf) error {
	c.V = ConfVersion
	if err := c.Check(); err != nil {
		return err
	}
	b, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	return WriteFile(path, append(b, '\n'), 0o600)
}

// WriteFile replaces a file whole: written aside, flushed, renamed, its
// directory flushed. For files whose loss at a power cut would cost keys.
func WriteFile(path string, b []byte, mode os.FileMode) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	_, err = tmp.Write(b)
	if err == nil {
		err = tmp.Chmod(mode)
	}
	if err == nil {
		err = tmp.Sync()
	}
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(tmp.Name(), path)
	}
	if err != nil {
		return err
	}
	d, err := os.Open(filepath.Dir(path))
	if err != nil {
		return err
	}
	err = d.Sync()
	if cerr := d.Close(); err == nil {
		err = cerr
	}
	return err
}

// PublicAddr is the relay's public address, for its country (§7.3) and its
// certificates: the one root named (-public-addr, behind a NAT), else the
// one public IPv4 address of addrs, the host's interfaces' (netip
// prefixes). None, or several, and root must name it; the exit's word is
// never taken for it.
func PublicAddr(named string, addrs []netip.Prefix) (netip.Addr, error) {
	if named != "" {
		a, err := netip.ParseAddr(named)
		if err != nil || !a.Is4() || !asn.Public(a) {
			return netip.Addr{}, fmt.Errorf("-public-addr %q: not a public IPv4 address", named)
		}
		return a, nil
	}
	var found []netip.Addr
	for _, p := range addrs {
		if a := p.Addr().Unmap(); a.Is4() && asn.Public(a) && !slices.Contains(found, a) {
			found = append(found, a)
		}
	}
	switch len(found) {
	case 1:
		return found[0], nil
	case 0:
		return netip.Addr{}, errors.New("no public IPv4 address on the relay's interfaces (behind a NAT?): name it with -public-addr")
	}
	return netip.Addr{}, fmt.Errorf("%d public IPv4 addresses on the relay's interfaces: name the clients' one with -public-addr", len(found))
}

// State is the entry as rayd relay last saw it, for rayctl relay entry: a
// file of rayd relay's (relayprobe.EntryReport), written at each look.
type State struct {
	State  string `json:"state"` // off, waiting, on
	Reason string `json:"reason,omitempty"`
	Port   uint32 `json:"port,omitempty"`
	// Country and the lists as the relay has them (§7.3, §8).
	Country          string `json:"country,omitempty"`
	ListsVersion     uint64 `json:"lists_version,omitempty"`
	TimestampExpires int64  `json:"timestamp_expires,omitempty"`
	ListsFetched     int64  `json:"lists_fetched,omitempty"`
	// RevocationFetched is Google's revocation list's time; 0 none.
	RevocationFetched int64 `json:"revocation_fetched,omitempty"`
	At                int64 `json:"at"` // when rayd relay looked
	// ReportedAt is when the exit last took a report; ExitOld: it does
	// not know the call (an exit before v0.37.6).
	ReportedAt int64 `json:"reported_at,omitempty"`
	ExitOld    bool  `json:"exit_old,omitempty"`
	// Taken are the certificates of the exit's current set (§11.3).
	Taken []Digest `json:"taken,omitempty"`
}

// ParseState reads the state file's content. The file is rayd's: root
// opens it without following a link and prints its text as text.
func ParseState(b []byte) (*State, error) {
	var s State
	if err := json.Unmarshal(b, &s); err != nil {
		return nil, errors.New("rayd relay's state of the entry does not read")
	}
	return &s, nil
}

// WriteState replaces the state file.
func WriteState(path string, s *State) error {
	b, err := json.Marshal(s)
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, append(bytes.TrimSpace(b), '\n'), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
