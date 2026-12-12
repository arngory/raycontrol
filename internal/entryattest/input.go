package entryattest

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/arngory/raycontrol/internal/attest"
)

// InputVersion is the version of the helper's input file; another is not
// read.
const InputVersion = 1

// MaxInput bounds the helper's input file: an RKP chain is ~3 KiB (4 in
// base64), so 64 MiB holds some 15,000 keys with their chains.
const MaxInput = 64 << 20

// Input is what rayd relay brings the helper (relay-entry-v1 §9.3): the
// exit's word on the keys and the settings that narrow, and the
// registrations' chains as the exit gave them. The helper checks every
// chain itself (Verifier); nothing here is trusted but as a claim.
type Input struct {
	V       int   `json:"v"`
	Written int64 `json:"written"` // unix seconds, rayd relay's clock
	// The exit's attest settings (perimeter RelayEntryAttest); Mode ""
	// while the exit sends none (the mode off at the exit).
	Mode           string       `json:"mode,omitempty"`
	UnattestedDeny bool         `json:"unattested_deny,omitempty"`
	Allow          []string     `json:"allow,omitempty"`
	RKPOnly        bool         `json:"rkp_only,omitempty"`
	PatchAge       int          `json:"patch_age,omitempty"`
	Keys           []InputKey   `json:"keys,omitempty"`
	Chains         []InputChain `json:"chains,omitempty"`
	// NodeID is the relay's node_id (its snapshot's spa.node_id): a proof
	// signs it. CertSets are the entry's certificate sets a proof may bind
	// to, current first, then the previous (relay-entry-v1 §9.3, step 4),
	// each the DER of its certificates as published: rayd relay writes
	// them after the exit acknowledges publication (B6). Without either,
	// no proof passes.
	NodeID   []byte     `json:"node_id,omitempty"`
	CertSets [][][]byte `json:"cert_sets,omitempty"`
}

// MaxCertSets, maxSetCerts and maxCertDER bound the certificate sets a
// proof binds to: the current and the previous, of at most 4 (current,
// spare, new spare) small self-signed leaves.
const (
	MaxCertSets = 2
	maxSetCerts = 4
	maxCertDER  = 4096
)

// ProofTarget is what a proof signs at this relay: its node_id and the
// bindings of the entry's certificate sets (app-attest-v1 §4.2, kind 2).
// ok false without a node_id or any set that reads: then no proof passes.
func (in *Input) ProofTarget() (nodeID [16]byte, bindings [][32]byte, ok bool) {
	if len(in.NodeID) != len(nodeID) {
		return nodeID, nil, false
	}
	nodeID = [16]byte(in.NodeID)
	for _, set := range in.CertSets[:min(len(in.CertSets), MaxCertSets)] {
		if len(set) == 0 || len(set) > maxSetCerts {
			continue
		}
		var digests [][32]byte
		for _, der := range set {
			if len(der) == 0 || len(der) > maxCertDER {
				digests = nil
				break
			}
			digests = append(digests, sha256.Sum256(der))
		}
		if digests == nil {
			continue
		}
		b, err := attest.Binding(attest.BindingCerts, digests)
		if err != nil {
			continue
		}
		bindings = append(bindings, b)
	}
	return nodeID, bindings, len(bindings) > 0
}

// InputKey is a key the exit names.
type InputKey struct {
	ID         []byte `json:"id"` // 32
	User       int64  `json:"user"`
	Registered int64  `json:"registered"`
	Until      int64  `json:"until"`
	Digest     []byte `json:"digest"` // 32
}

// InputChain is a registration's chain the exit gave.
type InputChain struct {
	Digest  []byte `json:"digest"`
	Chain   []byte `json:"chain"`
	Context []byte `json:"context"`
}

// KeysAndChains are the input's keys and chains for Verifier, with the
// exit's narrowing settings; a key or chain out of shape is left out, a
// chain whose bytes are not its digest's too.
func (in *Input) KeysAndChains() ([]Key, []Chain, Narrow) {
	var keys []Key
	for _, k := range in.Keys {
		if len(k.ID) != 32 || len(k.Digest) != 32 || k.User <= 0 {
			continue
		}
		keys = append(keys, Key{ID: [32]byte(k.ID), User: k.User, Registered: time.Unix(k.Registered, 0),
			Until: time.Unix(k.Until, 0), Digest: [32]byte(k.Digest)})
	}
	var chains []Chain
	for _, c := range in.Chains {
		if len(c.Digest) != 32 || len(c.Context) != ContextSize || len(c.Chain) == 0 || len(c.Chain) > MaxChain ||
			sha256.Sum256(slices.Concat(c.Context, c.Chain)) != [32]byte(c.Digest) {
			continue
		}
		chains = append(chains, Chain{Digest: [32]byte(c.Digest), Chain: c.Chain, Context: c.Context})
	}
	n := Narrow{RKPOnly: in.RKPOnly}
	if in.PatchAge >= 1 && in.PatchAge <= 36 {
		n.PatchAgeMonths = in.PatchAge
	}
	return keys, chains, n
}

// WriteInput replaces the file whole: written aside, 0640 (the helper's
// group reads it), flushed, renamed. An input over MaxInput is not
// written.
func WriteInput(path string, in *Input) error {
	in.V = InputVersion
	b, err := json.Marshal(in)
	if err != nil {
		return err
	}
	if len(b) > MaxInput {
		return fmt.Errorf("the helper's input is %d bytes, more than %d", len(b), MaxInput)
	}
	tmp := path + ".tmp"
	_ = os.Remove(tmp)
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o640) //nolint:gosec // G304: rayd relay's own file
	if err != nil {
		return err
	}
	_, err = f.Write(b)
	if err == nil {
		err = f.Chmod(0o640) // whatever the umask
	}
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(tmp, path)
	}
	if err != nil {
		_ = os.Remove(tmp)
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

// ReadInput reads the file as WriteInput wrote it: a plain file, not
// through a link, at most MaxInput, of InputVersion.
func ReadInput(path string) (*Input, error) {
	li, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !li.Mode().IsRegular() {
		return nil, errors.New("the helper's input is not a plain file")
	}
	f, err := os.Open(path) //nolint:gosec // G304: rayd relay's file, checked above
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	if st, err := f.Stat(); err != nil || !os.SameFile(li, st) {
		return nil, errors.New("the helper's input changed while opened")
	}
	b, err := io.ReadAll(io.LimitReader(f, MaxInput+1))
	if err != nil {
		return nil, err
	}
	if len(b) > MaxInput {
		return nil, fmt.Errorf("the helper's input is more than %d bytes", MaxInput)
	}
	var in Input
	if err := json.Unmarshal(b, &in); err != nil {
		return nil, err
	}
	if in.V != InputVersion {
		return nil, fmt.Errorf("the helper's input is of version %d, not %d", in.V, InputVersion)
	}
	return &in, nil
}
