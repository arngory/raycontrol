package naive

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/arngory/raycontrol/internal/attest"
)

// AttestSnapshot is app-attest-v1's state as rayd hands it to a naive
// process: a file in the service's own directory (render.NaiveAttest),
// written whole by rayd's apply as the users file is, and read again by
// AttestFile when it changes. It carries the settings, the node's sets and
// the public keys of the users' devices, nothing secret: no chain, no
// device, no name. Mode "off" (or no file): the server is as it was
// without the feature.
type AttestSnapshot struct {
	V              int    `json:"v"`
	Mode           string `json:"mode"` // off, consider or strict
	UnattestedDeny bool   `json:"unattested_deny,omitempty"`
	// NodeID is the node's node_id, 16 bytes in hex.
	NodeID string `json:"node_id,omitempty"`
	// Bindings are the binding values a proof may sign (§4.2), 32 bytes
	// in hex each: the current set of the service's pins and the previous
	// one.
	Bindings []string `json:"bindings,omitempty"`
	// ListsVersion is the version of the node's accepted manifest.
	ListsVersion uint64 `json:"lists_version,omitempty"`
	// Sets are the tags of the node's sets (its accepted manifest's, its
	// own published ones) with what its enforce rules say of each.
	Sets map[string]SetRule `json:"sets,omitempty"`
	// Allow are the tags strict lets through.
	Allow []string `json:"allow,omitempty"`
	// Exempt are the users the node trusts without a proof, by number.
	Exempt []int64 `json:"exempt,omitempty"`
	// Keys are the live keys of the users' devices.
	Keys []AttestSnapshotKey `json:"keys,omitempty"`
}

// AttestSnapshotKey is a device's key as naive needs it: whose, the key,
// until when, and whether its verdict suits the settings (status 0x03
// when not).
type AttestSnapshotKey struct {
	User  int64  `json:"user"`
	SPKI  []byte `json:"spki"`  // DER SubjectPublicKeyInfo, ECDSA P-256
	Until int64  `json:"until"` // unix seconds
	OK    bool   `json:"ok"`
}

// AttestSnapshotVersion is the file's version; another is not read.
const AttestSnapshotVersion = 1

// MaxAttestFile bounds the file, as rayd writes it (compact JSON) and as
// naive reads it. A key takes ~180 bytes there (a P-256 SPKI is 124 of
// them in base64; TestAttestFileKeySize), so the bound holds ~187,000
// keys: 30,000 users with three devices of two live keys each (the
// current and the one before, §3.7) take 180,000. 10,000 users so take
// ~10 MiB. rayd does not write a state over it (appattest's
// NaiveSnapshot), and naive does not read one.
const MaxAttestFile = 32 << 20

// attestEvery is how often AttestFile looks at its file: a setting changed,
// a registration made or a key revoked reaches the process within it and
// rayd's apply.
const attestEvery = time.Second

// AttestFile is Attest of a file rayd writes (AttestSnapshot): each change
// of the file is read whole into an immutable state swapped in behind an
// atomic pointer, so the paths of CONNECTs read it without a lock. No
// file at the start: the mode off, and Problem says so. Once a file was
// read, a file that does not read, or none, leaves the state as it was:
// never off by a failure; Problem says it, and the stats socket takes it
// to rayctl status.
type AttestFile struct {
	Path string
	Log  *slog.Logger

	every   time.Duration // attestEvery when 0
	max     int           // MaxAttestFile when 0
	cur     atomic.Pointer[attestState]
	problem atomic.Pointer[string]
	mu      sync.Mutex // one read at a time
	file    os.FileInfo
	bad     string // the last problem said, to say it once
}

type attestKeyRef struct {
	user int64
	id   [32]byte
}

type attestKey struct {
	pk    *attest.ProofKey
	until int64 // mono
	ok    bool
}

// attestState is one file's content, never changed once made.
type attestState struct {
	mode     AttestMode
	modeName string
	nodeID   [16]byte
	bindings [][32]byte
	version  uint64
	sets     map[string]SetRule
	allow    map[string]struct{}
	exempt   map[int64]struct{}
	keys     map[attestKeyRef]attestKey
}

var attestOff = &attestState{modeName: "off"}

func (f *AttestFile) state() *attestState {
	if s := f.cur.Load(); s != nil {
		return s
	}
	return attestOff
}

// Mode is the file's mode.
func (f *AttestFile) Mode() AttestMode { return f.state().mode }

// ModeName is the mode the process enforces: off, consider or strict.
func (f *AttestFile) ModeName() string { return f.state().modeName }

// Exempt reports whether the node trusts user without a proof.
func (f *AttestFile) Exempt(user int64) bool {
	_, ok := f.state().exempt[user]
	return ok
}

// Allowed reports whether strict lets tag through.
func (f *AttestFile) Allowed(tag string) bool {
	_, ok := f.state().allow[tag]
	return ok
}

// Enforce is what the node's enforce rules say of tag.
func (f *AttestFile) Enforce(tag string) (SetRule, bool) {
	r, ok := f.state().sets[tag]
	return r, ok
}

// ListsVersion is the version of the node's accepted manifest.
func (f *AttestFile) ListsVersion() uint64 { return f.state().version }

// NodeID is the node's node_id.
func (f *AttestFile) NodeID() [16]byte { return f.state().nodeID }

// Bindings are the bindings a proof may sign.
func (f *AttestFile) Bindings() [][32]byte { return f.state().bindings }

// Key is user's key of SPKI hash id, nil past its end or when the user has
// none such.
func (f *AttestFile) Key(user int64, id [32]byte) (*attest.ProofKey, bool) {
	k, ok := f.state().keys[attestKeyRef{user, id}]
	if !ok || mono() >= k.until {
		return nil, false
	}
	return k.pk, k.ok
}

// Problem is why the process does not enforce the node's settings as rayd
// last wrote them: no file yet (the mode off), or a file that did not read
// (the settings read before stay); "" when it does.
func (f *AttestFile) Problem() string {
	if p := f.problem.Load(); p != nil {
		return *p
	}
	return ""
}

// Load reads the file now: once at the start, before the server takes a
// connection, and by Watch after.
func (f *AttestFile) Load() {
	f.mu.Lock()
	defer f.mu.Unlock()
	st, err := os.Stat(f.Path)
	if err == nil && f.file != nil && os.SameFile(st, f.file) && st.ModTime().Equal(f.file.ModTime()) && st.Size() == f.file.Size() {
		return
	}
	var s *attestState
	switch {
	case errors.Is(err, os.ErrNotExist):
		err = errNoAttestFile
	case err == nil:
		s, err = f.read(st)
	}
	if err != nil {
		// What was read before stays in force: rayd writes the file whole,
		// so this is a read that failed or a file taken away, not half a
		// file. Before any, the mode is off. Said once a kind; the error
		// names no key.
		why := err.Error()
		if f.cur.Load() == nil {
			why += "; the mode is off here"
		} else {
			why += "; the settings read before stay"
		}
		f.problem.Store(&why)
		if why != f.bad {
			f.bad = why
			f.logger().Warn("naive: app-attest: the node's settings not read", "problem", why)
		}
		return
	}
	f.bad = ""
	f.problem.Store(nil)
	old := f.state()
	f.file = st
	f.cur.Store(s)
	if old.modeName != s.modeName {
		f.logger().Info("naive: app-attest", "mode", s.modeName)
	}
}

var errNoAttestFile = errors.New("no file of the node's settings")

// Watch reads the file every attestEvery until ctx ends.
func (f *AttestFile) Watch(ctx context.Context) {
	every := f.every
	if every <= 0 {
		every = attestEvery
	}
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			f.Load()
		}
	}
}

func (f *AttestFile) logger() *slog.Logger {
	if f.Log != nil {
		return f.Log
	}
	return slog.New(slog.DiscardHandler)
}

// read reads the file whose Stat is st, the keys of the state in force
// taken again where they have not changed.
func (f *AttestFile) read(st os.FileInfo) (*attestState, error) {
	limit := f.max
	if limit <= 0 {
		limit = MaxAttestFile
	}
	if st.Size() > int64(limit) {
		return nil, fmt.Errorf("the file of the node's settings is over %d MiB", limit>>20)
	}
	fh, err := os.Open(f.Path) //nolint:gosec // G304: the unit's own file
	if err != nil {
		return nil, errors.New("the file of the node's settings does not open")
	}
	defer fh.Close()
	b, err := io.ReadAll(io.LimitReader(fh, int64(limit)+1))
	if err != nil {
		return nil, errors.New("the file of the node's settings does not read")
	}
	if len(b) > limit {
		return nil, fmt.Errorf("the file of the node's settings is over %d MiB", limit>>20)
	}
	var snap AttestSnapshot
	if err := json.Unmarshal(b, &snap); err != nil {
		// Not the decoder's message: it may quote the file.
		return nil, errors.New("the file of the node's settings is not JSON of them")
	}
	return snap.state(time.Now(), f.cur.Load())
}

// state makes the snapshot's state, its keys' ends on naive's monotonic
// clock as of now. A key the state before has (old, nil for none) with the
// same SPKI is not parsed again: a registration rewrites the file, and
// parsing every key of a large node at each would cost the most.
func (snap *AttestSnapshot) state(now time.Time, old *attestState) (*attestState, error) {
	if snap.V != AttestSnapshotVersion {
		return nil, fmt.Errorf("version %d, want %d", snap.V, AttestSnapshotVersion)
	}
	s := &attestState{modeName: snap.Mode}
	switch snap.Mode {
	case "off":
		return s, nil
	case "consider":
		s.mode = AttestMode{On: true, Deny: snap.UnattestedDeny}
	case "strict":
		s.mode = AttestMode{On: true, Strict: true, Deny: true}
	default:
		return nil, errors.New("a mode that is none")
	}
	id, err := hex.DecodeString(snap.NodeID)
	if err != nil || len(id) != 16 {
		return nil, errors.New("a node_id that is none")
	}
	s.nodeID = [16]byte(id)
	for _, h := range snap.Bindings {
		b, err := hex.DecodeString(h)
		if err != nil || len(b) != 32 {
			return nil, errors.New("a binding that is none")
		}
		s.bindings = append(s.bindings, [32]byte(b))
	}
	s.version = snap.ListsVersion
	s.sets = make(map[string]SetRule, len(snap.Sets))
	for tag, r := range snap.Sets {
		if wellFormedTag(tag) {
			s.sets[tag] = r & (SetBlock | SetRelayOnly)
		}
	}
	s.allow = make(map[string]struct{}, len(snap.Allow))
	for _, t := range snap.Allow {
		s.allow[t] = struct{}{}
	}
	s.exempt = make(map[int64]struct{}, len(snap.Exempt))
	for _, u := range snap.Exempt {
		s.exempt[u] = struct{}{}
	}
	s.keys = make(map[attestKeyRef]attestKey, len(snap.Keys))
	at := monoAt(now)
	for _, k := range snap.Keys {
		left := time.Unix(k.Until, 0).Sub(now)
		if left <= 0 {
			continue
		}
		id := sha256.Sum256(k.SPKI)
		var pk *attest.ProofKey
		if old != nil {
			if was, ok := old.keys[attestKeyRef{k.User, id}]; ok {
				pk = was.pk // the same id: the same SPKI
			}
		}
		if pk == nil {
			var err error
			if pk, err = attest.ParseProofKey(k.SPKI); err != nil {
				continue // one key that does not parse costs its device only
			}
		}
		s.keys[attestKeyRef{k.User, id}] = attestKey{pk: pk, until: at + int64(left), ok: k.OK}
	}
	return s, nil
}
