package naive

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/arngory/raycontrol/internal/attest"
	"github.com/arngory/raycontrol/internal/relaydest"
)

// app-attest-v1 in naive (spec/app-attest-v1.md §4, §5, §7.1, §7.3): a
// connection proves, on a stream to AttestName, that the device behind it
// holds a key the node registered for the user; its streams then carry the
// tag of the set whose rule sent them (AppSetHeader), which the node's
// policy weighs before the 200. The state is Server.Attest's; nil, the
// server is as it was before the feature, byte for byte.
const (
	// AttestName is the stream of a connection's proof (§4.1): an
	// authorised CONNECT to attest.niko.arpa:0, as icmp.niko.arpa is
	// ICMP's. With the feature off it is any other name.
	AttestName = "attest.niko.arpa"
	// AttestNonceHeader carries the proof's nonce in the stream's 200: 32
	// random bytes, base64url without padding.
	AttestNonceHeader = "Niko-Attest-Nonce"
	// AppSetHeader is the tag of the set whose rule sent a stream, and
	// ListsVersionHeader the version of the client's manifest (§5).
	AppSetHeader       = "Niko-App-Set"
	ListsVersionHeader = "Niko-Lists-Version"
	// RefusedHeader says why a 403 refused a stream (§7.3).
	RefusedHeader = "Niko-Refused"
	// NikoTag is the tag of Niko's own traffic (§5): it passes under
	// strict, and no rule of the administrator's names it.
	NikoTag = "niko"

	refusedAttestRequired = "attest-required" // a tag, and the connection is not confirmed
	refusedAttest         = "attest"          // no tag, the connection is not confirmed, and the mode wants it
	refusedPolicy         = "policy"          // the set's rule, or strict

	// The refusals a Gate gives (the relay's entry, relay-entry-v1 §4.3).
	RefusedAttestRequired = refusedAttestRequired
	RefusedAttest         = refusedAttest
	RefusedPolicy         = refusedPolicy

	// attestWait is how long a proof's stream waits for its frame (§4.1):
	// then it is reset, and the connection stays as it was.
	attestWait = 10 * time.Second
	// attestLife is how long a confirmation lasts from the last proof
	// (§4.1); the key's loss ends it sooner.
	attestLife = 9 * time.Minute
	// maxBindings bounds the bindings a proof is tried against: a proof
	// costs one signature check for each, and the spec's current and
	// previous set of each kind are a few.
	maxBindings = 8
	// maxAppSet bounds a tag the node looks up: a set's tag of the lists
	// (rules.MaxTag) or an own set's, "own:" and 32 bytes. A longer one is
	// no tag of the node's: unknown.
	maxAppSet = 128 + len("own:")
	// unknownSet is the counters' label of a tag the node does not have:
	// never the client's string, and no tag a set may have.
	unknownSet = "(unknown)"
	// maxSetLabels bounds the counters' labels: the node's tags of every
	// manifest the process has seen, and NikoTag, unknownSet. Past it a
	// tag counts as unknownSet.
	maxSetLabels = 1024
)

// Attest is app-attest-v1's state as the naive server reads it: the
// settings, the node's tags and the keys of the users' devices. Each is
// asked on the paths of CONNECTs, so none may lock or allocate: each
// answers from its source's immutable snapshot behind an atomic pointer,
// or an index in memory. A user is the number of the users file's base
// name (5 for u5 and u5-<fingerprint>): the user whose password the
// stream carries.
type Attest interface {
	// Mode is the settings' mode; On false while the mode is off. Asked
	// once a stream.
	Mode() AttestMode
	// Exempt reports whether the node trusts user without a proof (§2.1).
	Exempt(user int64) bool
	// Allowed reports whether strict lets the tag through (§7.1 item 5).
	Allowed(tag string) bool
	// Enforce is what the administrator's enforce rules say of a tag
	// (§7.1 items 3 and 4); known false for a tag that is no set of the
	// node's (its accepted manifest's, its own sets'), which is unknown.
	Enforce(tag string) (rule SetRule, known bool)
	// ListsVersion is the version of the node's accepted manifest, which a
	// stream's ListsVersionHeader is counted against (§8).
	ListsVersion() uint64
	// NodeID is the node's node_id, which a proof signs (§4.2).
	NodeID() [16]byte
	// Bindings are the binding values a proof may sign (§4.2, «Какие
	// наборы принимает проверяющий»): the current and the previous set of
	// each kind the node publishes, none with a revoked key. The first
	// maxBindings are tried.
	Bindings() [][32]byte
	// Key is the key of one of user's devices whose SPKI hashes to id
	// (the frame's key_id), nil when the user has none such: no
	// registration, one expired, the device revoked, the user removed, or
	// the key another user's. acceptable says whether its verdict suits
	// the settings now (rkp-only turned on after the registration: not).
	Key(user int64, id [32]byte) (key *attest.ProofKey, acceptable bool)
}

// AttestMode is the mode of app-attest-v1 (§2).
type AttestMode struct {
	// On: consider or strict; off otherwise, and the server is as it was
	// without the feature.
	On bool
	// Strict: the node carries only the tags allowed (§7.1 item 5).
	Strict bool
	// Deny: an untagged stream of a connection not confirmed is refused
	// (item 2): strict, or consider with unattested deny.
	Deny bool
}

// SetRule is what the administrator's enforce rules say of a set's tag.
type SetRule uint8

const (
	// SetBlock: an enforce rule blocks the set (item 3).
	SetBlock SetRule = 1 << iota
	// SetRelayOnly: an inside-only set that an enforce rule sends to a
	// relay with fallback none and not adaptive (item 4): the node does
	// not carry it.
	SetRelayOnly
)

// Prover checks a connection's proofs (§4.2) and says whether a
// confirmation still stands: the node's own in process (localProver), or
// the relay entry's socket helper, which holds the keys the entry does
// not (relay-entry-v1 §9.3). The server keeps the confirmation's time
// and the mode; a Prover only checks.
type Prover interface {
	// Nonce is a fresh nonce for user's proof and the reference Prove is
	// given back with it (zero for the node's own). ok false: none now,
	// and the proof's stream is reset.
	Nonce(user int64) (nonce [32]byte, ref [16]byte, ok bool)
	// Prove checks f, user's frame over nonce; prev is the connection's
	// confirmation (zero: none), which a proof that passes extends. status
	// is the client's byte (attest.Status*), conf the confirmation for
	// attest.StatusOK. ok false: no answer, and the stream is reset.
	Prove(user int64, nonce [32]byte, ref [16]byte, f attest.Frame, prev Confirmation) (status byte, conf Confirmation, ok bool)
	// Alive reports whether conf still confirms user (§4.2: the key's loss
	// ends it at once). Asked on the paths of CONNECTs: no lock, no
	// allocation.
	Alive(user int64, conf Confirmation) bool
}

// Confirmation is what a proof that passed gives: the key, and at a
// relay's entry the helper's session (relay-entry-v1 §9.3).
type Confirmation struct {
	Key    [32]byte
	Handle [16]byte
}

// localProver is the node's own Prover: the keys, node_id and bindings of
// its Attest, in process. One pointer: put in a Prover without an
// allocation.
type localProver struct{ s *Server }

func (localProver) Nonce(int64) (nonce [32]byte, ref [16]byte, ok bool) {
	_, _ = rand.Read(nonce[:])
	return nonce, ref, true
}

func (p localProver) Prove(user int64, nonce [32]byte, _ [16]byte, f attest.Frame, _ Confirmation) (byte, Confirmation, bool) {
	k, acceptable := p.s.Attest.Key(user, f.KeyID)
	if k == nil || k.ID() != f.KeyID {
		return attest.StatusUnknownKey, Confirmation{}, true
	}
	node, bindings := p.s.Attest.NodeID(), p.s.Attest.Bindings()
	verified := false
	for _, b := range bindings[:min(len(bindings), maxBindings)] {
		if k.Verify(nonce, node, b, f.Sig) {
			verified = true
			break
		}
	}
	if !verified {
		return attest.StatusBadSig, Confirmation{}, true
	}
	if !acceptable {
		return attest.StatusVerdict, Confirmation{}, true
	}
	return attest.StatusOK, Confirmation{Key: f.KeyID}, true
}

func (p localProver) Alive(user int64, conf Confirmation) bool {
	k, acceptable := p.s.Attest.Key(user, conf.Key)
	return k != nil && acceptable
}

func (s *Server) prover() Prover {
	if s.Prover != nil {
		return s.Prover
	}
	return localProver{s}
}

// attestConn is one connection's app-attest state (§4.1), from the
// connection's context (ConnContext): the proof under way and the
// confirmation. Nothing else of a proof outlives its stream.
type attestConn struct {
	mu   sync.Mutex
	busy bool // a proof's stream waits for its frame
	conf atomic.Pointer[attestConf]
	// counted: the states of connections_total this one is counted in
	// (attestAttested, ...), each once.
	counted [attestStates]atomic.Bool
}

// attestConf is a confirmation: whose, what, until when (mono).
type attestConf struct {
	user  int64
	conf  Confirmation
	until int64
}

type attestConnKey struct{}

// ConnContext gives a connection's requests its app-attest state: the
// HTTP/2 server's (HTTPServer) and naive-quic's (h3serve.Options.ConnContext).
// A connection without it has no confirmation, and its proofs are reset.
func ConnContext(ctx context.Context) context.Context {
	return context.WithValue(ctx, attestConnKey{}, new(attestConn))
}

func attestConnOf(ctx context.Context) *attestConn {
	c, _ := ctx.Value(attestConnKey{}).(*attestConn)
	return c
}

// begin takes the connection's one proof (§4.1: a second while the first
// is unanswered is reset); false when one is under way.
func (c *attestConn) begin() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.busy {
		return false
	}
	c.busy = true
	return true
}

// end lets the next proof come.
func (c *attestConn) end() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.busy = false
}

// confirmed reports whether c is confirmed for user now: by user's last
// proof within attestLife, with a key the node still has for user and
// whose verdict still suits the settings (§4.2: a key's loss ends it at
// once). A user without a number (a password the users file names not)
// never is.
func (s *Server) confirmed(c *attestConn, user int64, ok bool) bool {
	if c == nil || !ok {
		return false
	}
	conf := c.conf.Load()
	if conf == nil || conf.user != user || mono() >= conf.until {
		return false
	}
	return s.prover().Alive(user, conf.conf)
}

// ErrNoHelper is DialConfirmed's failure before the destination was asked
// at all: what dials for the session does not answer (a restart of the
// entry's helper). With niko-ack the answer is a 503, which says nothing
// of the destination; no other address is tried.
var ErrNoHelper = errors.New("naive: what dials for the session does not answer")

// ErrSessionEnded and ErrSessionLimit are DialConfirmed's refusals that
// are not the destination's (the entry's helper: 0x05, 0x06). The session
// of the confirmation ended where it is kept: the connection's
// confirmation is dropped, so that its next stream is refused
// attest-required before any 200, and a stream with niko-ack gets that
// 403 now. The session is at its limit of connections: a 429 with
// niko-ack. Neither tries the destination's other addresses; without
// niko-ack the stream is reset, its 200 being sent.
var (
	ErrSessionEnded = errors.New("naive: the confirmation's session ended")
	ErrSessionLimit = errors.New("naive: the confirmation's session is at its limit")
)

// unconfirm drops the confirmation the connection of ctx's stream holds,
// if it is still conf.
func unconfirm(ctx context.Context, conf Confirmation) {
	c := attestConnOf(ctx)
	if c == nil {
		return
	}
	if cur := c.conf.Load(); cur != nil && cur.conf == conf {
		c.conf.CompareAndSwap(cur, nil)
	}
}

// errNotConfirmed is a dial of DialConfirmed's for a stream whose
// connection holds no confirmation for its user: refused, as a
// destination the policy does not let out.
var errNotConfirmed = fmt.Errorf("naive: no confirmation: %w", errNotPublic)

// confirmation is the confirmation the connection of ctx's stream holds
// for user (u<id>), live.
func (s *Server) confirmation(ctx context.Context, user string) (Confirmation, bool) {
	id, ok := userID(user)
	c := attestConnOf(ctx)
	if c == nil || !ok {
		return Confirmation{}, false
	}
	conf := c.conf.Load()
	if conf == nil || conf.user != id || mono() >= conf.until || !s.prover().Alive(id, conf.conf) {
		return Confirmation{}, false
	}
	return conf.conf, true
}

// userID is the number of a user's base name: 5 for u5. ok false for a
// password without a name of that form (the users file of rayd before
// v0.22.0), which has no keys and no exemption.
func userID(key string) (id int64, ok bool) {
	if len(key) < 2 || key[0] != 'u' || key[1] == '+' || key[1] == '-' {
		return 0, false
	}
	n, err := strconv.ParseInt(key[1:], 10, 64)
	return n, err == nil && n > 0
}

func (s *Server) attestLifetime() time.Duration {
	if s.attestLife > 0 {
		return s.attestLife
	}
	return attestLife
}

func (s *Server) attestTimeout() time.Duration {
	if s.attestWait > 0 {
		return s.attestWait
	}
	return attestWait
}

// attestMode is the mode in force; off without the state.
func (s *Server) attestMode() AttestMode {
	if s.Attest == nil {
		return AttestMode{}
	}
	return s.Attest.Mode()
}

// serveAttest serves a proof's stream (§4.1, §4.2): 200 with a nonce of
// this connection's, the client's frame within attestTimeout, the status
// byte, and the stream's clean end. A stream that cannot be one (a
// connection without the state, one with a proof under way, no frame in
// time, the client gone, the user revoked, the mode turned off meanwhile)
// is reset. Outside the TCP limits: it dials nothing, and a connection has
// one at a time.
func (s *Server) serveAttest(w http.ResponseWriter, r *http.Request, a admitted, reply string, padded bool) bool {
	c := attestConnOf(r.Context())
	if c == nil {
		s.logger().Debug("naive: a proof on a connection without its state")
		panic(http.ErrAbortHandler)
	}
	if !c.begin() {
		s.logger().Debug("naive: a second proof while one is under way")
		panic(http.ErrAbortHandler)
	}
	defer c.end()
	id, _ := userID(a.key)
	nonce, ref, ok := s.prover().Nonce(id)
	if !ok {
		s.logger().Debug("naive: no nonce for a proof")
		panic(http.ErrAbortHandler)
	}
	answerPadding(w, reply)
	w.Header().Set(AttestNonceHeader, base64.RawURLEncoding.EncodeToString(nonce[:]))
	w.WriteHeader(http.StatusOK)
	flusher, ok := w.(http.Flusher)
	if !ok {
		return true
	}
	flusher.Flush()
	in := &paddedStream{r: r.Body, w: w, f: flusher}
	if !padded {
		in.unpadded()
	}
	// The frame's time, and the user's revocation, end the read: the
	// stream holds nothing past them.
	rc := http.NewResponseController(w)
	_ = rc.SetReadDeadline(time.Now().Add(s.attestTimeout()))
	stop := context.AfterFunc(a.ctx, func() { _ = rc.SetReadDeadline(time.Now()) })
	f, err := attest.ReadFrame(in)
	stop()
	var status byte
	switch {
	case a.ctx.Err() != nil:
		panic(http.ErrAbortHandler)
	case err == nil:
		var done bool
		if status, done = s.verifyProof(c, a.key, nonce, ref, f); !done {
			panic(http.ErrAbortHandler)
		}
	case errors.Is(err, attest.ErrFrame), errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF):
		// Not a frame, or the client's end inside one: unreadable.
		status = attest.StatusBadFrame
	default:
		// No frame in time, or the stream reset: no answer.
		s.att.conn(c, attestFailed)
		s.logger().Debug("naive: no proof frame", "err", err)
		panic(http.ErrAbortHandler)
	}
	if status != attest.StatusOK {
		s.att.conn(c, attestFailed)
		s.logger().Debug("naive: proof refused", "status", status)
	}
	_, _ = in.Write([]byte{status})
	return true
}

// verifyProof checks f against the settings in force now (§4.2), by the
// Prover, and confirms c for user when it holds: at the node the key among
// user's, the signature over the nonce, the node's id and one of the
// bindings it accepts, the verdict acceptable. done false: the mode was
// turned off meanwhile, or the Prover gave no answer.
func (s *Server) verifyProof(c *attestConn, user string, nonce [32]byte, ref [16]byte, f attest.Frame) (status byte, done bool) {
	if !s.attestMode().On {
		return 0, false
	}
	id, ok := userID(user)
	if !ok {
		return attest.StatusUnknownKey, true
	}
	var prev Confirmation
	if old := c.conf.Load(); old != nil && old.user == id {
		prev = old.conf
	}
	status, conf, ok := s.prover().Prove(id, nonce, ref, f, prev)
	if !ok {
		return 0, false
	}
	if status != attest.StatusOK {
		return status, true
	}
	c.conf.Store(&attestConf{user: id, conf: conf, until: mono() + int64(s.attestLifetime())})
	s.att.conn(c, attestAttested)
	return attest.StatusOK, true
}

// attestRefusal is §7.1's answer to an authorised stream (a CONNECT, a
// connect-udp) of user under the mode m: the RefusedHeader of its 403, ""
// for a stream that goes on as it would without the feature. An untagged
// stream of a consider node without unattested deny looks at no more than
// its header.
func (s *Server) attestRefusal(r *http.Request, user string, m AttestMode) string {
	tag := r.Header.Get(AppSetHeader)
	if tag == "" {
		if !m.Strict && !m.Deny {
			return "" // item 6
		}
		id, ok := userID(user)
		c := attestConnOf(r.Context())
		confirmed := s.confirmed(c, id, ok)
		if !confirmed {
			s.att.conn(c, attestUnattested)
		}
		switch {
		case ok && s.Attest.Exempt(id):
			// A user trusted without a proof (§2.1): items 2 and 5 are not
			// its, in any connection.
			return ""
		case !confirmed:
			return refusedAttest // item 2
		case m.Strict:
			return refusedPolicy // item 5: no tag
		}
		return ""
	}
	label, rule := s.tagRule(tag)
	id, ok := userID(user)
	c := attestConnOf(r.Context())
	if !s.confirmed(c, id, ok) {
		// Item 1, in any mode, exempt or not: no silent downgrade (§5).
		s.att.conn(c, attestUnattested)
		s.att.tagged(label, true)
		return refusedAttestRequired
	}
	if v := r.Header.Get(ListsVersionHeader); v != "" && !sameVersion(v, s.Attest.ListsVersion()) {
		s.att.mismatch.Add(1)
	}
	why := ""
	switch {
	case rule&(SetBlock|SetRelayOnly) != 0:
		why = refusedPolicy // items 3 and 4
	case m.Strict && tag != NikoTag && (!wellFormedTag(tag) || !s.Attest.Allowed(tag)):
		why = refusedPolicy // item 5
	}
	s.att.tagged(label, why != "")
	return why
}

// tagRule is a stream's tag as the node knows it: the counters' label and
// the set's rule. A tag that is not well formed is unknown, as one of no
// set of the node's: the same label, no rule.
func (s *Server) tagRule(tag string) (label string, rule SetRule) {
	if tag == NikoTag {
		return NikoTag, 0
	}
	if !wellFormedTag(tag) {
		return unknownSet, 0
	}
	rule, ok := s.Attest.Enforce(tag)
	if !ok {
		return unknownSet, 0
	}
	return tag, rule
}

// wellFormedTag reports whether tag may be one of the node's: a set's tag
// of the lists ([a-z0-9-] with dots) or own: and an own set's name
// ([a-z0-9-]), within maxAppSet. The node's sets say the rest.
func wellFormedTag(tag string) bool {
	name := strings.TrimPrefix(tag, "own:")
	if name == "" || len(tag) > maxAppSet {
		return false
	}
	for i := range len(name) {
		if c := name[i]; (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' && c != '.' {
			return false
		}
	}
	return true
}

// sameVersion reports whether a stream's ListsVersionHeader is the node's
// version; one that is no number is not.
func sameVersion(v string, node uint64) bool {
	if len(v) > 20 {
		return false
	}
	n, err := strconv.ParseUint(v, 10, 64)
	return err == nil && n == node
}

// refusal is why a stream of user's is refused, "" when it is not: the
// Gate's word where there is one (the relay's entry), else app-attest's
// with the mode on.
func (s *Server) refusal(r *http.Request, user string, m AttestMode) (string, *relaydest.Destinations) {
	if s.Gate != nil {
		id, ok := userID(user)
		return s.Gate(r, user, s.confirmed(attestConnOf(r.Context()), id, ok))
	}
	if m.On {
		return s.attestRefusal(r, user, m), nil
	}
	return "", nil
}

// refuseAttest answers §7.3's 403: only to an authorised stream, with
// naive's Padding, the reason and no body. Not who and not the tag: no
// user and no set in the log.
func (s *Server) refuseAttest(w http.ResponseWriter, why, reply string) {
	w.Header().Set(RefusedHeader, why)
	if s.Gate != nil && s.Attest != nil && why == refusedPolicy {
		// A relay's entry says by which lists (relay-entry-v1 §4.3).
		if v := s.Attest.ListsVersion(); v != 0 {
			w.Header().Set(ListsVersionHeader, strconv.FormatUint(v, 10))
		}
	}
	refuse(w, http.StatusForbidden, "", reply)
	s.logger().Debug("naive: refused by app-attest", "refused", why)
}

// The states of connections_total (§8). Each connection counts once in
// each: attested at its first proof that held, failed at its first that
// did not (a status other than 0x00, no frame in time), unattested at its
// first stream that wanted a confirmation and had none: refused for it
// (attest-required, attest), or an exempt user's untagged stream let
// through (§2.1).
const (
	attestAttested = iota
	attestUnattested
	attestFailed
	attestStates
)

var attestStateNames = [attestStates]string{"attested", "unattested", "failed"}

// attestCounts are the feature's counters (§8): numbers only, never who.
type attestCounts struct {
	conns    [attestStates]atomic.Int64
	mismatch atomic.Int64
	// sets are the tagged streams by label, passed [0] and refused [1]: a
	// map copied on each new label (a few hundred at most, maxSetLabels),
	// read without a lock.
	sets  atomic.Pointer[map[string]*[2]atomic.Int64]
	setMu sync.Mutex
}

// conn counts c in state once; nothing for a connection without the state.
func (n *attestCounts) conn(c *attestConn, state int) {
	if c != nil && c.counted[state].CompareAndSwap(false, true) {
		n.conns[state].Add(1)
	}
}

func (n *attestCounts) tagged(label string, refused bool) {
	i := 0
	if refused {
		i = 1
	}
	if m := n.sets.Load(); m != nil {
		if v := (*m)[label]; v != nil {
			v[i].Add(1)
			return
		}
	}
	n.setMu.Lock()
	defer n.setMu.Unlock()
	var old map[string]*[2]atomic.Int64
	if p := n.sets.Load(); p != nil {
		old = *p
	}
	if len(old) >= maxSetLabels {
		label = unknownSet
	}
	if v := old[label]; v != nil {
		v[i].Add(1)
		return
	}
	m := make(map[string]*[2]atomic.Int64, len(old)+1)
	maps.Copy(m, old)
	v := new([2]atomic.Int64)
	v[i].Add(1)
	// The header's string may share its memory with the request's.
	m[strings.Clone(label)] = v
	n.sets.Store(&m)
}

// AttestStats are app-attest-v1's counters since the process started
// (§8), as the stats socket gives them (TrafficSnapshot.Attest): rayd
// makes raycontrol_attest_connections_total{state},
// raycontrol_attest_tagged_total{set,action} and
// raycontrol_attest_lists_mismatch_total of them. Nothing of who; a set
// is a tag of the node's, NikoTag, or "(unknown)" for any other.
type AttestStats struct {
	// Connections by state: attested, unattested, failed (attestCounts).
	Connections map[string]int64 `json:"connections"`
	// Tagged are the tagged streams by set and action: pass, refused.
	Tagged map[string]map[string]int64 `json:"tagged,omitempty"`
	// ListsMismatch are the tagged streams of confirmed connections whose
	// Niko-Lists-Version is not the node's.
	ListsMismatch int64 `json:"lists_mismatch"`
	// Mode is the mode the process enforces now (off, consider, strict),
	// from the node's settings as it last read them (AttestFile): rayd
	// tells a process that does not have them.
	Mode string `json:"mode,omitempty"`
	// Problem is why the process does not enforce the node's settings as
	// rayd last wrote them (AttestFile.Problem): no file yet, or one that
	// did not read and the settings read before stay.
	Problem string `json:"problem,omitempty"`
}

// AttestStats are the server's app-attest counters since it started.
func (s *Server) AttestStats() AttestStats {
	n := &s.att
	st := AttestStats{Connections: make(map[string]int64, attestStates), ListsMismatch: n.mismatch.Load()}
	if m, ok := s.Attest.(interface {
		ModeName() string
		Problem() string
	}); ok {
		st.Mode, st.Problem = m.ModeName(), m.Problem()
	}
	for i, name := range attestStateNames {
		st.Connections[name] = n.conns[i].Load()
	}
	if m := n.sets.Load(); m != nil {
		st.Tagged = make(map[string]map[string]int64, len(*m))
		for k, v := range *m {
			st.Tagged[k] = map[string]int64{"pass": v[0].Load(), "refused": v[1].Load()}
		}
	}
	return st
}
