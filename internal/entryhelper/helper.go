package entryhelper

import (
	"context"
	"crypto/rand"
	"math"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/arngory/raycontrol/internal/entryattest"
)

const (
	// NonceLife is how long a nonce the helper gave is good, once.
	NonceLife = 30 * time.Second
	// SessionLife is a session's life from its last proof, never past its
	// key's until.
	SessionLife = 9 * time.Minute
	// maxNonces and maxSessions bound what the helper keeps: past them a
	// request is refused, the oldest nothing.
	maxNonces   = 1 << 14
	maxSessions = 1 << 16
	// maxUserNonces bounds a user's nonces not spent: a client proves one
	// at a time, and one user cannot spend the others' room (any holder of
	// the relay's password may ask, attested or not).
	maxUserNonces = 16

	// Per session (§9.3): new connections at 20 a second with a burst of
	// 200, and 1024 TCP and 256 UDP live, as a user's at naive. At the
	// entry's own 256 a new request takes the quietest one's place at once
	// (spec/conn-limit-v1.md §2) while that one's socket is still closing:
	// closingUDP is their room, or the new one would get a 429.
	connRate  = 20
	connBurst = 200
	maxTCP    = 1024
	maxUDP    = 256 + closingUDP

	closingUDP = 64
)

// Helper is the helper's state: its nonces, its sessions, and the keys
// (Verifier's index) a proof is checked against. Its zero value with
// Verifier set is usable; no proof passes before SetTarget.
type Helper struct {
	Verifier *entryattest.Verifier
	Now      func() time.Time // time.Now when nil
	// Public, Dial and ListenUDP are test seams rayd never sets:
	// naive.Public, the exit's policy on a destination, a dialer with
	// DialTimeout, and naive.ListenUDP.
	Public    func(netip.Addr) bool
	Dial      func(ctx context.Context, network, address string) (net.Conn, error)
	ListenUDP func(ctx context.Context) (*net.UDPConn, error)

	mu sync.Mutex
	// nodeID is the relay's node_id: the proof signs it (app-attest-v1
	// §4.2), so a proof made for the exit or another relay is not one
	// here. bindings are the entry's certificate sets': current, previous.
	nodeID     [16]byte
	bindings   [][32]byte
	nonces     map[[NonceIDSize]byte]nonce
	userNonces map[uint64]int // a user's nonces not spent
	sessions   map[[HandleSize]byte]*Session
}

type nonce struct {
	value [NonceSize]byte
	user  uint64
	until time.Time
}

// Session is a proof that passed: whose, by which key, until when, and
// the connections it carries.
type Session struct {
	Handle [HandleSize]byte
	User   int64
	Key    [32]byte
	Until  time.Time

	tokens float64 // the new connections' bucket
	filled time.Time
	tcp    int
	udp    int
	closed bool
	done   chan struct{} // closed when the session ends: its connections close
}

func (h *Helper) now() time.Time {
	if h.Now != nil {
		return h.Now()
	}
	return time.Now()
}

// SetTarget is what a proof signs here: the relay's node_id, and one of
// the bindings of the entry's current certificate set and the previous
// one (§9.3, step 4), never one with a leaked certificate (rayd relay
// drops it at once). A zero node_id or no binding: no proof passes.
func (h *Helper) SetTarget(nodeID [16]byte, b [][32]byte) {
	h.mu.Lock()
	h.nodeID, h.bindings = nodeID, append([][32]byte(nil), b...)
	h.mu.Unlock()
}

// Nonce gives a nonce to a user of the entry, good once for NonceLife and
// for that user's proof only; ok false when the user holds
// maxUserNonces unspent, or the helper maxNonces.
func (h *Helper) Nonce(user uint64) (id [NonceIDSize]byte, value [NonceSize]byte, ok bool) {
	now := h.now()
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.nonces == nil {
		h.nonces = map[[NonceIDSize]byte]nonce{}
		h.userNonces = map[uint64]int{}
	}
	if h.userNonces[user] >= maxUserNonces || len(h.nonces) >= maxNonces {
		for k, n := range h.nonces {
			if !now.Before(n.until) {
				h.spendLocked(k, n)
			}
		}
		if h.userNonces[user] >= maxUserNonces || len(h.nonces) >= maxNonces {
			return id, value, false
		}
	}
	_, _ = rand.Read(id[:])
	_, _ = rand.Read(value[:])
	h.nonces[id] = nonce{value: value, user: user, until: now.Add(NonceLife)}
	h.userNonces[user]++
	return id, value, true
}

// spendLocked forgets a nonce; h.mu held.
func (h *Helper) spendLocked(id [NonceIDSize]byte, n nonce) {
	delete(h.nonces, id)
	if h.userNonces[n.user]--; h.userNonces[n.user] <= 0 {
		delete(h.userNonces, n.user)
	}
}

// Prove checks a proof (§9.3, step 4) and opens or extends a session: the
// nonce the helper's, given to this user, fresh, spent now; the key live in the index for
// this user; the signature good over the relay's node_id and one of the
// bindings. A live handle of the same user is extended (its connections
// with it); another handle, or none, opens a new session.
func (h *Helper) Prove(p *Proof) ([HandleSize]byte, byte) {
	now := h.now()
	var zero [HandleSize]byte
	h.mu.Lock()
	n, ok := h.nonces[p.NonceID]
	if ok {
		h.spendLocked(p.NonceID, n)
	}
	nodeID, bindings := h.nodeID, h.bindings
	h.mu.Unlock()
	if !ok || !now.Before(n.until) || n.user != p.User {
		return zero, RefNonce
	}
	if p.User == 0 || p.User > math.MaxInt64 || h.Verifier == nil {
		return zero, RefUnknownKey
	}
	user := int64(p.User)
	k := h.Verifier.Lookup(user, p.KeyID)
	if k == nil {
		return zero, RefUnknownKey
	}
	good := false
	for _, b := range bindings {
		if nodeID != [16]byte{} && k.Key.Verify(n.value, nodeID, b, p.Sig) {
			good = true
			break
		}
	}
	if !good {
		return zero, RefSignature
	}
	until := now.Add(SessionLife)
	if k.Until.Before(until) {
		until = k.Until
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.sessions == nil {
		h.sessions = map[[HandleSize]byte]*Session{}
	}
	if s, ok := h.sessions[p.Handle]; ok && p.Handle != zero && s.User == user && !s.closed && now.Before(s.Until) {
		s.Key, s.Until = p.KeyID, until
		return s.Handle, OK
	}
	if len(h.sessions) >= maxSessions {
		h.pruneLocked(now)
		if len(h.sessions) >= maxSessions {
			return zero, RefLimit
		}
	}
	s := &Session{User: user, Key: p.KeyID, Until: until, tokens: connBurst, filled: now, done: make(chan struct{})}
	_, _ = rand.Read(s.Handle[:])
	h.sessions[s.Handle] = s
	return s.Handle, OK
}

// pruneLocked ends the sessions past their time; h.mu held.
func (h *Helper) pruneLocked(now time.Time) {
	for k, s := range h.sessions {
		if !now.Before(s.Until) {
			h.endLocked(k, s)
		}
	}
}

func (h *Helper) endLocked(k [HandleSize]byte, s *Session) {
	if !s.closed {
		s.closed = true
		close(s.done)
	}
	delete(h.sessions, k)
}

// Prune ends the sessions past their time, and those of keys no longer
// live (a key gone from the exit's feed, revoked, past its week): their
// connections close at once (§9.3).
func (h *Helper) Prune() {
	now := h.now()
	h.mu.Lock()
	defer h.mu.Unlock()
	for k, s := range h.sessions {
		if !now.Before(s.Until) || h.Verifier == nil || h.Verifier.Lookup(s.User, s.Key) == nil {
			h.endLocked(k, s)
		}
	}
}

// Open takes a new connection of a session (request 3, before the dial):
// RefNoSession for none live, RefLimit past the session's rate or its
// live connections. The connection is the session's until Close; done
// closes when the session ends.
func (h *Helper) Open(handle [HandleSize]byte, udp bool) (done <-chan struct{}, code byte) {
	now := h.now()
	h.mu.Lock()
	defer h.mu.Unlock()
	s, ok := h.sessions[handle]
	if !ok || s.closed || !now.Before(s.Until) {
		if ok {
			h.endLocked(handle, s)
		}
		return nil, RefNoSession
	}
	s.tokens = min(connBurst, s.tokens+now.Sub(s.filled).Seconds()*connRate)
	s.filled = now
	if s.tokens < 1 || udp && s.udp >= maxUDP || !udp && s.tcp >= maxTCP {
		return nil, RefLimit
	}
	s.tokens--
	if udp {
		s.udp++
	} else {
		s.tcp++
	}
	return s.done, OK
}

// Close gives a connection of a session back.
func (h *Helper) Close(handle [HandleSize]byte, udp bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	s, ok := h.sessions[handle]
	if !ok {
		return
	}
	if udp && s.udp > 0 {
		s.udp--
	} else if !udp && s.tcp > 0 {
		s.tcp--
	}
}

// Handle answers one control message (types 1 and 2); nil: the message
// does not read, and the connection closes without an answer.
func (h *Helper) Handle(msg []byte) []byte {
	typ, p, err := ParseRequest(msg)
	if err != nil {
		return nil
	}
	switch typ {
	case TypeNonce:
		id, v, ok := h.Nonce(p.User)
		if !ok {
			return []byte{RefLimit}
		}
		return nonceAnswer(id, v)
	case TypeProof:
		handle, code := h.Prove(p)
		if code != OK {
			return []byte{code}
		}
		return proofAnswer(handle)
	}
	return nil
}

// live is how many connections of a kind a session holds (tests).
func (h *Helper) live(handle [HandleSize]byte, udp bool) int {
	h.mu.Lock()
	defer h.mu.Unlock()
	s, ok := h.sessions[handle]
	switch {
	case !ok:
		return 0
	case udp:
		return s.udp
	}
	return s.tcp
}
