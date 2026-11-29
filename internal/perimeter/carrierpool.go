package perimeter

import (
	"net/netip"
	"sync"
	"time"
)

// The TCP carrier's connections in flight (spa-v2 §10). The firewall's
// limit on SYNs is no bound: its sets fill up and then do not match, so
// only these caps hold, taken at accept before anything is read. A source
// is an IPv4 address or an IPv6 /64 (knockSource), a prefix an IPv4 /24
// or an IPv6 /48 (carrierPrefix).
//
// maxInFlight is set by a bound, arithmetic, not by the measurement. A
// connection holds at most: its receive buffer, 16 KiB (carrierRcvBuf
// doubled), in order or out of it (a gap at the first byte keeps what
// follows unreadable until the deadline); one whole skb past it, as the
// kernel checks the allocated size (truesize) before it queues: a GRO skb
// of the 8 KiB window, up to ~25 KiB on real NICs that give each frame a
// page of its own; ~4 KiB of page rounding; 3.6 KiB of slab objects
// (socket, inode, file, dentry, epoll entry); some 8 KiB of Go stack and
// buffer. About 57 KiB: 29 MiB of rayspa's 64 MiB for 512, 57 MiB for
// 1024.
// Measured (TestTCPCarrierMemory, TestTCPCarrierGap; linux/amd64, Go
// 1.27, loopback), a connection: Go 6.5-8.1 KiB, the test's client side
// in it, with nothing unread (a bare 512 bytes, a ClientHello that says
// 4096); 12 KiB of buffers by SO_MEMINFO with a gap (68 KiB on a default
// socket, whose window is 128 KiB).
const (
	maxInFlight = 512
	// reservedInFlight are kept for known sources (Gate.Known) once the
	// shared pool is full.
	reservedInFlight = maxInFlight / 4
	sharedInFlight   = maxInFlight - reservedInFlight
	// sourceInFlight caps one source, known or not.
	sourceInFlight = 4
	// prefixInFlight caps the shared pool's connections of one prefix
	// taken without asking Known; past it only known sources take more.
	prefixInFlight = 32
	// reservedPrefixInFlight and reservedDeviceInFlight cap the reserved
	// pool's of one prefix and of one device: a leaked device holds grants
	// from up to DeviceAddrs addresses, in as many prefixes.
	reservedPrefixInFlight = 16
	reservedDeviceInFlight = 8
)

// shortReadTimeout is the read deadline of a connection accepted while the
// shared pool is more than half full (a variable for the tests).
var shortReadTimeout = time.Second

type pool uint8

const (
	poolShared pool = iota + 1
	poolReserved
)

// refusal is why a connection was refused at accept; zero: it was not.
type refusal uint8

const (
	admitted refusal = iota
	refusedSource
	refusedPrefix
	refusedShared
	refusedReserved
)

// slot is what one connection took, released as it was taken: a source
// that becomes known or stops being known meanwhile changes nothing.
type slot struct {
	src, prefix netip.Prefix
	device      uint64 // the reserved pool's: whose share it took
	pool        pool
	inPrefix    bool // counted in prefixes
	short       bool // accepted with the shared pool more than half full
}

// admission counts the carrier's connections in flight. Its maps hold
// only entries above zero, so no more than maxInFlight each.
type admission struct {
	mu               sync.Mutex
	shared, reserved int
	sources          map[netip.Prefix]int
	prefixes         map[netip.Prefix]int // the shared pool's, under prefixInFlight
	reservedPrefixes map[netip.Prefix]int
	reservedDevices  map[uint64]int
}

// carrierPrefix is the prefix src's connections are capped by: an IPv4
// /24, an IPv6 /48.
func carrierPrefix(src netip.Addr) netip.Prefix {
	src = src.Unmap()
	bits := 48
	if src.Is4() {
		bits = 24
	}
	p, _ := src.Prefix(bits)
	return p
}

// admit takes a slot for a connection from addr, or says why not. known is
// asked only when the shared pool has no room for a stranger (it is full,
// or addr's prefix has its share of it), and without a's lock, which all
// the ports share; what it answers is taken against the counts as they
// are then.
func (a *admission) admit(addr netip.Addr, known func(netip.Addr) (uint64, bool)) (slot, refusal) {
	src, pfx := knockSource(addr), carrierPrefix(addr)
	a.mu.Lock()
	s, why, ask := a.takeLocked(src, pfx, nil)
	a.mu.Unlock()
	if !ask {
		return s, why
	}
	var k knownAs
	if known != nil {
		k.device, k.ok = known(addr)
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	s, why, _ = a.takeLocked(src, pfx, &k)
	return s, why
}

// knownAs is what Known said of a source.
type knownAs struct {
	device uint64
	ok     bool
}

// takeLocked takes a slot for src of pfx; with k nil, only as a stranger,
// or ask: k is needed.
func (a *admission) takeLocked(src, pfx netip.Prefix, k *knownAs) (s slot, why refusal, ask bool) {
	if a.sources == nil {
		a.sources, a.prefixes, a.reservedPrefixes = map[netip.Prefix]int{}, map[netip.Prefix]int{}, map[netip.Prefix]int{}
		a.reservedDevices = map[uint64]int{}
	}
	if a.sources[src] >= sourceInFlight {
		return slot{}, refusedSource, false
	}
	s = slot{src: src, prefix: pfx, short: a.shared > sharedInFlight/2}
	switch {
	case a.shared < sharedInFlight && a.prefixes[pfx] < prefixInFlight:
		s.pool, s.inPrefix = poolShared, true
		a.shared++
		a.prefixes[pfx]++
	case k == nil:
		return slot{}, admitted, true
	case !k.ok:
		if a.shared < sharedInFlight {
			return slot{}, refusedPrefix, false
		}
		return slot{}, refusedShared, false
	case a.shared < sharedInFlight:
		s.pool = poolShared
		a.shared++
	case a.reserved < reservedInFlight && a.reservedPrefixes[pfx] < reservedPrefixInFlight &&
		a.reservedDevices[k.device] < reservedDeviceInFlight:
		s.pool, s.device = poolReserved, k.device
		a.reserved++
		a.reservedPrefixes[pfx]++
		a.reservedDevices[k.device]++
	default:
		return slot{}, refusedReserved, false
	}
	a.sources[src]++
	return s, admitted, false
}

// release gives back what s took.
func (a *admission) release(s slot) {
	a.mu.Lock()
	defer a.mu.Unlock()
	switch s.pool {
	case poolShared:
		a.shared--
	case poolReserved:
		a.reserved--
		decrement(a.reservedPrefixes, s.prefix)
		decrement(a.reservedDevices, s.device)
	default:
		return
	}
	if s.inPrefix {
		decrement(a.prefixes, s.prefix)
	}
	decrement(a.sources, s.src)
}

func decrement[K comparable](m map[K]int, k K) {
	if m[k]--; m[k] <= 0 {
		delete(m, k)
	}
}
