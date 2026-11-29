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
// maxInFlight, measured (TestTCPCarrierMemory, linux/amd64, Go 1.27):
// 1024 connections that each sent all but the end of a packet (a bare one
// of 512 bytes, or a ClientHello that says 4096) take 6.6-8.1 MiB of Go
// heap and stacks, the clients' too. The kernel's, a connection: a page
// of buffers while the bytes wait to be read (SO_MEMINFO; none once read)
// and 3.6 KiB of slab objects (socket, inode, file, dentry, epoll entry).
// At most 16 MiB of rayspa's 64 MiB in all; 2048 would be half of it.
const (
	maxInFlight = 1024
	// reservedInFlight are kept for known sources (Gate.Known) once the
	// shared pool is full.
	reservedInFlight = maxInFlight / 4
	sharedInFlight   = maxInFlight - reservedInFlight
	// sourceInFlight caps one source, known or not.
	sourceInFlight = 4
	// prefixInFlight caps the shared pool's connections of one prefix
	// taken without asking Known; past it only known sources take more.
	prefixInFlight = 32
	// reservedPrefixInFlight caps the reserved pool's of one prefix: one
	// leaked device holds grants from up to DeviceAddrs addresses.
	reservedPrefixInFlight = 16
	// shortReadTimeout is the read deadline of a connection accepted while
	// the shared pool is more than half full.
	shortReadTimeout = time.Second
)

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
// asked only when the shared pool has no room for a stranger: it is full,
// or addr's prefix has its share of it.
func (a *admission) admit(addr netip.Addr, known func(netip.Addr) bool) (slot, refusal) {
	src, pfx := knockSource(addr), carrierPrefix(addr)
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.sources == nil {
		a.sources, a.prefixes, a.reservedPrefixes = map[netip.Prefix]int{}, map[netip.Prefix]int{}, map[netip.Prefix]int{}
	}
	if a.sources[src] >= sourceInFlight {
		return slot{}, refusedSource
	}
	s := slot{src: src, prefix: pfx, short: a.shared > sharedInFlight/2}
	switch {
	case a.shared < sharedInFlight && a.prefixes[pfx] < prefixInFlight:
		s.pool, s.inPrefix = poolShared, true
		a.shared++
		a.prefixes[pfx]++
	case known == nil || !known(addr):
		if a.shared < sharedInFlight {
			return slot{}, refusedPrefix
		}
		return slot{}, refusedShared
	case a.shared < sharedInFlight:
		s.pool = poolShared
		a.shared++
	case a.reserved < reservedInFlight && a.reservedPrefixes[pfx] < reservedPrefixInFlight:
		s.pool = poolReserved
		a.reserved++
		a.reservedPrefixes[pfx]++
	default:
		return slot{}, refusedReserved
	}
	a.sources[src]++
	return s, admitted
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
	default:
		return
	}
	if s.inPrefix {
		decrement(a.prefixes, s.prefix)
	}
	decrement(a.sources, s.src)
}

func decrement(m map[netip.Prefix]int, k netip.Prefix) {
	if m[k]--; m[k] <= 0 {
		delete(m, k)
	}
}
