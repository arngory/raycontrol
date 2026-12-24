package relayentry

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"strings"
	"sync"

	"golang.org/x/net/dns/dnsmessage"
)

// HostChain looks a name up as HostLookup does and gives the targets of
// every CNAME in the answers with the addresses (relay-entry-v1 §9.2). Go's
// resolver, with its servers, retries and TCP, does the asking; its
// answers are read here again for what it does not tell. An answer it
// threw away may add a target, never hide one: the check of a chain
// refuses more by it, not less.
func HostChain(ctx context.Context, name string) (addrs []netip.Addr, targets []string, err error) {
	return hostChain(ctx, name, (&net.Dialer{}).DialContext)
}

func hostChain(ctx context.Context, name string, dial func(ctx context.Context, network, address string) (net.Conn, error)) ([]netip.Addr, []string, error) {
	t := &tap{seen: map[string]bool{}}
	r := &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
		c, err := dial(ctx, network, address)
		if err != nil {
			return nil, err
		}
		// Go's resolver tells UDP from TCP by net.PacketConn.
		if u, ok := c.(*net.UDPConn); ok {
			return &tapUDP{u, t}, nil
		}
		return &tapTCP{Conn: c, t: t}, nil
	}}
	addrs, err := r.LookupNetIP(ctx, "ip", strings.TrimSuffix(name, ".")+".")
	if err != nil {
		return nil, nil, err
	}
	for i, a := range addrs {
		addrs[i] = a.Unmap()
	}
	targets, whole := t.targets()
	if !whole {
		return nil, nil, &net.DNSError{Err: "an answer that does not read", Name: name}
	}
	return addrs, targets, nil
}

// tap keeps the CNAME targets of the answers read through it.
type tap struct {
	mu   sync.Mutex
	seen map[string]bool
	out  []string
	bad  bool
}

func (t *tap) targets() ([]string, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.out, !t.bad
}

func (t *tap) answer(b []byte) {
	t.mu.Lock()
	defer t.mu.Unlock()
	var p dnsmessage.Parser
	if _, err := p.Start(b); err != nil {
		return // not a message: Go takes nothing of it either
	}
	if p.SkipAllQuestions() != nil {
		return
	}
	for {
		h, err := p.AnswerHeader()
		if errors.Is(err, dnsmessage.ErrSectionDone) {
			return
		}
		if err != nil {
			t.bad = true
			return
		}
		if h.Type != dnsmessage.TypeCNAME {
			if p.SkipAnswer() != nil {
				t.bad = true
				return
			}
			continue
		}
		c, err := p.CNAMEResource()
		if err != nil {
			t.bad = true
			return
		}
		if s := c.CNAME.String(); !t.seen[s] {
			t.seen[s] = true
			t.out = append(t.out, s)
		}
	}
}

type tapUDP struct {
	*net.UDPConn
	t *tap
}

func (c *tapUDP) Read(b []byte) (int, error) {
	n, err := c.UDPConn.Read(b)
	if err == nil {
		c.t.answer(b[:n])
	}
	return n, err
}

// tapTCP puts the length-prefixed messages of a stream together.
type tapTCP struct {
	net.Conn
	t   *tap
	buf []byte
}

func (c *tapTCP) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	c.buf = append(c.buf, b[:n]...)
	for len(c.buf) >= 2 {
		size := 2 + int(binary.BigEndian.Uint16(c.buf))
		if len(c.buf) < size {
			break
		}
		c.t.answer(c.buf[2:size])
		c.buf = c.buf[size:]
	}
	return n, err
}
