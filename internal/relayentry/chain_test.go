package relayentry

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"slices"
	"testing"

	"golang.org/x/net/dns/dnsmessage"
)

// chainServer answers A for any name with a chain of CNAMEs and then the
// address; over UDP cut (TC) when cut is set, whole over TCP.
func chainServer(t *testing.T, cut bool, chain ...string) func(context.Context, string, string) (net.Conn, error) {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", pc.LocalAddr().String())
	if err != nil {
		t.Skip("the port is taken over TCP")
	}
	t.Cleanup(func() { pc.Close(); ln.Close() })
	reply := func(q []byte, cut bool) []byte {
		var m dnsmessage.Message
		if m.Unpack(q) != nil || len(m.Questions) != 1 {
			return nil
		}
		m.Response, m.Truncated, m.Additionals = true, cut, nil
		if m.Questions[0].Type == dnsmessage.TypeA && !cut {
			owner := m.Questions[0].Name
			h := func(ty dnsmessage.Type) dnsmessage.ResourceHeader {
				return dnsmessage.ResourceHeader{Name: owner, Type: ty, Class: dnsmessage.ClassINET, TTL: 60}
			}
			for _, c := range chain {
				m.Answers = append(m.Answers, dnsmessage.Resource{Header: h(dnsmessage.TypeCNAME), Body: &dnsmessage.CNAMEResource{CNAME: dnsmessage.MustNewName(c)}})
				owner = dnsmessage.MustNewName(c)
			}
			m.Answers = append(m.Answers, dnsmessage.Resource{Header: h(dnsmessage.TypeA), Body: &dnsmessage.AResource{A: [4]byte{192, 0, 2, 7}}})
		}
		b, err := m.Pack()
		if err != nil {
			t.Error(err)
		}
		return b
	}
	go func() {
		b := make([]byte, 1500)
		for {
			n, from, err := pc.ReadFrom(b)
			if err != nil {
				return
			}
			_, _ = pc.WriteTo(reply(b[:n], cut), from)
		}
	}()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				var l [2]byte
				if _, err := io.ReadFull(c, l[:]); err != nil {
					return
				}
				q := make([]byte, binary.BigEndian.Uint16(l[:]))
				if _, err := io.ReadFull(c, q); err != nil {
					return
				}
				a := reply(q, false)
				_, _ = c.Write(binary.BigEndian.AppendUint16(nil, uint16(len(a)))) //nolint:gosec // G115: a test's answer
				_, _ = c.Write(a)
			}()
		}
	}()
	return func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, pc.LocalAddr().String())
	}
}

// The whole chain comes with the addresses, over UDP and over TCP after a
// cut answer.
func TestHostChain(t *testing.T) {
	for _, cut := range []bool{false, true} {
		dial := chainServer(t, cut, "a.bank.example.", "bank.edge.example.")
		addrs, targets, err := hostChain(t.Context(), "bank.example", dial)
		if err != nil || !slices.Equal(addrs, []netip.Addr{netip.MustParseAddr("192.0.2.7")}) ||
			!slices.Equal(targets, []string{"a.bank.example.", "bank.edge.example."}) {
			t.Fatalf("cut %v: %v %v %v", cut, addrs, targets, err)
		}
	}
	addrs, targets, err := hostChain(t.Context(), "bank.example.", chainServer(t, false))
	if err != nil || len(addrs) != 1 || len(targets) != 0 {
		t.Fatalf("no CNAME: %v %v %v", addrs, targets, err)
	}
}

// What does not read leaves no chain that looks whole.
func TestTapBad(t *testing.T) {
	m := dnsmessage.Message{Header: dnsmessage.Header{Response: true}, Answers: []dnsmessage.Resource{{
		Header: dnsmessage.ResourceHeader{Name: dnsmessage.MustNewName("a.example."), Type: dnsmessage.TypeCNAME, Class: dnsmessage.ClassINET},
		Body:   &dnsmessage.CNAMEResource{CNAME: dnsmessage.MustNewName("b.example.")}}}}
	b, err := m.Pack()
	if err != nil {
		t.Fatal(err)
	}
	for n, want := range map[int]int{maxTargets: maxTargets, maxTargets + 1: 1} {
		var chain []string
		for i := range n {
			chain = append(chain, string(rune('a'+i))+".example.")
		}
		_, targets, err := hostChain(t.Context(), "bank.example", chainServer(t, true, chain...))
		if err != nil || len(targets) != want {
			t.Fatalf("%d CNAMEs: %v %v", n, targets, err)
		}
	}
	p := &tap{seen: map[string]bool{}}
	p.answer(b[:len(b)-3])
	if got := p.targets(); !slices.Equal(got, []string{"."}) {
		t.Fatal("a cut answer taken for whole")
	}
}
