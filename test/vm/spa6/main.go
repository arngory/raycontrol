// Command spa6 is the knock side of test/vm/spa6.sh: SPA packets that
// rayctl knock never sends, for a throwaway node of the VM bench
// (test/vm/README.md), over IPv6 inside the node, from a network namespace
// of its own on a veth pair in fd00:7263::/64.
//
//	spa6 -bundle FILE -to ADDR [-src ADDR] [-carrier udp|tcp|tls]
//	     [-age DUR] [-dst ADDR | -v2] [-ttl DUR] [-wrong-key] [-again SRC]
//
// One packet of the device in FILE (a rcdev1 bundle), to the SPA port of
// the current slot at ADDR, from SRC when given: its time -age in the
// past, sealed for -dst (v3; ADDR by default) or with no destination
// (-v2), with a random key in place of the device's (-wrong-key). -again
// sends the same bytes once more from another source: a replay. Every
// address is in fd00:7263::/64: the packets go nowhere else. It prints
// what it sent, never a key.
package main

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strings"
	"time"

	"github.com/arngory/raycontrol/internal/node"
	"github.com/arngory/raycontrol/internal/spa"
)

// bench6 is the test's network: no peer outside it.
var bench6 = netip.MustParsePrefix("fd00:7263::/64")

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "spa6:", err)
		os.Exit(1)
	}
}

func addr(name, s string, need bool) (netip.Addr, error) {
	if s == "" && !need {
		return netip.Addr{}, nil
	}
	a, err := netip.ParseAddr(s)
	if err != nil {
		return a, fmt.Errorf("-%s: %w", name, err)
	}
	if !bench6.Contains(a) {
		return a, fmt.Errorf("-%s %s is not in %s", name, a, bench6)
	}
	return a, nil
}

func run() error {
	fs := flag.NewFlagSet("spa6", flag.ExitOnError)
	bundle := fs.String("bundle", "", "the device's rcdev1 bundle, a file")
	toS := fs.String("to", "", "the node's address")
	srcS := fs.String("src", "", "the source address (default: the kernel's choice)")
	carrier := fs.String("carrier", "udp", "udp, tcp (bare TCP) or tls (a TLS ClientHello)")
	age := fs.Duration("age", 0, "the packet's time this long before now")
	dstS := fs.String("dst", "", "the destination sealed in a v3 packet (default: -to)")
	v2 := fs.Bool("v2", false, "a v2 packet: no destination")
	ttl := fs.Duration("ttl", 0, "the TTL asked for (0: the node's default)")
	wrong := fs.Bool("wrong-key", false, "seal with a random key, not the device's")
	againS := fs.String("again", "", "send the same bytes once more from this source")
	fs.Parse(os.Args[1:])
	if fs.NArg() != 0 || *bundle == "" || (*v2 && *dstS != "") {
		fs.Usage()
		os.Exit(2)
	}
	to, err := addr("to", *toS, true)
	if err != nil {
		return err
	}
	src, err := addr("src", *srcS, false)
	if err != nil {
		return err
	}
	again, err := addr("again", *againS, false)
	if err != nil {
		return err
	}
	dst := to
	if *dstS != "" {
		// Any address: a packet for another node's is the point.
		if dst, err = netip.ParseAddr(*dstS); err != nil {
			return fmt.Errorf("-dst: %w", err)
		}
	}
	if *v2 {
		dst = netip.Addr{}
	}

	raw, err := os.ReadFile(*bundle)
	if err != nil {
		return err
	}
	b, err := node.DecodeBundle(strings.TrimSpace(string(raw)))
	if err != nil {
		return err
	}
	params, err := b.SPA.Params()
	if err != nil {
		return err
	}
	k, err := hex.DecodeString(b.DeviceKey)
	if err != nil || len(k) != spa.KeySize {
		return errors.New("bad device key in the bundle")
	}
	key := [spa.KeySize]byte(k)
	if *wrong {
		rand.Read(key[:])
	}
	now := time.Now()
	port := params.Port(params.Slot(now))
	pkt, err := spa.SealRandom(params, key, spa.Request{Time: now.Add(-*age), TTL: *ttl, Dst: dst})
	if err != nil {
		return err
	}
	if *carrier == "tls" {
		if pkt, err = spa.TLSCarrierFor(pkt, ""); err != nil {
			return err
		}
	}
	froms := []netip.Addr{src} // the kernel's choice when src is not given
	if again.IsValid() {
		froms = append(froms, again)
	}
	for _, from := range froms {
		if err := send(*carrier, from, netip.AddrPortFrom(to, port), pkt); err != nil {
			return err
		}
		fmt.Printf("sent %d bytes over %s to [%s]:%d from %s\n", len(pkt), *carrier, to, port, orKernel(from))
	}
	return nil
}

func orKernel(a netip.Addr) string {
	if a.IsValid() {
		return a.String()
	}
	return "the kernel's source"
}

// send sends pkt as rayctl's sendSPA does: a datagram, or the first data
// of a TCP connection closed right after.
func send(carrier string, from netip.Addr, to netip.AddrPort, pkt []byte) error {
	d := net.Dialer{Timeout: 3 * time.Second}
	network := "udp6"
	switch carrier {
	case "udp":
		if from.IsValid() {
			d.LocalAddr = &net.UDPAddr{IP: from.AsSlice()}
		}
	case "tcp", "tls":
		network = "tcp6"
		if from.IsValid() {
			d.LocalAddr = &net.TCPAddr{IP: from.AsSlice()}
		}
	default:
		return fmt.Errorf("no carrier %q", carrier)
	}
	c, err := d.Dial(network, to.String())
	if err != nil {
		return err
	}
	defer c.Close()
	_, err = c.Write(pkt)
	return err
}
