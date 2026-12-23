package main

import (
	"encoding/pem"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/arngory/raycontrol/internal/relayentry"
)

// Class 1 at the entry needs its policy and both of the helper's sockets,
// and rayd relay writes that policy only with the helper's input and the
// lists: half of either is refused at the start, not run as an entry that
// lets nothing out without saying why.
func TestRelayEntryClass1Flags(t *testing.T) {
	base := []string{"-users", "u", "-chain", "c", "-key", "k", "-port", "1"}
	for _, extra := range [][]string{
		{"-policy", "p"},
		{"-policy", "p", "-helper", "h"},
		{"-helper", "h", "-helper-tcp", "t"},
		{"-helper-tcp", "t"},
	} {
		err := cmdRelayEntry(append(append([]string{}, base...), extra...))
		if err == nil || !strings.Contains(err.Error(), "go together") {
			t.Fatalf("relay-entry %v: %v", extra, err)
		}
	}
	for _, args := range [][]string{
		{"-bundle", "b", "-entry-conf", "c", "-entry-users", "u", "-entry-policy", "p"},
		{"-bundle", "b", "-entry-conf", "c", "-entry-users", "u", "-entry-policy", "p", "-entry-attest", "a"},
		{"-bundle", "b", "-entry-conf", "c", "-entry-users", "u", "-entry-policy", "p", "-lists", "l"},
	} {
		err := cmdRelay(args)
		if err == nil || !strings.Contains(err.Error(), "-entry-policy needs") {
			t.Fatalf("relay %v: %v", args, err)
		}
	}
}

// rayd relay takes its entry from root's settings file and brings it the
// users: one without the other is refused. A file with the entry off runs
// the relay as one without: the other flags may stay in the unit.
func TestRelayEntryConfFlags(t *testing.T) {
	dir := t.TempDir()
	chain, _, err := relayentry.NewCertificate(netip.MustParseAddr("198.51.100.20"), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	b, _ := pem.Decode(chain)
	conf := func(name string, c *relayentry.Conf) string {
		t.Helper()
		p := filepath.Join(dir, name)
		if err := relayentry.WriteConf(p, c); err != nil {
			t.Fatal(err)
		}
		return p
	}
	on := conf("on.json", &relayentry.Conf{On: true, Port: 20443, Certs: []relayentry.ConfCert{{DER: b.Bytes}}})
	off := conf("off.json", &relayentry.Conf{})
	none := filepath.Join(dir, "none")
	for _, c := range []struct {
		args []string
		want string
	}{
		{[]string{"-entry-users", "u"}, "need -entry-conf"},
		{[]string{"-entry-state", "s"}, "need -entry-conf"},
		{[]string{"-entry-conf", on}, "-entry-conf needs -entry-users"},
		{[]string{"-entry-conf", none, "-entry-users", "u"}, "no such file"},
		// Off: past the flags, to the bundle.
		{[]string{"-entry-conf", off, "-entry-users", "u", "-entry-policy", "p", "-entry-attest", "a", "-lists", "l"}, none + ".bundle"},
	} {
		err := cmdRelay(append([]string{"-bundle", none + ".bundle"}, c.args...))
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("relay %v: %v, want %q", c.args, err, c.want)
		}
	}
}

// An entry given another key than root's settings name (a key change cut
// short by a power cut: perhaps the leaked one) does not serve.
func TestRelayEntryServesCurrentOnly(t *testing.T) {
	dir := t.TempDir()
	pair := func(name string) (string, []byte) {
		t.Helper()
		chain, key, err := relayentry.NewCertificate(netip.MustParseAddr("198.51.100.20"), time.Now())
		if err != nil {
			t.Fatal(err)
		}
		p := filepath.Join(dir, name)
		if err := relayentry.WriteFile(p, append(chain, key...), 0o600); err != nil {
			t.Fatal(err)
		}
		b, _ := pem.Decode(chain)
		return p, b.Bytes
	}
	leaked, leakedDER := pair("leaked.pem")
	good, goodDER := pair("good.pem")
	conf := filepath.Join(dir, "entry.json")
	if err := relayentry.WriteConf(conf, &relayentry.Conf{On: true, Port: 20443, Certs: []relayentry.ConfCert{{DER: goodDER}},
		Revoked: []relayentry.Digest{relayentry.CertDigest(leakedDER)}}); err != nil {
		t.Fatal(err)
	}
	// A port that is taken: an entry past the check ends there.
	ln, err := net.Listen("tcp", ":0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	_, taken, _ := net.SplitHostPort(ln.Addr().String())
	args := func(p string) []string {
		return []string{"-conf", conf, "-port", taken, "-users", "u", "-chain", p, "-key", p}
	}
	if err := cmdRelayEntry(args(leaked)); err == nil || !strings.Contains(err.Error(), "not the current one") {
		t.Fatalf("the leaked key: %v", err)
	}
	if err := cmdRelayEntry(args(good)); err == nil || !strings.Contains(err.Error(), "address already in use") {
		t.Fatalf("the current key: %v", err)
	}
}

// A relay whose public address is not one to be known, or whose lists'
// directory does not work, has no lists and says why; rayd relay goes on.
func TestRelayListsNone(t *testing.T) {
	log := slog.New(slog.DiscardHandler)
	two := func() ([]net.Addr, error) {
		return []net.Addr{&net.IPNet{IP: net.IPv4(198, 51, 100, 20), Mask: net.CIDRMask(24, 32)},
			&net.IPNet{IP: net.IPv4(203, 0, 113, 9), Mask: net.CIDRMask(24, 32)}}, nil
	}
	l, why := relayLists(t.Context(), t.TempDir(), "", two, log)
	if l != nil || !strings.Contains(why, "-public-addr") || strings.Contains(why, "198.51") {
		t.Fatalf("two addresses: %v %q", l, why)
	}
	file := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if l, why := relayLists(t.Context(), filepath.Join(file, "lists"), "198.51.100.20", nil, log); l != nil || why == "" {
		t.Fatalf("no directory: %v %q", l, why)
	}
	if l, why := relayLists(t.Context(), t.TempDir(), "198.51.100.20", nil, log); l == nil || why != "" {
		t.Fatalf("lists: %v %q", l, why)
	}
}
