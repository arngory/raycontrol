package main

import (
	"encoding/pem"
	"net/netip"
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
