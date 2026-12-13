package main

import (
	"strings"
	"testing"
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
		{"-bundle", "b", "-entry-policy", "p"},
		{"-bundle", "b", "-entry-policy", "p", "-entry-attest", "a"},
		{"-bundle", "b", "-entry-policy", "p", "-lists", "l"},
	} {
		err := cmdRelay(args)
		if err == nil || !strings.Contains(err.Error(), "-entry-policy needs") {
			t.Fatalf("relay %v: %v", args, err)
		}
	}
}

// The entry's report needs its port and certificate together, and the
// entry itself (its users file); a port out of range is refused.
func TestRelayEntryReportFlags(t *testing.T) {
	for _, args := range [][]string{
		{"-bundle", "b", "-entry-port", "20443"},
		{"-bundle", "b", "-entry-cert", "c"},
		{"-bundle", "b", "-entry-port", "20443", "-entry-cert", "c"},
		{"-bundle", "b", "-entry-users", "u", "-entry-port", "20443"},
		{"-bundle", "b", "-entry-users", "u", "-entry-cert", "c"},
		{"-bundle", "b", "-entry-users", "u", "-entry-spare", "s"},
	} {
		err := cmdRelay(args)
		if err == nil || !strings.Contains(err.Error(), "go together") {
			t.Fatalf("relay %v: %v", args, err)
		}
	}
	if err := cmdRelay([]string{"-bundle", "b", "-entry-port", "65536"}); err == nil || !strings.Contains(err.Error(), "0-65535") {
		t.Fatalf("a port past 65535: %v", err)
	}
	for _, port := range []string{"443", "80"} {
		if err := cmdRelay([]string{"-bundle", "b", "-entry-users", "u", "-entry-port", port, "-entry-cert", "c"}); err == nil || !strings.Contains(err.Error(), "cannot be 443 or 80") {
			t.Fatalf("%s: %v", port, err)
		}
	}
}
