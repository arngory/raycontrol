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
