package relayentry

import (
	"context"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/arngory/raycontrol/internal/naive"
)

func connect(host, tag string) *http.Request {
	r := &http.Request{Method: http.MethodConnect, Host: host, Header: http.Header{}, Proto: "HTTP/2.0"}
	if tag != "" {
		r.Header.Set(naive.AppSetHeader, tag)
	}
	return r
}

func policyFile(t *testing.T, p *Policy) *PolicyFile {
	t.Helper()
	f := &PolicyFile{Path: filepath.Join(t.TempDir(), "policy.json")}
	if p != nil {
		if err := WritePolicy(f.Path, p); err != nil {
			t.Fatal(err)
		}
	}
	f.Load()
	return f
}

// The entry's gate (plan §2.5, v0.37.6: class 1 only): a confirmed
// connection's stream whose tag is an inside-only set of the relay's
// country, and in strict in the exit's allow list too, goes on; an
// unconfirmed one with a tag is refused attest-required in any mode on;
// anything else is refused by policy: the mode off, what would be class
// 2, and an untagged stream under deny or strict too (attest comes with
// class 2, v0.37.7). connect-udp as a CONNECT; not naive's own names.
func TestPolicyGate(t *testing.T) {
	base := Policy{Country: "zz", ListsVersion: 7, InsideOnly: []string{"zz-bank", "zz-gov"}, Allow: []string{"zz-bank", "other"}}
	with := func(mode string, deny bool) *Policy {
		p := base
		p.Mode, p.UnattestedDeny = mode, deny
		return &p
	}
	udp := connect("dest.example:443", "zz-bank")
	udp.Proto = naive.ConnectUDP
	udpPlain := connect("dest.example:443", "")
	udpPlain.Proto = naive.ConnectUDP
	get := connect("dest.example:443", "zz-bank")
	get.Method = http.MethodGet
	type tc struct {
		r         *http.Request
		confirmed bool
		want      string
	}
	cases := map[string]struct {
		p     *Policy
		cases map[string]tc
	}{
		"no file": {nil, map[string]tc{
			"class 1 shape": {connect("dest.example:443", "zz-bank"), true, naive.RefusedPolicy},
		}},
		"off": {with("", false), map[string]tc{
			"class 1 shape": {connect("dest.example:443", "zz-bank"), true, naive.RefusedPolicy},
			"untagged":      {connect("dest.example:443", ""), false, naive.RefusedPolicy},
		}},
		"consider": {with("consider", false), map[string]tc{
			"class 1":                {connect("dest.example:443", "zz-bank"), true, ""},
			"class 1, not allowed":   {connect("dest.example:443", "zz-gov"), true, ""},
			"by address":             {connect("192.0.2.1:443", "zz-bank"), true, ""},
			"unconfirmed, tagged":    {connect("dest.example:443", "zz-bank"), false, naive.RefusedAttestRequired},
			"unconfirmed, other tag": {connect("dest.example:443", "yy-bank"), false, naive.RefusedAttestRequired},
			"unconfirmed, untagged":  {connect("dest.example:443", ""), false, naive.RefusedPolicy},
			"confirmed, untagged":    {connect("dest.example:443", ""), true, naive.RefusedPolicy},
			"confirmed, other tag":   {connect("dest.example:443", "other"), true, naive.RefusedPolicy},
			"niko":                   {connect("dest.example:443", naive.NikoTag), true, naive.RefusedPolicy},
			"connect-udp":            {udp, true, ""},
			"unconfirmed, UDP":       {udp, false, naive.RefusedAttestRequired},
			"connect-udp, untagged":  {udpPlain, true, naive.RefusedPolicy},
			"not CONNECT":            {get, true, naive.RefusedPolicy},
			"UDP over TCP":           {connect(naive.UoTName+":443", "zz-bank"), true, naive.RefusedPolicy},
			"ICMP":                   {connect(naive.ICMPName+":0", "zz-bank"), true, naive.RefusedPolicy},
			"an .arpa name":          {connect("X.Niko.ARPA.:443", "zz-bank"), true, naive.RefusedPolicy},
			"no port":                {connect("dest.example", "zz-bank"), true, naive.RefusedPolicy},
		}},
		"consider + deny": {with("consider", true), map[string]tc{
			"class 1":               {connect("dest.example:443", "zz-bank"), true, ""},
			"unconfirmed, untagged": {connect("dest.example:443", ""), false, naive.RefusedPolicy},
			"unconfirmed, tagged":   {connect("dest.example:443", "zz-bank"), false, naive.RefusedAttestRequired},
		}},
		"strict": {with("strict", false), map[string]tc{
			"class 1, allowed":      {connect("dest.example:443", "zz-bank"), true, ""},
			"class 1, not allowed":  {connect("dest.example:443", "zz-gov"), true, naive.RefusedPolicy},
			"connect-udp, allowed":  {udp, true, ""},
			"allowed, not inside":   {connect("dest.example:443", "other"), true, naive.RefusedPolicy},
			"unconfirmed, untagged": {connect("dest.example:443", ""), false, naive.RefusedPolicy},
			"unconfirmed, tagged":   {connect("dest.example:443", "zz-bank"), false, naive.RefusedAttestRequired},
		}},
		"no country": {&Policy{Mode: "consider"}, map[string]tc{
			"tagged": {connect("dest.example:443", "zz-bank"), true, naive.RefusedPolicy},
		}},
	}
	for name, m := range cases {
		f := policyFile(t, m.p)
		for cname, c := range m.cases {
			if got := f.Gate(c.r, "u5", c.confirmed); got != c.want {
				t.Errorf("%s, %s: %q, want %q", name, cname, got, c.want)
			}
		}
	}
}

// The file as rayd relay writes it: the mode and the lists' version; no
// file is off, with the reason; a file that does not read, or names a
// mode or version the entry does not know, keeps what was read before.
// Nobody is exempt, and the entry knows no key.
func TestPolicyFile(t *testing.T) {
	f := policyFile(t, nil)
	if f.Mode().On || f.ModeName() != "off" || !strings.Contains(f.Problem(), "the mode is off here") {
		t.Fatalf("no file: %+v %q %q", f.Mode(), f.ModeName(), f.Problem())
	}
	if err := WritePolicy(f.Path, &Policy{Mode: "consider", UnattestedDeny: true, ListsVersion: 7, InsideOnly: []string{"zz-bank"}}); err != nil {
		t.Fatal(err)
	}
	f.Load()
	if m := f.Mode(); !m.On || !m.Deny || m.Strict || f.ModeName() != "consider" || f.ListsVersion() != 7 || f.Problem() != "" {
		t.Fatalf("consider: %+v %q %d %q", m, f.ModeName(), f.ListsVersion(), f.Problem())
	}
	if _, known := f.Enforce("zz-bank"); !known {
		t.Fatal("an inside-only tag unknown")
	}
	if f.Exempt(5) || f.Allowed("zz-bank") || f.Bindings() != nil || f.NodeID() != ([16]byte{}) {
		t.Fatal("the entry exempts, allows outside strict's list, or has proofs of its own")
	}
	if k, ok := f.Key(5, [32]byte{}); k != nil || ok {
		t.Fatal("the entry knows a key")
	}
	if st, err := os.Stat(f.Path); err != nil || st.Mode().Perm() != 0o640 {
		t.Fatalf("the file's mode: %v %v", st, err)
	}
	for name, b := range map[string]string{
		"not JSON":      "{",
		"version":       `{"v":2,"mode":"strict"}`,
		"unknown mode":  `{"v":1,"mode":"open"}`,
		"too many tags": `{"v":1,"mode":"consider","inside_only":[` + strings.Repeat(`"a",`, maxPolicyTags) + `"a"]}`,
	} {
		if err := os.WriteFile(f.Path, []byte(b), 0o600); err != nil {
			t.Fatal(err)
		}
		f.Load()
		if f.ModeName() != "consider" || !strings.Contains(f.Problem(), "the policy read before stays") {
			t.Fatalf("%s: %q %q", name, f.ModeName(), f.Problem())
		}
	}
	if err := WritePolicy(f.Path, &Policy{Mode: "strict"}); err != nil {
		t.Fatal(err)
	}
	f.Load()
	if m := f.Mode(); !m.Strict || !m.Deny || f.Problem() != "" {
		t.Fatalf("strict: %+v %q", m, f.Problem())
	}
	if err := os.Remove(f.Path); err != nil {
		t.Fatal(err)
	}
	f.Load()
	if f.ModeName() != "strict" || f.Problem() == "" {
		t.Fatal("the file gone: the policy read before stays, and it is said")
	}
}

// An address is itself, unmapped, with no query.
func TestHostLookup(t *testing.T) {
	for _, in := range []string{"192.0.2.1", "::ffff:192.0.2.1"} {
		got, err := HostLookup(context.Background(), in)
		if err != nil || len(got) != 1 || got[0] != netip.MustParseAddr("192.0.2.1") {
			t.Fatalf("%s: %v %v", in, got, err)
		}
	}
}
