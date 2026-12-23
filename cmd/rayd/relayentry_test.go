package main

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"

	"github.com/arngory/raycontrol/internal/naive"
	"github.com/arngory/raycontrol/internal/relayentry"
)

// rayd relay-entry as its unit runs it: one port, TCP and UDP, under the
// exact certificate (relay-entry-v1 §4.2), with or without SNI. A password
// of the users file gets the 403 of a policy refusal with naive's Padding
// over HTTP/2 and HTTP/3 (until the attested class is wired, nothing goes
// out); another password, the site's 404. A users file older than a day
// is nobody (§6).
func TestRelayEntryProcess(t *testing.T) {
	dir := t.TempDir()
	chainPEM, keyPEM, err := relayentry.NewCertificate(netip.MustParseAddr("127.0.0.1"), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	chain, key, users := filepath.Join(dir, "entry.crt"), filepath.Join(dir, "entry.key"), filepath.Join(dir, "users.json")
	for f, b := range map[string][]byte{chain: chainPEM, key: keyPEM} {
		if err := os.WriteFile(f, b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	b, _ := json.Marshal(map[string]string{naive.HashPassword("pw"): "u5-0123456789abcdef"})
	if err := os.WriteFile(users, b, 0o600); err != nil {
		t.Fatal(err)
	}
	port := freePort(t)
	_, out := startCommand(t, "relay-entry", "-users", users, "-chain", chain, "-key", key, "-port", strconv.Itoa(port))
	deadline := time.Now().Add(10 * time.Second)
	for !strings.Contains(out.String(), "serving the relay's entry") {
		if time.Now().After(deadline) {
			t.Fatalf("not serving:\n%s", out)
		}
		time.Sleep(20 * time.Millisecond)
	}
	blk, _ := pem.Decode(chainPEM)
	exact := func(sni string, proto string) *tls.Config {
		return &tls.Config{
			InsecureSkipVerify: true, //nolint:gosec // G402: the exact certificate is checked below, as the client does
			ServerName:         sni,
			NextProtos:         []string{proto},
			CurvePreferences:   []tls.CurveID{tls.X25519MLKEM768},
			VerifyPeerCertificate: func(raw [][]byte, _ [][]*x509.Certificate) error {
				if len(raw) == 0 || !bytes.Equal(raw[0], blk.Bytes) {
					return errors.New("not the entry's certificate")
				}
				return nil
			},
		}
	}
	at := "127.0.0.1:" + strconv.Itoa(port)
	h2 := &http.Transport{ForceAttemptHTTP2: true, TLSClientConfig: exact("", "h2")}
	defer h2.CloseIdleConnections()
	h3 := &http3.Transport{TLSClientConfig: exact("", http3.NextProtoH3)}
	defer h3.Close()
	connect := func(tr http.RoundTripper, pw string) *http.Response {
		t.Helper()
		r, _ := http.NewRequestWithContext(t.Context(), http.MethodConnect, "https://"+at, nil)
		r.Host = "example.com:443"
		r.Header.Set("Padding", strings.Repeat("~", 40))
		r.Header.Set("Proxy-Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte("niko:"+pw)))
		resp, err := tr.RoundTrip(r)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		return resp
	}
	for name, tr := range map[string]http.RoundTripper{"HTTP/2": h2, "HTTP/3": h3} {
		if r := connect(tr, "pw"); r.StatusCode != http.StatusForbidden || r.Header.Get(naive.RefusedHeader) != "policy" ||
			r.Header.Get("Padding") == "" {
			t.Fatalf("%s, a user: %s %q", name, r.Status, r.Header.Get(naive.RefusedHeader))
		}
		if r := connect(tr, "nope"); r.StatusCode != http.StatusNotFound || r.Header.Get(naive.RefusedHeader) != "" {
			t.Fatalf("%s, another password: %s", name, r.Status)
		}
	}
	// With an SNI too: the one certificate.
	c, err := tls.Dial("tcp", at, exact("relay.example", "h2"))
	if err != nil {
		t.Fatalf("with an SNI: %v", err)
	}
	c.Close()

	// A day without a fresh file: nobody.
	old := time.Now().Add(-25 * time.Hour)
	if err := os.Chtimes(users, old, old); err != nil {
		t.Fatal(err)
	}
	deadline = time.Now().Add(15 * time.Second)
	for connect(h2, "pw").StatusCode != http.StatusNotFound {
		if time.Now().After(deadline) {
			t.Fatal("a users file a day old: still taken")
		}
		time.Sleep(200 * time.Millisecond)
	}
}

// connect-udp is served with the policy and the helper (§7.5): refused by
// the policy here, whose file is not written yet; without them it is not
// there, the site's 404 as for any request.
func TestRelayEntryUDP(t *testing.T) {
	dir := t.TempDir()
	chainPEM, keyPEM, err := relayentry.NewCertificate(netip.MustParseAddr("127.0.0.1"), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	at := func(name string) string { return filepath.Join(dir, name) }
	users, _ := json.Marshal(map[string]string{naive.HashPassword("pw"): "u5-0123456789abcdef"})
	for f, b := range map[string][]byte{"crt": chainPEM, "key": keyPEM, "users": users} {
		if err := os.WriteFile(at(f), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for want, args := range map[int][]string{
		http.StatusNotFound:  nil,
		http.StatusForbidden: {"-policy", at("policy"), "-helper", at("ctl"), "-helper-tcp", at("tcp")},
	} {
		port := strconv.Itoa(freePort(t))
		_, out := startCommand(t, "relay-entry", append([]string{"-users", at("users"), "-chain", at("crt"), "-key", at("key"), "-port", port}, args...)...)
		for deadline := time.Now().Add(10 * time.Second); !strings.Contains(out.String(), "serving the relay's entry"); time.Sleep(20 * time.Millisecond) {
			if time.Now().After(deadline) {
				t.Fatalf("not serving:\n%s", out)
			}
		}
		qc, err := quic.DialAddr(t.Context(), "127.0.0.1:"+port, &tls.Config{InsecureSkipVerify: true, //nolint:gosec // G402: the test's own process
			NextProtos: []string{http3.NextProtoH3}, CurvePreferences: []tls.CurveID{tls.X25519MLKEM768}}, &quic.Config{EnableDatagrams: true})
		if err != nil {
			t.Fatal(err)
		}
		rs, err := (&http3.Transport{EnableDatagrams: true}).NewClientConn(qc).OpenRequestStream(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		r, _ := http.NewRequest(http.MethodConnect, "https://entry.test/.well-known/masque/udp/%2A/%2A/", nil)
		r.Proto = naive.ConnectUDP
		for k, v := range map[string]string{"Capsule-Protocol": "?1", naive.UDPHeader: "1", "Padding": strings.Repeat("~", 40),
			"Proxy-Authorization": "Basic " + base64.StdEncoding.EncodeToString([]byte("niko:pw"))} {
			r.Header.Set(k, v)
		}
		if err := rs.SendRequestHeader(r); err != nil {
			t.Fatal(err)
		}
		resp, err := rs.ReadResponse()
		if err != nil || resp.StatusCode != want {
			t.Fatalf("connect-udp with %v: %v %v, want %d", args, resp, err, want)
		}
		_ = qc.CloseWithError(0, "")
	}
}

// freePort is a port free for TCP and UDP on loopback, for a moment.
func freePort(t *testing.T) int {
	t.Helper()
	for range 20 {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		port := ln.Addr().(*net.TCPAddr).Port
		ln.Close()
		if pc, err := net.ListenPacket("udp", ":"+strconv.Itoa(port)); err == nil {
			pc.Close()
			return port
		}
	}
	t.Fatal("no port free for TCP and UDP")
	return 0
}

// The relay's address for its country (relay-entry-v1 §7.3): the one
// public IPv4 on its interfaces, or the one root names; none or several
// and root must name it; a private or IPv6 address named is refused.
func TestRelayPublicAddr(t *testing.T) {
	ifaces := func(list ...string) func() ([]net.Addr, error) {
		return func() ([]net.Addr, error) {
			var out []net.Addr
			for _, s := range list {
				p := netip.MustParsePrefix(s)
				out = append(out, &net.IPNet{IP: p.Addr().AsSlice(), Mask: net.CIDRMask(p.Bits(), p.Addr().BitLen())})
			}
			return out, nil
		}
	}
	for _, c := range []struct {
		named string
		have  []string
		want  string
	}{
		{"", []string{"127.0.0.1/8", "10.0.0.5/24", "198.51.100.20/24", "2001:db8::1/64"}, "198.51.100.20"},
		{"", []string{"127.0.0.1/8", "10.0.0.5/24", "100.64.1.2/10"}, ""},
		{"", []string{"198.51.100.20/24", "203.0.113.9/24"}, ""},
		{"203.0.113.9", []string{"10.0.0.5/24"}, "203.0.113.9"},
		{"10.0.0.5", nil, ""},
		{"2001:db8::1", nil, ""},
		{"nonsense", nil, ""},
	} {
		got, err := relayPublicAddr(c.named, ifaces(c.have...))
		if c.want == "" && err == nil || c.want != "" && (err != nil || got.String() != c.want) {
			t.Errorf("named %q, interfaces %v: %v %v, want %q", c.named, c.have, got, err, c.want)
		}
	}
}
