package api_test

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/arngory/raycontrol/internal/attest"
	"github.com/arngory/raycontrol/internal/attest/attesttest"
	"github.com/arngory/raycontrol/internal/entryhelper"
	"github.com/arngory/raycontrol/internal/naive"
	"github.com/arngory/raycontrol/internal/node"
	"github.com/arngory/raycontrol/internal/provision"
	"github.com/arngory/raycontrol/internal/spa"
)

// TestRelayEntryE2ERole plays a part of the relay's entry in
// test/relay/e2e.sh (relay-entry-v1; plan A4, the process e2e), with the
// real rayd relay, relay-entry and relay-entry-sock on the relay, chosen
// by RAYCONTROL_RELAY_E2E_ROLE:
//   - entry-client: the entry's port is closed before a knock; after a
//     knock with K_relay naming the entry's scope, under the entry's exact
//     certificate, an untagged stream of an unconfirmed connection is
//     refused policy (v0.37.6 carries class 1 only: "attest" comes with
//     class 2), a tagged one attest-required, and a proof by a key the exit
//     never named is 0x01 from the helper; the same over HTTP/3, for
//     connect-udp;
//   - helper-peer: on the relay, a helper answering another UID than this
//     process's gives it no nonce.
//
// Only what holds without test roots: class 1 itself needs a chain under
// Google's roots, so it is TestRelayEntryClass1E2E's, in one process.
func TestRelayEntryE2ERole(t *testing.T) {
	dir := os.Getenv("RAYCONTROL_RELAY_DIR")
	switch os.Getenv("RAYCONTROL_RELAY_E2E_ROLE") {
	case "entry-client":
		entryClientRole(t, dir, os.Getenv("RAYCONTROL_RELAY_ADDR"), os.Getenv("RAYCONTROL_RELAY_ENTRY_PORT"))
	case "helper-peer":
		if _, _, ok := (&entryhelper.Client{Path: os.Getenv("RAYCONTROL_RELAY_HELPER")}).Nonce(1); ok {
			t.Fatal("a nonce from a helper that answers another UID")
		}
		fmt.Println("helper-peer: no nonce for a peer not the entry's UID")
	default:
		t.Skip("run by test/relay/e2e.sh")
	}
}

// entryE2E is what the exit leaves for the client (api's relayE2E).
type entryE2E struct {
	Relay         node.SPAParams `json:"relay"`
	ExitNode      string         `json:"exit_node"`
	DeviceKey     string         `json:"device_key"`
	EntryPassword string         `json:"entry_password"`
}

func entryClientRole(t *testing.T, dir, relay, port string) {
	b, err := os.ReadFile(filepath.Join(dir, "client.json"))
	if err != nil {
		t.Fatal(err)
	}
	var c entryE2E
	if err := json.Unmarshal(b, &c); err != nil || c.EntryPassword == "" {
		t.Fatalf("client.json: %v, entry password %t", err, c.EntryPassword != "")
	}
	params, err := c.Relay.Params()
	if err != nil {
		t.Fatal(err)
	}
	var devKey [spa.KeySize]byte
	var exitNode [spa.NodeIDSize]byte
	k, _ := hex.DecodeString(c.DeviceKey)
	n, _ := hex.DecodeString(c.ExitNode)
	copy(devKey[:], k)
	copy(exitNode[:], n)
	kRelay := spa.RelayKey(devKey, exitNode, params.NodeID, "r1")
	addr := net.JoinHostPort(relay, port)

	open := func() bool {
		conn, err := net.DialTimeout("tcp", addr, time.Second)
		if err == nil {
			conn.Close()
		}
		return err == nil
	}
	if open() {
		t.Fatal("the entry's port open before a knock")
	}
	// The entry's scope, as relays[].local.svc names it.
	p, _ := strconv.ParseUint(port, 10, 16)
	knock := func() {
		pkt, err := spa.SealRandom(params, kRelay, spa.Request{Time: time.Now(), Scope: []uint16{provision.RelayEntrySvc}})
		if err != nil {
			t.Fatal(err)
		}
		u, err := net.Dial("udp", net.JoinHostPort(relay, strconv.Itoa(int(params.Port(params.Slot(time.Now()))))))
		if err != nil {
			t.Fatal(err)
		}
		_, _ = u.Write(pkt)
		u.Close()
	}
	for i := 0; ; i++ {
		knock()
		time.Sleep(500 * time.Millisecond)
		if open() {
			break
		}
		if i == 40 {
			t.Fatalf("the entry's port %d closed after knocks with K_relay for 20 s", p)
		}
	}

	cb, err := os.ReadFile(filepath.Join(dir, "entry.pem"))
	if err != nil {
		t.Fatal(err)
	}
	blk, _ := pem.Decode(cb)
	if blk == nil {
		t.Fatal("entry.pem: no PEM")
	}
	leaf, err := x509.ParseCertificate(blk.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(leaf)
	if len(leaf.IPAddresses) != 1 {
		t.Fatalf("the entry's certificate names %v", leaf.IPAddresses)
	}
	// Clients trust the certificate's DER exactly, not its name: here the
	// relay's address the exit knows, the test's client network another.
	e := &entryClient{t: t, url: "https://" + addr, node: params.NodeID, binding: certBinding(t, blk.Bytes),
		tr: &http.Transport{ForceAttemptHTTP2: true, TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS13,
			ServerName: leaf.IPAddresses[0].String(), CurvePreferences: []tls.CurveID{tls.X25519MLKEM768}}}}
	t.Cleanup(e.tr.CloseIdleConnections)
	// The exit, a destination the helper would dial: nothing gets that far.
	target := net.JoinHostPort(os.Getenv("RAYCONTROL_RELAY_EXIT"), "8081")
	refused := func(what, tag, want string) {
		t.Helper()
		resp, _ := e.connect(target, c.EntryPassword, tag)
		if resp.StatusCode != http.StatusForbidden || resp.Header.Get(naive.RefusedHeader) != want {
			t.Fatalf("%s: %s %q, want 403 %q", what, resp.Status, resp.Header.Get(naive.RefusedHeader), want)
		}
	}
	refused("an untagged stream, unconfirmed", "", naive.RefusedPolicy)
	refused("a tagged stream, unconfirmed", "yy-inside-only", naive.RefusedAttestRequired)
	if got := e.prove(c.EntryPassword, attesttest.NewDevice()); got != attest.StatusUnknownKey {
		t.Fatalf("a proof by a key the exit never named: %#x", got)
	}
	refused("a tagged stream after the proof that failed", "yy-inside-only", naive.RefusedAttestRequired)
	// The same knock opened the port's UDP: HTTP/3, and connect-udp there.
	q := dialEntryQUIC(t, addr, &tls.Config{RootCAs: pool, ServerName: leaf.IPAddresses[0].String()}, params.NodeID, e.binding)
	for tag, want := range map[string]string{"": naive.RefusedPolicy, "yy-inside-only": naive.RefusedAttestRequired} {
		if resp, _ := q.connectUDP(c.EntryPassword, tag); resp.StatusCode != http.StatusForbidden || resp.Header.Get(naive.RefusedHeader) != want {
			t.Fatalf("connect-udp, tag %q: %s %q, want 403 %q", tag, resp.Status, resp.Header.Get(naive.RefusedHeader), want)
		}
	}
	if got := q.prove(c.EntryPassword, attesttest.NewDevice()); got != attest.StatusUnknownKey {
		t.Fatalf("a proof over HTTP/3 by a key the exit never named: %#x", got)
	}
	fmt.Println("entry-client: closed before the knock; untagged policy, tagged attest-required, an unknown key 0x01; the same over HTTP/3, connect-udp")
}
