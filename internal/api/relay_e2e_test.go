package api

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/encoding/protojson"

	"github.com/arngory/raycontrol/internal/appattest"
	"github.com/arngory/raycontrol/internal/asn"
	nodev1 "github.com/arngory/raycontrol/internal/gen/raycontrol/node/v1"
	"github.com/arngory/raycontrol/internal/node"
	"github.com/arngory/raycontrol/internal/nodeupdate"
	"github.com/arngory/raycontrol/internal/probe"
	"github.com/arngory/raycontrol/internal/provision"
	"github.com/arngory/raycontrol/internal/relayentry"
	"github.com/arngory/raycontrol/internal/spa"
	"github.com/arngory/raycontrol/internal/store"
	"github.com/arngory/raycontrol/internal/sub"
	"github.com/arngory/raycontrol/internal/summary"
)

// relayE2E is what the exit leaves for the client in the shared directory.
type relayE2E struct {
	Relay     node.SPAParams `json:"relay"`
	ExitNode  string         `json:"exit_node"`
	DeviceKey string         `json:"device_key"`
	DeviceID  string         `json:"device_id"`
	Reality   int64          `json:"reality"`
	// With the relay's entry: alice's entry password at r1.
	EntryPassword string `json:"entry_password,omitempty"`
}

// e2eASN puts the client's network (TEST-NET-2) in an AS of its own.
type e2eASN struct{}

func (e2eASN) Lookup(_ context.Context, addr netip.Addr) (asn.Info, bool) {
	if netip.MustParsePrefix("198.51.100.0/24").Contains(addr) {
		return asn.Info{ASN: 64500, Name: "Test Net", Country: "ZZ"}, true
	}
	return asn.Info{}, false
}

// TestRelayE2ERole plays one part of the relay test with the real pieces
// (test/relay/e2e.sh, relay-v1 §3.1), chosen by RAYCONTROL_RELAY_E2E_ROLE,
// each in its own network namespace; between them runs the real rayspa
// with -relay:
//   - exit: a node with a REALITY on TCP and UDP 443, a device, the relay
//     r1 and its bundle; it serves the relay its perimeter on the remote API
//     and answers on 443 with the address it sees;
//   - client: 443 at the relay is closed, also after a knock with the
//     device's own key; after a knock with its K_relay, TCP and UDP 443
//     reach the exit, which sees the relay.
//
// With rayd relay on the relay too (relay-v1 §9): the exit's subscription
// lists the relay's probe endpoint once rayd relay holds its feed; the
// client finds it closed before the knock, and after it takes down and the
// UDP echo with K_relay (not with its own key), and its report through the
// relay is counted at the exit once (again: 429).
//
// With RAYCONTROL_RELAY_E2E_ENTRY the exit lets r1's entry run
// (relay-entry-v1), app-attest in consider with unattested deny; it makes
// the entry's certificate (dir/entry.pem, entry.key) for the relay's
// rayd relay and relay-entry, gives the client alice's entry password, and
// writes what ListRelays says to dir/relays.json every 200 ms
// (relayExitEntry; the client's part is api_test's TestRelayEntryE2ERole).
//
// With RAYCONTROL_RELAY_E2E_VERSION the exit runs that release, its last
// update done (relay-update-remote-v1 §3.3): it names the release to the
// relay's rayd relay, and test/relay/e2e.sh reads what GetUpdateStatus
// says of the relay (relayExitUpdated).
func TestRelayE2ERole(t *testing.T) {
	role := os.Getenv("RAYCONTROL_RELAY_E2E_ROLE")
	if role == "" {
		t.Skip("run by test/relay/e2e.sh")
	}
	dir := os.Getenv("RAYCONTROL_RELAY_DIR")
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, os.Interrupt)
	defer stop()
	switch role {
	case "exit":
		relayExit(ctx, t, dir, os.Getenv("RAYCONTROL_RELAY_EXIT"), os.Getenv("RAYCONTROL_RELAY_SEEN"))
	case "client":
		relayClient(ctx, t, dir, os.Getenv("RAYCONTROL_RELAY_ADDR"), os.Getenv("RAYCONTROL_RELAY_SEEN"))
	}
}

func relayExit(ctx context.Context, t *testing.T, dir, exit, relayAddr string) {
	st, err := store.Open(ctx, filepath.Join(dir, "rayd.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	params, err := provision.Init(ctx, st, provision.Options{Host: exit})
	if err != nil {
		t.Fatal(err)
	}
	srv := &Server{Store: st, Params: params, Version: "test"}
	if v := os.Getenv("RAYCONTROL_RELAY_E2E_VERSION"); v != "" {
		relayExitUpdated(ctx, t, srv, dir, v)
	}
	if _, err := provision.CreateService(ctx, st, store.Service{Kind: "api", Name: "api", Enabled: true}); err != nil {
		t.Fatal(err)
	}
	reality, err := provision.CreateService(ctx, st, store.Service{Kind: "reality", Name: "reality", Enabled: true,
		Settings: `{"target":"www.example.org:443","ports":["tcp/443","udp/443"]}`})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.CreateUser(ctx, store.User{Name: "alice", Enabled: true}); err != nil {
		t.Fatal(err)
	}
	if err := st.SetUserServices(ctx, "alice", []int64{reality.ID}); err != nil {
		t.Fatal(err)
	}
	dev, key, err := st.CreateDevice(ctx, "alice", "phone", "user")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.CreateRelay(ctx, "r1", netip.MustParseAddr(relayAddr)); err != nil {
		t.Fatal(err)
	}
	bundle, err := srv.issueRelayBundle(ctx, &nodev1.IssueRelayBundleRequest{Name: "r1", ExitAddress: exit, Admin: []string{"192.0.2.1"}})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "relay.bundle"), []byte(bundle.Bundle+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	rp, err := provision.RelayParams(ctx, st, "r1")
	if err != nil {
		t.Fatal(err)
	}
	ce := relayE2E{Relay: node.FromParams(rp), ExitNode: hex.EncodeToString(params.NodeID[:]), DeviceKey: hex.EncodeToString(key[:]),
		DeviceID: dev.ID, Reality: reality.ID}
	if os.Getenv("RAYCONTROL_RELAY_E2E_ENTRY") != "" {
		ce.EntryPassword = relayExitEntry(ctx, t, srv, dir, relayAddr)
	}
	b, _ := json.Marshal(ce)
	if err := os.WriteFile(filepath.Join(dir, "client.json"), b, 0o600); err != nil {
		t.Fatal(err)
	}

	// The remote API, with the relays' feed.
	apiSvc, err := srv.apiEndpoint(ctx)
	if err != nil || apiSvc == nil {
		t.Fatalf("api service: %v", err)
	}
	secrets, _ := st.ServiceSecrets(ctx, apiSvc.svc.ID)
	cfg, err := RemoteTLSConfig(secrets[provision.SecretTLSCert], secrets[provision.SecretTLSKey])
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", net.JoinHostPort(exit, fmt.Sprint(apiSvc.endpoint.Port)))
	if err != nil {
		t.Fatal(err)
	}
	// Reports through the relay, counted in the client's network's AS.
	if err := summary.SetEnabled(ctx, st, true); err != nil {
		t.Fatal(err)
	}
	r := &Remote{Server: srv, Log: slog.New(slog.NewTextHandler(os.Stderr, nil)),
		Perimeter:   &PerimeterServer{Server: srv, DefaultTTL: 10 * time.Minute, MaxTTL: time.Hour, Refresh: time.Minute},
		RelayReport: (&summary.Collector{Store: st, ASN: e2eASN{}}).TakeVia}
	go r.Serve(ctx, ln, cfg)
	// Once rayd relay holds its feed, the subscription lists the relay's
	// probe endpoint (relay-v1 §9.2): the client takes it from there.
	go func() {
		for ctx.Err() == nil && !r.RelayProbeUp("r1") {
			time.Sleep(100 * time.Millisecond)
		}
		keys, err := provision.LoadNodeKeys(ctx, st)
		if err != nil {
			t.Error(err)
			return
		}
		s := &sub.Server{Store: st, Keys: keys, Log: r.Log, RelayProbe: r.RelayProbeUp,
			Probe: &probe.Server{Report: func(context.Context, string, netip.Addr, io.Reader) error { return nil }}}
		env, err := s.Build(ctx, "alice", time.Now())
		if err != nil {
			t.Error(err)
			return
		}
		p, err := sub.Verify(env, keys.PublicJSON())
		if err != nil || len(p.Relays) != 1 {
			t.Errorf("subscription: %v %v", p.Relays, err)
			return
		}
		b, _ := json.Marshal(p.Relays[0])
		if err := os.WriteFile(filepath.Join(dir, "relay.json"), b, 0o600); err != nil {
			t.Error(err)
			return
		}
		fmt.Println("exit: rayd relay up")
	}()

	// 443 answers with the address it sees.
	tl, err := net.Listen("tcp", ":443")
	if err != nil {
		t.Fatal(err)
	}
	pc, err := net.ListenPacket("udp", ":443")
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			c, err := tl.Accept()
			if err != nil {
				return
			}
			fmt.Fprintln(c, c.RemoteAddr().(*net.TCPAddr).IP)
			c.Close()
		}
	}()
	go func() {
		buf := make([]byte, 64)
		for {
			_, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			pc.WriteTo([]byte(from.(*net.UDPAddr).IP.String()), from)
		}
	}()
	// A port the relay does not forward: the client must not reach it by
	// routing through the relay.
	other, err := net.Listen("tcp", ":8081")
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			c, err := other.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	fmt.Println("exit ready")
	<-ctx.Done()
}

// relayExitEntry lets r1's entry run at the exit, app-attest in consider
// with unattested deny, and makes the entry's certificate for the relay at
// relayAddr. It gives alice's entry password at r1; what ListRelays says
// goes to dir/relays.json every 200 ms (proto names, every field).
func relayExitEntry(ctx context.Context, t *testing.T, srv *Server, dir, relayAddr string) string {
	st := srv.Store
	srv.Attest = &appattest.Service{Store: st, Dir: filepath.Join(dir, "attest")}
	if err := srv.Attest.Load(ctx); err != nil {
		t.Fatal(err)
	}
	if _, _, err := srv.Attest.SetMode(ctx, appattest.ModeConsider, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := srv.Attest.SetUnattestedDeny(ctx, true, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := st.SetRelayEntry(ctx, "r1", true); err != nil {
		t.Fatal(err)
	}
	alice, err := st.UserByName(ctx, "alice")
	if err != nil {
		t.Fatal(err)
	}
	creds, err := st.EntryCredentials(ctx, []int64{alice.ID}, store.NewUUID)
	if err != nil {
		t.Fatal(err)
	}
	rp, err := provision.RelayParams(ctx, st, "r1")
	if err != nil {
		t.Fatal(err)
	}
	chain, key, err := relayentry.NewCertificate(netip.MustParseAddr(relayAddr), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "entry.pem"), chain, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "entry.key"), key, 0o600); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(dir, "relays.json")
	go func() {
		for ctx.Err() == nil {
			resp, err := srv.ListRelays(ctx, connect.NewRequest(&nodev1.ListRelaysRequest{}))
			if err == nil {
				b, merr := protojson.MarshalOptions{UseProtoNames: true, EmitUnpopulated: true}.Marshal(resp.Msg)
				if merr == nil && os.WriteFile(out+".new", b, 0o600) == nil {
					err = os.Rename(out+".new", out)
				}
			}
			if err != nil && ctx.Err() == nil {
				fmt.Println("exit: relays:", err)
			}
			time.Sleep(200 * time.Millisecond)
		}
	}()
	fmt.Println("exit: r1's entry on, app-attest consider, unattested deny")
	return relayentry.Password(creds[alice.ID].Current, rp.NodeID, "r1")
}

// relayExitUpdated makes the exit release v, its last update by request
// done to v (spec/relay-update-remote-v1.md §3.3): the exit names v to its
// relays' rayd relay. Its update files are in dir, not the host's; what
// GetUpdateStatus says goes to dir/update-status.json (proto names, every
// field) every 200 ms, for test/relay/e2e.sh to read.
func relayExitUpdated(ctx context.Context, t *testing.T, srv *Server, dir, v string) {
	srv.Version = v
	srv.NodeUpdate = &NodeUpdate{Request: filepath.Join(dir, "node-update-request"), Status: filepath.Join(dir, "node-status.json"),
		Policy: filepath.Join(dir, "node-policy.json"), Unit: filepath.Join(dir, nodeupdate.PathUnit)}
	now := time.Now().UTC()
	st := nodeupdate.Status{ID: nodeupdate.NewID(), State: nodeupdate.Done, To: v, Target: v, Release: v, By: "alice/phone (remote)",
		Kind: nodeupdate.Remote, Requested: now.Add(-3 * time.Minute), Started: now.Add(-2 * time.Minute), Ended: now.Add(-time.Minute)}
	if err := nodeupdate.WriteStatus(srv.NodeUpdate.Status, st); err != nil {
		t.Fatal(err)
	}
	fmt.Printf("exit: %s, its update %s done\n", v, st.ID)
	out := filepath.Join(dir, "update-status.json")
	go func() {
		for ctx.Err() == nil {
			resp, err := srv.GetUpdateStatus(ctx, connect.NewRequest(&nodev1.GetUpdateStatusRequest{}))
			if err == nil {
				b, merr := protojson.MarshalOptions{UseProtoNames: true, EmitUnpopulated: true}.Marshal(resp.Msg)
				if merr == nil && os.WriteFile(out+".new", b, 0o600) == nil {
					err = os.Rename(out+".new", out)
				}
			}
			if err != nil && ctx.Err() == nil {
				fmt.Println("exit: update status:", err)
			}
			time.Sleep(200 * time.Millisecond)
		}
	}()
}

func relayClient(ctx context.Context, t *testing.T, dir, relay, seen string) {
	b, err := os.ReadFile(filepath.Join(dir, "client.json"))
	if err != nil {
		t.Fatal(err)
	}
	var c relayE2E
	if err := json.Unmarshal(b, &c); err != nil {
		t.Fatal(err)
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

	// The relay's probe endpoint, as the subscription gives it once rayd
	// relay holds its feed.
	var hint sub.RelayHint
	for i := 0; ; i++ {
		b, err := os.ReadFile(filepath.Join(dir, "relay.json"))
		if err == nil {
			err = json.Unmarshal(b, &hint)
		}
		if err == nil {
			break
		}
		if i == 150 {
			t.Fatalf("no probe endpoint in the subscription: %v", err)
		}
		time.Sleep(200 * time.Millisecond)
	}
	if hint.Probe == nil || hint.Probe.Svc != provision.RelayProbeSvc || !hint.Probe.UDP || !hint.Probe.Report {
		t.Fatalf("relay in the subscription %+v", hint)
	}
	probeAddr := net.JoinHostPort(relay, fmt.Sprint(hint.Probe.Port))
	if c, err := net.DialTimeout("tcp", probeAddr, time.Second); err == nil {
		c.Close()
		t.Fatal("the relay's probe endpoint open before SPA")
	}

	tcp := func() (string, error) {
		conn, err := net.DialTimeout("tcp", net.JoinHostPort(relay, "443"), time.Second)
		if err != nil {
			return "", err
		}
		defer conn.Close()
		conn.SetDeadline(time.Now().Add(2 * time.Second))
		line, err := bufio.NewReader(conn).ReadString('\n')
		return strings.TrimSpace(line), err
	}
	knock := func(key [spa.KeySize]byte) {
		t.Helper()
		pkt, err := spa.SealRandom(params, key, spa.Request{Time: time.Now()})
		if err != nil {
			t.Fatal(err)
		}
		u, err := net.Dial("udp", net.JoinHostPort(relay, fmt.Sprint(params.Port(params.Slot(time.Now())))))
		if err != nil {
			t.Fatal(err)
		}
		u.Write(pkt)
		u.Close()
		time.Sleep(500 * time.Millisecond)
	}
	if got, err := tcp(); err == nil {
		t.Fatalf("443 at the relay open before SPA (the exit saw %s)", got)
	}
	// The device's own key opens nothing at a relay: only K_relay does.
	knock(devKey)
	if got, err := tcp(); err == nil {
		t.Fatalf("443 at the relay open after a knock with the device's own key (the exit saw %s)", got)
	}
	knock(kRelay)
	got, err := tcp()
	if err != nil {
		t.Fatalf("443 at the relay after SPA with K_relay: %v", err)
	}
	if got != seen {
		t.Fatalf("the exit saw %s, want the relay's %s", got, seen)
	}
	uc, err := net.Dial("udp", net.JoinHostPort(relay, "443"))
	if err != nil {
		t.Fatal(err)
	}
	defer uc.Close()
	uc.SetDeadline(time.Now().Add(2 * time.Second))
	uc.Write([]byte("hi"))
	buf := make([]byte, 64)
	m, err := uc.Read(buf)
	if err != nil || string(buf[:m]) != seen {
		t.Fatalf("UDP 443 through the relay: %q %v", buf[:m], err)
	}
	// The relay forwards what it forwards, and is no router for the rest.
	if exit := os.Getenv("RAYCONTROL_RELAY_EXIT"); exit != "" {
		if c, err := net.DialTimeout("tcp", net.JoinHostPort(exit, "8081"), time.Second); err == nil {
			c.Close()
			t.Fatal("the exit's tcp/8081 reached through the relay as a router")
		}
	}
	fmt.Println("client: through the relay with K_relay, not with the device's own key, and not before; no routing")
	relayProbeClient(t, c, hint, probeAddr, kRelay, devKey)
}

// relayProbeClient takes the relay's probe endpoint (relay-v1 §9): down and
// the UDP echo with K_relay, not with the device's own key; a report
// through the relay counted at the exit once.
func relayProbeClient(t *testing.T, c relayE2E, hint sub.RelayHint, addr string, kRelay, devKey [spa.KeySize]byte) {
	t.Helper()
	hc := &http.Client{Timeout: 10 * time.Second,
		Transport: &http.Transport{TLSClientConfig: PinnedTLS(hint.Probe.Pin, nil), ForceAttemptHTTP2: true}}
	do := func(method, path string, key [spa.KeySize]byte, body string) (int, []byte) {
		t.Helper()
		req, _ := http.NewRequest(method, "https://"+addr+path, strings.NewReader(body))
		req.Header.Set(sub.DeviceHeader, c.DeviceID)
		req.Header.Set("Authorization", sub.AuthToken(key, time.Now().Unix()/60))
		resp, err := hc.Do(req)
		if err != nil {
			t.Fatalf("%s %s: %v", method, path, err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, b
	}
	if code, _ := do(http.MethodGet, probe.PathDown+"?bytes=1000", devKey, ""); code != http.StatusNotFound {
		t.Fatalf("down at the relay with the device's own key: %d", code)
	}
	if code, b := do(http.MethodGet, probe.PathDown+"?bytes=100000", kRelay, ""); code != http.StatusOK || len(b) != 100000 {
		t.Fatalf("down at the relay: %d, %d bytes", code, len(b))
	}
	code, b := do(http.MethodPost, probe.PathUDP, kRelay, "")
	var sess probe.UDPSession
	if code != http.StatusOK || json.Unmarshal(b, &sess) != nil || sess.Port != int(hint.Probe.Port) {
		t.Fatalf("UDP session at the relay: %d %s", code, b)
	}
	token, _ := base64.RawURLEncoding.DecodeString(sess.Token)
	u, err := net.Dial("udp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer u.Close()
	dgram := make([]byte, probe.HeaderSize)
	copy(dgram, token)
	u.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := u.Write(dgram); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 128)
	if n, err := u.Read(buf); err != nil || n != probe.HeaderSize || string(buf[:16]) != string(token) {
		t.Fatalf("UDP echo at the relay: %d %v", n, err)
	}
	report := fmt.Sprintf(`{"v":1,"net":"wifi","obs":[{"svc":%d,"result":"works"}],"path":"relay"}`, c.Reality)
	if code, b := do(http.MethodPost, probe.PathReport, kRelay, report); code != http.StatusNoContent {
		t.Fatalf("report through the relay: %d %s", code, b)
	}
	if code, b := do(http.MethodPost, probe.PathReport, kRelay, report); code != http.StatusTooManyRequests {
		t.Fatalf("a second report from the network today: %d %s", code, b)
	}
	fmt.Println("client: the relay's probe endpoint with K_relay only, the UDP echo, a report counted at the exit once")
}
