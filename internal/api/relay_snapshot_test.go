package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"

	nodev1 "github.com/arngory/raycontrol/internal/gen/raycontrol/node/v1"
	perimeterv1 "github.com/arngory/raycontrol/internal/gen/raycontrol/perimeter/v1"
	"github.com/arngory/raycontrol/internal/node"
	"github.com/arngory/raycontrol/internal/provision"
	"github.com/arngory/raycontrol/internal/spa"
	"github.com/arngory/raycontrol/internal/store"
)

// A relay's perimeter (relay-v1 §3.1): its own SPA, kept; each device with
// its key for this relay only; the forwarded services with their IDs, not
// SSH and not the public DNS tunnel; the relay host's SSH by SPA for the
// devices allowed SSH, and for the relay's own admin addresses.
func TestRelaySnapshot(t *testing.T) {
	srv, sock, _ := startServer(t)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	c := NewUnixClient(sock)
	for _, s := range []*nodev1.CreateServiceRequest{
		{Kind: "reality", Name: "reality", SettingsJson: `{"target":"www.example.org:443"}`},
		{Kind: "dnstt", Name: "dns"},
		{Kind: "ssh", Name: "ssh", SettingsJson: `{"ports":["tcp/2222"]}`},
	} {
		if _, err := c.CreateService(ctx, connect.NewRequest(s)); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := c.CreateUser(ctx, connect.NewRequest(&nodev1.CreateUserRequest{Name: "alice", Services: []string{"reality", "ssh", "dns"}})); err != nil {
		t.Fatal(err)
	}
	dev, key, err := srv.Store.CreateDevice(ctx, "alice", "phone", "user")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.SetAdminAccess(ctx, connect.NewRequest(&nodev1.SetAdminAccessRequest{Cidrs: []string{"198.51.100.7"}})); err != nil {
		t.Fatal(err)
	}
	if _, err := srv.Store.CreateRelay(ctx, "r1", netip.MustParseAddr("198.51.100.20")); err != nil {
		t.Fatal(err)
	}
	per := &PerimeterServer{Server: srv, DefaultTTL: 10 * time.Minute, MaxTTL: time.Hour, TCPCarrier: true}
	if _, err := per.RelaySnapshot(ctx, "r9"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("unknown relay: %v", err)
	}
	snap, err := per.RelaySnapshot(ctx, "r1")
	if err != nil {
		t.Fatal(err)
	}
	again, _ := per.RelaySnapshot(ctx, "r1")
	if string(snap.Spa.NodeId) == string(srv.Params.NodeID[:]) || string(again.Spa.NodeId) != string(snap.Spa.NodeId) ||
		!snap.Spa.TcpCarrier || snap.Spa.MaxTtlS != 3600 {
		t.Fatalf("relay SPA %v, again %v", snap.Spa, again.Spa)
	}
	reality, _ := srv.Store.ServiceByName(ctx, "reality")
	ssh, _ := srv.Store.ServiceByName(ctx, "ssh")
	ids := map[uint32]bool{}
	for _, s := range snap.Services {
		ids[s.Id] = true
		// SSH: the relay host's own, a local scope for the devices allowed
		// the exit's SSH; never forwarded.
		if s.Id == uint32(ssh.ID) != s.Local || s.Rotation != nil ||
			s.Local && (len(s.Ports) != 1 || s.Ports[0].Port != 22) {
			t.Errorf("relay service %v", s)
		}
		for _, p := range s.Ports {
			if p.Proto == "udp" && p.Port == 53 {
				t.Errorf("the public DNS tunnel forwarded: %v", s)
			}
		}
	}
	if !ids[uint32(reality.ID)] {
		t.Fatalf("REALITY not forwarded: %v", snap.Services)
	}
	rp, _ := provision.RelayParams(ctx, srv.Store, "r1")
	want := spa.RelayKey(key, srv.Params.NodeID, rp.NodeID, "r1")
	if len(snap.Devices) != 1 || snap.Devices[0].Id != dev.ID || string(snap.Devices[0].Key) != string(want[:]) || string(snap.Devices[0].Key) == string(key[:]) {
		t.Fatalf("relay devices %v", snap.Devices)
	}
	for _, id := range snap.Devices[0].Allowed {
		if !ids[id] {
			t.Errorf("device allowed %d, which the relay has not", id)
		}
	}
	// The relay's own admin addresses, never the exit's.
	if len(snap.PublicPorts) != 0 || len(snap.RelayPrefixes) != 0 || len(snap.AdminPrefixes) != 0 ||
		len(snap.AdminPorts) != 1 || snap.AdminPorts[0].Port != 22 {
		t.Fatalf("relay snapshot %v", snap)
	}

	// relay-v1 §4.1: a relay for bob only knows none of alice's devices,
	// and takes no report for one; for alice again, it knows hers.
	if _, err := c.CreateUser(ctx, connect.NewRequest(&nodev1.CreateUserRequest{Name: "bob", Services: []string{"reality"}})); err != nil {
		t.Fatal(err)
	}
	bobDev, _, err := srv.Store.CreateDevice(ctx, "bob", "laptop", "user")
	if err != nil {
		t.Fatal(err)
	}
	devices := func() []string {
		t.Helper()
		snap, err := per.RelaySnapshot(ctx, "r1")
		if err != nil {
			t.Fatal(err)
		}
		var ids []string
		for _, d := range snap.Devices {
			ids = append(ids, d.Id)
		}
		slices.Sort(ids)
		return ids
	}
	if got := devices(); len(got) != 2 {
		t.Fatalf("relay for every user: devices %v", got)
	}
	if _, err := c.SetRelayAccess(ctx, connect.NewRequest(&nodev1.SetRelayAccessRequest{Name: "r1", SetUsers: true, Users: []string{"bob"}})); err != nil {
		t.Fatal(err)
	}
	// Alice keeps the relay host's SSH alone (relay-v1 §3.1), no service of
	// the exit's and no probe; bob keeps REALITY.
	snapBob, err := per.RelaySnapshot(ctx, "r1")
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range snapBob.Devices {
		switch d.Id {
		case dev.ID:
			if !slices.Equal(d.Allowed, []uint32{uint32(ssh.ID)}) {
				t.Fatalf("relay for bob: alice's device allowed %v, want SSH %d alone", d.Allowed, ssh.ID)
			}
		case bobDev.ID:
			if !slices.Contains(d.Allowed, uint32(reality.ID)) {
				t.Fatalf("relay for bob: bob's device allowed %v", d.Allowed)
			}
		default:
			t.Fatalf("relay for bob: device %s", d.Id)
		}
	}
	if len(snapBob.Devices) != 2 {
		t.Fatalf("relay for bob: devices %v", snapBob.Devices)
	}
	if known, err := per.RelayKnows(ctx, "r1", dev.ID); err != nil || known {
		t.Fatalf("relay for bob knows alice's device: %v %v", known, err)
	}
	if known, err := per.RelayKnows(ctx, "r1", bobDev.ID); err != nil || !known {
		t.Fatalf("relay for bob does not know his: %v %v", known, err)
	}
	list, err := c.ListRelays(ctx, connect.NewRequest(&nodev1.ListRelaysRequest{}))
	if err != nil || len(list.Msg.Relays) != 1 || !slices.Equal(list.Msg.Relays[0].Users, []string{"bob"}) || list.Msg.Relays[0].UsersNone {
		t.Fatalf("relays %v (%v)", list.Msg.GetRelays(), err)
	}
	if _, err := c.SetRelayAccess(ctx, connect.NewRequest(&nodev1.SetRelayAccessRequest{Name: "r1", SetUsers: true, Users: []string{"carol"}})); err == nil {
		t.Fatal("a relay for a user that does not exist")
	}
	if _, err := c.SetRelayAccess(ctx, connect.NewRequest(&nodev1.SetRelayAccessRequest{Name: "r1", SetUsers: true})); err != nil {
		t.Fatal(err)
	}
	if got := devices(); len(got) != 2 {
		t.Fatalf("relay for every user again: devices %v", got)
	}
}

// A relay's probe endpoint (relay-v1 §9.1): a local service of its own ID,
// TCP and UDP on its port, open to every device the relay knows; a service
// of the exit's on that port is not forwarded there.
func TestRelaySnapshotProbe(t *testing.T) {
	srv, sock, _ := startServer(t)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	c := NewUnixClient(sock)
	if _, err := c.CreateService(ctx, connect.NewRequest(&nodev1.CreateServiceRequest{Kind: "reality", Name: "reality",
		SettingsJson: `{"target":"www.example.org:443"}`})); err != nil {
		t.Fatal(err)
	}
	if _, err := c.CreateUser(ctx, connect.NewRequest(&nodev1.CreateUserRequest{Name: "alice", Services: []string{"reality"}})); err != nil {
		t.Fatal(err)
	}
	dev, _, err := srv.Store.CreateDevice(ctx, "alice", "phone", "user")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := srv.Store.CreateRelay(ctx, "r1", netip.MustParseAddr("198.51.100.20")); err != nil {
		t.Fatal(err)
	}
	per := &PerimeterServer{Server: srv, DefaultTTL: 10 * time.Minute, MaxTTL: time.Hour}
	issue := func(port uint16) {
		t.Helper()
		params, _ := provision.RelayParams(ctx, srv.Store, "r1")
		b, _ := json.Marshal(node.FromParams(params))
		if err := srv.Store.IssueRelay(ctx, "r1", store.RelayIssue{SPA: b, SSHPort: 22, Admin: []string{"192.0.2.7/32"}, CertPin: "pin",
			ProbePort: port, ProbePin: "probe"}); err != nil {
			t.Fatal(err)
		}
	}
	issue(31000)
	snap, err := per.RelaySnapshot(ctx, "r1")
	if err != nil {
		t.Fatal(err)
	}
	probeSvc := uint32(provision.RelayProbeSvc)
	var found bool
	for _, s := range snap.Services {
		if s.Id != probeSvc {
			continue
		}
		found = true
		if !s.Local || len(s.Ports) != 2 || s.Ports[0].Proto != "tcp" || s.Ports[1].Proto != "udp" ||
			s.Ports[0].Port != 31000 || s.Ports[1].Port != 31000 {
			t.Errorf("probe service %v", s)
		}
	}
	if !found || len(snap.Devices) != 1 || snap.Devices[0].Id != dev.ID || !slices.Contains(snap.Devices[0].Allowed, probeSvc) {
		t.Fatalf("relay snapshot without the probe endpoint for the device: %v", snap)
	}
	if known, err := per.RelayKnows(ctx, "r1", dev.ID); err != nil || !known {
		t.Fatalf("the relay does not know the device: %v %v", known, err)
	}
	if known, _ := per.RelayKnows(ctx, "r1", "nope"); known {
		t.Fatal("the relay knows a device that is not there")
	}

	// On REALITY's port: REALITY is not forwarded there (the subscription
	// still is).
	issue(443)
	reality, _ := srv.Store.ServiceByName(ctx, "reality")
	snap, _ = per.RelaySnapshot(ctx, "r1")
	for _, s := range snap.Services {
		for _, p := range s.Ports {
			if p.Port == 443 && s.Id != probeSvc {
				t.Errorf("service %d forwards the probe endpoint's port: %v", s.Id, s)
			}
		}
	}
	if len(snap.Devices) != 1 || slices.Contains(snap.Devices[0].Allowed, uint32(reality.ID)) {
		t.Errorf("REALITY through the relay on the probe endpoint's port: %v", snap.Devices)
	}
}

// A relay's entry in its perimeter (relay-entry-v1 §4.1, §11.3): a local
// service 65534 at its report's port, TCP, open to the devices of the
// users the relay is for, only while the exit lets the entry run and the
// relay serves it; never on a port the relay has for something else; a
// change of the port is news to the relay's feed; rayctl relay ports
// lists it.
func TestRelaySnapshotEntry(t *testing.T) {
	srv, sock, _ := startServer(t)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	c := NewUnixClient(sock)
	for _, svc := range []*nodev1.CreateServiceRequest{
		{Kind: "reality", Name: "reality", SettingsJson: `{"target":"www.example.org:443"}`},
		{Kind: "ssh", Name: "ssh", SettingsJson: `{"ports":["tcp/2222"]}`},
		{Kind: "reality", Name: "reality2", SettingsJson: `{"target":"www.example.org:443","sni":"example.org","ports":["tcp/20443"]}`},
	} {
		if _, err := c.CreateService(ctx, connect.NewRequest(svc)); err != nil {
			t.Fatal(err)
		}
	}
	// bob has SSH: on a relay not for him he keeps the relay host's SSH,
	// and no entry.
	for u, svcs := range map[string][]string{"alice": {"reality", "reality2"}, "bob": {"reality", "ssh"}} {
		if _, err := c.CreateUser(ctx, connect.NewRequest(&nodev1.CreateUserRequest{Name: u, Services: svcs})); err != nil {
			t.Fatal(err)
		}
	}
	alice, _, err := srv.Store.CreateDevice(ctx, "alice", "phone", "user")
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := srv.Store.CreateDevice(ctx, "bob", "phone", "user"); err != nil {
		t.Fatal(err)
	}
	if _, err := srv.Store.CreateRelay(ctx, "r1", netip.MustParseAddr("198.51.100.20")); err != nil {
		t.Fatal(err)
	}
	params, _ := provision.RelayParams(ctx, srv.Store, "r1")
	// The relay's SPA range is drawn at random: one that holds the entry's
	// port, 20443, would close it (provision.RelayEntryPort).
	params.PortBase, params.PortRange = 40000, 1024
	b, _ := json.Marshal(node.FromParams(params))
	if err := srv.Store.IssueRelay(ctx, "r1", store.RelayIssue{SPA: b, SSHPort: 22, Admin: []string{"192.0.2.7/32"}, CertPin: "pin",
		ProbePort: 31000, ProbePin: "probe"}); err != nil {
		t.Fatal(err)
	}
	per := &PerimeterServer{Server: srv, DefaultTTL: 10 * time.Minute, MaxTTL: time.Hour}
	entrySvc := uint32(provision.RelayEntrySvc)
	now := time.Now()
	report := func(state string, port uint32) bool {
		t.Helper()
		news, err := srv.keepEntryReport(ctx, "r1", relayEntryRecord{State: state, Port: port, ReceivedAt: now.Unix()}, nil, now)
		if err != nil {
			t.Fatal(err)
		}
		return news
	}
	// entry is the entry's service in r1's snapshot, nil without; and the
	// devices allowed it.
	entry := func() (*perimeterv1.Service, []string) {
		t.Helper()
		snap, err := per.RelaySnapshot(ctx, "r1")
		if err != nil {
			t.Fatal(err)
		}
		var svc *perimeterv1.Service
		for _, s := range snap.Services {
			if s.Id == entrySvc {
				svc = s
			}
		}
		var devs []string
		for _, d := range snap.Devices {
			if slices.Contains(d.Allowed, entrySvc) {
				devs = append(devs, d.Id)
			}
		}
		return svc, devs
	}
	if !report("on", 20443) {
		t.Fatal("a first report with a port is no news")
	}
	if s, _ := entry(); s != nil {
		t.Fatalf("the entry without the exit's consent: %v", s)
	}
	// reality2 is on the entry's port: forwarded there until the exit
	// lets the entry run, then not (the entry has the port, §4.1).
	reality2, _ := srv.Store.ServiceByName(ctx, "reality2")
	forwarded := func() bool {
		t.Helper()
		snap, err := per.RelaySnapshot(ctx, "r1")
		if err != nil {
			t.Fatal(err)
		}
		return slices.ContainsFunc(snap.Services, func(s *perimeterv1.Service) bool { return s.Id == uint32(reality2.ID) })
	}
	if !forwarded() {
		t.Fatal("reality2 not forwarded before the entry")
	}
	if _, err := srv.Store.SetRelayEntry(ctx, "r1", true); err != nil {
		t.Fatal(err)
	}
	if forwarded() {
		t.Fatal("reality2 forwarded on the entry's port")
	}
	s, devs := entry()
	if s == nil || !s.Local || len(s.Ports) != 2 || s.Ports[0].Proto != "tcp" || s.Ports[0].Port != 20443 ||
		s.Ports[1].Proto != "udp" || s.Ports[1].Port != 20443 || len(devs) != 2 {
		t.Fatalf("the entry: %v, for %v", s, devs)
	}
	if report("on", 20443) || report("waiting", 20443) {
		t.Fatal("the same port is news")
	}
	if s, _ := entry(); s == nil {
		t.Fatal("no entry while the relay waits: a knock would not reach it")
	}
	l, err := c.ListRelays(ctx, connect.NewRequest(&nodev1.ListRelaysRequest{}))
	if err != nil || !slices.ContainsFunc(l.Msg.Relays[0].Ports, func(p *nodev1.RelayPort) bool {
		return p.Name == "entry" && p.From == 20443 && p.To == 20443 && p.Access == "spa" && slices.Equal(p.Protos, []string{"tcp", "udp"})
	}) {
		t.Fatalf("rayctl relay ports: %v", err)
	}
	// For alice only: bob's device has it no more.
	if err := srv.Store.SetRelayUsers(ctx, "r1", []int64{mustUserID(t, srv, "alice")}); err != nil {
		t.Fatal(err)
	}
	if _, devs := entry(); !slices.Equal(devs, []string{alice.ID}) {
		t.Fatalf("the entry for alice only: %v", devs)
	}
	// Ports the relay has for something else: not opened.
	var spa node.SPAParams
	_ = json.Unmarshal(b, &spa)
	sp, _ := spa.Params()
	for name, port := range map[string]uint32{"its SSH": 22, "its probe": 31000, "in its SPA range": uint32(sp.PortBase) + 1} {
		if !report("on", port) {
			t.Fatalf("%s: a new port is no news", name)
		}
		if s, _ := entry(); s != nil {
			t.Errorf("the entry on %s port: %v", name, s)
		}
		// The relay says on; rayctl relay list says why nothing opens.
		l, err := c.ListRelays(ctx, connect.NewRequest(&nodev1.ListRelaysRequest{}))
		if err != nil || l.Msg.Relays[0].EntryStatus.State != "waiting" || !strings.Contains(l.Msg.Relays[0].EntryStatus.Reason, "relay entry on -port") {
			t.Errorf("%s: the status %v %v", name, l.Msg.GetRelays(), err)
		}
	}
	report("on", 20443)
	if l, err := c.ListRelays(ctx, connect.NewRequest(&nodev1.ListRelaysRequest{})); err != nil || l.Msg.Relays[0].EntryStatus.State != "on" {
		t.Errorf("an entry at a port its perimeter opens: %v %v", l.Msg.GetRelays(), err)
	}
	report("on", 20443)
	if !report("off", 0) {
		t.Fatal("the entry off is no news")
	}
	if s, _ := entry(); s != nil {
		t.Fatalf("the entry off: %v", s)
	}
	if !forwarded() {
		t.Fatal("reality2 not forwarded again with the entry off")
	}
}

func mustUserID(t *testing.T, srv *Server, name string) int64 {
	t.Helper()
	u, err := srv.Store.UserByName(context.Background(), name)
	if err != nil {
		t.Fatal(err)
	}
	return u.ID
}

// The entry's port (provision.RelayEntryPort): the relay's SSH and probe
// ports are its own still, 443 is never the entry's, and none without the
// exit's consent; an exit's service of the entry's ID keeps it shut.
func TestEntryClear(t *testing.T) {
	for port, want := range map[uint16]uint16{0: 0, 22: 0, 31000: 0, 443: 0, 20443: 20443} {
		relay := store.Relay{SSHPort: 22, ProbePort: 31000, Entry: true, EntryPort: port}
		if got := entryClear(relay, nil); got != want {
			t.Errorf("port %d: %d", port, got)
		}
	}
	relay := store.Relay{SSHPort: 22, ProbePort: 31000, Entry: true, EntryPort: 20443}
	if entryClear(relay, map[uint16]bool{provision.RelayEntrySvc: true}) != 0 {
		t.Error("an exit's service of the entry's ID")
	}
	if relay.Entry = false; entryClear(relay, nil) != 0 {
		t.Error("without the exit's consent")
	}
}
