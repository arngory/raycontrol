package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"slices"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/proto"

	perimeterv1 "github.com/arngory/raycontrol/internal/gen/raycontrol/perimeter/v1"
	"github.com/arngory/raycontrol/internal/gen/raycontrol/perimeter/v1/perimeterv1connect"
	"github.com/arngory/raycontrol/internal/node"
	"github.com/arngory/raycontrol/internal/perimeter"
	"github.com/arngory/raycontrol/internal/provision"
	"github.com/arngory/raycontrol/internal/spa"
	"github.com/arngory/raycontrol/internal/store"
)

// PerimeterServer feeds rayspa. Its snapshots carry device keys, so only the
// rayspa user and root may watch.
type PerimeterServer struct {
	*Server
	RayspaUID  int
	DefaultTTL time.Duration
	MaxTTL     time.Duration
	TCPCarrier bool
	// Refresh re-reads the store this often even without changes, so that
	// expiring users drop out on time.
	Refresh time.Duration

	watch rayspaWatch // whether rayspa follows the feed (MonitorRayspa)
}

var _ perimeterv1connect.PerimeterServiceHandler = (*PerimeterServer)(nil)

// Handler returns the HTTP handler for the perimeter service.
func (p *PerimeterServer) Handler() (string, http.Handler) {
	return perimeterv1connect.NewPerimeterServiceHandler(p, readLimit())
}

func (p *PerimeterServer) WatchPerimeter(ctx context.Context, _ *connect.Request[perimeterv1.WatchPerimeterRequest], stream *connect.ServerStream[perimeterv1.WatchPerimeterResponse]) error {
	if !p.rayspaPeer(ctx) {
		return connect.NewError(connect.CodePermissionDenied, errors.New("only rayspa may watch the perimeter"))
	}
	p.watch.start(time.Now())
	defer func() { p.watch.end(time.Now()) }()
	var last []byte
	for {
		rev, wake := p.changes()
		snap, err := p.snapshot(ctx)
		if err != nil {
			return toConnect(err)
		}
		body, err := proto.MarshalOptions{Deterministic: true}.Marshal(snap)
		if err != nil {
			return err
		}
		if string(body) != string(last) {
			snap.Revision = rev
			if err := stream.Send(&perimeterv1.WatchPerimeterResponse{Snapshot: snap}); err != nil {
				return err
			}
			last = body
		}
		select {
		case <-ctx.Done():
			return nil
		case <-wake:
		case <-time.After(p.Refresh):
		}
	}
}

// rayspaPeer reports whether the caller is the rayspa user or root.
func (p *PerimeterServer) rayspaPeer(ctx context.Context) bool {
	cred, _ := ctx.Value(peerKey{}).(*ucred)
	return cred != nil && (cred.Uid == 0 || int(cred.Uid) == p.RayspaUID)
}

// snapshot builds the perimeter state from the store. Revision is left 0 so
// that equal states marshal equally.
func (p *PerimeterServer) snapshot(ctx context.Context) (*perimeterv1.Snapshot, error) {
	snap := &perimeterv1.Snapshot{Spa: p.spaPB(p.Params), DebugUntil: unixOf(debugUntil(ctx, p.Store))}

	devices, err := p.Store.SPADevices(ctx)
	if err != nil {
		return nil, err
	}
	for _, d := range devices {
		pd := &perimeterv1.Device{Id: d.ID, Key: d.Key[:]}
		for _, id := range d.Allowed {
			pd.Allowed = append(pd.Allowed, uint32(id))
		}
		snap.Devices = append(snap.Devices, pd)
	}

	services, err := p.Store.ListServices(ctx)
	if err != nil {
		return nil, err
	}
	public := map[string]bool{}
	ssh := provision.SSHPorts(services)
	for _, svc := range services {
		if !svc.Enabled {
			continue
		}
		ports, err := provision.ServicePorts(svc, ssh)
		if err != nil {
			// Settings from before a check (S-3): the service is not
			// rendered either (render.ServiceErrors), so it gets no port;
			// the others keep theirs.
			continue
		}
		if svc.Kind == provision.XHTTPCDN {
			// To its CDN only, no SPA scope and no relay (xhttp-b-v1 §3).
			c, err := provision.ParseCDN(svc)
			if err != nil {
				continue
			}
			e, err := c.Entry()
			if err != nil {
				continue
			}
			_ = addCDN(snap, e) // left out: cdnShutWarnings says so
			continue
		}
		if svc.Public() || realityOpen(svc) {
			if !svc.Public() {
				// Its TCP ports public, and still a service for SPA scopes.
				ps := &perimeterv1.Service{Id: uint32(svc.ID)}
				for _, port := range ports {
					ps.Ports = append(ps.Ports, &perimeterv1.Port{Proto: port.Proto, Port: uint32(port.Num)})
				}
				snap.Services = append(snap.Services, ps)
			}
			for _, port := range ports {
				// "open" makes TCP 443 public, never another port the
				// service was given (tcp/22 would take SSH out from
				// behind SPA).
				if !svc.Public() && port != openPort {
					continue
				}
				if !public[port.String()] {
					public[port.String()] = true
					snap.PublicPorts = append(snap.PublicPorts, &perimeterv1.Port{Proto: port.Proto, Port: uint32(port.Num)})
				}
			}
			continue
		}
		ps := &perimeterv1.Service{Id: uint32(svc.ID)}
		var udp uint16
		for _, port := range ports {
			ps.Ports = append(ps.Ports, &perimeterv1.Port{Proto: port.Proto, Port: uint32(port.Num)})
			if port.Proto == "udp" && udp == 0 {
				udp = port.Num
			}
		}
		if rot, ok := provision.ServiceRotation(svc); ok && udp != 0 {
			secrets, err := p.Store.ServiceSecrets(ctx, svc.ID)
			if err != nil {
				return nil, err
			}
			ps.Rotation = &perimeterv1.Rotation{PortKey: secrets[provision.SecretPortKey],
				PortBase: uint32(rot.Base), PortRange: uint32(rot.Range), TargetPort: uint32(udp)}
		}
		snap.Services = append(snap.Services, ps)
	}
	oldCDN(snap)
	if port, until := p.acmeWindow(); port != 0 && until.After(time.Now()) {
		snap.Acme = &perimeterv1.AcmeWindow{Port: uint32(port), Until: until.Unix()}
	}
	admin, err := node.AdminAccess(ctx, p.Store)
	if err != nil {
		return nil, err
	}
	for _, a := range admin {
		snap.AdminPrefixes = append(snap.AdminPrefixes, a.String())
	}
	// Integrations' servers (integrations-v1 §3.2): the API's TCP port
	// without a knock, under the per-address limit; rayd checks every
	// call's address against the lists.
	integ, err := p.Store.AllowPrefixes(ctx)
	if err != nil {
		return nil, err
	}
	if len(integ) > 0 {
		for _, svc := range services {
			if port, ok := integPort(svc, ssh); ok {
				snap.IntegPorts = append(snap.IntegPorts, &perimeterv1.Port{Proto: port.Proto, Port: uint32(port.Num)})
			}
		}
		if len(snap.IntegPorts) > 0 {
			for _, pr := range integ {
				snap.IntegPrefixes = append(snap.IntegPrefixes, pr.String())
			}
		}
	}
	// Relays (relay-v1): their addresses reach the ports of every enabled
	// service that is not SSH and not public anyway; never the admin ports.
	relays, err := p.Store.ListRelays(ctx)
	if err != nil {
		return nil, err
	}
	for _, pr := range provision.RelayPrefixes(relays) {
		snap.RelayPrefixes = append(snap.RelayPrefixes, pr.String())
	}
	if len(snap.RelayPrefixes) > 0 {
		seen := map[string]bool{}
		for _, svc := range services {
			if !svc.Enabled || svc.Kind == "ssh" || svc.Kind == provision.XHTTPCDN || svc.Public() {
				continue
			}
			ports, _ := provision.ServicePorts(svc, ssh)
			for _, port := range ports {
				if !seen[port.String()] {
					seen[port.String()] = true
					snap.RelayPorts = append(snap.RelayPorts, &perimeterv1.Port{Proto: port.Proto, Port: uint32(port.Num)})
				}
			}
		}
	}
	for _, svc := range services {
		if svc.Enabled && svc.Kind == "ssh" {
			ports, _ := svc.Ports()
			for _, port := range ports {
				snap.AdminPorts = append(snap.AdminPorts, &perimeterv1.Port{Proto: port.Proto, Port: uint32(port.Num)})
			}
		}
	}
	// The egress policy (spec/egress-policy-v1.md): always there, so that a
	// policy turned off reaches rayspa as such.
	egress, err := p.Store.Egress(ctx)
	if err != nil {
		return nil, err
	}
	snap.Egress = &perimeterv1.Egress{Smtp: egress.SMTP, Bittorrent: egress.BitTorrent, Uids: p.egressUIDs(),
		Local: &perimeterv1.Local{Allow: !egress.Local, Loopback: probeLoopback(services), Exempt: localExempt(services)}}
	// The per-address limit on new inbound connections (conn-limit-v1 §8).
	if snap.ConnLimitOff, err = p.Store.ConnLimitOff(ctx); err != nil {
		return nil, err
	}
	// The addresses a v3 packet may name (spa-v3 §4).
	host, err := node.Host(ctx, p.Store)
	if err != nil {
		return nil, err
	}
	snap.OwnAddrs = p.own.get(ctx, host, time.Now())
	return snap, nil
}

// addCDN adds a form B service's way in (xhttp-b-v1 §14.1). One the gate
// would refuse beside those before it, as an address of its CDN is another's
// on the same port (a release's newer list of Cloudflare's, say), is left
// out and stays shut: rayspa refuses a snapshot whole, revocations with it.
func addCDN(snap *perimeterv1.Snapshot, e *perimeterv1.CdnEntry) error {
	entries := append(slices.Clone(snap.CdnEntries), e)
	if err := perimeter.CheckCDN(entries); err != nil {
		return err
	}
	snap.CdnEntries = entries
	return nil
}

// cdnShutWarnings are the form B services whose way in the snapshot leaves
// out, and why: made or changed so they are refused, but an update may
// bring a longer list of Cloudflare's.
func cdnShutWarnings(services []store.Service) []string {
	var out []string
	snap := &perimeterv1.Snapshot{}
	for _, svc := range services {
		if svc.Kind != provision.XHTTPCDN || !svc.Enabled {
			continue
		}
		c, err := provision.ParseCDN(svc)
		if err == nil {
			var e *perimeterv1.CdnEntry
			if e, err = c.Entry(); err == nil {
				err = addCDN(snap, e)
			}
		}
		if err != nil {
			out = append(out, fmt.Sprintf("service %s (%s) is shut in the perimeter, its CDN does not reach it: %v", svc.Name, svc.Kind, err))
		}
	}
	return out
}

// oldCDN fills the fields a rayspa before v0.39.0 reads, which are one set of
// addresses for all ports: only for one way in, without a redirect. With
// more it would open each CDN's port to the others (§14.2): shut, then.
func oldCDN(snap *perimeterv1.Snapshot) {
	if len(snap.CdnEntries) != 1 {
		return
	}
	if e := snap.CdnEntries[0]; e.To == 0 || e.To == e.Port {
		snap.CdnPrefixes, snap.CdnPorts = e.Prefixes, []*perimeterv1.Port{{Proto: "tcp", Port: e.Port}}
	}
}

// spaPB is the SPA part of a snapshot for a parameter set.
func (p *PerimeterServer) spaPB(pr spa.Params) *perimeterv1.SPAParams {
	return &perimeterv1.SPAParams{
		NodeId:      pr.NodeID[:],
		EpochLenS:   uint32(pr.EpochLen / time.Second),
		SlotLenS:    uint32(pr.SlotLen / time.Second),
		PortKey:     pr.PortKey[:],
		PortBase:    uint32(pr.PortBase),
		PortRange:   uint32(pr.PortRange),
		LenMin:      uint32(pr.LenMin),
		LenMax:      uint32(pr.LenMax),
		DefaultTtlS: uint32(p.DefaultTTL / time.Second),
		MaxTtlS:     uint32(p.MaxTTL / time.Second),
		TcpCarrier:  p.TCPCarrier,
	}
}

// RelaySnapshot is the perimeter of a relay in front of this node, as its
// rayspa takes it (relay-v1 §3.1): the relay's own SPA; each device with its
// key for this relay (spa.RelayKey), never its own; the services the relay
// forwards, with the same IDs and ports (SPA scopes stay as they are), but
// not SSH, not the public ones, and no UDP port rotation (§4); the relay
// host's own SSH as a local service in the scope of the exit's SSH, so the
// devices allowed SSH there open it here by SPA, and for the relay's own
// admin addresses (never the exit's).
func (p *PerimeterServer) RelaySnapshot(ctx context.Context, name string) (*perimeterv1.Snapshot, error) {
	relay, err := p.Store.RelayByName(ctx, name)
	if err != nil {
		return nil, err
	}
	params, err := provision.RelayParams(ctx, p.Store, name)
	if err != nil {
		return nil, err
	}
	snap := &perimeterv1.Snapshot{Spa: p.spaPB(params)}
	var scoped map[uint16]bool
	snap.Services, scoped, err = p.relayServices(ctx, relay)
	if err != nil {
		return nil, err
	}
	// The relay's probe endpoint (relay-v1 §9.1): served there, open to
	// every device the relay knows.
	probe := relay.ProbePort != 0 && !scoped[provision.RelayProbeSvc]
	if probe {
		snap.Services = append(snap.Services, &perimeterv1.Service{Id: uint32(provision.RelayProbeSvc), Local: true,
			Ports: []*perimeterv1.Port{{Proto: "tcp", Port: uint32(relay.ProbePort)}, {Proto: "udp", Port: uint32(relay.ProbePort)}}})
	}
	// The relay's entry (relay-entry-v1 §4.1, §11.3): at the port of its
	// report, TCP and UDP (HTTP/3, connect-udp), open to the devices of
	// the users the relay is for, as the probe.
	ep := entryClear(relay, scoped)
	entry := ep != 0
	if entry {
		snap.Services = append(snap.Services, &perimeterv1.Service{Id: uint32(provision.RelayEntrySvc), Local: true,
			Ports: []*perimeterv1.Port{{Proto: "tcp", Port: uint32(ep)}, {Proto: "udp", Port: uint32(ep)}}})
	}
	devices, err := p.Store.SPADevices(ctx)
	if err != nil {
		return nil, err
	}
	forUser, err := p.relayDevices(ctx, relay)
	if err != nil {
		return nil, err
	}
	// The relay host's own scopes (its SSH, relay-v1 §3.1): a device allowed
	// the exit's SSH keeps them on a relay that is for other users, or the
	// admin would reach the relay host from its admin addresses alone.
	local := map[uint32]bool{}
	for _, svc := range snap.Services {
		if svc.Local && svc.Id != uint32(provision.RelayProbeSvc) && svc.Id != uint32(provision.RelayEntrySvc) {
			local[svc.Id] = true
		}
	}
	for _, d := range devices {
		// Not of a user the relay is for (relay-v1 §4.1): only the relay
		// host's own scopes, no service of the exit's, no probe.
		mine := forUser(d.ID)
		var allowed []uint32
		for _, id := range d.Allowed {
			if scoped[id] && (mine || local[uint32(id)]) {
				allowed = append(allowed, uint32(id))
			}
		}
		if len(allowed) == 0 {
			continue
		}
		if probe && mine {
			allowed = append(allowed, uint32(provision.RelayProbeSvc))
		}
		if entry && mine {
			allowed = append(allowed, uint32(provision.RelayEntrySvc))
		}
		k := spa.RelayKey(d.Key, p.Params.NodeID, params.NodeID, relay.Name)
		snap.Devices = append(snap.Devices, &perimeterv1.Device{Id: d.ID, Key: k[:], Allowed: allowed})
	}
	snap.AdminPrefixes = slices.Clone(relay.Admin)
	// The relay's own address, which a v3 packet to it names (spa-v3 §4).
	snap.OwnAddrs = []string{relay.Address.Unmap().String()}
	// The exit's, which the relay's entry does not reach (relay-entry-v1
	// §9.1): this node lets the relay's address in without SPA.
	host, err := node.Host(ctx, p.Store)
	if err != nil {
		return nil, err
	}
	snap.ExitAddrs = exitAddrs(p.own.get(ctx, host, time.Now()), hostAddrs())
	snap.AdminPorts = []*perimeterv1.Port{{Proto: "tcp", Port: uint32(relay.SSHPort)}}
	// The node's ACME window for an order with this relay's names
	// (relay-names-v1 §6): the CA's challenges for them come to the
	// relay's address, and the relay forwards them here until it closes.
	if until, order := p.acmeOrder(time.Now()); len(order) > 0 {
		names, err := provision.RelayNames(ctx, p.Store)
		if err != nil {
			return nil, err
		}
		if slices.ContainsFunc(names, func(rn provision.RelayName) bool { return rn.Relay == name && slices.Contains(order, rn.Name) }) {
			snap.AcmeForwardUntil = until.Unix()
		}
	}
	// The per-address limit holds on the node's relays too (conn-limit-v1
	// §6.2, §8): one switch for both.
	if snap.ConnLimitOff, err = p.Store.ConnLimitOff(ctx); err != nil {
		return nil, err
	}
	return snap, nil
}

// relayServices are the services a relay forwards to this node and its own
// SSH (local), and their IDs: its snapshot's, and its ports' (relayPorts).
func (s *Server) relayServices(ctx context.Context, relay store.Relay) ([]*perimeterv1.Service, map[uint16]bool, error) {
	services, err := s.Store.ListServices(ctx)
	if err != nil {
		return nil, nil, err
	}
	out, scoped := relayServicesOf(relay, services)
	return out, scoped, nil
}

// entryClear is the port at which relay's perimeter opens its entry
// (provision.RelayEntryPort), 0 when a service of the exit's has its ID.
func entryClear(relay store.Relay, scoped map[uint16]bool) uint16 {
	if scoped[provision.RelayEntrySvc] {
		return 0
	}
	return provision.RelayEntryPort(relay)
}

// relayServicesOf is relayServices of the services given.
func relayServicesOf(relay store.Relay, services []store.Service) ([]*perimeterv1.Service, map[uint16]bool) {
	var out []*perimeterv1.Service
	scoped := map[uint16]bool{}
	ssh := provision.SSHPorts(services)
	sshPort := store.Port{Proto: "tcp", Num: relay.SSHPort}
	for _, svc := range services {
		if !svc.Enabled || svc.Public() {
			continue
		}
		if svc.Kind == "ssh" {
			if !scoped[uint16(svc.ID)] {
				out = append(out, &perimeterv1.Service{Id: uint32(svc.ID), Local: true,
					Ports: []*perimeterv1.Port{{Proto: sshPort.Proto, Port: uint32(sshPort.Num)}}})
				scoped[uint16(svc.ID)] = true
			}
			continue
		}
		ports, err := provision.RelayPorts(relay, svc, ssh)
		if err != nil {
			continue
		}
		if len(ports) == 0 {
			continue
		}
		ps := &perimeterv1.Service{Id: uint32(svc.ID)}
		for _, port := range ports {
			ps.Ports = append(ps.Ports, &perimeterv1.Port{Proto: port.Proto, Port: uint32(port.Num)})
		}
		out = append(out, ps)
		scoped[uint16(svc.ID)] = true
	}
	return out, scoped
}

// RelayKnows reports whether a relay knows the device: whether it may
// reach a service the relay forwards (the devices of RelaySnapshot).
func (p *PerimeterServer) RelayKnows(ctx context.Context, name, device string) (bool, error) {
	relay, err := p.Store.RelayByName(ctx, name)
	if err != nil {
		return false, err
	}
	_, scoped, err := p.relayServices(ctx, relay)
	if err != nil {
		return false, err
	}
	devices, err := p.Store.SPADevices(ctx)
	if err != nil {
		return false, err
	}
	forUser, err := p.relayDevices(ctx, relay)
	if err != nil || !forUser(device) {
		return false, err
	}
	for _, d := range devices {
		if d.ID == device {
			return slices.ContainsFunc(d.Allowed, func(id uint16) bool { return scoped[id] }), nil
		}
	}
	return false, nil
}

// relayDevices reports whether a device is of a user the relay is for
// (relay-v1 §4.1): every device for a relay of every user.
func (p *PerimeterServer) relayDevices(ctx context.Context, relay store.Relay) (func(string) bool, error) {
	if relay.Users == nil {
		return func(string) bool { return true }, nil
	}
	users, err := p.Store.ListUsers(ctx)
	if err != nil {
		return nil, err
	}
	names := map[string]bool{}
	for _, u := range users {
		if relay.For(u.ID) {
			names[u.Name] = true
		}
	}
	devices, err := p.Store.ListDevices(ctx, "")
	if err != nil {
		return nil, err
	}
	ids := map[string]bool{}
	for _, d := range devices {
		if names[d.UserName] {
			ids[d.ID] = true
		}
	}
	return func(id string) bool { return ids[id] }, nil
}

// openPort is the one port "open" makes public.
var openPort = store.Port{Proto: "tcp", Num: 443}

// realityOpen reports a REALITY service with "open": TCP 443 to everyone
// (RAYCONTROL.md §22.2.2).
func realityOpen(svc store.Service) bool {
	if svc.Kind != "reality" {
		return false
	}
	var st struct {
		Open bool `json:"open"`
	}
	_ = json.Unmarshal([]byte(svc.Settings), &st)
	return st.Open
}

// localExempt are the REALITY targets the operator set on a local
// address, or on localhost (provision.RealityLocalTarget): the data plane's
// local part lets each through by its address, TCP and port, from its
// service's process only (spec/egress-policy-v1.md §10). On a supervised
// node the services run as rayd, which the local part does not cover:
// there they change nothing.
func localExempt(services []store.Service) []*perimeterv1.LocalExempt {
	var out []*perimeterv1.LocalExempt
	for _, svc := range services {
		if svc.UID < store.FirstServiceUID || svc.UID > store.LastServiceUID {
			continue
		}
		for _, ap := range provision.RealityLocalTarget(svc) {
			out = append(out, &perimeterv1.LocalExempt{Addr: ap.Addr().String(),
				Port: &perimeterv1.Port{Proto: "tcp", Port: uint32(ap.Port())}, Uid: uint32(svc.UID)}) //nolint:gosec // G115: checked above
		}
	}
	return out
}

// probeLoopback are the ports on 127.0.0.1 the data plane reaches with
// the node's own and local networks blocked (R4-38): the subscription's,
// where the channel probes through the tunnels go (spec/probe-v1.md;
// naive and Hysteria2 dial TCP, Xray's probe outbound TCP and UDP).
func probeLoopback(services []store.Service) []*perimeterv1.Port {
	var out []*perimeterv1.Port
	for _, svc := range services {
		if !svc.Enabled || svc.Kind != "subscription" {
			continue
		}
		ports, err := svc.Ports()
		if err != nil || len(ports) == 0 {
			continue
		}
		for _, proto := range []string{"tcp", "udp"} {
			out = append(out, &perimeterv1.Port{Proto: proto, Port: uint32(ports[0].Num)})
		}
	}
	return out
}

// hostAddrs are the addresses of the node's interfaces; tests replace it.
var hostAddrs = provision.OwnAddrs

// exitAddrs are the node's public addresses a relay's entry must not reach
// (relay-entry-v1 §9.1): its own addresses for -host (ownAddrs) first,
// then those of its interfaces that are public, at most maxExitAddrs,
// sorted. The node's local networks need none: the entry's policy refuses
// them all (perimeter.LocalNets).
func exitAddrs(own []string, ifaces map[netip.Addr]bool) []string {
	var addrs []netip.Addr
	add := func(a netip.Addr) {
		if a = a.Unmap(); a.Zone() == "" && len(addrs) < maxExitAddrs && !slices.Contains(addrs, a) {
			addrs = append(addrs, a)
		}
	}
	for _, s := range own {
		if a, err := netip.ParseAddr(s); err == nil {
			add(a)
		}
	}
	var public []netip.Addr
	for a := range ifaces {
		if usableOwn(a) && !perimeter.InLocalNets(a) {
			public = append(public, a)
		}
	}
	slices.SortFunc(public, netip.Addr.Compare)
	for _, a := range public {
		add(a)
	}
	slices.SortFunc(addrs, netip.Addr.Compare)
	out := make([]string, len(addrs))
	for i, a := range addrs {
		out[i] = a.String()
	}
	return out
}

// maxExitAddrs is the snapshot's bound on exit_addrs (perimeter's).
const maxExitAddrs = 16
