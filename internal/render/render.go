// Package render turns the node state into the files the data plane reads:
// niko-server configs (CONFIG.md schema 1 in arngory/niko), the Xray config
// of the inner stage and the secret files systemd copies to the services.
package render

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/mlkem"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"os"
	"path"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"

	pins "github.com/arngory/raycontrol/deploy"
	"github.com/arngory/raycontrol/internal/naive"
	"github.com/arngory/raycontrol/internal/node"
	"github.com/arngory/raycontrol/internal/probe"
	"github.com/arngory/raycontrol/internal/provision"
	"github.com/arngory/raycontrol/internal/quiccid/cidkey"
	"github.com/arngory/raycontrol/internal/roots"
	"github.com/arngory/raycontrol/internal/site"
	"github.com/arngory/raycontrol/internal/spa"
	"github.com/arngory/raycontrol/internal/store"
)

// Fixed UIDs (docs/decisions.md, R1-6).
const (
	FrontUID  = 9100
	RaydUID   = 9190
	RayspaUID = 9191
)

// Schema is the niko-server config schema version raycontrol writes.
const Schema = 1

// The idle times of QUIC behind the front, from one number: the front
// routes a flow's datagrams by the client's address only while it remembers
// the flow, and what comes after it forgot one (no Initial with a name in
// it) is dropped without a word.
const (
	// QUICIdle is how long rayd's own QUIC servers (DoH3, naive-quic) keep
	// a connection that neither side sends on; they send no keepalive of
	// their own. Two minutes, as it has been: a connection's idle time is
	// the lesser of this and the client's own (Chromium asks for 30 s), so
	// clients see no change.
	QUICIdle = 2 * time.Minute
	// FrontUDPIdle is how long the front remembers a flow with no datagram
	// either way. It must be longer than any QUIC idle time behind it, or
	// a connection quiet for the time between the two is alive at both
	// ends and lost in the middle: the client's next packets go nowhere
	// until its own idle time ends. Longer by frontUDPMargin: a client that
	// sends just before its idle time ends still finds the flow, its
	// retransmissions too. (Hysteria2's QUIC idle is niko-server's, 60 s.)
	// A flow costs the front a map entry, and only a classified Initial
	// makes one. niko-server takes 5 s to 10 min here.
	FrontUDPIdle   = QUICIdle + frontUDPMargin
	frontUDPMargin = 30 * time.Second
)

// Paths are the directories the renderer refers to.
type Paths struct {
	Rendered string // written by rayd
	Run      string // runtime directories of the data plane
	// Supervised: the data plane runs as rayd's child processes, under
	// rayd's own user, without systemd (rayd serve -supervise). The peer
	// checks on the sockets then expect that user, not the fixed UIDs.
	Supervised bool
}

// PeerUID is the UID a process accepts on its socket: the fixed one, or
// rayd's own when the data plane runs supervised.
func (p Paths) PeerUID(fixed int) int {
	if p.Supervised {
		return os.Getuid()
	}
	return fixed
}

// DefaultPaths are the paths on an installed node.
var DefaultPaths = Paths{
	Rendered: "/var/lib/raycontrol/rendered",
	Run:      "/run/niko",
}

// Service is a service with its secrets.
type Service struct {
	store.Service
	Secrets map[string][]byte
}

// User is an active user.
type User struct {
	ID       int64
	Name     string
	Services []int64
	// LAN: the administrator lets the user's devices see each other over
	// Yggdrasil (lan-v1 §1.1); a device needs its own consent too
	// (store.DeviceSecret.LAN).
	LAN bool
}

// Model is everything the renderer needs.
type Model struct {
	NodeID string
	Host   string
	Domain string
	// DNSName is the node's own name under Domain (spec/names-v1.md §2);
	// ByName: the links are for a client that resolves names (its
	// subscription request said so, names-v1 §4), so they carry names,
	// the addresses as a fallback.
	DNSName string
	ByName  bool
	// XHTTP: the client takes XHTTP form A's lines (its subscription
	// request said so, spec/xhttp-a-v1.md §12.3); without it, and in
	// rayctl user export, there are none.
	XHTTP bool
	// XHTTPCDN: the same of form B's (spec/xhttp-b-v1.md §8).
	XHTTPCDN bool
	Services []Service // enabled only
	Users    []User    // active: enabled, not expired, not over the traffic limit
	// Traffic: some user has a traffic limit (traffic-limit-v1 §5), or the
	// administrator keeps the counting on (rayctl traffic counting on,
	// integrations-v1 §2.4): the Xray processes count each user's bytes
	// and give them on their API.
	// Without it, and with the connection limits off, their configs have
	// no stats at all.
	Traffic bool
	// Inner maps user ID to the VLESS UUID at the inner stage.
	Inner map[int64]string
	// IPv6 is false on hosts without IPv6 sockets (ipv6.disable=1): the
	// front must not ask for [::] there, or it does not start at all.
	IPv6 bool
	// IPv6Egress: the host reaches the IPv6 internet (HostIPv6Egress), not
	// only opens IPv6 sockets. Without it the Xray configs resolve names
	// to IPv4 alone: Xray dials one of a name's addresses at random, and
	// with the connection limits an IPv6 one failing with ENETUNREACH is
	// not dialled again (spec/conn-limit-v1.md §3.3).
	IPv6Egress bool
	// Creds maps service ID and user ID to the user's current UUID for
	// services whose users are Xray clients (REALITY).
	Creds map[int64]map[int64]string
	// Sets are the same credentials (inner included) with their rotation:
	// the next UUID and the previous one in its grace period (R4-1).
	Sets map[int64]map[int64]store.Credential
	// Now dates the generated site; zero is the time of rendering.
	Now time.Time
	// PinsSince and PinsAfter hold back new pins (sub.Server.PinsSince):
	// a site whose pins changed at PinsSince or later (its tls_next_at)
	// gives its lines no niko-pin before PinsAfter. Zero PinsSince: none
	// held.
	PinsSince, PinsAfter time.Time
	// FrontTCP puts TCP 443 behind the niko-server front (tcpmux, v0.2,
	// docs/decisions.md R2-15): REALITY on a unix socket with PROXY v2,
	// DoH and naive as passed sockets. Collect sets it; without it REALITY
	// binds its TCP port itself (R2-7), and DoH and naive are not served.
	FrontTCP bool
	// FrontUDP puts UDP 443 behind the front (udpmux, v0.3, R3-4, R3-5):
	// Hysteria2 always; DoH3 and naive-quic only with it.
	FrontUDP bool
	// DNSAuth maps a DNS tunnel with dnsauth on to the keys of the
	// devices allowed on it (spec/dnsauth-v1.md): "<device id> <hex>".
	// Only CollectForRender fills it.
	DNSAuth map[int64][]string
	// Salamander maps a hy2-obfs service to the salamander passwords its
	// front route accepts (spec/salamander-device-v1.md §4.1), sorted:
	// each allowed device's of each S the service accepts, and S itself
	// in the shared window (§5). Only CollectForRender fills it, and only
	// with SalamanderDevice.
	Salamander map[int64][]string
	// FrontCopies says whether the front's installed unit copies in the
	// credential at a path (deploy.UnitCopies); nil: it copies in all the
	// render names (rayctl apply, which writes the unit with the render,
	// and the supervisor's own plan). A hy2-obfs whose salamander password
	// the unit does not copy in yet waits for rayctl apply off the front:
	// the front reads every password at its start, and one missing keeps
	// it from starting, every route on UDP and TCP 443 with it.
	FrontCopies func(path string) bool
	// Attest is app-attest-v1's state for the naive processes
	// (spec/app-attest-v1.md): rayd's apply sets it (live.Applier.Attest),
	// and each naive service gets it in its file NaiveAttest, with the
	// bindings of its own site's pins. nil: no such file is rendered, and
	// the one on the disk stays (rayctl apply's render, the supervisor's).
	Attest *naive.AttestSnapshot
	// Deployed says whether rayctl apply has installed a service's unit;
	// nil: every service's (the deployment's own render, rayd -supervise,
	// a node not deployed yet). A service with a unit of its own (OwnUnit)
	// that is not deployed yet, added or enabled through the API, keeps
	// its files but is left out of the front, and subscriptions leave its
	// profile out (HoldUndeployed): its process does not run, and a route
	// or a line to it failed every client that tried it, with an EOF.
	Deployed func(service string) bool
	// Devices maps user ID to the user's devices not revoked: each has its
	// own key in the Yggdrasil mesh, from its SPA key, and its LAN consent.
	// Only CollectForRender fills it, and only with a Yggdrasil service.
	Devices map[int64][]store.DeviceSecret
	// DNSProbeKey is the node's dnsprobe-v1 key (docs/spec/dnsprobe-v1.md)
	// when it has a DNS tunnel: the front answers resolver checks with it.
	DNSProbeKey []byte
	// NSName is the name DNS tunnel zones are delegated to ("" before
	// one is chosen): the front answers the apex of dnstt zones with it.
	NSName string
	// Debug: the debug window is open (rayctl debug): niko-server logs at
	// debug level. Xray stays at warning: at info it logs the users'
	// destinations.
	Debug bool
	// LinkMbps is the speed of the node's link, Mbit/s, 0 when unknown
	// (HostLink): the ceiling of Hysteria2's Brutal where up_mbps is not
	// set. Only CollectForRender fills it.
	LinkMbps int
	// QUICCIDKey is the node's secret of routable connection IDs
	// (docs/spec/quic-cid-route-v1.md): the front reads the labels of its
	// QUIC backends' connection IDs with it, and they make them.
	QUICCIDKey []byte
	// ConnLimitOff: the per-user connection limits are off (rayctl
	// conn-limit off, spec/conn-limit-v1.md §8): naive and Hysteria2 (from
	// niko-server v0.17.0) read it from their conn-limit file without a
	// restart; the Xray configs lose their limits, and the processes
	// restart.
	ConnLimitOff bool
	// RelayNames are the relays' names for the services, by relay, then
	// service (spec/relay-names-v1.md §3, provision.RelayNames): clients
	// through a relay send them as SNI, the front routes them to the
	// service, and a REALITY takes them as its own.
	RelayNames []provision.RelayName
	// RelayExempt are the relays' addresses (provision.RelayPrefixes),
	// with an XHTTP form A only: its streams from them get the fork's
	// bucket for relays (serverPreAuthExempt, spec/xhttp-a-v1.md §9).
	RelayExempt []netip.Prefix
	// TLSRoots are the roots the Xray processes verify their DoH with
	// (roots.Pool.Bundle: rayd's own, R4-41), as PEM; nil: the embedded
	// list alone. Only CollectForRender fills it.
	TLSRoots []byte
}

// RelayNamesOf are the names relays have for a service, by relay.
func (m Model) RelayNamesOf(service int64) []string {
	var out []string
	for _, rn := range m.RelayNames {
		if rn.Service == service {
			out = append(out, rn.Name)
		}
	}
	return out
}

// nikoLevel is niko-server's log level for the model.
func (m Model) nikoLevel() string {
	if m.Debug {
		return "debug"
	}
	return "warn"
}

// DNSSealMode is a DNS tunnel's seal mode (dnsseal-v1 for dnstt, mdseal-v1
// for masterdns): off, optional or required; off when unset.
func DNSSealMode(s store.Service) string { return provision.DNSSealMode(s) }

// DNSSealKeyFile is the dnsseal-v1 keys file among a dnstt service's.
const DNSSealKeyFile = "seal.keys"

// DNSAuthMode is a DNS tunnel's dnsauth-v1 mode: off, optional or
// required (spec/dnsauth-v1.md §5).
func DNSAuthMode(s store.Service) string { return provision.DNSAuthMode(s) }

// DNSAuthHint is a DNS tunnel's dnsauth-v2 mode (provision.DNSAuthHint).
func DNSAuthHint(s store.Service) string { return provision.DNSAuthHint(s) }

// DNSAuthKeys is the file name of a DNS tunnel's device keys.
const DNSAuthKeys = "auth.keys"

// Collect reads the model from the store and creates missing inner
// credentials for users who reach a service behind the inner stage.
func Collect(ctx context.Context, st *store.Store) (Model, error) {
	m := Model{IPv6: HostIPv6(), IPv6Egress: HostIPv6Egress(), FrontTCP: true, FrontUDP: true}
	m.Debug = time.Now().Before(st.DebugUntil(ctx))
	params, err := node.LoadParams(ctx, st)
	if err != nil {
		return m, err
	}
	if m.ConnLimitOff, err = st.ConnLimitOff(ctx); err != nil {
		return m, err
	}
	m.NodeID = hex.EncodeToString(params.NodeID[:])
	if m.Host, err = node.Host(ctx, st); err != nil {
		return m, err
	}
	if m.Domain, err = provision.Domain(ctx, st); err != nil {
		return m, err
	}
	if m.DNSName, err = provision.NodeDNSName(ctx, st); err != nil {
		return m, err
	}
	if m.RelayNames, err = provision.RelayNames(ctx, st); err != nil {
		return m, err
	}
	// Settings and secrets as one read: a subscription built across a
	// change of both (the operator's certificate replacing the node's)
	// must not pair the settings of before with the chain of after, and
	// publish the pins of a certificate marked as not the node's own
	// (spec/cert-pin-v1.md §7).
	services, allSecrets, err := st.ServicesWithSecrets(ctx)
	if err != nil {
		return m, err
	}
	var inner *Service
	for _, s := range services {
		if !s.Enabled {
			continue
		}
		secrets := allSecrets[s.ID]
		// dnsseal-v1: a dnstt service from before it gets its key now.
		if s.Kind == "dnstt" {
			if secrets[provision.SecretSealKey], err = provision.EnsureSealKey(ctx, st, s, secrets); err != nil {
				return m, err
			}
		}
		// A naive service from before its key of QUIC stateless resets
		// gets it now; one from before R4-42 its next name, which the
		// front routes from this render on, before any subscription has
		// it.
		if s.Kind == "naive" {
			if secrets[provision.SecretQUICReset], err = provision.EnsureQUICResetKey(ctx, st, s, secrets); err != nil {
				return m, err
			}
			if s, err = provision.EnsureNaiveNext(ctx, st, s, m.Domain); err != nil {
				return m, err
			}
		}
		m.Services = append(m.Services, Service{s, secrets})
	}
	for i := range m.Services {
		if m.Services[i].Kind == "inner" {
			inner = &m.Services[i]
		}
	}
	// The relays' addresses, for form A's buckets: a relay added or
	// removed renders its config again.
	if slices.ContainsFunc(m.Services, func(s Service) bool { return s.Kind == provision.XHTTPReality }) {
		relays, err := st.ListRelays(ctx)
		if err != nil {
			return m, err
		}
		m.RelayExempt = provision.RelayPrefixes(relays)
	}
	// The dnsprobe-v1 key, made once whatever the services: the front's
	// unit installs it from the first deploy, so a dnstt service added
	// later through the API finds it there (a front told to read a key
	// its unit never copied in would stay down, 443 and 53 with it).
	if m.DNSProbeKey, err = st.DNSProbeKey(ctx); err != nil {
		return m, err
	}
	if m.NSName, err = provision.NSName(ctx, st); err != nil {
		return m, err
	}
	// The secret of routable connection IDs, made once whatever the
	// services: the front and every QUIC backend share it.
	if m.QUICCIDKey, err = st.QUICCIDKey(ctx); err != nil {
		return m, err
	}

	users, err := st.ListUsers(ctx)
	if err != nil {
		return m, err
	}
	// Kept on by the administrator, or while some user has a limit
	// (integrations-v1 §2.4).
	if m.Traffic, err = st.TrafficCountingOn(ctx); err != nil {
		return m, err
	}
	now := time.Now()
	var needInner []int64
	for _, u := range users {
		m.Traffic = m.Traffic || u.Limited()
		// Disabled, expired and over the limit alike: off every profile.
		if !u.Active(now) {
			continue
		}
		m.Users = append(m.Users, User{ID: u.ID, Name: u.Name, Services: u.Services, LAN: u.LAN})
		if slices.ContainsFunc(m.Services, func(s Service) bool {
			return provision.NeedsInner(s.Kind) && slices.Contains(u.Services, s.ID)
		}) {
			needInner = append(needInner, u.ID)
		}
	}
	m.Creds = map[int64]map[int64]string{}
	m.Sets = map[int64]map[int64]store.Credential{}
	for _, svc := range m.Services {
		if !UserCredentials(svc.Kind) {
			continue
		}
		var ids []int64
		for _, u := range m.Users {
			if slices.Contains(u.Services, svc.ID) {
				ids = append(ids, u.ID)
			}
		}
		all, err := st.CredentialSets(ctx, svc.ID, ids, NewUUID)
		if err != nil {
			return m, err
		}
		m.Creds[svc.ID] = map[int64]string{}
		m.Sets[svc.ID] = map[int64]store.Credential{}
		for _, id := range ids {
			m.Creds[svc.ID][id] = all[id].Current
			m.Sets[svc.ID][id] = all[id]
		}
	}
	if inner != nil {
		all, err := st.CredentialSets(ctx, inner.ID, needInner, NewUUID)
		if err != nil {
			return m, err
		}
		m.Inner = map[int64]string{}
		m.Sets[inner.ID] = map[int64]store.Credential{}
		for _, id := range needInner {
			m.Inner[id] = all[id].Current
			m.Sets[inner.ID][id] = all[id]
		}
	}
	return m, nil
}

// CollectForRender is Collect plus what only the rendered files need: the
// dnsauth-v1 keys of the devices allowed on each DNS tunnel that has it
// on, derived per service (spec/dnsauth-v1.md §2). Subscriptions and
// exports take Collect and skip the devices and the key derivation.
func CollectForRender(ctx context.Context, st *store.Store) (Model, error) {
	m, err := Collect(ctx, st)
	if err != nil {
		return m, err
	}
	m.LinkMbps, _ = HostLink()
	m.TLSRoots = roots.Node.Pool().Bundle()
	var params spa.Params
	var devices []spa.Device
	var checkKey []byte
	for _, svc := range m.Services {
		if DNSAuthMode(svc.Service) == "off" {
			continue
		}
		if devices == nil {
			if params, err = node.LoadParams(ctx, st); err != nil {
				return m, err
			}
			if devices, err = st.SPADevices(ctx); err != nil {
				return m, err
			}
		}
		if m.DNSAuth == nil {
			m.DNSAuth = map[int64][]string{}
		}
		lines := []string{}
		for _, d := range devices {
			if slices.Contains(d.Allowed, uint16(svc.ID)) {
				k := spa.DNSAuthKey(d.Key, params.NodeID, uint16(svc.ID))
				lines = append(lines, d.ID+" "+hex.EncodeToString(k[:]))
			}
		}
		// The node's own line: its check tags its polls (dnscheck). Not
		// for masterdns, whose check asks a random name, untagged: a key
		// there would be one nobody uses.
		if svc.Kind == "dnstt" {
			if checkKey == nil {
				if checkKey, err = st.DNSCheckKey(ctx); err != nil {
					return m, err
				}
			}
			k, err := provision.DNSCheckAuthKey(checkKey, params.NodeID, svc.ID)
			if err != nil {
				return m, err
			}
			lines = append(lines, provision.DNSCheckDevice+" "+hex.EncodeToString(k[:]))
		}
		m.DNSAuth[svc.ID] = lines
	}
	if SalamanderDevice() {
		if err := collectSalamander(ctx, st, &m, devices, time.Now()); err != nil {
			return m, err
		}
	}
	return m, collectDevices(ctx, st, &m)
}

// collectSalamander fills Model.Salamander: for each hy2-obfs service, the
// passwords of the devices allowed on it (store.SPADevices, as the DNS
// tunnels' keys: a device revoked, a user disabled, expired or without the
// service is not there) for each S it accepts at now
// (provision.ObfsSecrets), and the current and previous S themselves
// while its shared window is open (store.SalamanderShared). devices are
// the SPA devices if read already.
func collectSalamander(ctx context.Context, st *store.Store, m *Model, devices []spa.Device, now time.Time) error {
	for _, svc := range m.Services {
		if svc.Kind != "hy2-obfs" {
			continue
		}
		if devices == nil {
			var err error
			if devices, err = st.SPADevices(ctx); err != nil {
				return err
			}
			if devices == nil {
				devices = []spa.Device{}
			}
		}
		shared, err := st.SalamanderShared(ctx, svc.ID, now)
		if err != nil {
			return err
		}
		set := map[string]bool{}
		secrets := provision.ObfsSecrets(svc.Service, svc.Secrets, now)
		for i, secret := range secrets {
			if len(secret) == 0 {
				continue
			}
			for _, d := range devices {
				if slices.Contains(d.Allowed, uint16(svc.ID)) { //nolint:gosec // G115: service IDs fit (CHECK)
					set[store.SalamanderDevicePassword(string(secret), d.Key[:])] = true
				}
			}
			// The next S was never in a link: none holds it alone.
			if shared && (i == 0 || !bytes.Equal(secret, svc.Secrets[provision.NextSecret(provision.SecretObfsPassword)])) {
				set[string(secret)] = true
			}
		}
		if m.Salamander == nil {
			m.Salamander = map[int64][]string{}
		}
		m.Salamander[svc.ID] = slices.Sorted(maps.Keys(set))
	}
	return nil
}

// CollectYggdrasil is Collect plus the devices of the Yggdrasil users file
// (Model.Devices), as CollectForRender fills them, and nothing else of
// it: what YggdrasilPeers needs, without the DNS tunnels' device keys.
func CollectYggdrasil(ctx context.Context, st *store.Store) (Model, error) {
	m, err := Collect(ctx, st)
	if err != nil {
		return m, err
	}
	return m, collectDevices(ctx, st, &m)
}

// collectDevices fills Model.Devices when the model has a Yggdrasil
// service: each device not revoked has its own key in the mesh.
func collectDevices(ctx context.Context, st *store.Store, m *Model) error {
	if !slices.ContainsFunc(m.Services, func(s Service) bool { return s.Kind == "yggdrasil" || s.Kind == provision.XHTTPCDN }) {
		return nil
	}
	var err error
	m.Devices, err = st.ActiveDeviceSecrets(ctx)
	return err
}

// NewUUID makes a random (version 4) UUID, the VLESS credential
// (store.NewUUID, which a revocation's new credentials take too).
func NewUUID() (string, error) { return store.NewUUID() }

// File is one rendered file.
type File struct {
	Path    string
	Mode    uint32
	Group   string // readable by this group
	Content []byte
	// Service is the service whose process reads the file ("front" for the
	// front); a change restarts that process.
	Service string
	// Reload: the process reads the file again by itself when it changes
	// (users of naive), so a change needs no restart.
	Reload bool
	// Needed: the service's unit waits for the file (ConditionPathExists).
	// Only with Reload does it say anything: a new file the process rereads
	// starts no unit unless the unit waited for it (the certificate chain
	// of naive and of the site).
	Needed bool
	// Refresh: only replaces the file if it is there. The users of a
	// service that failed to render (Q-1) still go out, so a revocation
	// reaches its running process; nothing new is made for it.
	Refresh bool
	// AtStart: the process reads the file once, at its start, and serves
	// without it; no unit waits for it. Writing it restarts nothing: the
	// process has it from its next start on (naive-quic's key of stateless
	// resets, which is of use only after a restart).
	AtStart bool
	// Ungated: no unit waits for the file (its ConditionPathExists names
	// another), so a new one restarts only a running process and a unit
	// stopped on purpose stays stopped (an Xray process's roots: they come
	// to an existing node with an update, after its units).
	Ungated bool
	// Appears: with Reload, the process watches for the file before it is
	// there too, and runs without it (naive's attest.json, the mode off):
	// a new one restarts nothing either. It comes to a running naive with
	// the update that brings it, or after it was taken away; a restart for
	// it would cut every tunnel of the node for nothing.
	Appears bool
	// Pair is the path of a file listed after this one (a key's chain) that
	// is written with it when this one changes: both are made as temporary
	// files first, then renamed, this one first. A full disk leaves both
	// as they were; only a stop between the two renames leaves this one
	// new and the other old (spec/cert-pin-v1.md §6).
	Pair string
}

// UnitName is the systemd unit of a service's process.
func UnitName(service string) string { return "niko-" + service + ".service" }

// OwnUnit says whether a service of kind runs in a unit of its own
// (UnitName), which rayctl apply installs (deploy.Build): the subscription, the API and SSH have no process of their own, and
// olcrtc and openflux are not deployed by this version.
func OwnUnit(kind string) bool {
	switch kind {
	case "inner", "site", "reality", provision.XHTTPReality, "hy2-masq", "hy2-obfs", "naive", "doh", "yggdrasil", provision.XHTTPCDN,
		"dnstt", "masterdns", "slipstream":
		return true
	}
	return false
}

// AwaitsApply says whether s waits for rayctl apply to install its unit
// (Model.Deployed): a service added or enabled through the API on a node
// deployed before it.
func (m Model) AwaitsApply(s Service) bool {
	return m.Deployed != nil && OwnUnit(s.Kind) && !m.Deployed(s.Name)
}

// HoldUndeployed takes the services that wait for rayctl apply
// (AwaitsApply) out of the model, for subscriptions and exports: no
// profile of theirs, and nothing that goes by them (the REALITY beside
// XHTTP form A, the Yggdrasil of the LAN, the channel probes). It returns
// their names.
func (m *Model) HoldUndeployed() []string {
	var held []string
	m.Services = slices.DeleteFunc(m.Services, func(s Service) bool {
		if m.AwaitsApply(s) {
			held = append(held, s.Name)
			return true
		}
		return false
	})
	return held
}

// GroupName is the system user and group of a service's process.
func GroupName(service string) string { return "niko-" + service }

func (p Paths) socket(service, kind string) string { return path.Join(p.Run, service, kind+".sock") }

// Credential is where a process finds a secret: systemd (root) copies it
// from the rendered file into the service's runtime directory before the
// start, readable by the service user only (docs/decisions.md, R2-9).
func (p Paths) Credential(service, name string) string {
	return path.Join(p.Run, service, name)
}

// APISocket is the gRPC API socket of an Xray process (inner, REALITY). Its
// directory belongs to the service user and the rayd group only: the
// tunnels that reach the inner VLESS socket must not reach the API.
func (p Paths) APISocket(service string) string {
	return path.Join(p.Run, service+"-api", "api.sock")
}

// TLSRootsDir is the directory of an Xray process's roots (Paths.TLSRoots),
// in its rendered directory.
const TLSRootsDir = "tls-roots"

// TLSRoots is the file of the roots an Xray process verifies its DoH with
// (Model.TLSRoots): its unit names it in SSL_CERT_FILE, which Go's
// crypto/x509 reads in place of the image's store.
func (p Paths) TLSRoots(service string) string {
	return path.Join(p.Rendered, service, TLSRootsDir, "roots.pem")
}

// TLSRootsEnv is an Xray process's environment for its roots, KEY=VALUE:
// its unit's Environment (deploy), the supervisor's under -supervise.
// SSL_CERT_FILE names the file; SSL_CERT_DIR names /dev/null
// (TLSRootsCertDir), not the file's directory nor the image's.
func (p Paths) TLSRootsEnv(service string) []string {
	return []string{"SSL_CERT_FILE=" + p.TLSRoots(service), "SSL_CERT_DIR=" + TLSRootsCertDir}
}

// TLSRootsCertDir is an Xray process's SSL_CERT_DIR: something that can
// never hold a file. Go's crypto/x509 reads every file of SSL_CERT_DIR,
// dotfiles too, so the file's own directory would trust a full bundle an
// apply cut short left beside it (live.stageFile's .tmp-*) after root
// narrowed the roots. /dev/null is in every sandbox (PrivateDevices
// keeps it) and under -supervise; reading it as a directory fails
// (ENOTDIR), which crypto/x509 passes over once SSL_CERT_FILE gave it a
// root (loadOnDiskRoots), and with no root from the file it is the error
// x509.SystemCertPool returns: DoH (nil RootCAs) then trusts nothing.
const TLSRootsCertDir = "/dev/null"

// tlsRootsFile is an Xray process's roots, beside its config: a change
// restarts it, as the process reads them once. Its unit waits for the
// config, not for them: a new one restarts only a running process.
func tlsRootsFile(s Service, m Model, p Paths) File {
	b := m.TLSRoots
	if len(b) == 0 {
		b = embeddedRoots()
	}
	return File{Path: p.TLSRoots(s.Name), Mode: 0o640, Group: GroupName(s.Name), Content: b, Service: s.Name, Ungated: true}
}

var embeddedRoots = sync.OnceValue(func() []byte { return roots.Build(roots.Settings{}, nil).Bundle() })

// XrayKinds run on Xray and get their users through its API.
var XrayKinds = []string{"inner", "reality", provision.XHTTPReality}

// UserCredentials reports whether every user of a service kind has a
// secret of their own there, with rotation (R4-1): a UUID for REALITY and
// XHTTP form A, a password for Hysteria2 (a UUID too: 122 random bits).
func UserCredentials(kind string) bool {
	return provision.HasRealityKeys(kind) || kind == "doh" || kind == "naive" || IsHysteria(kind)
}

// IsHysteria reports whether the kind is Hysteria2.
func IsHysteria(kind string) bool { return kind == "hy2-masq" || kind == "hy2-obfs" }

// IsXray reports whether the service runs on Xray.
func IsXray(kind string) bool { return slices.Contains(XrayKinds, kind) }

// XrayUsers returns the inbound tag and the users (email -> UUID) of an Xray
// service, as rayd syncs them through the API; the same names and secrets
// go into the users files of Hysteria2 and naive. Each credential goes by
// its own name for its whole life (store.CredentialName): a switch, the
// next becoming current and the current previous, leaves the set as it
// was, and only a credential published or past its grace comes or goes.
func XrayUsers(m Model, s Service) (tag string, users map[string]string) {
	creds := m.Inner
	tag = InnerTag
	switch {
	case provision.HasRealityKeys(s.Kind):
		// Form A's inbounds are REALITY's, in a process of their own.
		creds, tag = m.Creds[s.ID], RealityTag
	case IsHysteria(s.Kind):
		creds, tag = m.Creds[s.ID], "" // niko-server: the same users in a file
	case s.Kind == "naive":
		creds, tag = m.Creds[s.ID], "" // not Xray: the same users, hashed into a file
	}
	now := m.Now
	if now.IsZero() {
		now = time.Now()
	}
	users = make(map[string]string, len(creds))
	for id, uuid := range creds {
		users[store.CredentialName(id, uuid)] = uuid
		// While a credential rotates, the next UUID (and for a grace period
		// the previous one) gets in too.
		if set, ok := m.Sets[s.ID][id]; ok {
			if set.Next != "" {
				users[store.CredentialName(id, set.Next)] = set.Next
			}
			if set.Prev != "" && now.Before(set.PrevUntil) {
				users[store.CredentialName(id, set.Prev)] = set.Prev
			}
		}
	}
	return tag, users
}

// xrayClients are the inbound's clients, in a stable order.
func xrayClients(m Model, s Service, flow string) []map[string]string {
	_, users := XrayUsers(m, s)
	clients := make([]map[string]string, 0, len(users))
	for _, email := range slices.Sorted(maps.Keys(users)) {
		c := map[string]string{"id": users[email], "email": email}
		if flow != "" {
			c["flow"] = flow
		}
		clients = append(clients, c)
	}
	return clients
}

// InnerSocket is the VLESS socket of the inner stage.
func (p Paths) InnerSocket(inner string) string { return p.socket(inner, "vless") }

func jsonFile(v any) ([]byte, error) {
	b, err := json.MarshalIndent(v, "", "  ")
	return append(b, '\n'), err
}

// Render returns all files for the model. Kinds the renderer does not
// handle yet, and services waiting for a certificate, are skipped and named
// in the second result. A service that cannot be rendered comes back in a
// ServiceErrors, with the files of all the others.
func Render(m Model, p Paths) ([]File, []string, error) {
	var files []File
	var skipped []string
	var inner *Service
	for i := range m.Services {
		if m.Services[i].Kind == "inner" {
			inner = &m.Services[i]
		}
	}

	type route struct {
		Zone    string `json:"zone"`
		Backend string `json:"backend"`
		// Probe: the front answers dnsprobe-v1 in this zone. dnstt and
		// slipstream: the answers are built as dnstt's.
		Probe bool `json:"probe,omitempty"`
		// NS: the name the zone is delegated to; the front answers SOA
		// and NS at its apex (niko-server v0.9.0). Every DNS tunnel's
		// zone: MasterDnsVPN answers the apex with an empty NOERROR
		// without AA, which resolvers take for a lame server (SERVFAIL).
		NS []string `json:"ns,omitempty"`
		// SealPad: probe answers padded as the zone's sealed ones
		// (niko-server v0.10.0).
		SealPad bool `json:"seal_pad,omitempty"`
		// Tag: "slipstream", the front checks each query's dnsauth-v2
		// tag with the keys of AuthKeysFile, by the hint, before the
		// backend sees it (niko-server v0.13.0, spec/slipstream-v1.md §2).
		Tag          string `json:"tag,omitempty"`
		AuthKeysFile string `json:"auth_keys_file,omitempty"`
	}
	type backendRef struct {
		Socket string `json:"socket"`
		Mode   string `json:"mode"`
		UID    int    `json:"uid"`
		// Devices: the front names each query's device (IPC version 2,
		// niko-server v0.14.0), for the server's limit per device.
		Devices bool `json:"devices,omitempty"`
		// CIDLabel: the label of a QUIC backend's connection IDs, by
		// which the front finds the backend of a client whose address
		// changed (niko-server v0.18.0, spec/quic-cid-route-v1.md).
		CIDLabel int `json:"cid_label,omitempty"`
	}
	// The front routes QUIC by connection ID with its backends' labels'
	// keys, from niko-server v0.18.0 (frontCID); rayd's own QUIC servers
	// make labelled IDs whatever the front reads (cid).
	cid := len(m.QUICCIDKey) == cidkey.SecretLen
	frontCID := cid && NikoServerAtLeast(NikoCIDRouteFrom)
	label := func(s Service) int {
		if frontCID {
			return CIDLabel(s.ID)
		}
		return 0
	}
	type tcpRoute struct {
		SNI     []string `json:"sni"`
		Backend string   `json:"backend"`
	}
	type udpRoute struct {
		SNI                    []string `json:"sni,omitempty"`
		SalamanderPasswordFile string   `json:"salamander_password_file,omitempty"`
		// SalamanderPasswordsFile: the devices' passwords, which the front
		// rereads (niko-server v0.19.3, spec/salamander-device-v1.md §4.2).
		SalamanderPasswordsFile string `json:"salamander_passwords_file,omitempty"`
		Backend                 string `json:"backend"`
	}
	var udpRoutes []udpRoute
	var zones []route
	taken := map[string]string{} // a zone in the front: its service
	var tcpRoutes []tcpRoute
	tcpDefault := "" // the first REALITY service: its target answers like the site
	backends := map[string]backendRef{}
	// A name the front routes, TCP and UDP apart: its service. niko-server
	// refuses its whole config when two routes carry one name (TCP 443, UDP
	// 443 and UDP 53 go down with it): the first service to claim a name
	// has it.
	tcpNames, udpNames := map[string]string{}, map[string]string{}
	// realitySites are the sites of the REALITY services the front carries,
	// once all but XHTTP form A are rendered.
	var realitySites map[string]bool
	// claim takes names in a table for a service. The first is the one in
	// its links: taken by another service, the service is not routed at all
	// (an error, as a zone that nests). The others (a previous or next name)
	// are left out of its route when another has them.
	claim := func(table map[string]string, service string, names ...string) ([]string, error) {
		var out []string
		for i, n := range names {
			key := provision.CanonicalZone(n)
			switch other, taken := table[key]; {
			case key == "" && i == 0:
				return nil, errors.New("no server name")
			case key == "" || other == service:
			case taken && i == 0:
				return nil, fmt.Errorf("server name %s is routed to %s already: give one of them another", n, other)
			case taken:
			default:
				table[key] = service
				out = append(out, n)
			}
		}
		return out, nil
	}

	// one renders a service. On an error nothing of it is kept, and the
	// others go on (Q-1): one broken service must not hold back users,
	// revocations and key rotations everywhere else.
	one := func(s Service) error {
		switch s.Kind {
		case "dnstt", "masterdns":
			if inner == nil {
				return errors.New("needs the inner stage, which is missing or disabled")
			}
			all := provision.Zones(s.Service)
			if len(all) == 0 {
				return errors.New("no zone")
			}
			if err := zoneProblem(all, taken, m.NSName); err != nil {
				return err
			}
			for _, z := range all {
				taken[z] = s.Name
			}
			r := route{Backend: s.Name, Probe: s.Kind == "dnstt" && len(m.DNSProbeKey) == 32}
			// A zone whose answers are all sealed: the front pads its
			// probe answers as they are (dnsseal-v1 §6).
			r.SealPad = r.Probe && DNSSealMode(s.Service) == "required"
			// The apex for masterdns too: its backend answers SOA and NS
			// there as any other name, NOERROR without records and
			// without AA, and resolvers gave SERVFAIL for the zone.
			if m.NSName != "" {
				r.NS = []string{m.NSName}
			}
			// Each zone, the spare ones as the main one: the same
			// backend, probe, apex and padding (spec/dnszones-v1.md §4;
			// the front does not tie a tunnel's entries together).
			for _, z := range all {
				r.Zone = z
				zones = append(zones, r)
			}
			backends[s.Name] = backendRef{Socket: p.FrontSocket(s.Name, "packet"), Mode: "packet", UID: p.PeerUID(s.UID)}
			keys, ok := m.DNSAuth[s.ID]
			if !ok && DNSAuthMode(s.Service) != "off" {
				// An empty keys file would lock every device out.
				return errors.New("dnsauth keys not collected (render.CollectForRender)")
			}
			f, secrets, auth, err := dnsBackend(s, all, inner.Name, p, keys, m.nikoLevel())
			if err != nil {
				return err
			}
			files = append(files, f)
			files = append(files, secrets...)
			if auth != nil {
				files = append(files, *auth)
			}
		case "slipstream":
			if err := dnsTunnelProblem(s, inner != nil); err != nil {
				return err
			}
			ss, err := provision.ParseSlipstream(s.Service)
			if err != nil {
				return err
			}
			if err := zoneProblem([]string{ss.Zone}, taken, m.NSName); err != nil {
				return err
			}
			keys, ok := m.DNSAuth[s.ID]
			if !ok {
				// An empty keys file would lock every device out.
				return errors.New("dnsauth keys not collected (render.CollectForRender)")
			}
			fs, err := slipstreamFiles(s, p)
			if err != nil {
				return err
			}
			taken[ss.Zone] = s.Name
			auth := frontAuthFile(s, p, keys)
			r := route{Zone: ss.Zone, Backend: s.Name, Probe: len(m.DNSProbeKey) == 32, Tag: "slipstream", AuthKeysFile: auth.Path}
			if m.NSName != "" {
				r.NS = []string{m.NSName}
			}
			zones = append(zones, r)
			backends[s.Name] = backendRef{Socket: p.FrontSocket(s.Name, "packet"), Mode: "packet", UID: p.PeerUID(s.UID), Devices: true}
			files = append(files, fs...)
			files = append(files, auth)
		case "inner":
			f, err := innerConfig(s, m, p)
			if err != nil {
				return err
			}
			files = append(files, f, tlsRootsFile(s, m, p))
		case "reality":
			var rs RealitySettings
			_ = json.Unmarshal([]byte(s.Settings), &rs)
			if rs.Site != "" && !m.hasCert(rs.Site) {
				skipped = append(skipped, s.Name+" (waits for the certificate of "+rs.Site+")")
				return nil
			}
			f, err := realityConfig(s, m, p)
			if err != nil {
				return err
			}
			files = append(files, f, tlsRootsFile(s, m, p))
			if m.FrontTCP {
				backends[s.Name] = backendRef{Socket: p.FrontSocket(s.Name, "reality"), Mode: "proxy-v2", UID: p.PeerUID(s.UID)}
				var rs RealitySettings
				_ = json.Unmarshal([]byte(s.Settings), &rs)
				// A REALITY that is not the default (the first) takes the
				// name before its last switch too, until the next one: a
				// client still on it reaches this REALITY (its previous keys
				// in their grace, R4-19; after it, its site), not the
				// default's. The grace's end changes no route, so no restart
				// of the front comes with it. The default gets every name no
				// route has: its routes stay as they were.
				own := []string{rs.SNI}
				if tcpDefault != "" {
					own = append(own, provision.ParseRealityState(s.Service).SNIPrev)
				}
				// Its names at the relays (relay-names-v1 §7), the
				// default's too: a route says where they go.
				own = append(own, m.RelayNamesOf(s.ID)...)
				names, err := claim(tcpNames, s.Name, own...)
				if err != nil {
					return err
				}
				tcpRoutes = append(tcpRoutes, tcpRoute{SNI: names, Backend: s.Name})
				if tcpDefault == "" {
					tcpDefault = s.Name
				}
			}
		case provision.XHTTPReality:
			// Form A (spec/xhttp-a-v1.md §3): behind the front only, beside
			// an enabled REALITY of its site, which answers the names the
			// front does not know; under its own names, never the default.
			site := provision.SiteOf(s.Service)
			switch {
			case !m.FrontTCP:
				skipped = append(skipped, s.Name+" (needs the front on TCP 443)")
				return nil
			case !slices.ContainsFunc(m.Services, func(r Service) bool { return r.Kind == "reality" && site != "" && provision.SiteOf(r.Service) == site }):
				skipped = append(skipped, s.Name+" (needs an enabled REALITY of its site "+site+")")
				return nil
			case !m.hasCert(site):
				skipped = append(skipped, s.Name+" (waits for the certificate of "+site+")")
				return nil
			case !realitySites[site]:
				// Enabled, but not rendered (its settings broken): the
				// front has no REALITY of the site to answer its unknown
				// names.
				skipped = append(skipped, s.Name+" (needs a REALITY of its site "+site+" in the front, and none could be rendered)")
				return nil
			}
			f, err := xhttpConfig(s, m, p)
			if err != nil {
				return err
			}
			files = append(files, f, tlsRootsFile(s, m, p))
			backends[s.Name] = backendRef{Socket: p.FrontSocket(s.Name, XHTTPSocket), Mode: "proxy-v2", UID: p.PeerUID(s.UID)}
			var rs RealitySettings
			_ = json.Unmarshal([]byte(s.Settings), &rs)
			// Its name, the one before its last switch until the next (its
			// previous keys in their grace, R4-19; after it, its site) and
			// its names at the relays (relay-names-v1 §7), as a REALITY that
			// is not the default.
			own := append([]string{rs.SNI, provision.ParseRealityState(s.Service).SNIPrev}, m.RelayNamesOf(s.ID)...)
			names, err := claim(tcpNames, s.Name, own...)
			if err != nil {
				return err
			}
			tcpRoutes = append(tcpRoutes, tcpRoute{SNI: names, Backend: s.Name})
		case "hy2-masq", "hy2-obfs":
			if site := provision.SiteOf(s.Service); s.Kind == "hy2-masq" && !m.hasCert(site) {
				skipped = append(skipped, s.Name+" (waits for the certificate of "+site+")")
				return nil
			}
			fs, err := hysteriaFiles(s, m, p)
			if err != nil {
				return err
			}
			if s.Kind == "hy2-obfs" && SalamanderDevice() {
				// The devices' passwords, in a file of the front's that it
				// rereads (spec/salamander-device-v1.md §4.2): no copy of a
				// credential, so nothing to wait for. An empty list lets
				// nobody in, so one never collected is no list.
				keys, ok := m.Salamander[s.ID]
				if !ok {
					return errors.New("salamander passwords not collected (render.CollectForRender)")
				}
				f := frontSalamanderFile(s, p, keys)
				files = append(files, fs...)
				files = append(files, f)
				backends[s.Name] = backendRef{Socket: p.FrontSocket(s.Name, "packet"), Mode: "packet", UID: p.PeerUID(s.UID), CIDLabel: label(s)}
				udpRoutes = append(udpRoutes, udpRoute{SalamanderPasswordsFile: f.Path, Backend: s.Name})
				return nil
			}
			if s.Kind == "hy2-obfs" && m.FrontCopies != nil && !m.FrontCopies(p.FrontSalamander(s.Name)) {
				// Its files are written: rayctl apply's unit copies the
				// password from them, and rayd, restarted by that apply for
				// the service's group, routes it then. The front's copy
				// restarts nothing before: the front does not read it.
				for i := range fs {
					if fs[i].Service == "front" {
						fs[i].AtStart = true
					}
				}
				files = append(files, fs...)
				skipped = append(skipped, s.Name+" (waits for rayctl apply: the front does not have its password yet)")
				return nil
			}
			files = append(files, fs...)
			backends[s.Name] = backendRef{Socket: p.FrontSocket(s.Name, "packet"), Mode: "packet", UID: p.PeerUID(s.UID), CIDLabel: label(s)}
			if s.Kind == "hy2-obfs" {
				udpRoutes = append(udpRoutes, udpRoute{SalamanderPasswordFile: p.FrontSalamander(s.Name), Backend: s.Name})
			} else {
				var st struct {
					SNI string `json:"sni"`
				}
				_ = json.Unmarshal([]byte(s.Settings), &st)
				// Its names at the relays too (relay-names-v1 §7).
				names, err := claim(udpNames, s.Name, append([]string{strings.ToLower(st.SNI)}, m.RelayNamesOf(s.ID)...)...)
				if err != nil {
					return err
				}
				udpRoutes = append(udpRoutes, udpRoute{SNI: names, Backend: s.Name})
			}
		case "site":
			fs, err := siteFiles(s, m, p)
			if err != nil {
				return err
			}
			if fs == nil {
				skipped = append(skipped, s.Name+" (waits for its certificate)")
			}
			files = append(files, fs...)
		case "doh", "naive":
			// Behind the front only (R2-15): rayd doh and rayd naive take the
			// sockets it passes.
			if !m.FrontTCP {
				skipped = append(skipped, s.Name+" (needs the front on TCP 443)")
				return nil
			}
			var st struct {
				SNI string `json:"sni"`
			}
			_ = json.Unmarshal([]byte(s.Settings), &st)
			ref := backendRef{Socket: p.DoHSocket(s.Name), Mode: "fd", UID: p.PeerUID(s.UID)}
			quic := backendRef{Socket: p.DoH3Socket(s.Name), Mode: "packet", UID: p.PeerUID(s.UID), CIDLabel: label(s)}
			if s.Kind == "naive" {
				fs, err := naiveFiles(s, m, p)
				if err != nil {
					return err
				}
				if fs == nil {
					skipped = append(skipped, s.Name+" (waits for its site's certificate)")
					return nil
				}
				files = append(files, fs...)
				ref.Socket, quic.Socket = p.NaiveSocket(s.Name), p.NaiveQUICSocket(s.Name)
			}
			backends[s.Name] = ref
			// naive: its name, the ones before it still accepted (the one
			// before its last switch, and those left within the period
			// before, provision.NaivePrevious) and the one after its next
			// (R4-42), whatever is published: the routes, and front.json
			// with them, change at a switch only, which restarts the front
			// (it reads its routes at its start). A client that moves
			// early, or back, finds its names served.
			own := []string{strings.ToLower(st.SNI)}
			if s.Kind == "naive" {
				ns := provision.ParseNaiveState(s.Service)
				for _, n := range ns.Previous() {
					own = append(own, strings.ToLower(n))
				}
				own = append(own, strings.ToLower(ns.SNINext))
			}
			// And its names at the relays (relay-names-v1 §7): naive and
			// DoH take any name the front passes them.
			own = append(own, m.RelayNamesOf(s.ID)...)
			names, err := claim(tcpNames, s.Name, own...)
			if err != nil {
				return err
			}
			tcpRoutes = append(tcpRoutes, tcpRoute{SNI: names, Backend: s.Name})
			// The same names over QUIC: DoH3 and naive-quic (R3-5). An h3
			// client on a name not routed gets silence from the front, not
			// an error (niko-server's udpfront drops it).
			if m.FrontUDP {
				backends[quicBackend(s.Name)] = quic
				names, err := claim(udpNames, s.Name, own...)
				if err != nil {
					return err
				}
				udpRoutes = append(udpRoutes, udpRoute{SNI: names, Backend: quicBackend(s.Name)})
			}
		case "yggdrasil":
			// A TLS link behind tcpmux by name (R4-15), into inner.
			if !m.FrontTCP {
				skipped = append(skipped, s.Name+" (needs the front on TCP 443)")
				return nil
			}
			if inner == nil {
				return errors.New("needs the inner stage, which is missing or disabled")
			}
			if !m.hasCert(provision.SiteOf(s.Service)) {
				skipped = append(skipped, s.Name+" (waits for its site's certificate)")
				return nil
			}
			fs, err := yggdrasilFiles(s, m, *inner, p)
			if err != nil {
				return err
			}
			files = append(files, fs...)
			st, _, _ := YggdrasilNode(s)
			backends[s.Name] = backendRef{Socket: p.FrontSocket(s.Name, "fd"), Mode: "fd", UID: p.PeerUID(s.UID)}
			names, err := claim(tcpNames, s.Name, strings.ToLower(st.SNI))
			if err != nil {
				return err
			}
			tcpRoutes = append(tcpRoutes, tcpRoute{SNI: names, Backend: s.Name})
		case provision.XHTTPCDN:
			// On a port of its own, not the front's (spec/xhttp-b-v1.md §3).
			if inner == nil {
				return errors.New("needs the inner stage, which is missing or disabled")
			}
			if !m.hasCert(provision.SiteOf(s.Service)) {
				skipped = append(skipped, s.Name+" (waits for its site's certificate)")
				return nil
			}
			fs, err := cdnFiles(s, m, *inner, p)
			if err != nil {
				return err
			}
			files = append(files, fs...)
		case "ssh", "subscription", "api":
			// Not data-plane processes.
		default:
			skipped = append(skipped, s.Name+" ("+s.Kind+")")
		}
		return nil
	}
	var errs ServiceErrors
	// XHTTP form A after the others: it goes in only beside a REALITY of
	// its site that the front carries, which only the others' rendering
	// tells (spec/xhttp-a-v1.md §3).
	services := slices.Clone(m.Services)
	slices.SortStableFunc(services, func(a, b Service) int {
		switch formA := provision.XHTTPReality; {
		case a.Kind == b.Kind || a.Kind != formA && b.Kind != formA:
			return 0
		case a.Kind == formA:
			return 1
		}
		return -1
	})
	for _, s := range services {
		if s.Kind == provision.XHTTPReality && realitySites == nil {
			realitySites = map[string]bool{}
			for _, r := range m.Services {
				if _, routed := backends[r.Name]; routed && r.Kind == "reality" {
					realitySites[provision.SiteOf(r.Service)] = true
				}
			}
		}
		nf, nz, nt, nu, def, ns := len(files), len(zones), len(tcpRoutes), len(udpRoutes), tcpDefault, len(skipped)
		offFront := func() {
			zones, tcpRoutes, udpRoutes, tcpDefault = zones[:nz], tcpRoutes[:nt], udpRoutes[:nu], def
			// Its zones are not the front's after all: a later service
			// whose old zone nests with one of them is not left out for it
			// (review 15).
			for z, name := range taken {
				if name == s.Name {
					delete(taken, z)
				}
			}
			// Its names likewise: a later service may have them.
			for _, table := range []map[string]string{tcpNames, udpNames} {
				for n, name := range table {
					if name == s.Name {
						delete(table, n)
					}
				}
			}
			delete(backends, s.Name)
			delete(backends, quicBackend(s.Name))
		}
		switch err := one(s); {
		case err != nil:
			files = files[:nf]
			offFront()
			errs = append(errs, fmt.Errorf("service %s: %w", s.Name, err))
			files = append(files, accessFiles(s, m, p, inner)...)
		case m.AwaitsApply(s):
			// Its unit is not installed: nothing listens on its socket.
			// Its files stay, for the unit rayctl apply installs and
			// starts; the front routes to it once the unit is there.
			offFront()
			if len(skipped) == ns { // once: one that waits for its certificate says that
				skipped = append(skipped, s.Name+" (waits for rayctl apply: its unit is not installed)")
			}
		}
	}

	if len(backends) > 0 {
		sort.Slice(zones, func(i, j int) bool { return zones[i].Zone < zones[j].Zone })
		front := map[string]any{
			"schema":   Schema,
			"role":     "front",
			"log":      map[string]string{"level": m.nikoLevel()},
			"backends": backends,
		}
		if len(zones) > 0 {
			listen := []string{"0.0.0.0:53"}
			if m.IPv6 {
				listen = append(listen, "[::]:53")
			}
			// The front's counters for rayctl metrics (niko-server
			// v0.11.0): queries by zone, probes, refusals.
			dns := map[string]any{"listen": listen, "zones": zones, "stats_socket": p.FrontStats()}
			// dnsprobe-v1: the front answers resolver checks itself in
			// the dnstt and slipstream zones (niko-server v0.8.3).
			if slices.ContainsFunc(zones, func(z route) bool { return z.Probe }) {
				dns["probe_key_file"] = p.FrontDNSProbe()
			}
			front["dns"] = dns
		}
		// The key root copies in, with every front: the unit is written by
		// rayctl apply, the config also by rayd as services change, and a
		// dnstt zone may come between the two.
		if len(m.DNSProbeKey) == 32 {
			files = append(files, File{Path: path.Join(p.Rendered, "front", DNSProbeKeyFile), Mode: 0o600,
				Content: []byte(hex.EncodeToString(m.DNSProbeKey) + "\n"), Service: "front"})
		}
		if len(tcpRoutes) > 0 {
			listen := []string{"0.0.0.0:443"}
			if m.IPv6 {
				listen = append(listen, "[::]:443")
			}
			// Unknown SNI goes to the first REALITY service: its target
			// answers like the site it stands for.
			tcp := map[string]any{"listen": listen, "sniff_timeout": "5s", "routes": tcpRoutes}
			if tcpDefault != "" {
				tcp["default"] = tcpDefault
			}
			front["tcp"] = tcp
		}
		if len(udpRoutes) > 0 {
			// udpmux (R3-4): QUIC by name, salamander by password.
			listen := []string{"0.0.0.0:443"}
			if m.IPv6 {
				listen = append(listen, "[::]:443")
			}
			udp := map[string]any{"listen": listen, "idle": FrontUDPIdle.String(), "routes": udpRoutes}
			var labels []int
			for _, b := range backends {
				if b.CIDLabel != 0 {
					labels = append(labels, b.CIDLabel)
				}
			}
			if keys := frontCIDKeys(m.QUICCIDKey, labels); frontCID && keys != nil {
				// The keys of the labels of the backends the front routes,
				// never the node's secret (with it the front could make
				// the key of any label, those to come too). A file of the
				// front's group, as front.json. The front reads it at its
				// start; a new secret (a database restored from elsewhere)
				// restarts it, and the backends with it, whose labels'
				// keys changed too: none is left on another key.
				file := path.Join(p.Rendered, "front", FrontQUICCIDKeys)
				udp["cid_keys_file"] = file
				files = append(files, File{Path: file, Mode: 0o640, Group: GroupName("front"), Content: keys, Service: "front"})
			}
			front["udp"] = udp
		}
		b, err := jsonFile(front)
		if err != nil {
			return nil, nil, err
		}
		files = append(files, File{Path: p.FrontConfig(), Mode: 0o640, Group: GroupName("front"), Content: b, Service: "front"})
	}
	if len(errs) > 0 {
		return files, skipped, errs
	}
	return files, skipped, nil
}

// ServiceErrors are the services Render could not render. The files it
// returns with them are complete for every other service and may be
// applied: the broken ones keep their files on disk, and the front leaves
// them out.
type ServiceErrors []error

func (e ServiceErrors) Error() string   { return errors.Join(e...).Error() }
func (e ServiceErrors) Unwrap() []error { return e }

// zoneProblem says why a DNS tunnel's zones cannot be in the front beside
// those taken (zone: its service). Zones stored before they were checked
// (v0.13 took nested ones): the later service is left out, as a broken one
// is, not the front's whole config (niko-server v0.11.0 refuses zones that
// nest, and TCP and UDP 443 would go with it).
func zoneProblem(zones []string, taken map[string]string, nsName string) error {
	for _, z := range zones {
		for other, svc := range taken {
			if provision.ZonesClash(z, other) {
				return fmt.Errorf("zone %s is, or nests with, zone %s of %s: a name under both would be either's; give it another zone", z, other, svc)
			}
		}
		// The name the zones are delegated to, in a zone of any tunnel:
		// the front would send the queries for its address to that tunnel
		// (niko-server v0.11.0 refuses the front's whole config with it,
		// masterdns's zones too: review 14).
		if ns := provision.CanonicalZone(nsName); ns != "" && (ns == z || strings.HasSuffix(ns, "."+z)) {
			return fmt.Errorf("zone %s holds %s, the name the zones are delegated to: give it another zone", z, ns)
		}
	}
	return nil
}

// UnservedZones lists the DNS tunnels the front leaves out for their zones
// (zoneProblem), in Render's order: the subscription does not hand out
// links the node does not serve (review of the update path).
func UnservedZones(m Model) map[int64]error {
	out := map[int64]error{}
	taken := map[string]string{}
	inner := slices.ContainsFunc(m.Services, func(s Service) bool { return s.Kind == "inner" })
	for _, s := range m.Services {
		if !provision.DNSTunnel(s.Kind) {
			continue
		}
		// A tunnel Render leaves out for another reason frees its zones
		// there too: one stored with a nested zone after it is then served
		// (review).
		if err := dnsTunnelProblem(s, inner); err != nil {
			out[s.ID] = err
			continue
		}
		all := provision.Zones(s.Service)
		if err := zoneProblem(all, taken, m.NSName); err != nil {
			out[s.ID] = err
			continue
		}
		for _, z := range all {
			taken[z] = s.Name
		}
	}
	return out
}

// dnsTunnelProblem is what makes Render leave a DNS tunnel out before its
// zones: no inner stage, a mode it does not know, its key missing.
func dnsTunnelProblem(s Service, inner bool) error {
	if !inner {
		return errors.New("needs the inner stage, which is missing or disabled")
	}
	for what, mode := range map[string]string{"auth": DNSAuthMode(s.Service), "seal": DNSSealMode(s.Service), "auth_hint": DNSAuthHint(s.Service)} {
		if !slices.Contains([]string{"off", "optional", "required"}, mode) {
			return fmt.Errorf("%s %q: off, optional or required", what, mode)
		}
	}
	switch {
	case s.Kind == "dnstt" && len(s.Secrets[provision.SecretNoisePrivate]) != 32:
		return errors.New("no key")
	case s.Kind == "masterdns" && len(s.Secrets[provision.SecretMasterDNSKey]) == 0:
		return errors.New("no key")
	case s.Kind == "slipstream" && (len(s.Secrets[provision.SecretTLSKey]) == 0 || len(s.Secrets[provision.SecretTLSCert]) == 0):
		return errors.New("no key")
	case s.Kind == "slipstream":
		if _, err := provision.ParseSlipstream(s.Service); err != nil {
			return err
		}
	}
	return nil
}

// Partial reports whether err from Render leaves the other services' files
// usable.
func Partial(err error) bool {
	var se ServiceErrors
	return errors.As(err, &se)
}

// MasterDNSKeysFile holds a masterdns service's keys in its rendered
// directory, the current first (spec/masterdns-key-rotation.md §3).
const MasterDNSKeysFile = "service.keys"

// DNSSecret is the file of a DNS tunnel's key, by kind: systemd copies it
// for the backend (Paths.Credential), whether this render wrote it or an
// earlier one did.
func DNSSecret(kind string) string {
	if kind == "masterdns" {
		return "encryption.key"
	}
	return "noise.key"
}

// dnsAuthFile is a DNS tunnel's keys file (spec/dnsauth-v1.md), which the
// backend rereads.
func dnsAuthFile(s Service, p Paths, authKeys []string) File {
	content := "# dnsauth-v1 keys of the devices allowed on " + s.Name + ", written by rayd\n"
	for _, l := range authKeys {
		content += l + "\n"
	}
	return File{Path: path.Join(p.Rendered, s.Name, DNSAuthKeys), Mode: 0o640, Group: GroupName(s.Name), Content: []byte(content), Service: s.Name, Reload: true}
}

// accessFiles are the files that say who may connect to a service, built
// without the rest of it: a service that failed to render still gets them
// (Refresh), so a revoked user or device loses it there too (Q-1).
func accessFiles(s Service, m Model, p Paths, inner *Service) []File {
	dir := path.Join(p.Rendered, s.Name)
	var out []File
	add := func(name string, b []byte, err error) {
		if err == nil {
			out = append(out, File{Path: path.Join(dir, name), Mode: 0o640, Group: GroupName(s.Name), Content: b, Service: s.Name, Reload: true, Refresh: true})
		}
	}
	switch s.Kind {
	case "hy2-masq", "hy2-obfs":
		b, err := hysteriaUsers(m, s)
		add(HysteriaUsers, b, err)
		if keys, ok := m.Salamander[s.ID]; ok && s.Kind == "hy2-obfs" && SalamanderDevice() {
			f := frontSalamanderFile(s, p, keys)
			f.Refresh = true
			out = append(out, f)
		}
	case "naive":
		b, err := naiveUsers(m, s)
		add(NaiveUsers, b, err)
		// Who may prove what (app-attest-v1): a key revoked or a mode
		// turned on reaches a service that failed to render too.
		if m.Attest != nil {
			b, err := naiveAttest(m, s)
			add(NaiveAttest, b, err)
		}
	case provision.XHTTPCDN:
		if inner != nil {
			b, err := cdnUsers(m, s, *inner)
			add(CDNUsers, b, err)
			// A key made the only one, or taken off, reaches it too.
			b, err = cdnEdge(s)
			add(CDNEdge, b, err)
		}
	case "yggdrasil":
		if inner != nil {
			b, err := jsonFile(map[string]any{"users": yggdrasilUsers(m, s, *inner)})
			add(YggdrasilUsers, b, err)
		}
	case "dnstt", "masterdns":
		if keys, ok := m.DNSAuth[s.ID]; ok && DNSAuthMode(s.Service) != "off" {
			f := dnsAuthFile(s, p, keys)
			f.Refresh = true
			out = append(out, f)
		}
	case "slipstream":
		if keys, ok := m.DNSAuth[s.ID]; ok {
			f := frontAuthFile(s, p, keys)
			f.Refresh = true
			out = append(out, f)
		}
	}
	return out
}

// frontAuthFile is a slipstream service's device keys, which the front
// checks every query's tag with (spec/slipstream-v1.md §2) and rereads by
// itself (niko-server v0.13.0): in the front's directory, of its group.
func frontAuthFile(s Service, p Paths, authKeys []string) File {
	f := dnsAuthFile(s, p, authKeys)
	f.Path, f.Group, f.Service = p.FrontAuthKeys(s.Name), GroupName("front"), "front"
	return f
}

// frontSalamanderFile is a hy2-obfs service's salamander passwords, one a
// line, which the front opens and closes its datagrams with and rereads
// by itself (niko-server v0.19.3, spec/salamander-device-v1.md §4.2): in
// the front's directory, of its group, as slipstream's keys.
func frontSalamanderFile(s Service, p Paths, passwords []string) File {
	var b strings.Builder
	for _, pw := range passwords {
		b.WriteString(pw + "\n")
	}
	return File{Path: p.FrontSalamanderKeys(s.Name), Mode: 0o640, Group: GroupName("front"), Content: []byte(b.String()),
		Service: "front", Reload: true}
}

// FrontSalamanderKeys is where the front reads a hy2-obfs service's
// salamander passwords (SalamanderDevice).
func (p Paths) FrontSalamanderKeys(service string) string {
	return path.Join(p.Rendered, "front", service+".salamander.keys")
}

// FrontAuthKeys is where the front reads a slipstream service's device
// keys.
func (p Paths) FrontAuthKeys(service string) string {
	return path.Join(p.Rendered, "front", service+"."+DNSAuthKeys)
}

// Files of a slipstream service (spec/slipstream-v1.md §3): its
// certificate, which the server reads in place, and its key, which systemd
// copies for it (Paths.Credential).
const (
	SlipstreamCert = "cert.pem"
	SlipstreamKey  = "key.pem"
)

// slipstreamFiles are a slipstream service's certificate and key, PEM.
func slipstreamFiles(s Service, p Paths) ([]File, error) {
	keyDER, certDER := s.Secrets[provision.SecretTLSKey], s.Secrets[provision.SecretTLSCert]
	if len(keyDER) == 0 || len(certDER) == 0 {
		return nil, fmt.Errorf("service %s has no key", s.Name)
	}
	dir := path.Join(p.Rendered, s.Name)
	return []File{
		{Path: path.Join(dir, SlipstreamCert), Mode: 0o640, Group: GroupName(s.Name), Service: s.Name,
			Content: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER})},
		{Path: path.Join(dir, SlipstreamKey), Mode: 0o600, Service: s.Name,
			Content: pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})},
	}, nil
}

// SlipstreamArgs are the slipstream server's arguments for a service
// (spec/slipstream-v1.md §2-§3): its queries from the front's socket, the
// dnsauth-v2 field the front checked skipped, the streams to the inner
// stage, its own certificate, zone and ALPN, its connections at once and a
// device's (the device the front names); the other limits are the
// server's defaults. With the unit's memory limit (unitMemory, 0 when not
// known; docs/spec/memory-v1.md §6) the bytes queued towards the inner
// stage are a quarter of it, 8–64 MiB, and the connections no more than
// fit in it at some 400 KiB each.
func SlipstreamArgs(s Service, inner string, p Paths, unitMemory int64) ([]string, error) {
	ss, err := provision.ParseSlipstream(s.Service)
	if err != nil {
		return nil, fmt.Errorf("service %s: %w", s.Name, err)
	}
	total, device := ss.Connections()
	var pending []string
	if unitMemory > 0 {
		total = min(total, max(int(unitMemory/slipstreamConnectionMemory), provision.MinSlipstreamConnections))
		device = min(device, total)
		pending = []string{"--max-pending-mib", strconv.FormatInt(min(max(unitMemory/4>>20, 8), 64), 10)}
	}
	return append([]string{
		"--front-socket", p.FrontSocket(s.Name, "packet"),
		"--front-uid", strconv.Itoa(p.PeerUID(FrontUID)),
		"--tag-len", "8",
		"--target-unix", p.InnerSocket(inner),
		"--cert", path.Join(p.Rendered, s.Name, SlipstreamCert),
		"--key", p.Credential(s.Name, SlipstreamKey),
		"--domain", ss.Zone,
		"--alpn", ss.ALPN,
		"--max-connections", strconv.Itoa(total),
		"--max-connections-per-device", strconv.Itoa(device),
	}, pending...), nil
}

// slipstreamConnectionMemory is what a slipstream connection may hold
// (docs/spec/memory-v1.md §6): picoquic's state and buffers, its share of
// the queue towards the inner stage.
const slipstreamConnectionMemory = 400 << 10

// dnsBackend renders a DNS tunnel's backend for its zones, the main one
// first.
func dnsBackend(s Service, zones []string, inner string, p Paths, authKeys []string, level string) (cfg File, secrets []File, auth *File, err error) {
	opts := map[string]any{}
	// dnsauth-v1 (spec/dnsauth-v1.md): the devices' keys in a file of the
	// service group (the front is in none, R4-28), which the backend
	// rereads: a new or revoked device needs no restart.
	if mode := DNSAuthMode(s.Service); mode != "off" {
		if mode != "optional" && mode != "required" {
			// The backend would refuse to start, or worse, read it as off.
			return cfg, nil, nil, fmt.Errorf("service %s: auth %q: off, optional or required", s.Name, mode)
		}
		f := dnsAuthFile(s, p, authKeys)
		opts["auth"] = mode
		opts["auth_keys_file"] = f.Path
		auth = &f
		// dnsauth-v2 (spec/dnsauth-v2.md, niko-server v0.12.0): keys
		// found by the hint in a tag, outside the scan budget.
		switch hint := DNSAuthHint(s.Service); {
		case hint == "required" && mode != "required":
			return cfg, nil, nil, fmt.Errorf("service %s: auth_hint required needs auth required", s.Name)
		case hint == "optional" || hint == "required":
			opts["auth_hint"] = hint
		case hint != "off":
			return cfg, nil, nil, fmt.Errorf("service %s: auth_hint %q: off, optional or required", s.Name, hint)
		}
	}
	seal := DNSSealMode(s.Service)
	if seal != "off" && seal != "optional" && seal != "required" {
		return cfg, nil, nil, fmt.Errorf("service %s: seal %q: off, optional or required", s.Name, seal)
	}
	var secretName string
	var secretValue []byte
	secretName = DNSSecret(s.Kind)
	switch s.Kind {
	case "dnstt":
		secretValue = []byte(hex.EncodeToString(s.Secrets[provision.SecretNoisePrivate]) + "\n")
		opts["zone"] = zones[0]
		if len(zones) > 1 {
			// Spare zones of the same tunnel (niko-server v0.11.0).
			opts["zones"] = zones[1:]
		}
		opts["private_key_file"] = p.Credential(s.Name, secretName)
		// dnsseal-v1 (spec/dnsseal-v1.md): the keys in a file of the
		// service group, as dnsauth's, which the backend rereads (niko-
		// server v0.10.0): a new key and the end of the previous one's
		// grace need no restart. The current key first, then the previous
		// one while it is accepted (§8, provision.RotateSealKey). Written
		// whatever the mode; the mode goes to the backend when it is on.
		if len(s.Secrets[provision.SecretSealKey]) != 32 {
			return cfg, nil, nil, fmt.Errorf("service %s has no seal key (render.Collect)", s.Name)
		}
		var keys strings.Builder
		keys.WriteString("# dnsseal-v1 keys of " + s.Name + ", the current first, written by rayd\n")
		for _, k := range provision.SealKeys(s.Service, s.Secrets) {
			keys.WriteString(hex.EncodeToString(k) + "\n")
		}
		sealFile := File{Path: path.Join(p.Rendered, s.Name, DNSSealKeyFile), Mode: 0o640, Group: GroupName(s.Name),
			Content: []byte(keys.String()), Service: s.Name, Reload: true}
		secrets = append(secrets, sealFile)
		if seal != "off" {
			opts["seal"] = seal
			opts["seal_key_file"] = sealFile.Path
		}
	case "masterdns":
		var settings struct {
			Method int `json:"encryption_method"`
		}
		_ = json.Unmarshal([]byte(s.Settings), &settings)
		secretValue = s.Secrets[provision.SecretMasterDNSKey]
		opts["zones"] = zones // masterdns takes a list as it is (DOMAIN)
		opts["encryption_method"] = settings.Method
		// The service's keys in a file of the service group, which the
		// backend rereads (niko-server v0.13.0, spec/masterdns-key-
		// rotation.md §3): the current first, then the previous one while
		// it is taken. A switch needs no restart, and the sessions on the
		// previous key go on through its grace.
		var keys strings.Builder
		for _, k := range provision.MasterDNSKeys(s.Service, s.Secrets) {
			keys.Write(k)
			keys.WriteByte('\n')
		}
		keyFile := File{Path: path.Join(p.Rendered, s.Name, MasterDNSKeysFile), Mode: 0o640, Group: GroupName(s.Name),
			Content: []byte(keys.String()), Service: s.Name, Reload: true}
		secrets = append(secrets, keyFile)
		opts["encryption_key_file"] = keyFile.Path
		// mdseal-v1 (spec/mdseal-v1.md §6): sealed with the service's own
		// key, the one above; the mode alone.
		if seal != "off" {
			opts["seal"] = seal
		}
	}
	if len(s.Secrets) == 0 || len(secretValue) == 0 {
		return cfg, nil, nil, fmt.Errorf("service %s has no key", s.Name)
	}
	backend := map[string]any{
		"schema":    Schema,
		"role":      "backend",
		"kind":      s.Kind,
		"log":       map[string]string{"level": level},
		"socket":    p.FrontSocket(s.Name, "packet"),
		"front_uid": p.PeerUID(FrontUID),
		"options":   opts,
		"inner":     p.InnerSocket(inner),
	}
	if s.Kind == "dnstt" {
		// The backend's counters for rayctl metrics and status (niko-
		// server v0.11.0): in its runtime directory, which rayd's group
		// may pass through.
		backend["stats_socket"] = p.StatsSocket(s.Name)
	}
	b, err := jsonFile(backend)
	if err != nil {
		return cfg, nil, nil, err
	}
	dir := path.Join(p.Rendered, s.Name)
	cfg = File{Path: path.Join(dir, "backend.json"), Mode: 0o640, Group: GroupName(s.Name), Content: b, Service: s.Name}
	// Secrets are read by systemd (root), which gives the process its own
	// copy (Paths.Credential), so the file needs no group access.
	// masterdns's backend reads its keys from MasterDNSKeysFile, which it
	// rereads: a new key in this copy restarts nothing (a rotation kept no
	// session on the previous key, review of the install test).
	secret := File{Path: path.Join(dir, secretName), Mode: 0o600, Content: secretValue, Service: s.Name, Reload: s.Kind == "masterdns"}
	return cfg, append([]File{secret}, secrets...), auth, nil
}

// VLESSEncryption returns the server ("decryption") and client
// ("encryption") strings of Xray VLESS encryption with ML-KEM-768
// authentication, as "xray vlessenc" prints them.
func VLESSEncryption(seed []byte) (decryption, encryption string, err error) {
	key, err := mlkem.NewDecapsulationKey768(seed)
	if err != nil {
		return "", "", err
	}
	enc := base64.RawURLEncoding
	return "mlkem768x25519plus.native.600s." + enc.EncodeToString(seed),
		"mlkem768x25519plus.native.0rtt." + enc.EncodeToString(key.EncapsulationKey().Bytes()), nil
}

// DNSTTPublicKey returns the hex public key clients need for a dnstt service.
func DNSTTPublicKey(s Service) (string, error) {
	priv, err := ecdh.X25519().NewPrivateKey(s.Secrets[provision.SecretNoisePrivate])
	if err != nil {
		return "", err
	}
	return hex.EncodeToString(priv.PublicKey().Bytes()), nil
}

// privateNets are never reachable through the inner stage. The IPv6
// prefixes that carry IPv4 addresses (NAT64, 6to4, IPv4-compatible) go too:
// 64:ff9b::a9fe:a9fe is 169.254.169.254 where NAT64 is routed. Azure's
// platform address 168.63.129.16 too (perimeter.LocalNets says why).
var privateNets = []string{
	"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "168.63.129.16/32", "169.254.0.0/16", "172.16.0.0/12",
	"192.0.0.0/24", "192.168.0.0/16", "198.18.0.0/15", "224.0.0.0/4", "240.0.0.0/4",
	"::/96", "fc00::/7", "fe80::/10", "ff00::/8", "64:ff9b::/96", "64:ff9b:1::/48", "2002::/16",
}

// ProbeName is where a client reaches the channel probes through a tunnel
// (spec/probe-v1.md): the exits send it to the subscription endpoint.
const ProbeName = probe.Name

// SubscriptionPort is the port of the enabled subscription endpoint, or 0.
func (m Model) SubscriptionPort() int {
	for _, s := range m.Services {
		if s.Kind == "subscription" {
			if ports, err := s.Ports(); err == nil && len(ports) > 0 {
				return int(ports[0].Num)
			}
		}
	}
	return 0
}

// InnerTag is the inbound tag of the inner stage (Xray API target).
const InnerTag = "inner"

// InnerEmail is a raycontrol user's base name, u<id>: each of the user's
// credentials goes by it, a dash and the credential's fingerprint
// (store.CredentialName), and niko-server's session stats take it for all
// of them (u<id>-*). The Yggdrasil users file labels keys by it.
func InnerEmail(userID int64) string { return fmt.Sprintf("u%d", userID) }

func innerConfig(s Service, m Model, p Paths) (File, error) {
	decryption, _, err := VLESSEncryption(s.Secrets[provision.SecretMLKEMSeed])
	if err != nil {
		return File{}, fmt.Errorf("inner %s: %w", s.Name, err)
	}
	clients := xrayClients(m, s, "")
	return xrayFile(s, m, p, map[string]any{
		"tag":      InnerTag,
		"listen":   p.InnerSocket(s.Name) + ",0660",
		"protocol": "vless",
		"settings": map[string]any{"clients": clients, "decryption": decryption},
	})
}

// xrayFile is the config of an Xray exit: one inbound, the API on its own
// unix socket, DoH, and routing that keeps private networks out. No
// sniffing: the routing goes by the destination the client names (the
// probe name included), and BitTorrent is the egress policy's, in the
// kernel for every profile (spec/egress-policy-v1.md). Sniffing would
// also hold every dial up to 200 ms for the client's first bytes, which
// never come where the server speaks first (SMTP 587, IMAP, POP3).
func xrayFile(s Service, m Model, p Paths, inbounds ...map[string]any) (File, error) {
	// A name's addresses of the families the node reaches: freedom dials
	// one of them at random, without happy eyeballs, and with the limits
	// does not dial again after ENETUNREACH (Model.IPv6Egress).
	families := "UseIPv4"
	if m.IPv6Egress {
		families = "UseIP"
	}
	outbounds := []map[string]any{
		{"tag": "direct", "protocol": "freedom", "streamSettings": map[string]any{"sockopt": map[string]string{"domainStrategy": families}}},
		{"tag": "block", "protocol": "blackhole"},
	}
	rules := []map[string]any{
		{"ip": privateNets, "outboundTag": "block"},
	}
	// Channel probes through the tunnel (R4-16): the probe name goes to the
	// subscription endpoint on loopback, TCP and UDP alike, before the rule
	// that keeps loopback out.
	if port := m.SubscriptionPort(); port != 0 {
		// Xray's freedom refuses private targets unless a final rule lets
		// this one through.
		outbounds = append(outbounds, map[string]any{"tag": "probe", "protocol": "freedom",
			"settings": map[string]any{"redirect": fmt.Sprintf("127.0.0.1:%d", port),
				"finalRules": []map[string]any{{"action": "allow", "network": "tcp,udp", "ip": []string{"127.0.0.1/32"}, "port": strconv.Itoa(port)}}}})
		rules = append([]map[string]any{{"domain": []string{"full:" + ProbeName}, "outboundTag": "probe"}}, rules...)
	}
	cfg := map[string]any{
		// Warning even in the debug window: at info Xray logs where every
		// connection goes, the users' destinations.
		"log": map[string]string{"loglevel": "warning", "access": "none"},
		"api": map[string]any{"tag": "api", "listen": p.APISocket(s.Name), "services": []string{"HandlerService"}},
		"dns": map[string]any{
			// DoH to public resolvers: the host resolver may sit in a private
			// range that the routing below blocks. Verified with the node's
			// roots, not the image's store (Paths.TLSRoots), through uTLS with
			// nil RootCAs: no roots file, no DoH. A TLS outbound would not
			// fail closed: the fork's falls back to x/crypto's Mozilla bundle
			// when x509.SystemCertPool errors (transport/internet/tls
			// systemCertPool), as it does with the file missing or
			// unreadable (TLSRootsCertDir). None is rendered today.
			"servers":       []string{"https+local://1.1.1.1/dns-query", "https+local://9.9.9.9/dns-query"},
			"queryStrategy": families,
		},
		"inbounds":  inbounds,
		"outbounds": outbounds,
		"routing":   map[string]any{"domainStrategy": "IPOnDemand", "rules": rules},
	}
	// Level 0, as every user here.
	level := map[string]any{}
	if s.Kind == provision.XHTTPReality {
		// Streams before their UUID, at most this long (spec/xhttp-a-v1.md
		// §9 item 1).
		level["handshake"] = int(XHTTPHandshake / time.Second)
	}
	if kib := xrayBufferKiB.Load(); kib > 0 {
		// Each connection's buffer by the unit's memory
		// (docs/spec/memory-v1.md §6), not Xray's default by CPU (512 KiB a
		// direction on amd64, 4 KiB on arm64).
		level["bufferSize"] = kib
	}
	stats := false
	if m.Traffic {
		// Each user's bytes (traffic-limit-v1 §2.1): two counters a user,
		// read by rayd on the same API socket. Counters only: nothing of
		// destinations.
		level["statsUserUplink"], level["statsUserDownlink"] = true, true
		stats = true
	}
	if !m.ConnLimitOff {
		// The per-user connection limits (spec/conn-limit-v1.md §3.3, the
		// fork's policy.levels.N.limits). Their refusals are counters of
		// the stats (user>>>u5>>>limit>>>tcp, made at the first one), which
		// rayd reads with the bytes. Off: no limiter at all.
		level["limits"] = XrayConnLimits
		stats = true
	}
	if len(level) > 0 {
		cfg["policy"] = map[string]any{"levels": map[string]any{"0": level}}
	}
	if stats {
		cfg["stats"] = map[string]any{}
		cfg["api"] = map[string]any{"tag": "api", "listen": p.APISocket(s.Name), "services": []string{"HandlerService", "StatsService"}}
	}
	b, err := jsonFile(cfg)
	if err != nil {
		return File{}, err
	}
	return File{Path: path.Join(p.Rendered, s.Name, "xray.json"), Mode: 0o640, Group: GroupName(s.Name), Content: b, Service: s.Name}, nil
}

// XrayLimits are the per-user connection limits of a policy level in the
// Xray fork (its infra/conf/policy_limits.go); a number left out or zero
// turns its limit off.
type XrayLimits struct {
	Connections int    `json:"connections"`
	Rate        int    `json:"rate"`
	Burst       int    `json:"burst"`
	FailedRate  int    `json:"failedRate"`
	FailedBurst int    `json:"failedBurst"`
	UDPSessions int    `json:"udpSessions"`
	UDPRate     int    `json:"udpRate"`
	UDPBurst    int    `json:"udpBurst"`
	UDPLive     int    `json:"udpLive"`
	LookupRate  int    `json:"lookupRate"`
	LookupBurst int    `json:"lookupBurst"`
	FoldAt      string `json:"foldAt"`
}

// XrayConnLimits are the numbers of spec/conn-limit-v1.md §5, those of
// naive and niko-server, for every Xray process (inner, REALITY). A user is
// the base name of the email: a credential's name u5-<fingerprint>
// (store.CredentialName) folds at the first dash into u5, so a rotation
// does not multiply the budget.
var XrayConnLimits = XrayLimits{
	Connections: 1024, Rate: 30, Burst: 600, FailedRate: 5, FailedBurst: 100,
	UDPSessions: 256, UDPRate: 100, UDPBurst: 200, UDPLive: 1024,
	LookupRate: 20, LookupBurst: 100, FoldAt: "-",
}

// RealityTag is the inbound tag of a REALITY service (Xray API target);
// RealityPrevTag the inbound of its previous keys during the grace period
// after a switch (R4-19).
const (
	RealityTag     = "reality"
	RealityPrevTag = "reality-prev"
)

// RealityFlow is the VLESS flow of REALITY clients.
const RealityFlow = "xtls-rprx-vision"

// RealitySettings are the settings of a REALITY service.
type RealitySettings struct {
	Site        string `json:"site"`        // the node's decoy site (self-steal), or
	Target      string `json:"target"`      // host:port or unix socket: who answers non-clients
	SNI         string `json:"sni"`         // server name clients send
	Fingerprint string `json:"fingerprint"` // uTLS fingerprint of clients
}

// RealityMaxTimeDiff bounds the client clock in the REALITY session ID; SPA
// already needs the clock within seconds.
const RealityMaxTimeDiff = 120 * time.Second

// REALITY's fallback limits (limitFallbackDownload, limitFallbackUpload of
// the fork's realitySettings) throttle what REALITY relays between one who
// is not a client and the target, never an authenticated session: per
// connection and direction, afterBytes free, then bytesPerSec with a bucket
// of burstBytesPerSec that starts full, so the free allowance is afterBytes
// + burst (9 MiB down, 2.25 MiB up). A real page load on one h2 connection
// is far below 8 MiB (the node's own site is ~50 KB of text), so with
// self-steal they never trigger in normal use; what they stop is the node
// as a free relay or amplifier to its target, the same numbers for the
// node's site and a foreign target. They go only on the inbound whose
// target is the site or the foreign target: during the grace period after
// a switch (R4-19) a client on the previous keys goes through the current
// inbound's fallback to the previous keys' inbound for its whole session,
// so limits there would throttle real users.
const (
	RealityFallbackDownAfter = 8 << 20
	RealityFallbackDownRate  = 512 << 10
	RealityFallbackDownBurst = 1 << 20
	RealityFallbackUpAfter   = 2 << 20
	RealityFallbackUpRate    = 128 << 10
	RealityFallbackUpBurst   = 256 << 10
)

// RealityKeys returns what clients need: the X25519 public key and the
// ML-DSA-65 public key ("pbk" and "pqv" of share links), base64url.
func RealityKeys(s Service) (pbk, pqv string, err error) {
	priv, err := ecdh.X25519().NewPrivateKey(s.Secrets[provision.SecretRealityKey])
	if err != nil {
		return "", "", err
	}
	seed := s.Secrets[provision.SecretRealityMLDSA]
	if len(seed) != mldsa65.SeedSize {
		return "", "", fmt.Errorf("reality %s: bad ML-DSA-65 seed", s.Name)
	}
	pub, _ := mldsa65.NewKeyFromSeed((*[mldsa65.SeedSize]byte)(seed))
	raw, err := pub.MarshalBinary()
	if err != nil {
		return "", "", err
	}
	enc := base64.RawURLEncoding
	return enc.EncodeToString(priv.PublicKey().Bytes()), enc.EncodeToString(raw), nil
}

// NextReality returns a REALITY service as it will be after its published
// switch (R4-7): the next keys, shortIds and server name. ok is false when
// no switch is published.
func NextReality(s Service) (next Service, from time.Time, ok bool) {
	state := provision.ParseRealityState(s.Service)
	if state.NextFrom == 0 {
		return s, time.Time{}, false
	}
	next = s
	next.Secrets = maps.Clone(s.Secrets)
	for _, name := range provision.KeySecrets(s.Kind) {
		v, ok := s.Secrets[provision.NextSecret(name)]
		if !ok {
			return s, time.Time{}, false
		}
		next.Secrets[name] = v
	}
	if state.SNINext != "" {
		var settings map[string]any
		if err := json.Unmarshal([]byte(s.Settings), &settings); err != nil {
			return s, time.Time{}, false
		}
		settings["sni"] = state.SNINext
		b, err := json.Marshal(settings)
		if err != nil {
			return s, time.Time{}, false
		}
		next.Settings = string(b)
	}
	return next, time.Unix(state.NextFrom, 0), true
}

// PrevReality returns a REALITY service as it was before its last switch,
// while the previous keys are accepted (R4-19); ok is false otherwise.
func PrevReality(s Service) (prev Service, ok bool) {
	state := provision.ParseRealityState(s.Service)
	if state.PrevUntil == 0 {
		return s, false
	}
	prev = s
	prev.Secrets = maps.Clone(s.Secrets)
	for _, name := range provision.KeySecrets(s.Kind) {
		v, ok := s.Secrets[provision.PrevSecret(name)]
		if !ok {
			return s, false
		}
		prev.Secrets[name] = v
	}
	if state.SNIPrev != "" {
		var settings map[string]any
		if err := json.Unmarshal([]byte(s.Settings), &settings); err != nil {
			return s, false
		}
		settings["sni"] = state.SNIPrev
		b, err := json.Marshal(settings)
		if err != nil {
			return s, false
		}
		prev.Settings = string(b)
	}
	return prev, true
}

// XrayTags are the inbounds of an Xray service whose users rayd syncs.
func XrayTags(s Service) []string {
	if !provision.HasRealityKeys(s.Kind) {
		return []string{InnerTag}
	}
	if _, ok := PrevReality(s); ok {
		return []string{RealityTag, RealityPrevTag}
	}
	return []string{RealityTag}
}

// ShortIDs returns the shortIds of a REALITY service.
func ShortIDs(s Service) []string {
	return strings.Split(string(s.Secrets[provision.SecretShortIDs]), ",")
}

// ShortID is the shortId a user's clients send.
func ShortID(s Service, userID int64) string {
	ids := ShortIDs(s)
	return ids[int(userID)%len(ids)]
}

func realityConfig(s Service, m Model, p Paths) (File, error) {
	var rs RealitySettings
	if err := json.Unmarshal([]byte(s.Settings), &rs); err != nil || (rs.Target == "" && rs.Site == "") || rs.SNI == "" {
		return File{}, fmt.Errorf("reality %s: settings need a target or site, and sni", s.Name)
	}
	if rs.Site != "" {
		rs.Target = p.SiteSocket(rs.Site)
	}
	clients := xrayClients(m, s, RealityFlow)
	// The service's names at the relays (relay-names-v1 §7) go in each
	// inbound: a client through a relay sends one, on the previous keys too.
	relayNames := m.RelayNamesOf(s.ID)
	// During the grace period after a switch (R4-19) the previous keys get an
	// inbound of their own on a socket of this process: the current inbound
	// hands it what it does not recognise, and it hands the site (or the
	// target) what it does not recognise in turn. Clients that have not moved
	// yet get in; a probe meets the same site as ever. The fallback limits
	// go on the inbound that hands the site or the target, the previous
	// keys' one while it exists.
	var prevInbound map[string]any
	target := rs.Target
	if prev, ok := PrevReality(s); ok {
		var ps RealitySettings
		_ = json.Unmarshal([]byte(prev.Settings), &ps)
		in, err := realityInbound(prev, RealityPrevTag, append([]string{ps.SNI}, relayNames...), rs.Target, clients)
		if err != nil {
			return File{}, err
		}
		in["listen"] = p.socket(s.Name, RealityPrevTag) + ",0600"
		limitFallback(in)
		prevInbound, target = in, p.socket(s.Name, RealityPrevTag)
	}
	inbound, err := realityInbound(s, RealityTag, append([]string{rs.SNI}, relayNames...), target, clients)
	if err != nil {
		return File{}, err
	}
	if prevInbound == nil {
		limitFallback(inbound)
	} else {
		handOff(inbound, prevInbound)
	}
	stream := inbound["streamSettings"].(map[string]any)
	if m.FrontTCP {
		// The front passes the stream with a PROXY v2 header (CONFIG.md).
		inbound["listen"] = p.FrontSocket(s.Name, "reality") + ",0660"
		stream["sockopt"] = map[string]any{"acceptProxyProtocol": true}
	} else {
		port, err := tcpPort(s)
		if err != nil {
			return File{}, err
		}
		inbound["listen"], inbound["port"] = "0.0.0.0", port
		if m.IPv6 {
			inbound["listen"] = "::"
		}
	}
	if prevInbound != nil {
		return xrayFile(s, m, p, inbound, prevInbound)
	}
	return xrayFile(s, m, p, inbound)
}

// realityInbound is a REALITY inbound with the keys of s under its server
// names; what it does not recognise goes to target.
func realityInbound(s Service, tag string, names []string, target string, clients []map[string]string) (map[string]any, error) {
	decryption, _, err := VLESSEncryption(s.Secrets[provision.SecretMLKEMSeed])
	if err != nil {
		return nil, fmt.Errorf("reality %s: %w", s.Name, err)
	}
	enc := base64.RawURLEncoding
	return map[string]any{
		"tag":      tag,
		"protocol": "vless",
		"settings": map[string]any{"clients": clients, "decryption": decryption},
		"streamSettings": map[string]any{
			"network":  "raw",
			"security": "reality",
			"realitySettings": map[string]any{
				"target":      target,
				"xver":        0,
				"serverNames": names,
				"privateKey":  enc.EncodeToString(s.Secrets[provision.SecretRealityKey]),
				"mldsa65Seed": enc.EncodeToString(s.Secrets[provision.SecretRealityMLDSA]),
				"shortIds":    ShortIDs(s),
				"maxTimeDiff": RealityMaxTimeDiff.Milliseconds(),
			},
		},
	}, nil
}

// handOff makes the current inbound pass the previous keys' inbound what it
// does not take with a PROXY v2 header (xver 2: the client's address and
// the one it reached, as the front gave them or as TCP has them), and the
// previous keys' inbound take it (R4-19): there the client's address is
// the client's, not the process's own socket's, for whatever goes by it
// (form A's buckets and shares of streams before their UUID,
// spec/xhttp-a-v1.md §9). What the previous keys' inbound hands the site in
// turn goes without one, as before.
func handOff(current, prev map[string]any) {
	current["streamSettings"].(map[string]any)["realitySettings"].(map[string]any)["xver"] = 2
	prev["streamSettings"].(map[string]any)["sockopt"] = map[string]any{"acceptProxyProtocol": true}
}

// limitFallback puts REALITY's fallback limits on an inbound of
// realityInbound (the fork's keys: bytes and bytes per second).
func limitFallback(in map[string]any) {
	rs := in["streamSettings"].(map[string]any)["realitySettings"].(map[string]any)
	rs["limitFallbackDownload"] = map[string]any{
		"afterBytes": RealityFallbackDownAfter, "bytesPerSec": RealityFallbackDownRate, "burstBytesPerSec": RealityFallbackDownBurst}
	rs["limitFallbackUpload"] = map[string]any{
		"afterBytes": RealityFallbackUpAfter, "bytesPerSec": RealityFallbackUpRate, "burstBytesPerSec": RealityFallbackUpBurst}
}

// tcpPort is the TCP port of a service (443 unless its settings say else).
func tcpPort(s Service) (int, error) {
	ports, err := s.Ports()
	if err != nil {
		return 0, err
	}
	for _, pt := range ports {
		if pt.Proto == "tcp" {
			return int(pt.Num), nil
		}
	}
	return 0, fmt.Errorf("service %s has no TCP port", s.Name)
}

// Hysteria2 files (R3-4): the backend's config, its users (read again by
// the backend when they change), the certificate chain, the key and for
// hy2-obfs the salamander password, which systemd copies for the backend;
// the front gets its own copy of that password to recognise the flows;
// from niko-server v0.17.0 the switch of the connection limits (on or off,
// as naive's NaiveConnLimit), read again by the backend.
const (
	HysteriaChain     = "chain.pem"
	HysteriaKey       = "key.pem"
	HysteriaUsers     = "users.json"
	HysteriaObfs      = "salamander"
	HysteriaConnLimit = "conn-limit"
)

// nikoServerTag is the niko-server release raycontrol ships with
// (deploy/versions.env): render writes only what that one reads. Its
// configs are read strictly, and an older one refuses an option it does
// not know, and with it the whole backend. Tests set another.
var nikoServerTag = pins.NikoServerTag

// NikoConnLimitFrom is the first niko-server whose Hysteria2 backends take
// options.conn_limit_file (its v0.17.0 release notes).
var NikoConnLimitFrom = [3]int{0, 17, 0}

// NikoServerAtLeast reports whether the niko-server raycontrol ships is v
// or later; a tag that is not vX.Y.Z (a suffix after a dash aside) is
// older than anything.
func NikoServerAtLeast(v [3]int) bool {
	var have [3]int
	parts := strings.SplitN(strings.TrimPrefix(nikoServerTag, "v"), ".", 3)
	if len(parts) != 3 || !strings.HasPrefix(nikoServerTag, "v") {
		return false
	}
	for i, p := range parts {
		p, _, _ = strings.Cut(p, "-")
		n, err := strconv.Atoi(p)
		if err != nil || n < 0 {
			return false
		}
		have[i] = n
	}
	return slices.Compare(have[:], v[:]) >= 0
}

// DNSProbeKeyFile is the dnsprobe-v1 key's file among the front's.
const DNSProbeKeyFile = "dnsprobe.key"

// FrontStats is where the DNS front gives its counters (dns.stats_socket,
// niko-server v0.11.0): in the front's runtime directory, which the front
// group (rayd) may pass through.
func (p Paths) FrontStats() string { return p.socket("front", "stats") }

// FrontConfig is the front's config. Its unit waits for it
// (ConditionPathExists): rayd removes it once the front carries nothing
// (live.Apply).
func (p Paths) FrontConfig() string { return path.Join(p.Rendered, "front", "front.json") }

// FrontDNSProbe is where the front reads the dnsprobe-v1 key.
func (p Paths) FrontDNSProbe() string {
	return p.Credential("front", DNSProbeKeyFile)
}

// FrontSalamander is where the front reads a hy2-obfs password.
func (p Paths) FrontSalamander(service string) string {
	return p.Credential("front", service+".salamander")
}

// hysteriaFiles renders a Hysteria2 service as a niko-server backend behind
// udpmux (R3-4): TLS 1.3 with X25519MLKEM768 only; hy2-masq under its own
// name with the site's certificate and an empty 404 without a password,
// like the site; hy2-obfs with a self-signed certificate clients pin,
// inside salamander.
// hysteriaUsers is a Hysteria2 backend's users file: the current credential
// of each, and the next and previous while they rotate (R4-1), each under
// its own name (store.CredentialName). niko-server keeps the connections
// of a name whose password stays: a switch cuts none.
func hysteriaUsers(m Model, s Service) ([]byte, error) {
	_, creds := XrayUsers(m, s)
	type user struct {
		Name    string            `json:"name"`
		Enabled bool              `json:"enabled"`
		Hy2     map[string]string `json:"hy2"`
	}
	users := []user{}
	for _, name := range slices.Sorted(maps.Keys(creds)) {
		users = append(users, user{Name: name, Enabled: true, Hy2: map[string]string{"password": creds[name]}})
	}
	return jsonFile(map[string]any{"users": users})
}

func hysteriaFiles(s Service, m Model, p Paths) ([]File, error) {
	// hy2-masq: the site's certificate; hy2-obfs: its own, self-signed.
	chain, keyDER := s.Secrets[provision.SecretTLSChain], s.Secrets[provision.SecretTLSKey]
	if s.Kind == "hy2-obfs" {
		chain = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: s.Secrets[provision.SecretTLSCert]})
	} else {
		for _, x := range m.Services {
			if x.Kind == "site" && x.Name == provision.SiteOf(s.Service) {
				chain, keyDER = x.Secrets[provision.SecretTLSChain], x.Secrets[provision.SecretTLSKey]
			}
		}
	}
	dir := path.Join(p.Rendered, s.Name)
	options := map[string]any{}
	// The ceilings of the server's Brutal (R4-16): it sends at min(up_mbps,
	// the rate the client asks for), BBR when the client names none;
	// up_mbps unset, the speed of the node's link (BrutalCeiling).
	// down_mbps the node tells clients as its own receive rate: a client
	// that follows it sends no faster, nothing makes it.
	if up, _ := BrutalCeiling(s.Settings, m.LinkMbps); up > 0 {
		options["up_mbps"] = up
	}
	if down := HysteriaDown(s.Settings); down > 0 {
		options["down_mbps"] = down
	}
	// Channel probes through the tunnel (R4-16): the probe name leads to the
	// subscription endpoint on loopback (niko-server v0.5).
	if port := m.SubscriptionPort(); port != 0 {
		options["probe"] = map[string]any{"name": ProbeName, "address": fmt.Sprintf("127.0.0.1:%d", port)}
	}
	cfg := map[string]any{
		"schema": Schema, "role": "backend", "kind": s.Kind, "log": map[string]string{"level": m.nikoLevel()},
		"socket": p.FrontSocket(s.Name, "packet"), "front_uid": p.PeerUID(FrontUID),
		// Session stats for the channel probes' link (R4-16, niko-server v0.6).
		"stats_socket": p.StatsSocket(s.Name),
		"users_file":   path.Join(dir, HysteriaUsers),
		"tls": map[string]any{
			"certificate_file": path.Join(dir, HysteriaChain),
			"key_file":         p.Credential(s.Name, HysteriaKey),
			"curves":           []string{"X25519MLKEM768"},
		},
		"options": options,
	}
	var files []File
	if NikoServerAtLeast(NikoConnLimitFrom) {
		// The per-user connection limits' switch (spec/conn-limit-v1.md §3.2,
		// §8), as naive's: the backend reads the file every 5 s and on
		// SIGHUP, so a switch neither restarts it nor cuts what is open. It
		// stays in the rendered directory, not a credential's copy (made
		// once, at the start): the service's group reads it there, as it
		// does the users file. A missing file is on.
		limit := path.Join(dir, HysteriaConnLimit)
		options["conn_limit_file"] = limit
		files = append(files, File{Path: limit, Mode: 0o640, Group: GroupName(s.Name), Content: connLimitFile(m), Service: s.Name, Reload: true})
	}
	if label := CIDLabel(s.ID); label != 0 && NikoServerAtLeast(NikoCIDRouteFrom) {
		// Connection IDs with the service's label, as the front has it
		// (spec/quic-cid-route-v1.md): the backend gets its label's key,
		// never the node's secret, in the service's own file, read at its
		// start; a new key restarts it.
		if k, err := cidkey.LabelKey(m.QUICCIDKey, label); err == nil {
			key := path.Join(dir, QUICCIDKey)
			options["cid_key_file"], options["cid_label"] = key, label
			files = append(files, File{Path: key, Mode: 0o640, Group: GroupName(s.Name),
				Content: []byte(hex.EncodeToString(k) + "\n"), Service: s.Name})
		}
	}
	switch {
	case s.Kind == "hy2-obfs" && SalamanderDevice():
		// The front takes salamander off and puts it on (its list of the
		// devices' passwords, frontSalamanderFile): the backend has no
		// password, and sizes its packets for the front's 8 bytes of salt
		// (spec/salamander-device-v1.md §4).
		options["salamander_front"] = true
	case s.Kind == "hy2-obfs":
		options["obfs_password_file"] = p.Credential(s.Name, HysteriaObfs)
		pw := s.Secrets[provision.SecretObfsPassword]
		files = append(files,
			File{Path: path.Join(dir, HysteriaObfs), Mode: 0o600, Content: pw, Service: s.Name},
			File{Path: path.Join(p.Rendered, "front", s.Name+".salamander"), Mode: 0o600, Content: pw, Service: "front"})
	}
	b, err := jsonFile(cfg)
	if err != nil {
		return nil, err
	}
	u, err := hysteriaUsers(m, s)
	if err != nil {
		return nil, err
	}
	key := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	return append(files,
		File{Path: path.Join(dir, "backend.json"), Mode: 0o640, Group: GroupName(s.Name), Content: b, Service: s.Name},
		File{Path: path.Join(dir, HysteriaUsers), Mode: 0o640, Group: GroupName(s.Name), Content: u, Service: s.Name, Reload: true},
		File{Path: path.Join(dir, HysteriaChain), Mode: 0o640, Group: GroupName(s.Name), Content: chain, Service: s.Name},
		File{Path: path.Join(dir, HysteriaKey), Mode: 0o600, Content: key, Service: s.Name},
	), nil
}

// SiteSocket is the TLS socket of the decoy site, the self-steal target.
func (p Paths) SiteSocket(site string) string { return p.socket(site, "tls") }

// Site files: content under www/, the certificate chain and the key, which
// systemd copies for the site process (Paths.Credential).
const (
	SiteChain = "chain.pem"
	SiteKey   = "key.pem"
	SiteRoot  = "www"
)

// StatsSocket is where a Hysteria2 backend answers for the sessions of a
// client address, and Hysteria2 and naive give their users' bytes
// (traffic-limit-v1 §2.2, §2.3), a Yggdrasil backend its users' LAN bytes
// through the node (lan-v1 §4.4); the directory lets the service's group
// (rayd) in.
func (p Paths) StatsSocket(service string) string { return p.socket(service, "stats") }

// DoHSocket is where a DoH process takes the connections the front passes.
func (p Paths) DoHSocket(service string) string { return p.FrontSocket(service, "doh") }

// DoHControl is where a DoH process hears rayd (internal/dohlink); the
// directory lets the service's group (rayd) in, as StatsSocket's.
func (p Paths) DoHControl(service string) string { return p.socket(service, "control") }

// FrontSocket is where a backend takes what the front passes it. The
// directory belongs to the service user and the front's group (setgid, so
// the socket gets that group): the front reaches the socket and nothing
// else of the service, its rendered keys least of all (S-1).
func (p Paths) FrontSocket(service, kind string) string {
	return path.Join(p.FrontDir(service), kind+".sock")
}

// FrontDir is the directory of a service's FrontSockets.
func (p Paths) FrontDir(service string) string { return path.Join(p.Run, service+"-in") }

// NaiveSocket is where a naive process takes the connections the front
// passes.
func (p Paths) NaiveSocket(service string) string { return p.FrontSocket(service, "naive") }

// NaiveQUICSocket is where a naive process takes its QUIC datagrams from
// the front (naive-quic, R3-5).
func (p Paths) NaiveQUICSocket(service string) string { return p.FrontSocket(service, "quic") }

// DoH3Socket is where a DoH process takes its QUIC datagrams from the front
// (DoH3).
func (p Paths) DoH3Socket(service string) string { return p.FrontSocket(service, "doh3") }

// quicBackend names the front's backend for a service's QUIC side; "/" is
// not allowed in service names.
func quicBackend(service string) string { return service + "/quic" }

// Files of a naive service (R2-14).
const (
	NaiveUsers = "users.json"
	NaiveChain = "chain.pem"
	NaiveKey   = "key.pem"
	// NaiveConnLimit holds "on" or "off": the per-user connection limits
	// (spec/conn-limit-v1.md §3.1, §8). naive reads it again when it
	// changes, without a restart; absent, the limits are on.
	NaiveConnLimit = "conn-limit"
	// NaiveQUICReset holds the key of naive-quic's stateless resets
	// (provision.EnsureQUICResetKey): 32 bytes, hex. naive reads it at its
	// start; absent, it sends no stateless resets.
	NaiveQUICReset = "quic-reset.key"
	// NaiveAttest is app-attest-v1's state (naive.AttestSnapshot): the
	// settings, the node's sets and the public keys of the users' devices.
	// naive reads it again when it changes, without a restart; absent, the
	// mode is off there.
	NaiveAttest = "attest.json"
)

// naiveFiles are the site's certificate (naive answers for a name under
// it) and the hashes of the users' passwords, which the process reads again
// when they rotate.
// naiveUsers is a naive process's users file: the hash of each credential
// and the name its bytes are counted under (traffic-limit-v1 §2.3), the
// names as Xray's and Hysteria2's (store.CredentialName). rayd naive
// before v0.22.0 read a list of the hashes; this one reads both.
func naiveUsers(m Model, s Service) ([]byte, error) {
	_, users := XrayUsers(m, s)
	byHash := make(map[string]string, len(users))
	for email, secret := range users {
		byHash[naive.HashPassword(secret)] = email
	}
	return jsonFile(byHash) // keys sorted
}

// naiveAttest is a naive service's NaiveAttest: m.Attest with the bindings
// of the pin sets its lines may carry (provision.SiteAttestBindings), none
// while the mode is off.
func naiveAttest(m Model, s Service) ([]byte, error) {
	snap := *m.Attest
	snap.Bindings = nil
	if snap.Mode != "off" {
		now := m.Now
		if now.IsZero() {
			now = time.Now()
		}
		for _, x := range m.Services {
			if x.Kind == "site" && x.Name == provision.SiteOf(s.Service) {
				for _, b := range provision.SiteAttestBindings(x.Service, x.Secrets, now) {
					snap.Bindings = append(snap.Bindings, hex.EncodeToString(b[:]))
				}
			}
		}
	}
	// Compact: one key is ~180 bytes so, ~220 indented, and the file is
	// bounded (naive.MaxAttestFile, which appattest sizes it against).
	b, err := json.Marshal(snap)
	return append(b, '\n'), err
}

func naiveFiles(s Service, m Model, p Paths) ([]File, error) {
	site := provision.SiteOf(s.Service)
	if !m.hasCert(site) {
		return nil, nil
	}
	var chain, keyDER []byte
	for _, x := range m.Services {
		if x.Kind == "site" && x.Name == site {
			chain, keyDER = x.Secrets[provision.SecretTLSChain], x.Secrets[provision.SecretTLSKey]
		}
	}
	u, err := naiveUsers(m, s)
	if err != nil {
		return nil, err
	}
	dir := path.Join(p.Rendered, s.Name)
	key := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	var files []File
	if m.Attest != nil {
		a, err := naiveAttest(m, s)
		if err != nil {
			return nil, err
		}
		files = append(files, File{Path: path.Join(dir, NaiveAttest), Mode: 0o640, Group: GroupName(s.Name), Content: a, Service: s.Name, Reload: true, Appears: true})
	}
	files = append(files, []File{
		{Path: path.Join(dir, NaiveUsers), Mode: 0o640, Group: GroupName(s.Name), Content: u, Service: s.Name, Reload: true},
		{Path: path.Join(dir, NaiveConnLimit), Mode: 0o640, Group: GroupName(s.Name), Content: connLimitFile(m), Service: s.Name, Reload: true},
		// The chain is read again by the process (certfile, spec/cert-pin-v1.md
		// §6): a renewal, which keeps the key, restarts nothing and cuts no
		// tunnel. The key is a copy systemd makes at the start: a new key
		// (the site's next one) restarts the unit, as before. The key comes
		// first and takes the chain with it (Pair): a switch cut off half
		// way leaves the running process the chain of the key it holds.
		{Path: path.Join(dir, NaiveKey), Mode: 0o600, Content: key, Service: s.Name, Pair: path.Join(dir, NaiveChain)},
		{Path: path.Join(dir, NaiveChain), Mode: 0o640, Group: GroupName(s.Name), Content: chain, Service: s.Name, Reload: true, Needed: true},
	}...)
	// The key of QUIC stateless resets, as dnstt's seal key goes: a file of
	// the service's group (its process and rayd, no one else), not a copied
	// credential, whose missing source keeps a unit down. The key never
	// changes and the process reads it at its start only (AtStart): its
	// coming restarts nothing. At the update that brings it rayd writes the
	// file when it starts, before rayctl applies the unit that names it
	// and restarts the data plane: one restart the less for every tunnel
	// of the node, and the process that starts then has the key. A process
	// started without it (the file came later) serves without stateless
	// resets until its next start, as every naive did before the key.
	if k := s.Secrets[provision.SecretQUICReset]; len(k) == 32 {
		files = append(files, File{Path: path.Join(dir, NaiveQUICReset), Mode: 0o640, Group: GroupName(s.Name),
			Content: []byte(hex.EncodeToString(k) + "\n"), Service: s.Name, AtStart: true})
	}
	// The label of naive-quic's connection IDs and its key, never the
	// node's secret (spec/quic-cid-route-v1.md): read at the start, served
	// without; a new key restarts naive, as it does the front. The label is
	// in the file, not the unit: rayctl apply builds the unit from inputs
	// that carry no service's ID. Whatever niko-server the front is: an
	// older front only does not read the labels.
	if label := CIDLabel(s.ID); label != 0 {
		if k, err := cidkey.LabelKey(m.QUICCIDKey, label); err == nil {
			files = append(files, File{Path: path.Join(dir, NaiveQUICCID), Mode: 0o640, Group: GroupName(s.Name),
				Content: []byte(strconv.Itoa(label) + " " + hex.EncodeToString(k) + "\n"), Service: s.Name})
		}
	}
	return files, nil
}

// QUICCIDKey is a Hysteria2 service's file of its label's key of
// routable connection IDs (spec/quic-cid-route-v1.md): 16 bytes, hex
// (cidkey.LabelKey).
const QUICCIDKey = "quic-cid.key"

// FrontQUICCIDKeys is the front's file of the keys of its backends'
// labels: a line "<label> <16 bytes in hex>" each, by label.
const FrontQUICCIDKeys = "quic-cid.keys"

// frontCIDKeys is the content of FrontQUICCIDKeys for the labels of the
// backends the front has: their keys from the node's secret; nil with no
// label or no secret.
func frontCIDKeys(secret []byte, labels []int) []byte {
	slices.Sort(labels)
	var out []byte
	for _, l := range slices.Compact(labels) {
		k, err := cidkey.LabelKey(secret, l)
		if err != nil {
			return nil
		}
		out = append(out, fmt.Sprintf("%d %s\n", l, hex.EncodeToString(k))...)
	}
	return out
}

// NaiveQUICCID is a naive service's file of its label and the label's key
// of routable connection IDs: "<label> <16 bytes in hex>".
const NaiveQUICCID = "quic-cid"

// NikoCIDRouteFrom is the first niko-server whose front and Hysteria2
// backends take the options of routable connection IDs (udp.cid_key_file,
// backends.*.cid_label, options.cid_key_file and options.cid_label; its
// v0.18.0 notes). An older one refuses them, and the whole config with
// them.
var NikoCIDRouteFrom = [3]int{0, 18, 0}

// NikoSalamanderDeviceFrom is the first niko-server whose front takes
// salamander off and puts it on itself, with a list of passwords a route
// that it rereads (udp.routes[].salamander_passwords_file), and whose
// hy2-obfs backend runs behind it without one (options.salamander_front;
// spec/salamander-device-v1.md §4). From it each device has its own
// password (store.SalamanderDevicePassword); before, S is every client's.
var NikoSalamanderDeviceFrom = [3]int{0, 19, 3}

// SalamanderDevice reports whether hy2-obfs's passwords are the devices'
// (NikoSalamanderDeviceFrom).
func SalamanderDevice() bool { return NikoServerAtLeast(NikoSalamanderDeviceFrom) }

// CIDLabel is the label of a service's QUIC connection IDs: its ID, which
// no other service has; 0, none, for an ID past 16 bits (such a service's
// clients lose their connection when their address changes, as before).
func CIDLabel(serviceID int64) int {
	if serviceID < 1 || serviceID > cidkey.MaxLabel {
		return 0
	}
	return int(serviceID)
}

// UseNikoServer makes Render write for niko-server tag instead of the
// pinned release, until restore is called: for the tests of other packages
// that run a niko-server of their own (NIKO_SERVER_BIN) newer than the pin.
// Not while another Render runs.
func UseNikoServer(tag string) (restore func()) {
	was := nikoServerTag
	nikoServerTag = tag
	return func() { nikoServerTag = was }
}

// connLimitFile is NaiveConnLimit's content.
func connLimitFile(m Model) []byte {
	if m.ConnLimitOff {
		return []byte("off\n")
	}
	return []byte("on\n")
}

// hasCert reports whether the site service has its certificate yet.
func (m Model) hasCert(site string) bool {
	for _, s := range m.Services {
		if s.Name == site && s.Kind == "site" {
			return len(s.Secrets[provision.SecretTLSChain]) > 0 && len(s.Secrets[provision.SecretTLSKey]) > 0
		}
	}
	return false
}

// siteFiles renders the decoy site; nil until it has a certificate.
func siteFiles(s Service, m Model, p Paths) ([]File, error) {
	if !m.hasCert(s.Name) {
		return nil, nil
	}
	dir := path.Join(p.Rendered, s.Name)
	var files []File
	// Content only for a site that serves pages; by default it answers
	// every request with 404 and has none (R4-8).
	if provision.SiteAnswer(s.Service) == site.AnswerPages {
		now := m.Now
		if now.IsZero() {
			now = time.Now()
		}
		content, err := site.Generate(s.Secrets[provision.SecretSiteSeed], provision.SiteName(s.Service), now)
		if err != nil {
			return nil, err
		}
		for _, name := range slices.Sorted(maps.Keys(content)) {
			files = append(files, File{Path: path.Join(dir, SiteRoot, name), Mode: 0o640, Group: GroupName(s.Name), Content: content[name], Service: s.Name})
		}
	}
	key := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: s.Secrets[provision.SecretTLSKey]})
	files = append(files,
		// The chain is read again by the site process, and goes with the
		// key, as naive's.
		File{Path: path.Join(dir, SiteKey), Mode: 0o600, Content: key, Service: s.Name, Pair: path.Join(dir, SiteChain)},
		File{Path: path.Join(dir, SiteChain), Mode: 0o640, Group: GroupName(s.Name), Content: s.Secrets[provision.SecretTLSChain], Service: s.Name,
			Reload: true, Needed: true},
	)
	return files, nil
}

// xrayBufferKiB is each Xray connection's buffer in KiB
// (policy.levels.0.bufferSize), 0 for Xray's own (SetXrayBuffer).
var xrayBufferKiB atomic.Int64

// xrayUnitMemory is an Xray unit's MemoryMax in bytes, 0 when not known
// (SetXrayBuffer): XHTTP form A's ceiling goes by it (XHTTPCeiling).
var xrayUnitMemory atomic.Int64

// SetXrayBuffer sizes each Xray connection's buffer by the memory of a
// data unit (docs/spec/memory-v1.md §6, unitMemory in bytes, 0 when not
// known: Xray's own): 1024 connections both ways fit in it, 64 to 256
// KiB; and XHTTP form A's streams before their UUID (XHTTPCeiling). rayd
// sets it at its start, from the host's memory.
func SetXrayBuffer(unitMemory int64) {
	xrayUnitMemory.Store(max(unitMemory, 0))
	if unitMemory <= 0 {
		xrayBufferKiB.Store(0)
		return
	}
	xrayBufferKiB.Store(min(max(unitMemory>>21, 64), 256))
}
