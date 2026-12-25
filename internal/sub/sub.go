// Package sub builds, signs and serves subscriptions (docs/spec/subscription-v1.md).
package sub

import (
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"

	"github.com/arngory/raycontrol/internal/appattest"
	"github.com/arngory/raycontrol/internal/appmirror"
	"github.com/arngory/raycontrol/internal/clientver"
	"github.com/arngory/raycontrol/internal/node"
	"github.com/arngory/raycontrol/internal/provision"
	"github.com/arngory/raycontrol/internal/render"
	"github.com/arngory/raycontrol/internal/rules"
	"github.com/arngory/raycontrol/internal/spa"
	"github.com/arngory/raycontrol/internal/store"
	"github.com/arngory/raycontrol/internal/summary"
)

const (
	signLabel = "raycontrol-sub-v1"
	authLabel = "raycontrol-sub-v1 auth"
	// AuthScheme prefixes the Authorization header value.
	AuthScheme = "RC1"
	// Lifetime is how long a subscription stays valid.
	Lifetime = 72 * time.Hour
	// MaxClockSkew bounds the minute in the auth token.
	MaxClockSkew = 2 // minutes
)

// Profile is one way to connect.
type Profile struct {
	Svc  uint16 `json:"svc"`
	Name string `json:"name"`
	Link string `json:"link"`
	Next *Next  `json:"next,omitempty"`
	// Via names the relays the profile also goes through (relay-v1 §4): the
	// same link with the relay's host, knocked at the relay with K_relay.
	Via []string `json:"via,omitempty"`
	// ViaLinks is the link through a relay of Via by the relay's name
	// (spec/relay-names-v1.md §8), by relay: only where the name is ready.
	// A relay of Via without one: the link with the relay's host, as
	// before.
	ViaLinks map[string]string `json:"via_links,omitempty"`
}

// Next is the credential that replaces Link from a given time (R4).
type Next struct {
	Link string `json:"link"`
	From int64  `json:"from"`
	// ViaLinks is Profile.ViaLinks from From on.
	ViaLinks map[string]string `json:"via_links,omitempty"`
}

// Payload is the signed content.
type Payload struct {
	V      int    `json:"v"`
	NodeID string `json:"node_id"`
	// Name is the node's name (rayctl node name), for the client to show
	// with its address; checked by node.CleanName. None: no field.
	Name string `json:"name,omitempty"`
	// Note is what the node's owner tells its users (rayctl node note): one
	// line of plain text, at most 200 code points, checked by
	// node.CleanNote. None: no field.
	Note string `json:"note,omitempty"`
	// DNSName and Addrs are the node's own name and its addresses
	// (spec/names-v1.md §2, §4): signed, the addresses a client may knock
	// at when it takes one from DNS (§5).
	DNSName  string    `json:"dns_name,omitempty"`
	Addrs    []string  `json:"addrs,omitempty"`
	Seq      uint64    `json:"seq"`
	Time     int64     `json:"time"`
	Issued   int64     `json:"issued"`
	Expires  int64     `json:"expires"`
	Profiles []Profile `json:"profiles"`
	// Probe says the endpoint serves channel probes (spec/probe-v1.md).
	Probe *ProbeHint `json:"probe,omitempty"`
	// Hints is a starting order of the profiles for the network the
	// subscription was asked from, out of the client summaries (R4-21,
	// probe-v1 §6.2); only with enough reports from that network.
	Hints *summary.Hints `json:"hints,omitempty"`
	// SPA lists the carriers the node takes (spa-v2 §10, §10.1): a client
	// skips what is not there instead of trying it. Nodes before v0.10.1
	// do not send it.
	SPA *SPAHint `json:"spa,omitempty"`
	// Relays in front of the node (relay-v1 §4).
	Relays []RelayHint `json:"relays,omitempty"`
	// DNSProbe is the key of dnsprobe-v1 (spec/dnsprobe-v1.md), for a
	// user with a dnstt profile: the client checks resolvers with it in
	// the dnstt zones.
	DNSProbe *DNSProbeHint `json:"dns_probe,omitempty"`
	// DNSAuth is the dnsauth versions the node takes on the user's DNS
	// tunnels that check tags (spec/dnsauth-v2.md §4): a client that
	// knows v2 signs with it when 2 is here, otherwise with v1. No field:
	// no such tunnel, or a node before v0.15.0 (v1 only).
	DNSAuth *DNSAuthVersions `json:"dnsauth,omitempty"`
	// App lists the client's releases the node serves at /app/v1
	// (spec/app-update-v1.md §1): only while the administrator has the
	// mirror on and it holds a verified release.
	App *appmirror.Hint `json:"app,omitempty"`
	// Rules names the signed lists the node serves at /rules/v1 and the
	// administrator's rules (spec/rules-v1.md §5); absent while the mirror
	// is off and no preset is hinted.
	Rules *rules.Field `json:"rules,omitempty"`
	// Traffic is the user's traffic limit and its count
	// (spec/traffic-limit-v1.md §4): only for a user with a limit.
	Traffic *TrafficHint `json:"traffic,omitempty"`
	// LAN is the user's devices over Yggdrasil (spec/lan-v1.md §1.2): only
	// for a user the administrator lets have it, with a Yggdrasil profile;
	// its password and devices only for a device that shows itself.
	LAN *LAN `json:"lan,omitempty"`
	// Client: the node's minimum client version (spec/client-min-v1.md
	// §3); refused for a device below it.
	Client *clientver.Field `json:"client,omitempty"`
	// Speed: the node's ceilings for a client that adapts to its channel
	// (spec/speed-v1.md §3.1); only while the administrator has it on
	// (rayctl speed adapt).
	Speed *SpeedHint `json:"speed,omitempty"`
	// Attest is app-attest-v1's field (spec/app-attest-v1.md §3.1): the
	// mode, what naive does with this user's untagged streams, and this
	// device's registration; only while the mode is on.
	Attest *appattest.Hint `json:"attest,omitempty"`
}

// TrafficHint is a user's traffic limit: Used bytes (up + down, as the
// node last wrote them, a minute behind at most) of Limit since Since
// (Unix seconds), the next reset at Reset (0: none, the period is the
// user's whole time). Exhausted: the node took the user off its profiles
// for the limit (the node decides; the answer has no profiles then).
type TrafficHint struct {
	V         int   `json:"v"`
	Used      int64 `json:"used"`
	Limit     int64 `json:"limit"`
	Since     int64 `json:"since"`
	Reset     int64 `json:"reset"`
	Exhausted bool  `json:"exhausted,omitempty"`
}

// ExhaustedJitter spreads the clients of a user over the limit after the
// reset (spec/traffic-limit-v1.md §4).
const (
	ExhaustedJitter   = 10 * time.Minute
	exhaustedLifetime = time.Hour
)

// ExhaustedExpiry is when the answer to a user over the limit expires: an
// hour on at most, and no later than the next reset (zero: none) plus
// jitter, so that the client learns of the reset, or a raised limit, by
// itself.
func ExhaustedExpiry(now, reset time.Time, jitter time.Duration) time.Time {
	exp := now.Add(exhaustedLifetime)
	if !reset.IsZero() {
		if r := reset.Add(min(max(jitter, 0), ExhaustedJitter)); r.Before(exp) {
			exp = r
		}
	}
	return exp
}

func unixOrZero(t time.Time) int64 {
	if t.IsZero() {
		return 0
	}
	return t.Unix()
}

// DNSAuthVersions lists dnsauth versions: 1, 2 or both.
type DNSAuthVersions struct {
	V []int `json:"v"`
}

// DNSProbeHint carries the node's dnsprobe-v1 key, base64url without
// padding.
type DNSProbeHint struct {
	V   int    `json:"v"`
	Key string `json:"key"`
}

// RelayHint is a relay in front of the node (relay-v1 §4): its address and
// its own SPA, at which a device knocks with its K_relay (spa.RelayKey with
// the relay's ID), and its probe endpoint when rayd relay serves one.
type RelayHint struct {
	ID    string          `json:"id"`
	Host  string          `json:"host"`
	SPA   node.SPAParams  `json:"spa"`
	Probe *RelayProbeHint `json:"probe,omitempty"`
	Local *RelayLocal     `json:"local,omitempty"`
}

// RelayLocal is a relay's own entry (relay-entry-v1 §13): naive at
// host:port, after a knock whose explicit scope names Svc, trusted by the
// exact DER of one of Certs (base64url), with the user's password of
// this relay and the next one. Unattested, with app-attest on: whether a
// stream without a tag passes in an unattested connection ("deny" for a
// relay before v0.38.0, which has class 1 only).
type RelayLocal struct {
	V          int             `json:"v"`
	Svc        uint16          `json:"svc"`
	Port       uint16          `json:"port"`
	UDP        bool            `json:"udp"`
	Country    string          `json:"country"`
	Lists      uint64          `json:"lists"`
	Certs      []string        `json:"certs"`
	User       string          `json:"user"`
	Password   string          `json:"password"`
	Next       *RelayLocalNext `json:"next,omitempty"`
	Unattested string          `json:"unattested,omitempty"`
}

// RelayLocalNext is the next password of a relay's entry and when it
// takes over, as profiles[].next.
type RelayLocalNext struct {
	Password string `json:"password"`
	From     int64  `json:"from"`
}

// RelayProbeHint is a relay's probe-v1 endpoint (relay-v1 §9.2): at
// host:port, its certificate by pin, RC1 with the device's K_relay. Svc
// names it in an explicit knock scope; Report: it takes reports (§9.3).
type RelayProbeHint struct {
	V      int    `json:"v"`
	Port   uint16 `json:"port"`
	Pin    string `json:"pin"`
	Svc    uint16 `json:"svc"`
	UDP    bool   `json:"udp"`
	Report bool   `json:"report"`
}

// RelayKinds are the kinds a relay forwards to (relay-v1 §4): the DNS
// tunnels, Yggdrasil and XHTTP through a CDN have paths of their own.
func RelayKinds(kind string) bool {
	return !slices.Contains([]string{"dnstt", "masterdns", "slipstream", "yggdrasil", provision.XHTTPCDN, "ssh", "subscription", "api"}, kind)
}

// SPAHint: "udp", "tcp" (bare, §10), "tls" (ClientHello, §10.1); the SPA
// versions the node takes (spa-v3 §5), absent before v0.35.0.
type SPAHint struct {
	Carriers []string `json:"carriers"`
	Versions []int    `json:"versions,omitempty"`
}

// ProbeHint: probe-v1 on the subscription endpoint; UDP: the echo on the
// same port number; Tunnel: the name that leads to the endpoint through the
// tunnels of the services in TunnelSvc.
type ProbeHint struct {
	V   int  `json:"v"`
	UDP bool `json:"udp"`
	// Report lists the optional report fields the node takes (probe-v1
	// §6): a client sends one only when it is here.
	Report    []string `json:"report,omitempty"`
	Tunnel    string   `json:"tunnel,omitempty"`
	TunnelSvc []uint16 `json:"tunnel_svc,omitempty"`
}

// ProbeTunnels are the kinds whose exits send the probe name to the
// endpoint: Xray (inner behind the DNS tunnels and Yggdrasil, REALITY,
// XHTTP form A), rayd naive and the Hysteria2 backends (niko-server v0.5).
var ProbeTunnels = []string{"dnstt", "masterdns", "slipstream", "yggdrasil", "reality", provision.XHTTPReality, provision.XHTTPCDN, "naive", "hy2-masq", "hy2-obfs"}

// Envelope is what the endpoint returns.
type Envelope struct {
	Payload string            `json:"payload"`
	Sig     map[string]string `json:"sig"`
}

func message(payload []byte) []byte { return append([]byte(signLabel), payload...) }

// Sign wraps a payload with both signatures.
func Sign(p Payload, keys provision.NodeKeys) (Envelope, error) {
	body, err := json.Marshal(p)
	if err != nil {
		return Envelope{}, err
	}
	msg := message(body)
	mlsig := make([]byte, mldsa65.SignatureSize)
	if err := mldsa65.SignTo(keys.MLDSA65, msg, nil, true, mlsig); err != nil {
		return Envelope{}, err
	}
	enc := base64.RawURLEncoding
	return Envelope{
		Payload: enc.EncodeToString(body),
		Sig: map[string]string{
			"ed25519": enc.EncodeToString(ed25519.Sign(keys.Ed25519, msg)),
			"mldsa65": enc.EncodeToString(mlsig),
		},
	}, nil
}

// Verify checks both signatures with the public keys from node_keys and
// returns the payload. Clients do the same.
func Verify(e Envelope, nodeKeys map[string]string) (Payload, error) {
	var p Payload
	enc := base64.RawURLEncoding
	body, err := enc.DecodeString(e.Payload)
	if err != nil {
		return p, err
	}
	msg := message(body)
	edPub, err := hexKey(nodeKeys["ed25519"], ed25519.PublicKeySize)
	if err != nil {
		return p, fmt.Errorf("ed25519 key: %w", err)
	}
	edSig, err := enc.DecodeString(e.Sig["ed25519"])
	if err != nil || !ed25519.Verify(edPub, msg, edSig) {
		return p, errors.New("ed25519 signature does not verify")
	}
	mlRaw, err := enc.DecodeString(nodeKeys["mldsa65"])
	if err != nil {
		return p, err
	}
	var mlPub mldsa65.PublicKey
	if err := mlPub.UnmarshalBinary(mlRaw); err != nil {
		return p, err
	}
	mlSig, err := enc.DecodeString(e.Sig["mldsa65"])
	if err != nil || !mldsa65.Verify(&mlPub, msg, nil, mlSig) {
		return p, errors.New("ml-dsa-65 signature does not verify")
	}
	return p, json.Unmarshal(body, &p)
}

func hexKey(s string, n int) ([]byte, error) {
	b, err := hex.DecodeString(s)
	if err != nil {
		return nil, err
	}
	if len(b) != n {
		return nil, fmt.Errorf("want %d bytes, got %d", n, len(b))
	}
	return b, nil
}

// AuthToken is the Authorization header value a device sends in a minute.
func AuthToken(deviceKey [spa.KeySize]byte, minute int64) string {
	return AuthScheme + " " + strconv.FormatInt(minute, 10) + "." + base64.RawURLEncoding.EncodeToString(authMAC(deviceKey, minute))
}

func authMAC(deviceKey [spa.KeySize]byte, minute int64) []byte {
	m := hmac.New(sha256.New, deviceKey[:])
	m.Write([]byte(authLabel))
	var b [8]byte
	binary.BigEndian.PutUint64(b[:], uint64(minute))
	m.Write(b[:])
	return m.Sum(nil)
}

// CheckAuth verifies an Authorization header value for the device at now.
func CheckAuth(header string, deviceKey [spa.KeySize]byte, now time.Time) bool {
	minute, mac, ok := parseAuth(header, now)
	return ok && hmac.Equal(mac, authMAC(deviceKey, minute))
}

// parseAuth reads an Authorization header value: its minute, within
// MaxClockSkew of now's, and its MAC, of HMAC-SHA256's length.
func parseAuth(header string, now time.Time) (int64, []byte, bool) {
	rest, ok := strings.CutPrefix(header, AuthScheme+" ")
	if !ok {
		return 0, nil, false
	}
	minStr, macStr, ok := strings.Cut(rest, ".")
	if !ok {
		return 0, nil, false
	}
	minute, err := strconv.ParseInt(minStr, 10, 64)
	if err != nil {
		return 0, nil, false
	}
	if d := minute - now.Unix()/60; d > MaxClockSkew || d < -MaxClockSkew {
		return 0, nil, false
	}
	mac, err := base64.RawURLEncoding.DecodeString(macStr)
	if err != nil || len(mac) != sha256.Size {
		return 0, nil, false
	}
	return minute, mac, true
}

// Profiles builds the profiles of a user from the rendered model: those
// that could be made, and an error naming each service whose profile could
// not. One service's broken settings do not take the user's others away.
func Profiles(m render.Model, u render.User) ([]Profile, error) { return DeviceProfiles(m, u, nil) }

// DeviceProfiles are the profiles of a user's device, given by its SPA key:
// links that differ by device (Yggdrasil's key, DoH's token, hy2-obfs's
// salamander password from niko-server v0.19.3) are that device's.
// Without a device they are the user's (rayctl user export), and there is
// no DoH: its token is a device's alone (R4-37); nor hy2-obfs, whose
// password is then the device's too (spec/salamander-device-v1.md §2).
func DeviceProfiles(m render.Model, u render.User, device []byte) ([]Profile, error) {
	var inner *render.Service
	for i := range m.Services {
		if m.Services[i].Kind == "inner" {
			inner = &m.Services[i]
		}
	}
	var out []Profile
	var errs []error
	for _, s := range m.Services {
		if !slices.Contains(u.Services, s.ID) {
			continue
		}
		p, err := serviceProfile(m, u, s, inner, device)
		switch {
		case err != nil:
			errs = append(errs, fmt.Errorf("service %s: %w", s.Name, err))
		case p != nil:
			out = append(out, *p)
		}
	}
	return formAAfterREALITY(m, out), errors.Join(errs...)
}

// formAAfterREALITY puts each XHTTP form A profile after the REALITY
// profiles of its site (spec/xhttp-a-v1.md §12.3, R4: REALITY first). By
// service ID it is so when form A was added beside its REALITY; a REALITY
// added later, with the first one disabled or deleted, would come after
// it. The other profiles keep their order.
func formAAfterREALITY(m render.Model, profiles []Profile) []Profile {
	kind, site := map[uint16]string{}, map[uint16]string{}
	for _, s := range m.Services {
		kind[uint16(s.ID)], site[uint16(s.ID)] = s.Kind, provision.SiteOf(s.Service)
	}
	for i := 0; i < len(profiles); i++ {
		p := profiles[i]
		if kind[p.Svc] != provision.XHTTPReality {
			continue
		}
		last := -1
		for j := range profiles {
			if kind[profiles[j].Svc] == "reality" && site[profiles[j].Svc] == site[p.Svc] {
				last = j
			}
		}
		if last > i {
			profiles = slices.Insert(slices.Delete(profiles, i, i+1), last, p)
			i-- // the profile now at i has not been looked at
		}
	}
	return profiles
}

// ViaLinks gives the profiles their links through the relays of their Via
// by the relays' names (spec/relay-names-v1.md §8): for each relay with a
// name for the service that ready says clients may be given, the
// profile's link, its next one too, with that name as the host and the
// server name and the relay's address as niko-ip; the rest as the profile
// has it. Through serviceProfile, which builds the profile's own: the two
// cannot part. A kind whose server name is not the node's has no relay
// name (provision.RelayNamed), and so no such link.
func ViaLinks(m render.Model, u render.User, device []byte, profiles []Profile, ready func(name string) bool) error {
	if ready == nil || len(m.RelayNames) == 0 {
		return nil
	}
	var inner *render.Service
	for i := range m.Services {
		if m.Services[i].Kind == "inner" {
			inner = &m.Services[i]
		}
	}
	var errs []error
	for i := range profiles {
		p := &profiles[i]
		j := slices.IndexFunc(m.Services, func(s render.Service) bool { return uint16(s.ID) == p.Svc })
		if j < 0 {
			continue
		}
		for _, rn := range m.RelayNames {
			if rn.Service != m.Services[j].ID || !slices.Contains(p.Via, rn.Relay) || !ready(rn.Name) {
				continue
			}
			vm, vs, err := throughRelay(m, m.Services[j], rn)
			var vp *Profile
			if err == nil {
				vp, err = serviceProfile(vm, u, vs, inner, device)
			}
			if err != nil {
				errs = append(errs, fmt.Errorf("service %s through relay %s: %w", vs.Name, rn.Relay, err))
				continue
			}
			if vp == nil {
				continue
			}
			if p.ViaLinks == nil {
				p.ViaLinks = map[string]string{}
			}
			p.ViaLinks[rn.Relay] = vp.Link
			// The same switch: the relay's name stays across it, so the
			// next line moves when the profile's does, for the same
			// credential or keys.
			if p.Next != nil && vp.Next != nil && vp.Next.From == p.Next.From {
				if p.Next.ViaLinks == nil {
					p.Next.ViaLinks = map[string]string{}
				}
				p.Next.ViaLinks[rn.Relay] = vp.Next.Link
			}
		}
	}
	return errors.Join(errs...)
}

// throughRelay is the model and the service as a link through a relay by
// its name has them: a client that resolves names, the relay's address
// where the node's goes (niko-ip, linkHost), the relay's name as the
// service's server name, and as the one it moves to, if it moves (the
// relay's name stays across a switch).
func throughRelay(m render.Model, s render.Service, rn provision.RelayName) (render.Model, render.Service, error) {
	m.Host, m.ByName = rn.Address.String(), true
	var settings map[string]any
	if err := json.Unmarshal([]byte(s.Settings), &settings); err != nil {
		return m, s, err
	}
	settings["sni"] = rn.Name
	if next, _ := settings["sni_next"].(string); next != "" {
		settings["sni_next"] = rn.Name
	}
	b, err := json.Marshal(settings)
	s.Settings = string(b)
	return m, s, err
}

// serviceProfile is a user's profile of one service, nil when the user has
// none there (no credential yet, no inner stage).
func serviceProfile(m render.Model, u render.User, s render.Service, inner *render.Service, device []byte) (*Profile, error) {
	switch s.Kind {
	case "dnstt", "masterdns", "slipstream":
		if inner == nil || m.Inner[u.ID] == "" {
			return nil, nil
		}
		_, encryption, err := render.VLESSEncryption(inner.Secrets[provision.SecretMLKEMSeed])
		if err != nil {
			return nil, err
		}
		q := url.Values{}
		q.Set("type", "raw")
		q.Set("encryption", encryption)
		q.Set("niko-node", m.NodeID)
		q.Set("niko-svc", strconv.FormatInt(s.ID, 10))
		zone := provision.Zone(s.Service)
		switch s.Kind {
		case "slipstream":
			// spec/slipstream-v1.md §4: the zone and the service's ID; the
			// server's key by its pin, the ALPN and name of its handshake.
			ss, err := provision.ParseSlipstream(s.Service)
			if err != nil {
				return nil, err
			}
			pin, err := provision.SPKIPin(s.Secrets[provision.SecretTLSCert])
			if err != nil {
				return nil, fmt.Errorf("certificate: %w", err)
			}
			q.Set("niko-dns", "slipstream;;"+ss.Zone+";"+strconv.FormatInt(s.ID, 10))
			q.Set("niko-slip", "v1;"+pin+";"+ss.ALPN+";"+ss.SNI)
		case "dnstt":
			pub, err := render.DNSTTPublicKey(s)
			if err != nil {
				return nil, err
			}
			q.Set("niko-dns", "dnstt;;"+zone+";"+pub)
			// dnsseal-v1: the zone's key when the seal is on.
			if render.DNSSealMode(s.Service) != "off" && len(s.Secrets[provision.SecretSealKey]) == 32 {
				q.Set("niko-dnsseal", "v1;"+base64.RawURLEncoding.EncodeToString(s.Secrets[provision.SecretSealKey]))
			}
		default:
			var settings struct {
				Method int `json:"encryption_method"`
			}
			_ = json.Unmarshal([]byte(s.Settings), &settings)
			q.Set("niko-dns", "masterdns;;"+zone+";"+strconv.Itoa(settings.Method))
			q.Set("niko-dnskey", string(s.Secrets[provision.SecretMasterDNSKey]))
			// mdseal-v1 (spec/mdseal-v1.md §6): the answers sealed with
			// niko-dnskey; with required the client drops open ones.
			switch render.DNSSealMode(s.Service) {
			case "optional":
				q.Set("niko-mdseal", "v1")
			case "required":
				q.Set("niko-mdseal", "v1;required")
			}
		}
		// Sign the queries with the device's key (spec/dnsauth-v1.md,
		// spec/dnsauth-masterdns.md, slipstream: always, dnsauth-v2): K
		// from niko-node and niko-svc.
		if render.DNSAuthMode(s.Service) != "off" {
			q.Set("niko-dnsauth", "v1")
		}
		// Spare zones (spec/dnszones-v1.md §2), in the order clients
		// try them; the same keys as the main zone. slipstream has one
		// zone (the server knows one, slipstream-v1 §3).
		if spares := provision.SpareZones(s.Service); len(spares) > 0 && s.Kind != "slipstream" {
			q.Set("niko-dns-spare", strings.Join(spares, ","))
		}
		link := func(uuid string) string {
			return "vless://" + uuid + "@inner:1?" + q.Encode() + "#" + url.PathEscape(s.Name)
		}
		p := Profile{Svc: uint16(s.ID), Name: s.Name, Link: link(m.Inner[u.ID])}
		if set := m.Sets[inner.ID][u.ID]; set.Next != "" {
			p.Next = &Next{Link: link(set.Next), From: set.NextFrom.Unix()}
		}
		return &p, nil
	case "yggdrasil":
		if inner == nil || m.Inner[u.ID] == "" {
			return nil, nil
		}
		link, err := YggdrasilLink(m, s, *inner, m.Inner[u.ID], device)
		if err != nil {
			return nil, err
		}
		p := Profile{Svc: uint16(s.ID), Name: s.Name, Link: link}
		if set := m.Sets[inner.ID][u.ID]; set.Next != "" {
			next, err := YggdrasilLink(m, s, *inner, set.Next, device)
			if err != nil {
				return nil, err
			}
			p.Next = &Next{Link: next, From: set.NextFrom.Unix()}
		}
		return &p, nil
	case provision.XHTTPCDN:
		// Only for a client that says it takes the line, and a device's
		// only: the token is (spec/xhttp-b-v1.md §5, §8).
		if !m.XHTTPCDN || inner == nil || m.Inner[u.ID] == "" || len(device) == 0 {
			return nil, nil
		}
		link, err := CDNLink(m, s, *inner, m.Inner[u.ID], device)
		if err != nil {
			return nil, err
		}
		p := Profile{Svc: uint16(s.ID), Name: s.Name, Link: link}
		if set := m.Sets[inner.ID][u.ID]; set.Next != "" {
			next, err := CDNLink(m, s, *inner, set.Next, device)
			if err != nil {
				return nil, err
			}
			p.Next = &Next{Link: next, From: set.NextFrom.Unix()}
		}
		return &p, nil
	case "doh":
		// The device's token from the user's secret (R4-37): the node
		// tells the devices apart, and a revoked one's dies alone.
		token := store.DoHDeviceToken(m.Creds[s.ID][u.ID], device)
		if token == "" {
			return nil, nil
		}
		p := Profile{Svc: uint16(s.ID), Name: s.Name, Link: DoHLink(m, s, token)}
		if set := m.Sets[s.ID][u.ID]; set.Next != "" {
			p.Next = &Next{Link: DoHLink(m, s, store.DoHDeviceToken(set.Next, device)), From: set.NextFrom.Unix()}
		}
		return &p, nil
	case "naive":
		password := m.Creds[s.ID][u.ID]
		if password == "" {
			return nil, nil
		}
		p := Profile{Svc: uint16(s.ID), Name: s.Name, Link: NaiveLink(m, s, password)}
		set := m.Sets[s.ID][u.ID]
		if set.Next != "" {
			p.Next = &Next{Link: NaiveLink(m, s, set.Next), From: set.NextFrom.Unix()}
		}
		// One next per profile, the earliest switch: the password's (R4-1)
		// or the server name's (R4-42). The next password goes with the
		// new name when there is one: the node takes it from its
		// publication on. Nothing else in the line changes, niko-pin
		// included: the site keeps its key with the name.
		if ns := provision.ParseNaiveState(s.Service); ns.NextFrom != 0 && ns.SNINext != "" && (p.Next == nil || ns.NextFrom <= p.Next.From) {
			if set.Next != "" {
				password = set.Next
			}
			p.Next = &Next{Link: naiveLink(m, s, password, ns.SNINext), From: ns.NextFrom}
		}
		return &p, nil
	case "hy2-masq", "hy2-obfs":
		password := m.Creds[s.ID][u.ID]
		if password == "" {
			return nil, nil
		}
		if s.Kind == "hy2-obfs" && render.SalamanderDevice() {
			return obfsProfile(m, u, s, password, device), nil
		}
		p := Profile{Svc: uint16(s.ID), Name: s.Name, Link: HysteriaLink(m, s, password)}
		if set := m.Sets[s.ID][u.ID]; set.Next != "" {
			p.Next = &Next{Link: HysteriaLink(m, s, set.Next), From: set.NextFrom.Unix()}
		}
		return &p, nil
	case provision.XHTTPReality:
		// Only for a client that says it takes the line
		// (spec/xhttp-a-v1.md §12.3): not its link, next or links through
		// relays otherwise; and only while the node serves it, beside an
		// enabled REALITY of its site (render leaves it out otherwise).
		site := provision.SiteOf(s.Service)
		if !m.XHTTP || !m.FrontTCP || !slices.ContainsFunc(m.Services, func(r render.Service) bool {
			return r.Kind == "reality" && site != "" && provision.SiteOf(r.Service) == site
		}) {
			return nil, nil
		}
		fallthrough
	case "reality":
		link, err := RealityLink(m, s, u.ID)
		if err != nil {
			return nil, err
		}
		if link != "" {
			p := Profile{Svc: uint16(s.ID), Name: s.Name, Link: link}
			// One next per profile: the earliest switch, the user's
			// credential (R4-1) or the service's keys (R4-7).
			set := m.Sets[s.ID][u.ID]
			if set.Next != "" {
				next, err := realityLink(m, s, set.Next, u.ID)
				if err != nil {
					return nil, err
				}
				p.Next = &Next{Link: next, From: set.NextFrom.Unix()}
			}
			if ns, from, ok := render.NextReality(s); ok && (p.Next == nil || from.Unix() <= p.Next.From) {
				// The next credential is accepted from its publication on,
				// so it goes with the next keys when there is one.
				uuid := m.Creds[s.ID][u.ID]
				if set.Next != "" {
					uuid = set.Next
				}
				next, err := realityLink(m, ns, uuid, u.ID)
				if err != nil {
					return nil, err
				}
				p.Next = &Next{Link: next, From: from.Unix()}
			}
			return &p, nil
		}
	}
	return nil, nil
}

// obfsProfile is a device's hy2-obfs profile when its salamander password
// is the device's (render.SalamanderDevice, spec/salamander-device-v1.md
// §2): of the service's S and the device's SPA key. Without a device
// (rayctl user export) there is none, as DoH's: the user has no password
// of their own. One next per profile, the earliest switch: the user's
// credential's (R4-1) or S's (§3); the next credential goes with the next
// S when there is one, the node taking both from their publication on.
func obfsProfile(m render.Model, u render.User, s render.Service, password string, device []byte) *Profile {
	obfs := store.SalamanderDevicePassword(string(s.Secrets[provision.SecretObfsPassword]), device)
	if obfs == "" {
		return nil
	}
	p := Profile{Svc: uint16(s.ID), Name: s.Name, Link: hysteriaLink(m, s, password, obfs)}
	set := m.Sets[s.ID][u.ID]
	if set.Next != "" {
		p.Next = &Next{Link: hysteriaLink(m, s, set.Next, obfs), From: set.NextFrom.Unix()}
	}
	if next, from, ok := provision.ObfsNext(s.Service, s.Secrets); ok && (p.Next == nil || from.Unix() <= p.Next.From) {
		if set.Next != "" {
			password = set.Next
		}
		p.Next = &Next{Link: hysteriaLink(m, s, password, store.SalamanderDevicePassword(string(next), device)), From: from.Unix()}
	}
	return &p
}

// YggdrasilLink is a user's Yggdrasil profile (spec/subscription-v1.md §4):
// VLESS with ML-KEM-768 to inner at the node's mesh address and exit port,
// carried by Yggdrasil with one peer, the node itself, over a TLS link to
// the node under the service's name (sni), at the host linkHost gives (the
// address, or for a client that resolves names the name). niko-ygg is "<peer URI>;<the user's key>", the
// key (a 32-byte ed25519 seed, hex) derived from the same inner UUID; each
// niko-ygg-via is a public peer of the node, when it has them.
func YggdrasilLink(m render.Model, s, inner render.Service, uuid string, device []byte) (string, error) {
	st, nodeKey, err := render.YggdrasilNode(s)
	if err != nil {
		return "", err
	}
	_, encryption, err := render.VLESSEncryption(inner.Secrets[provision.SecretMLKEMSeed])
	if err != nil {
		return "", err
	}
	peer := url.URL{Scheme: "tls", Host: net.JoinHostPort(linkHost(m, st.SNI), "443"),
		RawQuery: url.Values{"sni": {st.SNI}, "key": {hex.EncodeToString(nodeKey)}}.Encode()}
	q := url.Values{}
	q.Set("type", "raw")
	q.Set("encryption", encryption)
	q.Set("niko-node", m.NodeID)
	q.Set("niko-svc", strconv.FormatInt(s.ID, 10))
	q.Set("niko-ygg", peer.String()+";"+hex.EncodeToString(render.YggdrasilDeviceKey(uuid, device).Seed()))
	// The peer's addresses, for a peer by name (names-v1 §4).
	setAddrs(q, m)
	// Public peers (R4-18): a fallback path through the mesh when the node
	// cannot be reached directly.
	for _, p := range st.Peers {
		// QUIC peers by address only (set before that rule: left out).
		if u, err := url.Parse(p); err == nil && u.Scheme == "quic" && net.ParseIP(u.Hostname()) == nil {
			continue
		}
		q.Add("niko-ygg-via", p)
	}
	host := net.JoinHostPort(render.YggdrasilAddress(nodeKey).String(), strconv.Itoa(st.ExitPort))
	return "vless://" + uuid + "@" + host + "?" + q.Encode() + "#" + url.PathEscape(s.Name), nil
}

// linkHost is the host a link sends its client to (spec/names-v1.md §4).
// For a client before names-v1, the node's host, as before. For one that
// resolves names: name, the service's own name it sends as its server
// name, when that is one label under the node's domain (the record
// *.<domain> resolves it); else the node's own name (hy2-obfs, REALITY with
// a foreign target: name ""); the host when the node has no name. The host
// too, as before, when the host is a name: the node has no address for
// the client to fall back to.
func linkHost(m render.Model, name string) string {
	if !m.ByName || len(node.Addrs(m.Host)) == 0 {
		return m.Host
	}
	// As names compare: a domain stored before Init canonicalized it may
	// have capitals or a final dot.
	domain := provision.CanonicalZone(m.Domain)
	if label, ok := strings.CutSuffix(provision.CanonicalZone(name), "."+domain); ok && domain != "" && label != "" && !strings.Contains(label, ".") {
		return name
	}
	if m.DNSName != "" {
		return m.DNSName
	}
	return m.Host
}

// setAddrs adds the node's addresses to the line of a client that resolves
// names (spec/names-v1.md §4): where it goes when the name does not
// resolve. None when the node's host is a name.
func setAddrs(q url.Values, m render.Model) {
	if a := node.Addrs(m.Host); m.ByName && len(a) > 0 {
		q.Set("niko-ip", strings.Join(a, ","))
	}
}

// setSitePins adds niko-pin to the line of a service that answers with its
// site's certificate (spec/cert-pin-v1.md §2): the pins of the key of the
// leaf in use, of the next key and, for an hour after a switch, of the key
// before, from what the store holds. The client takes a leaf with one of
// these keys only, whatever CA signed it. No parameter
// where the node cannot promise the key of the next certificate
// (provision.SiteKeyPins): the operator's own certificate, no certificate
// manager. For its first minutes, where this rayd changed the site's pins
// (pinsHeld), the pins of before its start when a switch made them
// (provision.SitePinsBefore), none otherwise.
func setSitePins(q url.Values, m render.Model, s render.Service) {
	// The key before the last switch is in the list for an hour: by the
	// subscription's time when it gives one (Server.build).
	now := m.Now
	if now.IsZero() {
		now = time.Now()
	}
	for _, x := range m.Services {
		if x.Kind != "site" || x.Name != provision.SiteOf(s.Service) {
			continue
		}
		pins := provision.SiteKeyPins(x.Service, x.Secrets, now)
		if pinsHeld(m, x, now) {
			// The pins of before the start, where the node knows them: a
			// rollback's copy has them too (provision.SitePinsBefore).
			pins = provision.SitePinsBefore(x.Service, x.Secrets, m.PinsSince)
		}
		if len(pins) > 0 {
			q.Set("niko-pin", strings.Join(pins, ","))
		}
	}
}

// pinsHeld reports a site whose pins this rayd changed (a next key made,
// a switch stored: tls_next_at from m.PinsSince on) before the settle
// time m.PinsAfter (spec/cert-pin-v1.md §8). An update rolled back in its
// first minutes puts back the database of before its start: pins made
// since are gone from it, and a client that took them would refuse the
// node's leaf. Pins the database had at the start are in that copy too
// and go out as before: a restart that is no update loses none.
func pinsHeld(m render.Model, site render.Service, now time.Time) bool {
	if m.PinsSince.IsZero() || !now.Before(m.PinsAfter) {
		return false
	}
	return provision.ParseSiteKeyState(site.Service).NextAt >= m.PinsSince.Unix()
}

// DoHLink is the DoH endpoint of a device (spec/subscription-v1.md §4): the
// standard https://<name>/dns-query/<token> with the Niko parameters, which
// the client drops before it asks.
func DoHLink(m render.Model, s render.Service, token string) string {
	var st struct {
		SNI string `json:"sni"`
	}
	_ = json.Unmarshal([]byte(s.Settings), &st)
	q := url.Values{}
	q.Set("niko-node", m.NodeID)
	q.Set("niko-svc", strconv.FormatInt(s.ID, 10))
	setSitePins(q, m, s)
	setAddrs(q, m)
	return "https://" + st.SNI + "/dns-query/" + url.PathEscape(token) + "?" + q.Encode() + "#" + url.PathEscape(s.Name)
}

// NaiveLink is the naive endpoint of a user (spec/subscription-v1.md §4):
// naive+https://niko:<password>@<host>:443?sni=<name> with the Niko
// parameters, like hysteria2:// and vless://; the host is linkHost's. The
// server checks the password only.
func NaiveLink(m render.Model, s render.Service, password string) string {
	var st struct {
		SNI string `json:"sni"`
	}
	_ = json.Unmarshal([]byte(s.Settings), &st)
	return naiveLink(m, s, password, st.SNI)
}

// naiveLink is NaiveLink under a server name: the service's, or the one it
// moves to at its next switch (R4-42).
func naiveLink(m render.Model, s render.Service, password, sni string) string {
	q := url.Values{}
	q.Set("sni", sni)
	q.Set("niko-node", m.NodeID)
	q.Set("niko-svc", strconv.FormatInt(s.ID, 10))
	// UDP over TCP v2 (spec/naive-uot-v1.md): without it the client sends
	// no UDP through naive.
	q.Set("uot", "2")
	// ping and traceroute (spec/icmp-v1.md): only where the node carries
	// them; without it the client sends no ICMP to the node.
	if provision.NaiveICMP(s.Service) {
		q.Set("icmp", "1")
	}
	// UDP as HTTP/3 datagrams on naive-quic (spec/naive-udp-v1.md §9.1):
	// only with udp=on and a UDP port; uot=2 stays, the client's way where
	// QUIC does not pass and before its probe.
	if provision.NaiveUDPLink(s.Service) {
		q.Set("udp", "1")
	}
	// rayd naive answers a CONNECT with the header niko-ack: 1 after the
	// dial, with its outcome (spec/naive-uot-v1.md §4), as Hysteria2 does.
	q.Set("niko-ack", "1")
	setSitePins(q, m, s)
	setAddrs(q, m)
	return "naive+https://" + url.UserPassword("niko", password).String() + "@" + net.JoinHostPort(linkHost(m, sni), "443") + "?" + q.Encode() + "#" + url.PathEscape(s.Name)
}

// HysteriaLink is the share link of a Hysteria2 service with a user's
// password (spec/subscription-v1.md §4): the standard hysteria2:// form,
// salamander for hy2-obfs with the service's S, and the Niko parameters.
func HysteriaLink(m render.Model, s render.Service, password string) string {
	return hysteriaLink(m, s, password, string(s.Secrets[provision.SecretObfsPassword]))
}

// hysteriaLink is HysteriaLink with obfs as hy2-obfs's salamander password.
func hysteriaLink(m render.Model, s render.Service, password, obfs string) string {
	var st struct {
		SNI string `json:"sni"`
	}
	_ = json.Unmarshal([]byte(s.Settings), &st)
	port := 443
	if ports, err := s.Ports(); err == nil {
		for _, p := range ports {
			if p.Proto == "udp" {
				port = int(p.Num)
			}
		}
	}
	q := url.Values{}
	q.Set("sni", st.SNI)
	// No insecure parameter at all, not even 0: Niko rejects a line that
	// has one (RAYCONTROL.md §22), and the certificate is checked anyway.
	if s.Kind == "hy2-obfs" {
		q.Set("obfs", "salamander")
		q.Set("obfs-password", obfs)
		// A self-signed certificate: Niko pins its key (niko-pin), other
		// clients its hash (pinSHA256).
		cert := s.Secrets[provision.SecretTLSCert]
		if pin, err := provision.SPKIPin(cert); err == nil {
			q.Set("niko-pin", pin)
		}
		sum := sha256.Sum256(cert)
		q.Set("pinSHA256", hex.EncodeToString(sum[:]))
	} else {
		// hy2-masq: the site's certificate, its keys pinned (cert-pin-v1);
		// no pinSHA256, which names one certificate and would break at
		// every renewal.
		setSitePins(q, m, s)
		// It looks like a site's HTTP/3, which stays on its port: no slot
		// ports (spa-v2 §11). The node takes them still, for clients that
		// do not know the parameter.
		q.Set("niko-port", "fixed")
	}
	q.Set("niko-node", m.NodeID)
	q.Set("niko-svc", strconv.FormatInt(s.ID, 10))
	// niko-server >= v0.14.1 sends a stream's TCP response right after the
	// dial, before the destination speaks, so the client may hold the app's
	// SYN-ACK until then (subscription-v1 §4). TestNikoAckPin keeps the
	// pinned niko-server at that version or later.
	q.Set("niko-ack", "1")
	setAddrs(q, m)
	host := net.JoinHostPort(linkHost(m, st.SNI), strconv.Itoa(port))
	return "hysteria2://" + url.PathEscape(password) + "@" + host + "/?" + q.Encode() + "#" + url.PathEscape(s.Name)
}

// XHTTPExtra is extra of form A's line (spec/xhttp-a-v1.md §7, §8,
// §12.1): the padding as the server's, and all six fields of XMUX, so that
// a client core whose defaults differ from Xray's has none to fall back
// on. A client skips the keys of extra it does not know (§12.2).
const XHTTPExtra = `{"xPaddingBytes":"` + render.XHTTPPadding + `","xmux":{"maxConnections":2,"maxConcurrency":0,"cMaxReuseTimes":0,` +
	`"hMaxRequestTimes":"600-900","hMaxReusableSecs":"1800-3000","hKeepAlivePeriod":45}}`

// RealityLink is the share link of a REALITY service for a user, "" if the
// user has no credential there (spec/subscription-v1.md §4); of XHTTP form
// A's the same over XHTTP (spec/xhttp-a-v1.md §12.1).
func RealityLink(m render.Model, s render.Service, userID int64) (string, error) {
	uuid := m.Creds[s.ID][userID]
	if uuid == "" {
		return "", nil
	}
	return realityLink(m, s, uuid, userID)
}

func realityLink(m render.Model, s render.Service, uuid string, userID int64) (string, error) {
	var rs render.RealitySettings
	if err := json.Unmarshal([]byte(s.Settings), &rs); err != nil {
		return "", err
	}
	pbk, pqv, err := render.RealityKeys(s)
	if err != nil {
		return "", err
	}
	_, encryption, err := render.VLESSEncryption(s.Secrets[provision.SecretMLKEMSeed])
	if err != nil {
		return "", err
	}
	port := 443
	if !m.FrontTCP {
		ports, err := s.Ports()
		if err != nil {
			return "", err
		}
		for _, p := range ports {
			if p.Proto == "tcp" {
				port = int(p.Num)
			}
		}
	}
	q := url.Values{}
	q.Set("type", "raw")
	if s.Kind == provision.XHTTPReality {
		// Form A (spec/xhttp-a-v1.md §12.1): stream-one on its path, the
		// padding and XMUX stated in extra; no host, alpn or
		// packetEncoding.
		path, err := render.XHTTPPath(s)
		if err != nil {
			return "", err
		}
		q.Set("type", "xhttp")
		q.Set("path", path)
		q.Set("mode", render.XHTTPMode)
		q.Set("extra", XHTTPExtra)
	}
	q.Set("security", "reality")
	q.Set("encryption", encryption)
	q.Set("flow", render.RealityFlow)
	q.Set("sni", rs.SNI)
	q.Set("fp", rs.Fingerprint)
	q.Set("pbk", pbk)
	q.Set("sid", render.ShortID(s, userID))
	q.Set("pqv", pqv)
	q.Set("niko-node", m.NodeID)
	q.Set("niko-svc", strconv.FormatInt(s.ID, 10))
	setAddrs(q, m)
	// A foreign target's name is someone else's, even under the node's
	// domain: the node's own name then.
	own := rs.SNI
	if rs.Site == "" {
		own = ""
	}
	host := net.JoinHostPort(linkHost(m, own), strconv.Itoa(port))
	return "vless://" + uuid + "@" + host + "?" + q.Encode() + "#" + url.PathEscape(s.Name), nil
}

// CDNExtra is extra of form B's line (spec/xhttp-b-v1.md §8): the padding,
// and a piece's size and pace, Xray's own defaults stated, so that another
// core's do not go past what the node takes (§6).
const CDNExtra = `{"xPaddingBytes":"` + render.XHTTPPadding + `","scMaxEachPostBytes":1000000,"scMinPostsIntervalMs":30}`

// CDNLink is the share link of XHTTP form B for one device (spec
// xhttp-b-v1.md §8): to the CDN's name, by its own certificate, so without
// niko-pin and niko-ip; the exit is known by its ML-KEM key in encryption.
// niko-cdn=1: nothing to knock at, and the node's address is not the host's.
func CDNLink(m render.Model, s, inner render.Service, uuid string, device []byte) (string, error) {
	c, err := provision.ParseCDN(s.Service)
	if err != nil {
		return "", err
	}
	_, encryption, err := render.VLESSEncryption(inner.Secrets[provision.SecretMLKEMSeed])
	if err != nil {
		return "", err
	}
	q := url.Values{}
	q.Set("type", "xhttp")
	q.Set("mode", "packet-up")
	q.Set("path", "/"+render.CDNToken(uuid, device, s.ID))
	q.Set("extra", CDNExtra)
	q.Set("security", "tls")
	q.Set("sni", c.Host)
	q.Set("host", c.Host)
	q.Set("fp", "chrome")
	q.Set("alpn", "h2")
	q.Set("encryption", encryption)
	q.Set("niko-cdn", "1")
	q.Set("niko-node", m.NodeID)
	q.Set("niko-svc", strconv.FormatInt(s.ID, 10))
	return "vless://" + uuid + "@" + net.JoinHostPort(c.Host, strconv.Itoa(int(c.Client()))) + "?" + q.Encode() + "#" + url.PathEscape(s.Name), nil
}
