package provision

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"github.com/arngory/raycontrol/internal/cloudflare"
	"github.com/arngory/raycontrol/internal/dnscheck"
	"github.com/arngory/raycontrol/internal/node"
	"github.com/arngory/raycontrol/internal/spa"
	"github.com/arngory/raycontrol/internal/store"
)

// The node's DNS provider (docs/decisions.md, R4-10). The token is a
// secret (class P2) like the node's keys: it lives in the database only.
const (
	settingDNSProvider = "dns_provider"
	settingCFToken     = "cloudflare_token" //nolint:gosec // G101: a name
	settingCFZone      = "cloudflare_zone"
	settingNSName      = "dns_ns_name"
)

// CloudflareAPI is the API the node talks to (a test seam).
var CloudflareAPI = cloudflare.API

// Cloudflare returns the node's Cloudflare client and zone; a nil client
// when the node has no DNS provider.
func Cloudflare(ctx context.Context, st *store.Store) (*cloudflare.Client, cloudflare.Zone, error) {
	var zone cloudflare.Zone
	p, err := st.GetSetting(ctx, settingDNSProvider)
	if errors.Is(err, store.ErrNotFound) {
		return nil, zone, nil
	}
	if err != nil {
		return nil, zone, err
	}
	if string(p) != "cloudflare" {
		return nil, zone, fmt.Errorf("unknown DNS provider %q", p)
	}
	token, err := st.GetSetting(ctx, settingCFToken)
	if err != nil {
		return nil, zone, err
	}
	z, err := st.GetSetting(ctx, settingCFZone)
	if err != nil {
		return nil, zone, err
	}
	if err := json.Unmarshal(z, &zone); err != nil {
		return nil, zone, err
	}
	return &cloudflare.Client{Token: string(token), BaseURL: CloudflareAPI}, zone, nil
}

// SetCloudflare checks the token, finds the zone of the node's domain and
// keeps both.
func SetCloudflare(ctx context.Context, st *store.Store, token string) (cloudflare.Zone, error) {
	domain, err := Domain(ctx, st)
	if err != nil {
		return cloudflare.Zone{}, err
	}
	if domain == "" {
		return cloudflare.Zone{}, fmt.Errorf("%w: the node has no domain (rayd init -domain)", store.ErrInvalid)
	}
	token = strings.TrimSpace(token)
	c := &cloudflare.Client{Token: token, BaseURL: CloudflareAPI}
	if err := c.Verify(ctx); err != nil {
		return cloudflare.Zone{}, fmt.Errorf("%w: %w", store.ErrInvalid, err)
	}
	zone, err := c.ZoneFor(ctx, domain)
	if err != nil {
		return zone, fmt.Errorf("%w: %w", store.ErrInvalid, err)
	}
	z, err := json.Marshal(zone)
	if err != nil {
		return zone, err
	}
	for k, v := range map[string][]byte{settingCFToken: []byte(token), settingCFZone: z, settingDNSProvider: []byte("cloudflare")} {
		if err := st.SetSetting(ctx, k, v); err != nil {
			return zone, err
		}
	}
	return zone, nil
}

// DNSRecords are the records the node needs in its zone: the wildcard every
// subdomain resolves through (the decoy site and REALITY's names, those it
// moves to included), the name of each relay for each service it forwards
// (relay-names-v1 §4) to the relay's address, and for DNS tunnels a name
// server name and the NS delegation of each tunnel zone to it. warnings
// say what cannot be made.
func DNSRecords(ctx context.Context, st *store.Store) (records []cloudflare.Record, warnings []string, err error) {
	domain, err := Domain(ctx, st)
	if err != nil || domain == "" {
		return nil, nil, err
	}
	host, err := node.Host(ctx, st)
	if err != nil {
		return nil, nil, err
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return nil, []string{fmt.Sprintf("the node's host %q is a name, not an address: no records can point to it", host)}, nil
	}
	typ := "A"
	if addr.Is6() && !addr.Is4In6() {
		typ = "AAAA"
	}
	records = append(records, cloudflare.Record{Type: typ, Name: "*." + domain, Content: addr.Unmap().String()})
	// A record of its own over the wildcard, as the name server name has:
	// the relay's address (IPv4, as AddRelay takes it). The wildcard no
	// longer answers for the name, AAAA included (RFC 4592).
	relayNames, err := RelayNames(ctx, st)
	if err != nil {
		return nil, nil, err
	}
	for _, rn := range relayNames {
		t := "A"
		if rn.Address.Is6() {
			t = "AAAA"
		}
		records = append(records, cloudflare.Record{Type: t, Name: rn.Name, Content: rn.Address.String()})
	}

	all, err := st.ListServices(ctx)
	if err != nil {
		return nil, nil, err
	}
	var zones []string
	for _, s := range all {
		// The name clients take to the CDN (spec/xhttp-b-v1.md §7): the
		// node's address behind Cloudflare's. Another CDN's is its own.
		if s.Kind == XHTTPCDN && s.Enabled {
			if c, err := ParseCDN(s); err == nil && c.CDN == CDNCloudflare {
				_, zone, err := Cloudflare(ctx, st)
				if err != nil {
					return nil, nil, err
				}
				if zone.Name != "" && !oneLabelUnder(c.Host, canonicalZone(zone.Name)) {
					warnings = append(warnings, fmt.Sprintf("%s: %s is not a name right under Cloudflare's zone %s, its record is not made (rayctl service set %s host=NAME)", s.Name, c.Host, zone.Name, s.Name))
					continue
				}
				on := true
				records = append(records, cloudflare.Record{Type: typ, Name: c.Host, Content: addr.Unmap().String(), Proxied: &on})
			}
		}
		if DNSTunnel(s.Kind) && s.Enabled {
			// The spare zones too (spec/dnszones-v1.md §4): delegated as
			// the main one, so that clients find them when they need them.
			for _, z := range Zones(s) {
				if !slices.Contains(zones, z) {
					zones = append(zones, z)
				}
			}
		}
	}
	if len(zones) == 0 {
		return records, warnings, nil
	}
	ns, err := nsName(ctx, st)
	if err != nil {
		return nil, nil, err
	}
	records = append(records, cloudflare.Record{Type: typ, Name: ns, Content: addr.Unmap().String()})
	slices.Sort(zones)
	for _, z := range zones {
		records = append(records, cloudflare.Record{Type: "NS", Name: z, Content: ns})
		// A zone stored before v0.34.0 refused it (nodeNameClash).
		name, err := resolvedOver(ctx, st, all, z, domain, true)
		if err != nil {
			return nil, nil, err
		}
		if name != "" {
			warnings = append(warnings, fmt.Sprintf("the DNS tunnel zone %s lies under %s: the record *.%s no longer answers for that name, and clients that resolve it fall back to the node's address (give the tunnel another zone)", z, name, domain))
		}
	}
	return records, warnings, nil
}

// NSName is the name DNS tunnel zones are delegated to, as DNSRecords
// asks for it (chosen once, here or there): the front answers SOA and NS at
// the apex of dnstt zones with it (niko-server v0.9.0). "" when DNSRecords
// would ask for no delegation: no DNS tunnel, no domain, or a host that is
// a name. Then the delegation, if any, is the operator's own, and the
// front must not name another server.
func NSName(ctx context.Context, st *store.Store) (string, error) {
	domain, err := Domain(ctx, st)
	if err != nil || domain == "" {
		return "", err
	}
	host, err := node.Host(ctx, st)
	if err != nil {
		return "", err
	}
	if _, err := netip.ParseAddr(host); err != nil {
		return "", nil
	}
	all, err := st.ListServices(ctx)
	if err != nil {
		return "", err
	}
	if !slices.ContainsFunc(all, func(s store.Service) bool {
		return DNSTunnel(s.Kind) && s.Enabled && Zone(s) != ""
	}) {
		return "", nil
	}
	return nsName(ctx, st)
}

// DNSCheckDevice names the node's own line in the dnsauth-v1 keys of a
// dnstt service (render.CollectForRender): the check from the node tags
// its polls with it, so that where auth is required a backend without the
// service's current seal key still shows as such, not as alive (review 8).
// Device IDs are hex: this one is no device's.
const DNSCheckDevice = "node-check"

// DNSCheckAuthKey is the dnsauth-v1 key of the node's own check on a
// service: derived as a device's (spa.DNSAuthKey) from the node's check
// key (store.DNSCheckKey), which no subscription carries.
func DNSCheckAuthKey(checkKey []byte, nodeID [spa.NodeIDSize]byte, svcID int64) ([spa.KeySize]byte, error) {
	if len(checkKey) != spa.KeySize {
		return [spa.KeySize]byte{}, fmt.Errorf("%w: a check key of %d bytes", store.ErrInvalid, len(checkKey))
	}
	return spa.DNSAuthKey([spa.KeySize]byte(checkKey), nodeID, uint16(svcID)), nil
}

// DNSCheckTargets are the zones the node checks from itself (dnscheck,
// rayd -dns-check): those of the enabled DNS tunnels, as DNSRecords
// selects them, with what the check needs. The parent should delegate each
// to NSName and so to the node's host; a dnstt or slipstream zone has the
// node's probe key (the front answers its probes in both), a dnstt zone
// its service's seal mode and current seal key (its poll is sealed as a
// client's would be), and dnsauth's mode with the node's own key where auth
// is on (DNSCheckDevice).
func DNSCheckTargets(ctx context.Context, st *store.Store) ([]dnscheck.Zone, error) {
	host, err := node.Host(ctx, st)
	if err != nil {
		return nil, err
	}
	ns, err := NSName(ctx, st)
	if err != nil {
		return nil, err
	}
	all, err := st.ListServices(ctx)
	if err != nil {
		return nil, err
	}
	var zones []dnscheck.Zone
	var probeKey, checkKey []byte
	var params spa.Params
	for _, s := range all {
		zone := Zone(s)
		if !s.Enabled || !DNSTunnel(s.Kind) || zone == "" {
			continue
		}
		z := dnscheck.Zone{Service: s.Name, Kind: s.Kind, Name: zone, NS: ns, Host: host, SvcID: uint16(s.ID)}
		if s.Kind == "dnstt" || s.Kind == "slipstream" {
			if probeKey == nil {
				if probeKey, err = st.DNSProbeKey(ctx); err != nil {
					return nil, err
				}
			}
			z.ProbeKey = probeKey
		}
		if s.Kind == "dnstt" {
			z.Seal, z.Auth = DNSSealMode(s), DNSAuthMode(s)
			if z.Auth != "off" {
				if checkKey == nil {
					if params, err = node.LoadParams(ctx, st); err != nil {
						return nil, err
					}
					if checkKey, err = st.DNSCheckKey(ctx); err != nil {
						return nil, err
					}
				}
				k, err := DNSCheckAuthKey(checkKey, params.NodeID, s.ID)
				if err != nil {
					return nil, err
				}
				z.AuthKey = k[:]
				// v2 where the backend takes it: with auth_hint=required
				// a v1 tag would not get through.
				z.AuthV2 = DNSAuthHint(s) != "off"
			}
			if z.Seal != "off" {
				secrets, err := st.ServiceSecrets(ctx, s.ID)
				if err != nil {
					return nil, err
				}
				z.SealKey = secrets[SecretSealKey]
			}
		}
		// Each zone of the service, the spares as the main one
		// (spec/dnszones-v1.md §4): a spare that is not delegated or not
		// served is found before clients need it.
		for i, name := range Zones(s) {
			zz := z
			zz.Name, zz.Spare = name, i > 0
			zones = append(zones, zz)
		}
	}
	return zones, nil
}

// nsName is the name DNS tunnel zones are delegated to: a random label of
// the node's domain, chosen once.
func nsName(ctx context.Context, st *store.Store) (string, error) {
	if b, err := st.GetSetting(ctx, settingNSName); err == nil {
		return string(b), nil
	} else if !errors.Is(err, store.ErrNotFound) {
		return "", err
	}
	// Chosen under the lock the other names are chosen under: a service's
	// or a relay's name made meanwhile cannot take its label.
	settingsMu.Lock()
	defer settingsMu.Unlock()
	if b, err := st.GetSetting(ctx, settingNSName); err == nil {
		return string(b), nil
	} else if !errors.Is(err, store.ErrNotFound) {
		return "", err
	}
	all, err := st.ListServices(ctx)
	if err != nil {
		return "", err
	}
	name, err := newZone(ctx, st, all)
	if err != nil {
		return "", err
	}
	// Render, the DNS sync and the API may ask at once the first time:
	// all of them take the name stored first, so the front and the
	// delegation never name two servers.
	stored, err := st.InitSetting(ctx, settingNSName, []byte(name))
	return string(stored), err
}

// SyncDNS brings the zone in line with DNSRecords. Without a DNS provider
// it does nothing.
func SyncDNS(ctx context.Context, st *store.Store) (changes, problems []string, err error) {
	c, zone, err := Cloudflare(ctx, st)
	if err != nil || c == nil {
		return nil, nil, err
	}
	records, problems, err := DNSRecords(ctx, st)
	if err != nil {
		return nil, problems, err
	}
	// The node's host a name: DNSRecords has nothing to point at it, and a
	// sync to nothing would delete the node's records (the wildcard every
	// client resolves, names-v1 §2). The zone stays as it is.
	if host, err := node.Host(ctx, st); err != nil {
		return nil, problems, err
	} else if _, err := netip.ParseAddr(host); err != nil {
		return nil, problems, nil
	}
	changes, conflicts, err := cloudflare.Sync(ctx, c, zone.ID, records)
	return changes, append(problems, conflicts...), err
}

// RemoveDNS forgets the DNS provider and, unless keep, first deletes every
// record raycontrol created in the zone.
func RemoveDNS(ctx context.Context, st *store.Store, keep bool) ([]string, error) {
	c, zone, err := Cloudflare(ctx, st)
	if err != nil || c == nil {
		return nil, err
	}
	var removed []string
	if !keep {
		if removed, err = cloudflare.RemoveOwn(ctx, c, zone.ID); err != nil {
			return removed, err
		}
	}
	for _, k := range []string{settingDNSProvider, settingCFToken, settingCFZone} {
		if err := st.DeleteSetting(ctx, k); err != nil {
			return removed, err
		}
	}
	return removed, nil
}
