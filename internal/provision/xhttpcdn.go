package provision

import (
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"github.com/arngory/raycontrol/internal/cloudflare"
	"github.com/arngory/raycontrol/internal/node"
	"github.com/arngory/raycontrol/internal/store"
)

// XHTTPCDN is XHTTP form B (docs/spec/xhttp-b-v1.md): the way in through a
// CDN. rayd xhttp takes the CDN's requests on a TCP port of its own, open
// to the CDN's addresses only, and passes the streams to the inner stage,
// whose VLESS Encryption with ML-KEM goes from end to end. Off unless
// added.
const XHTTPCDN = "xhttp-cdn"

// The CDNs of a form B service: Cloudflare, whose addresses and records the
// node knows, or one the operator describes.
const (
	CDNCloudflare = "cloudflare"
	CDNCustom     = "custom"
)

// maxCDNRanges bounds a custom CDN's list of addresses.
const maxCDNRanges = 256

// CDNSettings are a form B service's settings.
type CDNSettings struct {
	Site string `json:"site"` // whose certificate and answer it has
	CDN  string `json:"cdn"`
	// Host is the name clients go to, at the CDN.
	Host string `json:"host"`
	// Port is the one the CDN comes to, and with Cloudflare the client too.
	Port uint16 `json:"port"`
	// Ranges are a custom CDN's addresses.
	Ranges []string `json:"ranges,omitempty"`
}

// ParseCDN reads and checks a form B service's settings.
func ParseCDN(svc store.Service) (CDNSettings, error) {
	var c CDNSettings
	if err := json.Unmarshal([]byte(svc.Settings), &c); err != nil {
		return c, fmt.Errorf("%w: settings of %s: %w", store.ErrInvalid, svc.Name, err)
	}
	return c, c.check()
}

func (c CDNSettings) check() error {
	if c.Site == "" {
		return fmt.Errorf("%w %s: no site", store.ErrInvalid, XHTTPCDN)
	}
	if h := canonicalZone(c.Host); h != c.Host || len(h) > 253 || !zoneName.MatchString(h) {
		return fmt.Errorf("%w %s host %q: the name clients go to at the CDN", store.ErrInvalid, XHTTPCDN, c.Host)
	}
	switch c.CDN {
	case CDNCloudflare:
		if len(c.Ranges) > 0 {
			return fmt.Errorf("%w %s ranges: a custom CDN's only (cdn=custom); Cloudflare's come with the release", store.ErrInvalid, XHTTPCDN)
		}
		if !slices.Contains(cloudflare.OriginPorts, c.Port) {
			return fmt.Errorf("%w %s port %d: Cloudflare takes %s", store.ErrInvalid, XHTTPCDN, c.Port, portList(cloudflare.OriginPorts))
		}
	case CDNCustom:
		if c.Port < 1024 {
			return fmt.Errorf("%w %s port %d: 1024 to 65535", store.ErrInvalid, XHTTPCDN, c.Port)
		}
		if _, err := c.Prefixes(); err != nil {
			return err
		}
	default:
		return fmt.Errorf("%w %s cdn %q: %s or %s", store.ErrInvalid, XHTTPCDN, c.CDN, CDNCloudflare, CDNCustom)
	}
	return nil
}

// Prefixes are the addresses the CDN comes from. A custom CDN has its own,
// none wider than a CDN could need: the port is open to them without SPA.
func (c CDNSettings) Prefixes() ([]netip.Prefix, error) {
	if c.CDN == CDNCloudflare {
		return slices.Clone(cloudflare.Ranges), nil
	}
	if len(c.Ranges) == 0 || len(c.Ranges) > maxCDNRanges {
		return nil, fmt.Errorf("%w %s ranges: 1 to %d prefixes of the CDN's addresses", store.ErrInvalid, XHTTPCDN, maxCDNRanges)
	}
	out := make([]netip.Prefix, 0, len(c.Ranges))
	for _, s := range c.Ranges {
		p, err := netip.ParsePrefix(strings.TrimSpace(s))
		if err != nil || p.Addr().Is4In6() || p != p.Masked() {
			return nil, fmt.Errorf("%w %s range %q: a prefix such as 198.51.100.0/24", store.ErrInvalid, XHTTPCDN, s)
		}
		if p.Bits() < 8 || p.Addr().Is6() && p.Bits() < 24 {
			return nil, fmt.Errorf("%w %s range %s: too wide for a CDN's", store.ErrInvalid, XHTTPCDN, p)
		}
		out = append(out, p)
	}
	return out, nil
}

func portList(ports []uint16) string {
	var s []string
	for _, p := range ports {
		s = append(s, strconv.Itoa(int(p)))
	}
	return strings.Join(s, ", ")
}

// cdnService fills in a new form B service: the site of an enabled REALITY,
// Cloudflare unless told another CDN, a name right under Cloudflare's zone
// (its free certificate covers one level: spec §7) and the first of its
// ports that no service has.
func cdnService(ctx context.Context, st *store.Store, settings map[string]any, all []store.Service) error {
	for _, key := range []string{"sni", "ports", "open", "target"} {
		if _, ok := settings[key]; ok {
			return fmt.Errorf("%w %s: no %s (docs/spec/xhttp-b-v1.md §3): host, port, cdn, ranges", store.ErrInvalid, XHTTPCDN, key)
		}
	}
	if slices.ContainsFunc(all, func(s store.Service) bool { return s.Kind == XHTTPCDN }) {
		return fmt.Errorf("%w %s: the node has one already", store.ErrInvalid, XHTTPCDN)
	}
	if _, ok := settings["site"]; !ok {
		for _, s := range all {
			if s.Kind == "reality" && s.Enabled && siteOf(s) != "" {
				settings["site"] = siteOf(s)
				break
			}
		}
	}
	if site, _ := settings["site"].(string); site == "" {
		return fmt.Errorf("%w %s takes the certificate of the node's own site: add reality first (rayctl service add reality reality)", store.ErrInvalid, XHTTPCDN)
	}
	if _, ok := settings["cdn"]; !ok {
		settings["cdn"] = CDNCloudflare
	}
	if _, ok := settings["host"]; !ok {
		if settings["cdn"] != CDNCloudflare {
			return fmt.Errorf("%w %s: host, the name clients go to at the CDN", store.ErrInvalid, XHTTPCDN)
		}
		c, zone, err := Cloudflare(ctx, st)
		if err != nil {
			return err
		}
		if c == nil {
			return fmt.Errorf("%w %s: the node has no Cloudflare token (rayctl dns): set it, or give host and make the proxied record yourself", store.ErrInvalid, XHTTPCDN)
		}
		// newName's label is free under the node's domain, which may be the
		// zone itself.
		name, err := newName(ctx, st, all, RelayLabelLen)
		if err != nil {
			return err
		}
		label, _, _ := strings.Cut(name, ".")
		settings["host"] = label + "." + canonicalZone(zone.Name)
	}
	if _, ok := settings["port"]; !ok {
		taken := map[store.Port]bool{}
		for _, s := range all {
			ports, _ := s.Ports()
			for _, p := range ports {
				taken[p] = true
			}
		}
		for _, p := range cloudflare.OriginPorts {
			if !taken[store.Port{Proto: "tcp", Num: p}] {
				settings["port"] = p
				break
			}
		}
	}
	return finishCDN(ctx, st, settings, all)
}

// finishCDN checks a form B service's settings and gives it the port the
// rest of the node knows it by.
func finishCDN(ctx context.Context, st *store.Store, settings map[string]any, all []store.Service) error {
	b, err := json.Marshal(settings)
	if err != nil {
		return err
	}
	c, err := ParseCDN(store.Service{Kind: XHTTPCDN, Name: XHTTPCDN, Settings: string(b)})
	if err != nil {
		return err
	}
	others := slices.DeleteFunc(slices.Clone(all), func(s store.Service) bool { return s.Kind == XHTTPCDN })
	if err := cdnHostFree(ctx, st, c, others); err != nil {
		return err
	}
	if err := cdnPortFree(ctx, st, c.Port, others); err != nil {
		return err
	}
	settings["ports"] = []string{store.Port{Proto: "tcp", Num: c.Port}.String()}
	return nil
}

// cdnHostFree refuses a name that is the node's for something else: its
// record would lead that service's clients to the CDN. With the node's
// Cloudflare it is right under the zone, or the edge has no certificate for
// it (spec §7).
func cdnHostFree(ctx context.Context, st *store.Store, c CDNSettings, others []store.Service) error {
	if c.CDN == CDNCloudflare {
		_, zone, err := Cloudflare(ctx, st)
		if err != nil {
			return err
		}
		if z := canonicalZone(zone.Name); z != "" && !oneLabelUnder(c.Host, z) {
			return fmt.Errorf("%w %s host %s: a name right under Cloudflare's zone, <label>.%s", store.ErrInvalid, XHTTPCDN, c.Host, z)
		}
	}
	why, err := nodeNameClash(ctx, st, others, c.Host)
	if err != nil {
		return err
	}
	if why == "" {
		why = zoneConflict(c.Host, others)
	}
	if why != "" {
		return fmt.Errorf("%w %s host %s: taken by %s", store.ErrInvalid, XHTTPCDN, c.Host, why)
	}
	return nil
}

// cdnPortFree refuses a port the node has for something else: the SPA's and
// the ACME window's are open to everyone in their time.
func cdnPortFree(ctx context.Context, st *store.Store, port uint16, others []store.Service) error {
	params, err := node.LoadParams(ctx, st)
	if err != nil {
		return err
	}
	acme := 0
	if b, err := st.GetSetting(ctx, settingACMEPort); err == nil {
		acme, _ = strconv.Atoi(string(b))
	}
	p, why := int(port), ""
	switch {
	case p >= int(params.PortBase) && p < int(params.PortBase)+int(params.PortRange):
		why = "the range of SPA's ports"
	case p == acme:
		why = "the port of certificate checks (ACME)"
	case inReserved(reserved(ctx, st), p):
		why = "a port chosen at the install"
	}
	for _, s := range others {
		if ports, _ := s.Ports(); slices.Contains(ports, store.Port{Proto: "tcp", Num: port}) {
			why = s.Name
		}
	}
	if why != "" {
		return fmt.Errorf("%w %s port %d: taken by %s", store.ErrInvalid, XHTTPCDN, port, why)
	}
	return nil
}

// setCDNOption changes one of a form B service's settings; cdn=custom takes
// the ranges with it ("custom:198.51.100.0/24,…"), as neither stands alone.
func setCDNOption(ctx context.Context, st *store.Store, svc store.Service, key, value string) (store.Service, error) {
	var settings map[string]any
	if err := json.Unmarshal([]byte(svc.Settings), &settings); err != nil {
		return svc, err
	}
	switch key {
	case "port":
		n, err := strconv.ParseUint(value, 10, 16)
		if err != nil {
			return svc, fmt.Errorf("%w port %q", store.ErrInvalid, value)
		}
		settings["port"] = n
	case "ranges":
		settings["ranges"] = strings.Split(value, ",")
	case "cdn":
		name, ranges, ok := strings.Cut(value, ":")
		settings["cdn"] = name
		delete(settings, "ranges")
		if ok {
			settings["ranges"] = strings.Split(ranges, ",")
		}
	default:
		settings[key] = value
	}
	all, err := st.ListServices(ctx)
	if err != nil {
		return svc, err
	}
	if err := finishCDN(ctx, st, settings, all); err != nil {
		return svc, err
	}
	b, err := json.Marshal(settings)
	if err != nil {
		return svc, err
	}
	if err := st.UpdateService(ctx, svc.ID, store.ServiceUpdate{Settings: string(b)}); err != nil {
		return svc, err
	}
	svc.Settings = string(b)
	return svc, nil
}
