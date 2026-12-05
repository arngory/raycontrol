// Package summary is the node's side of the client summaries
// (docs/decisions.md, R4-21; docs/spec/probe-v1.md §6): with the user's
// consent a client tells the node, once a day per network, how its profiles
// fared there, in coarse buckets. The node keeps counters by day, AS and
// service for 30 days, and gives clients in a network with enough reports
// a hint at the order of their profiles. It is an optional metric: off
// until the administrator turns it on.
package summary

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"slices"
	"strconv"
	"sync"
	"time"

	"github.com/arngory/raycontrol/internal/asn"
	"github.com/arngory/raycontrol/internal/provision"
	"github.com/arngory/raycontrol/internal/store"
)

// Limits and thresholds (R4-21).
const (
	K        = 10      // reports from a network before it gets a hint
	Keep     = 30      // days the counters are kept
	Window   = 7       // days a hint is counted over: under K, see once
	Majority = 0.6     // the share that makes avoid, udp_blocked, tcp_stall_kib, udp_mtu
	MaxObs   = 16      // observations in a report
	MaxBody  = 4 << 10 // bytes of a report
	day      = 24 * time.Hour
	dayS     = int64(day / time.Second)
)

// Buckets a report may use.
var (
	Nets    = []string{"cellular", "wifi", "ethernet", "other"}
	Results = []string{"works", "degraded", "fails"}
	UDP     = []string{"0-1", "1-5", "5-20", "20-50", "50-100", "none"}
	Mbps    = []string{"<1", "1-5", "5-20", "20-100", "100+"}
	// Mbps1G splits 100+ (speed-v1 §3.4): a client sends these only to a
	// node whose probe.report has mbps_1g, and 100+ otherwise. The node
	// takes them whether it offered them or not, as a subscription kept
	// from while the offer stood may still name them.
	Mbps1G = []string{"100-300", "300-1000", "1000+"}
	Stalls = []int{8, 16, 32, 64, 128}
	// MTUs: the largest UDP datagram that came back from the probe echo,
	// for the network as a whole; under 1200 QUIC does not pass.
	MTUs = []string{"<1200", "1200-1350", "1350-1472", "1472+"}
	// Paths: how the client reaches the node from the network (relay-v1
	// §9.3): directly, or through a relay of the node.
	Paths = []string{"direct", "relay"}
	// Resolvers: the kind of resolver a DNS tunnel works through in the
	// network, never its address: the network's own (net), a public one
	// over UDP 53 (udp) or over TCP 53 (tcp, RFC 7766: Niko 1.34, where
	// UDP 53 is intercepted and TCP is not), DoH or DoT.
	Resolvers = []string{"net", "udp", "tcp", "doh", "dot"}
	// TunnelKinds are the services whose observations may name a resolver.
	TunnelKinds = []string{"dnstt", "masterdns", "slipstream"}
)

// Optional are the report fields beyond the first ones of v1 that this
// node takes; the subscription lists them (probe.report), so a client
// sends a field only to nodes that know it (an older node answers 400).
// dns_tcp is not a field but a value: dns "tcp" (raycontrol v0.13.0);
// dns_zone is obs[].zone (raycontrol v0.14.0).
var Optional = []string{"udp_mtu", "path", "dns", "dns_tcp", "dns_zone"}

// OptionalMbps1G is the optional field of the finer buckets of mbps
// (Mbps1G): not a field but values of obs[].mbps. The subscription lists it
// only while the node adapts to the client's channel (rayctl speed adapt,
// spec/speed-v1.md §3.4), so that with that off it stays as it was.
const OptionalMbps1G = "mbps_1g"

// MbpsFold is a bucket of mbps as an older report would give it: the
// buckets of Mbps1G are 100+.
func MbpsFold(bucket string) string {
	if slices.Contains(Mbps1G, bucket) {
		return "100+"
	}
	return bucket
}

// Report is what a client sends (probe-v1 §6).
type Report struct {
	V      int    `json:"v"`
	Net    string `json:"net"`
	Obs    []Obs  `json:"obs"`
	UDPMTU string `json:"udp_mtu,omitempty"` // a bucket of MTUs, optional
	Path   string `json:"path,omitempty"`    // one of Paths, optional
}

// Obs is one profile's outcome in the network.
type Obs struct {
	Svc         int64  `json:"svc"`
	Result      string `json:"result"`
	TCPStallKiB int    `json:"tcp_stall_kib,omitempty"`
	UDP         string `json:"udp,omitempty"`
	Mbps        string `json:"mbps,omitempty"`
	// DNS: the kind of resolver a DNS tunnel works through (Resolvers),
	// only with works or degraded, only for TunnelKinds.
	DNS string `json:"dns,omitempty"`
	// Zone: the zone a dnstt service works through here (nil: not said),
	// 0 its main one, 1 to provision.MaxSpareZones its spares in the
	// link's order (niko-dns-spare, spec/dnszones-v1.md §3); only with
	// works or degraded. Clients leave a blocked main zone by themselves:
	// these counts show the operator where it is blocked.
	Zone *int `json:"zone,omitempty"`
}

// Errors of Report, for the endpoint's status codes.
var (
	ErrDisabled = errors.New("the node takes no reports")
	ErrRepeated = errors.New("this network was reported today")
	ErrInvalid  = errors.New("bad report")
	// ErrUnavailable: a relay cannot pass the report to its exit now; the
	// client tries again later (relay-v1 §9.3).
	ErrUnavailable = errors.New("the exit cannot be reached now")
)

// Settings keys.
const (
	settingEnabled = "summary_enabled"
	settingAPI     = "summary_api"
	settingToken   = "summary_api_token"
)

// Collector takes reports and gives hints.
type Collector struct {
	Store *store.Store
	ASN   asn.Source
	now   func() time.Time

	mu   sync.Mutex
	day  int64
	salt [32]byte
	seen map[[32]byte]bool
	// tries counts a device's reports through relays today, before any
	// lookup: a relay names the network, and every new one could cost an
	// online one.
	tries map[[32]byte]int
}

// RelayTries bounds a device's reports through relays a day: one a network,
// and a client goes through few.
const RelayTries = 8

func (c *Collector) clock() time.Time {
	if c.now != nil {
		return c.now()
	}
	return time.Now()
}

// Enabled reports whether the administrator turned the reports on.
func Enabled(ctx context.Context, st *store.Store) bool {
	v, err := st.GetSetting(ctx, settingEnabled)
	return err == nil && string(v) == "1"
}

// SetEnabled turns the reports on or off.
func SetEnabled(ctx context.Context, st *store.Store, on bool) error {
	if !on {
		return st.DeleteSetting(ctx, settingEnabled)
	}
	return st.SetSetting(ctx, settingEnabled, []byte("1"))
}

// API returns the lookup service the administrator turned on, if any.
func API(ctx context.Context, st *store.Store) (provider, token string) {
	p, err := st.GetSetting(ctx, settingAPI)
	if err != nil {
		return "", ""
	}
	t, _ := st.GetSetting(ctx, settingToken)
	return string(p), string(t)
}

// SetAPI turns an online lookup on (asn.Providers names it) or off ("").
// The token is checked by one lookup of a well-known network.
func SetAPI(ctx context.Context, st *store.Store, provider, token string) error {
	if provider == "" || provider == "none" {
		if err := st.DeleteSetting(ctx, settingAPI); err != nil {
			return err
		}
		return st.DeleteSetting(ctx, settingToken)
	}
	mk, ok := asn.Providers[provider]
	if !ok {
		return fmt.Errorf("%w: lookup API %q (known: ipinfo)", store.ErrInvalid, provider)
	}
	if token == "" {
		return fmt.Errorf("%w: %s needs a token", store.ErrInvalid, provider)
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if _, err := mk(token, nil).Lookup(ctx, netip.MustParseAddr("1.1.1.0")); err != nil {
		return fmt.Errorf("%w: %s does not answer with this token: %w", store.ErrInvalid, provider, err)
	}
	if err := st.SetSetting(ctx, settingToken, []byte(token)); err != nil {
		return err
	}
	return st.SetSetting(ctx, settingAPI, []byte(provider))
}

// Parse reads and checks a report: known fields only, buckets only, one
// observation per service, at most MaxObs.
func Parse(body io.Reader) (Report, error) {
	b, err := io.ReadAll(io.LimitReader(body, MaxBody+1))
	if err != nil {
		return Report{}, err
	}
	if len(b) > MaxBody {
		return Report{}, fmt.Errorf("%w: over %d bytes", ErrInvalid, MaxBody)
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	var r Report
	if err := dec.Decode(&r); err != nil {
		return r, fmt.Errorf("%w: %w", ErrInvalid, err)
	}
	// One value: what follows it would be read by nothing, and a strict
	// format takes nothing it does not read.
	if _, err := dec.Token(); err != io.EOF {
		return r, fmt.Errorf("%w: data after the report", ErrInvalid)
	}
	if r.V != 1 {
		return r, fmt.Errorf("%w: version %d", ErrInvalid, r.V)
	}
	if !slices.Contains(Nets, r.Net) {
		return r, fmt.Errorf("%w: net %q", ErrInvalid, r.Net)
	}
	if r.UDPMTU != "" && !slices.Contains(MTUs, r.UDPMTU) {
		return r, fmt.Errorf("%w: udp_mtu %q", ErrInvalid, r.UDPMTU)
	}
	if r.Path != "" && !slices.Contains(Paths, r.Path) {
		return r, fmt.Errorf("%w: path %q", ErrInvalid, r.Path)
	}
	if len(r.Obs) == 0 || len(r.Obs) > MaxObs {
		return r, fmt.Errorf("%w: 1 to %d observations", ErrInvalid, MaxObs)
	}
	seen := map[int64]bool{}
	for _, o := range r.Obs {
		switch {
		case o.Svc < 1 || o.Svc > 65535 || seen[o.Svc]:
			return r, fmt.Errorf("%w: svc %d", ErrInvalid, o.Svc)
		case !slices.Contains(Results, o.Result):
			return r, fmt.Errorf("%w: result %q", ErrInvalid, o.Result)
		case o.TCPStallKiB != 0 && !slices.Contains(Stalls, o.TCPStallKiB):
			return r, fmt.Errorf("%w: tcp_stall_kib %d", ErrInvalid, o.TCPStallKiB)
		case o.UDP != "" && !slices.Contains(UDP, o.UDP):
			return r, fmt.Errorf("%w: udp %q", ErrInvalid, o.UDP)
		case o.Mbps != "" && !slices.Contains(Mbps, o.Mbps) && !slices.Contains(Mbps1G, o.Mbps):
			return r, fmt.Errorf("%w: mbps %q", ErrInvalid, o.Mbps)
		case o.DNS != "" && !slices.Contains(Resolvers, o.DNS):
			return r, fmt.Errorf("%w: dns %q", ErrInvalid, o.DNS)
		case o.DNS != "" && o.Result == "fails":
			return r, fmt.Errorf("%w: dns with fails (it names the resolver a tunnel works through)", ErrInvalid)
		case o.Zone != nil && (*o.Zone < 0 || *o.Zone > provision.MaxSpareZones):
			return r, fmt.Errorf("%w: zone %d", ErrInvalid, *o.Zone)
		case o.Zone != nil && o.Result == "fails":
			return r, fmt.Errorf("%w: zone with fails (it names the zone a tunnel works through)", ErrInvalid)
		}
		seen[o.Svc] = true
	}
	return r, nil
}

// try counts a report through a relay of device today, false past
// RelayTries.
func (c *Collector) try(device string, today int64) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.newDay(today)
	k := c.key(device, "relay")
	if c.tries[k] >= RelayTries {
		return false
	}
	c.tries[k]++
	return true
}

// once reports whether the user has not reported from this AS today, from
// any of their devices: one person is one report a network a day however
// many devices they have, and with Window < K no one makes a hint alone.
// It keeps keyed hashes in memory under a key of the day, and forgets both
// when the day ends: nothing ties a user to a network on disk.
func (c *Collector) once(user int64, as uint32, today int64) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.newDay(today)
	k := c.key("user "+strconv.FormatInt(user, 10), strconv.FormatUint(uint64(as), 10))
	if c.seen[k] {
		return false
	}
	c.seen[k] = true
	return true
}

// newDay starts today's counters, with a new salt: c.mu held.
func (c *Collector) newDay(today int64) {
	if c.seen == nil || c.day != today {
		c.day, c.seen, c.tries = today, map[[32]byte]bool{}, map[[32]byte]int{}
		_, _ = rand.Read(c.salt[:])
	}
}

// key names a device or a user and what of it is counted today, salted.
func (c *Collector) key(who, what string) [32]byte {
	m := hmac.New(sha256.New, c.salt[:])
	m.Write([]byte(who))
	m.Write([]byte{0})
	m.Write([]byte(what))
	var k [32]byte
	copy(k[:], m.Sum(nil))
	return k
}

// Take records a report from a device at addr, sent to the node directly.
// The AS comes from the address; the address itself is not kept.
// Observations of services the device's user has no access to are refused.
func (c *Collector) Take(ctx context.Context, device string, addr netip.Addr, body io.Reader) error {
	return c.take(ctx, device, addr, "direct", body)
}

// TakeVia records a report a relay passed on (relay-v1 §9.3): the client's
// network as the relay saw it (/24, /48), never its address; the report's
// path must say relay.
func (c *Collector) TakeVia(ctx context.Context, device string, network netip.Prefix, body io.Reader) error {
	if !network.IsValid() {
		return fmt.Errorf("%w: no network", ErrInvalid)
	}
	if !c.try(device, c.clock().Unix()/dayS) {
		return ErrRepeated
	}
	return c.take(ctx, device, network.Masked().Addr(), "relay", body)
}

func (c *Collector) take(ctx context.Context, device string, addr netip.Addr, path string, body io.Reader) error {
	if !Enabled(ctx, c.Store) {
		return ErrDisabled
	}
	r, err := Parse(body)
	if err != nil {
		return err
	}
	// A report says the path it came by: the relay's are about another
	// way into the node, apart from the direct ones.
	if r.Path == "" {
		r.Path = "direct"
	}
	if r.Path != path {
		return fmt.Errorf("%w: path %q, sent %s", ErrInvalid, r.Path, path)
	}
	d, _, err := c.Store.ActiveDevice(ctx, device)
	if err != nil {
		return err
	}
	u, err := c.Store.UserByName(ctx, d.UserName)
	if err != nil {
		return err
	}
	for _, o := range r.Obs {
		if !slices.Contains(u.Services, o.Svc) {
			return fmt.Errorf("%w: svc %d is not the user's", ErrInvalid, o.Svc)
		}
	}
	if err := c.tunnelsOnly(ctx, r.Obs); err != nil {
		return err
	}
	// The databases answer for any address they hold (a test database may
	// map a test network); an online lookup only for public ones.
	var info asn.Info
	if c.ASN != nil {
		info, _ = c.ASN.Lookup(ctx, addr)
	}
	today := c.clock().Unix() / dayS
	if !c.once(u.ID, info.ASN, today) {
		return ErrRepeated
	}
	// Through a relay, the observations go under fields of their own: the
	// hints of a network (its direct path) stay its own.
	prefix := ""
	if path == "relay" {
		prefix = "relay:"
	}
	row := func(svc int64, field, bucket string) store.SummaryCount {
		if svc != 0 || field != "path" {
			field = prefix + field
		}
		return store.SummaryCount{Day: today, ASN: info.ASN, Svc: svc, Field: field, Bucket: bucket, N: 1}
	}
	counts := []store.SummaryCount{row(0, "reports", ""), row(0, "net", r.Net), row(0, "path", path)}
	if r.UDPMTU != "" {
		counts = append(counts, row(0, "mtu", r.UDPMTU))
	}
	for _, o := range r.Obs {
		counts = append(counts, row(o.Svc, "result", o.Result))
		if o.TCPStallKiB != 0 {
			counts = append(counts, row(o.Svc, "stall", strconv.Itoa(o.TCPStallKiB)))
		}
		if o.UDP != "" {
			counts = append(counts, row(o.Svc, "udp", o.UDP))
		}
		if o.Mbps != "" {
			counts = append(counts, row(o.Svc, "mbps", o.Mbps))
		}
		if o.DNS != "" {
			counts = append(counts, row(o.Svc, "dns", o.DNS))
		}
		if o.Zone != nil {
			counts = append(counts, row(o.Svc, "zone", strconv.Itoa(*o.Zone)))
		}
	}
	return c.Store.AddSummary(ctx, counts, info.Name, info.Country)
}

// tunnelsOnly refuses a resolver named for a service that is no DNS
// tunnel, and a zone for one that is no dnstt service. The services are
// read only when a report names one.
func (c *Collector) tunnelsOnly(ctx context.Context, obs []Obs) error {
	if !slices.ContainsFunc(obs, func(o Obs) bool { return o.DNS != "" || o.Zone != nil }) {
		return nil
	}
	kinds := c.kinds(ctx)
	if kinds == nil {
		return errors.New("summary: the node's services cannot be read")
	}
	for _, o := range obs {
		if o.DNS != "" && !slices.Contains(TunnelKinds, kinds[o.Svc]) {
			return fmt.Errorf("%w: dns for svc %d, which is no DNS tunnel", ErrInvalid, o.Svc)
		}
		if o.Zone != nil && kinds[o.Svc] != "dnstt" {
			return fmt.Errorf("%w: zone for svc %d, which is no dnstt service", ErrInvalid, o.Svc)
		}
	}
	return nil
}

// kinds maps the node's services to their kinds, nil if they cannot be
// read.
func (c *Collector) kinds(ctx context.Context) map[int64]string {
	services, err := c.Store.ListServices(ctx)
	if err != nil {
		return nil
	}
	kinds := make(map[int64]string, len(services))
	for _, s := range services {
		kinds[s.ID] = s.Kind
	}
	return kinds
}

// Prune drops the counters older than Keep days.
func (c *Collector) Prune(ctx context.Context) (int64, error) {
	return c.Store.PruneSummary(ctx, c.clock().Unix()/dayS-Keep+1)
}
