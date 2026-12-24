package sub

import (
	"cmp"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	mrand "math/rand/v2"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/arngory/raycontrol/internal/appattest"
	"github.com/arngory/raycontrol/internal/appmirror"
	"github.com/arngory/raycontrol/internal/attest"
	"github.com/arngory/raycontrol/internal/clientver"
	"github.com/arngory/raycontrol/internal/httpx"
	"github.com/arngory/raycontrol/internal/node"
	"github.com/arngory/raycontrol/internal/probe"
	"github.com/arngory/raycontrol/internal/provision"
	"github.com/arngory/raycontrol/internal/relayentry"
	"github.com/arngory/raycontrol/internal/render"
	"github.com/arngory/raycontrol/internal/rules"
	"github.com/arngory/raycontrol/internal/spa"
	"github.com/arngory/raycontrol/internal/store"
	"github.com/arngory/raycontrol/internal/summary"
)

// AppFiles is the mirror of the client's releases (appmirror.Mirror).
type AppFiles interface {
	// Hint is the subscription's field; nil leaves it out.
	Hint(ctx context.Context) *appmirror.Hint
	// Handler serves appmirror.Path to the devices auth takes.
	Handler(auth func(*http.Request) (string, error)) http.Handler
}

// RuleFiles is the mirror of the lists (rules.Mirror).
type RuleFiles interface {
	// Field is the subscription's field; nil leaves it out.
	Field(ctx context.Context) *rules.Field
	// Handler serves rules.Path to the devices auth takes.
	Handler(auth func(*http.Request) (string, error)) http.Handler
}

// Path is the endpoint path; DeviceHeader names the device.
const (
	Path         = "/sub/v1"
	DeviceHeader = "X-Raycontrol-Device"
	settingSeq   = "sub_seq"
)

// Server serves subscriptions over TLS 1.3 with X25519MLKEM768 only. Any
// request that does not authenticate gets a plain 404.
type Server struct {
	Store *store.Store
	Keys  provision.NodeKeys
	Log   *slog.Logger
	// ClockSeqAfter: seq keeps to the clock in milliseconds only from then
	// on (rayd: 10 minutes after it starts). An update that fails in its
	// first minutes puts the database back under the old version, which
	// counts on from the old seq: a client that took the clock's from the
	// new rayd meanwhile would refuse every answer of the old one (review).
	ClockSeqAfter time.Time
	// PinsSince: pins made from then on (a site's next key or a switch,
	// tls_next_at) reach no line before ClockSeqAfter, for the same
	// rollback (spec/cert-pin-v1.md §8). rayd: its start. Zero: none held.
	PinsSince time.Time
	// PinsAfter, when set, is when those pins reach the lines instead of
	// ClockSeqAfter: rayd's test stand (RAYCONTROL_UNSAFE_SITE_KEY_SETTLE_NOW)
	// lets them through seconds after its start, its seq still keeping to
	// the stored count for ClockSeqAfter.
	PinsAfter time.Time
	// Probe, when set, serves the channel probes (spec/probe-v1.md) on the
	// same endpoint, and the subscription says so.
	Probe *probe.Server
	// Hints, when set, gives the hint for the network of an address and the
	// services of the profiles (R4-21).
	Hints func(ctx context.Context, addr netip.Addr, svcs []uint16) *summary.Hints
	// TCPCarrier: the node takes SPA over TCP, bare and as a ClientHello
	// (rayd -spa-tcp); the subscription lists the carriers.
	TCPCarrier bool
	// RelayProbe, when set, says whether a relay's rayd relay is there:
	// the subscription lists its probe endpoint only then (relay-v1 §9.2).
	RelayProbe func(name string) bool
	// SPAVersions, when set, gives the SPA versions the node offers
	// (spa-v3 §5, api.Server.SPAVersions); unset: all this build takes.
	SPAVersions func(ctx context.Context) []int
	// RelaySPA, when set, gives the SPA versions a relay's rayspa takes
	// (spa-v3 §5), nil when it has not said: relays[].spa.versions.
	RelaySPA func(name string) []int
	// RelayNameReady, when set, says whether clients may be given a
	// relay's name (spec/relay-names-v1.md §4, §5): the certificate covers
	// it and it resolves to the relay. profiles[].via_links has those only
	// (§8); nil: none.
	RelayNameReady func(name string) bool
	// Deployed, when set, says whether a service is past rayctl apply:
	// one with a unit of its own that is not (added or enabled through
	// the API) has no profile until it is, as the front has no route to
	// it (render.Model.Deployed, live.Applier.Deployed). nil: all are.
	Deployed func(service string) bool
	// App, when set, serves the client's releases on the same endpoint
	// (spec/app-update-v1.md) and lists them in the subscription while
	// the administrator has the mirror on (appmirror.Mirror).
	App AppFiles
	// Rules, when set, serves the lists on the same endpoint and names them
	// in the subscription (spec/rules-v1.md §4.3, §5); off by default.
	Rules RuleFiles
	// HostLink: render.HostLink when nil (a test seam): the node's link
	// for the speed field (spec/speed-v1.md §3.1).
	HostLink func() (mbps int, iface string)
	// Stall: appmirror.Stall when zero (a test seam).
	Stall time.Duration
	// Changed, when set, is told that a request changed what the node
	// renders: a device's LAN consent (lan-v1 §1.1), which the Yggdrasil
	// users files carry. rayd wakes apply with it.
	Changed func()
	// Requests, when set, counts the answers by outcome (rayctl metrics
	// and stats).
	Requests *Requests
	// Attest, when set, serves app-attest-v1's registration on the same
	// endpoint (AttestPath) and gives the subscription its field, both
	// only while its mode is on (spec/app-attest-v1.md §3).
	Attest *appattest.Service
	// subPin is the pin of this port's certificate, which a registration
	// is bound to (Serve sets it); attestRoots, when set, are the roots a
	// registration's chain must end in instead of Google's: a test's own
	// CA, settable from this package's tests only, never by rayd.
	subPin      [32]byte
	attestRoots *attest.Roots
	now         func() time.Time

	mu   sync.Mutex // serialises seq
	pace pacer      // each device's subscriptions
	// lookups holds the store's lookups for requests not yet
	// authenticated to one at a time (lookup).
	lookups     chan struct{}
	lookupsOnce sync.Once
}

func (s *Server) clock() time.Time {
	if s.now != nil {
		return s.now()
	}
	return time.Now()
}

// TLSConfig returns the server TLS settings for the subscription service.
func TLSConfig(certDER, keyDER []byte) (*tls.Config, error) {
	key, err := x509.ParsePKCS8PrivateKey(keyDER)
	if err != nil {
		return nil, err
	}
	return &tls.Config{
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768},
		Certificates:     []tls.Certificate{{Certificate: [][]byte{certDER}, PrivateKey: key}},
		NextProtos:       []string{"h2", "http/1.1"},
	}, nil
}

// Serve listens on addr until ctx ends.
func (s *Server) Serve(ctx context.Context, addr string, tlsCfg *tls.Config) error {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	mux := http.NewServeMux()
	mux.Handle(Path, s)
	if s.Probe != nil {
		mux.Handle("/probe/v1/", s.Probe)
	}
	if s.App != nil {
		mux.Handle(appmirror.Path, s.App.Handler(s.Device))
	}
	if s.Rules != nil {
		mux.Handle(rules.Path, s.Rules.Handler(s.Device))
	}
	if s.Attest != nil {
		if s.subPin, err = SubPin(tlsCfg); err != nil {
			_ = ln.Close()
			return err
		}
		mux.HandleFunc(AttestPath, s.serveAttest)
	}
	srv := &http.Server{
		// No redirects, not even ServeMux's: Niko takes a 3xx from the
		// subscription or the probes for an error (RAYCONTROL.md §22).
		Handler:           httpx.NoRedirect(mux),
		ConnContext:       probe.ConnContext,
		TLSConfig:         tlsCfg,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      20 * time.Second,
		ErrorLog:          slog.NewLogLogger(s.Log.Handler(), slog.LevelDebug),
		// A connection that takes no byte for so long goes. Over HTTP/2 a
		// stream's write deadline only queues a reset behind the frame a
		// stalled socket holds: a client that stopped reading kept its
		// download's place until rayd restarted (review).
		HTTP2: &http.HTTP2Config{WriteByteTimeout: cmp.Or(s.Stall, appmirror.Stall)},
	}
	go func() {
		<-ctx.Done()
		_ = srv.Close()
	}()
	if err := srv.ServeTLS(ln, "", ""); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

// Requests counts the subscription's answers since rayd started, by
// outcome: counts only, never who.
type Requests struct {
	// OK: profiles went out. ClientRefused: the device's client is below
	// the node's minimum (client-min-v1 §4). TrafficExhausted: the user is
	// over the traffic limit (traffic-limit-v1 §4). Denied: 404, no
	// subscription (unknown or revoked device, a wrong Authorization, a
	// user disabled or expired). Paced: 429, a device past its pace
	// (pace.go).
	OK, ClientRefused, TrafficExhausted, Denied, Paced atomic.Uint64
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	env, out, err := s.handle(r)
	if paced := (pacedError{}); errors.As(err, &paced) {
		// 429 and when to come again, to the device alone (its MAC held).
		// Not a 404, which tells Niko that the device is revoked; and not
		// a dropped stream, which the Niko of v0.37.2's time takes for a
		// port that stayed closed: it knocks again by every carrier, at
		// every address and through every relay, a dozen requests for the
		// one. Any status is "the node answered" to it, and it asks no
		// more.
		if s.Requests != nil {
			s.Requests.Paced.Add(1)
		}
		s.Log.Debug("subscription: a device asks faster than its pace", "remote", r.RemoteAddr)
		w.Header().Set("Retry-After", strconv.FormatInt(int64((paced.after+time.Second-1)/time.Second), 10))
		w.Header().Set("Cache-Control", "no-store")
		http.Error(w, "the device's subscriptions keep to a pace", http.StatusTooManyRequests)
		return
	}
	if err != nil {
		if s.Requests != nil {
			s.Requests.Denied.Add(1)
		}
		s.Log.Debug("subscription refused", "remote", r.RemoteAddr, "err", err)
		http.NotFound(w, r)
		return
	}
	if q := s.Requests; q != nil {
		switch {
		case out.exhausted:
			q.TrafficExhausted.Add(1)
		case out.refused:
			q.ClientRefused.Add(1)
		default:
			q.OK.Add(1)
		}
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(env)
}

// Device checks a request as the subscription does (spec/subscription-v1.md
// §2) and returns the device's ID.
func (s *Server) Device(r *http.Request) (string, error) {
	now := s.clock()
	if !wellFormed(r, now) {
		return "", errMalformed
	}
	id := r.Header.Get(DeviceHeader)
	_, key, err := s.lookup(r.Context(), id)
	if err != nil {
		return "", err
	}
	if !CheckAuth(r.Header.Get("Authorization"), key, now) {
		return "", errors.New("auth")
	}
	return id, nil
}

var (
	errMalformed = errors.New("no device's request")
)

// pacedError is a request past its device's pace: after is how long until
// one would be answered at once.
type pacedError struct{ after time.Duration }

func (pacedError) Error() string { return "past the device's pace" }

// wellFormed reports whether a request could be a device's at all: an ID
// as the store makes them, 16 lower-case hex digits, and an Authorization
// that parses and is of these minutes. Whatever is not gets its 404
// without a look into the store, whose one connection the rest of rayd
// waits for (review 2026-12, finding 1). Only what the request says is
// checked, nothing of a device: an unknown device and a wrong MAC still
// take the same way.
func wellFormed(r *http.Request, now time.Time) bool {
	id := r.Header.Get(DeviceHeader)
	if len(id) != 16 || strings.IndexFunc(id, func(c rune) bool { return (c < '0' || c > '9') && (c < 'a' || c > 'f') }) >= 0 {
		return false
	}
	_, _, ok := parseAuth(r.Header.Get("Authorization"), now)
	return ok
}

// lookup is the store's ActiveDevice for a request not yet authenticated,
// one at a time, in the order they came: whoever reaches the port, with
// requests of a device's shape, holds no more than one place in the line
// for the store's one connection, which the rest of rayd waits in too
// (review 2026-12, finding 1). Theirs and a device's wait in the same line,
// an unknown device and a wrong MAC alike.
func (s *Server) lookup(ctx context.Context, id string) (store.Device, [spa.KeySize]byte, error) {
	s.lookupsOnce.Do(func() { s.lookups = make(chan struct{}, 1) })
	select {
	case s.lookups <- struct{}{}:
	case <-ctx.Done():
		return store.Device{}, [spa.KeySize]byte{}, ctx.Err()
	}
	defer func() { <-s.lookups }()
	return s.Store.ActiveDevice(ctx, id)
}

// handle answers a request: the envelope, and the client it named with
// what the answer did to it (refused, exhausted).
func (s *Server) handle(r *http.Request) (Envelope, *requestClient, error) {
	if r.Method != http.MethodGet {
		return Envelope{}, nil, errors.New("method")
	}
	now := s.clock()
	if !wellFormed(r, now) {
		return Envelope{}, nil, errMalformed
	}
	ctx := r.Context()
	dev, key, err := s.lookup(ctx, r.Header.Get(DeviceHeader))
	if err != nil {
		return Envelope{}, nil, err
	}
	if !CheckAuth(r.Header.Get("Authorization"), key, now) {
		return Envelope{}, nil, errors.New("auth")
	}
	// Its turn (pace.go), before anything is written or built; a device
	// revoked meanwhile gets nothing all the same (the check after build).
	if ok, retry := s.pace.turn(ctx, dev.ID); !ok {
		if retry > 0 {
			return Envelope{}, nil, pacedError{retry}
		}
		return Envelope{}, nil, ctx.Err()
	}
	addr := netip.Addr{}
	if ap, err := netip.ParseAddrPort(r.RemoteAddr); err == nil {
		addr = ap.Addr().Unmap()
	}
	// The device's LAN consent (lan-v1 §1.1, §4.4): written when it
	// changes, before the answer, which follows it. Not logged: it is the
	// device's activity (observability §1); rayctl device list shows
	// the state.
	if on, said := lanConsent(r.Header); said {
		changed, err := s.Store.SetDeviceLAN(ctx, dev.ID, on, store.LANShowEvery)
		if err != nil {
			return Envelope{}, nil, err
		}
		if changed && s.Changed != nil {
			s.Changed()
		}
	}
	// The client the request names (client-min-v1 §1, §5): kept on the
	// device once its Authorization holds, product and version only.
	cl := &requestClient{}
	cl.Client, cl.known = clientver.Parse(r.Header.Get(clientver.Header))
	cl.names = clientver.HasFeature(r.Header.Get(clientver.FeaturesHeader), clientver.FeatureNames)
	cl.xhttp = clientver.HasFeature(r.Header.Get(clientver.FeaturesHeader), clientver.FeatureXHTTP)
	cl.xhttpCDN = clientver.HasFeature(r.Header.Get(clientver.FeaturesHeader), clientver.FeatureXHTTPCDN)
	if cl.known {
		// Bookkeeping only: the subscription goes out without it.
		if err := s.Store.SetDeviceClient(ctx, dev.ID, cl.Product+"/"+cl.Version.String(), ClientSeenEvery); err != nil {
			s.Log.Warn("subscription: the device's client not kept", "err", err)
		}
	}
	env, err := s.build(ctx, dev.UserName, dev.ID, key[:], addr, now, cl)
	if err != nil {
		return Envelope{}, nil, err
	}
	// The device once more, after the last read of what the subscription
	// carries: a revocation that commits after the check above gives the
	// user new credentials and a new LAN key in the same transaction
	// (store.RevokeDevice), and build reads them in statements of their
	// own. Whatever of that build saw, this read sees the revocation too
	// (the store's one connection: each statement after the commits
	// before it), and the device gets what a revoked one gets.
	if _, _, err := s.Store.ActiveDevice(ctx, dev.ID); err != nil {
		return Envelope{}, nil, err
	}
	return env, cl, nil
}

// Build returns the signed subscription of a user.
func (s *Server) Build(ctx context.Context, userName string, now time.Time) (Envelope, error) {
	return s.BuildFor(ctx, userName, netip.Addr{}, now)
}

// BuildFor returns the signed subscription of a user asking from addr: with
// the hint for that network, when there is one.
func (s *Server) BuildFor(ctx context.Context, userName string, addr netip.Addr, now time.Time) (Envelope, error) {
	return s.BuildForDevice(ctx, userName, nil, addr, now)
}

// BuildForDevice is BuildFor for one of the user's devices, given by its
// SPA key: its own links where they differ by device (Yggdrasil's key).
// Its lan field is that of a device that does not show itself.
func (s *Server) BuildForDevice(ctx context.Context, userName string, device []byte, addr netip.Addr, now time.Time) (Envelope, error) {
	return s.build(ctx, userName, "", device, addr, now, nil)
}

// ClientSeenEvery is how often a device's client is written again when it
// has not changed (store.SetDeviceClient).
const ClientSeenEvery = time.Hour

// RefusedExpiry is the longest a refused client's answer lives
// (client-min-v1 §4): it asks again soon after its update.
const RefusedExpiry = time.Hour

// requestClient is the client a device's request named: known is false
// for no header or one that does not parse.
type requestClient struct {
	clientver.Client
	known bool
	// names: the client resolves names (spec/names-v1.md §4), so its
	// links carry them.
	names bool
	// xhttp: the client takes XHTTP form A's lines (spec/xhttp-a-v1.md
	// §12.3), so it gets them.
	xhttp bool
	// xhttpCDN: and form B's (spec/xhttp-b-v1.md §8).
	xhttpCDN bool
	// What build answered: below the node's minimum, or over the
	// traffic limit.
	refused, exhausted bool
}

// build is the subscription of a user's device, given by its ID (for its
// lan field), its SPA key and the client its request named; none of them
// for the user's own (rayctl user export), which no policy refuses.
func (s *Server) build(ctx context.Context, userName, deviceID string, device []byte, addr netip.Addr, now time.Time, cl *requestClient) (Envelope, error) {
	m, err := render.Collect(ctx, s.Store)
	if err != nil {
		return Envelope{}, err
	}
	m.Now = now // what depends on the time (a pin of an hour) follows the subscription's
	m.Deployed = s.Deployed
	m.HoldUndeployed()
	m.ByName = cl != nil && cl.names
	m.XHTTP = cl != nil && cl.xhttp
	m.XHTTPCDN = cl != nil && cl.xhttpCDN
	m.PinsSince, m.PinsAfter = s.PinsSince, s.PinsAfter
	if m.PinsAfter.IsZero() {
		m.PinsAfter = s.ClockSeqAfter
	}
	u, err := s.Store.UserByName(ctx, userName)
	if err != nil {
		return Envelope{}, err
	}
	var user *render.User
	for i := range m.Users {
		if m.Users[i].Name == userName {
			user = &m.Users[i]
		}
	}
	// Over the traffic limit (traffic-limit-v1 §4): the subscription goes
	// on, with no profiles and the marker, so that the client keeps the
	// node's rows and says why. Disabled and expired: none (404).
	exhausted := user == nil && u.Live(now) && u.OverLimit(now)
	if user == nil && !exhausted {
		return Envelope{}, errors.New("user not active")
	}
	// Below the node's minimum (client-min-v1 §4): no profiles, no LAN, and
	// what the client needs to update through the node (app, relays, spa).
	policy, err := node.ClientPolicy(ctx, s.Store)
	if err != nil {
		// Unreadable: none, rather than no subscription (and no next keys)
		// for every device.
		s.Log.Warn("subscription: client policy unreadable, taken as none", "err", err)
		policy, err = clientver.Policy{}, nil
	}
	refused := cl != nil && policy.Refuses(cl.Client, cl.known, now)
	if cl != nil {
		cl.refused, cl.exhausted = refused, exhausted
	}
	profiles := []Profile{}
	if !exhausted && !refused {
		profiles, err = DeviceProfiles(m, *user, device)
	}
	// Not the links of a DNS tunnel the front leaves out for its zones
	// (rayd logs why; zones v0.13 took that nest): they would fail every
	// client that tries them.
	if out := render.UnservedZones(m); len(out) > 0 {
		profiles = slices.DeleteFunc(profiles, func(pr Profile) bool { return out[int64(pr.Svc)] != nil })
	}
	if err != nil {
		// The others go out: a 404 for all of them kept the client on its
		// last subscription, without the next keys of the rest (review).
		// By the user's ID, not the name: logs carry no names (docs/design/observability.md §7).
		s.Log.Warn("subscription: profiles left out", "user", u.ID, "err", err)
		if len(profiles) == 0 {
			return Envelope{}, err
		}
	}
	name, err := node.Name(ctx, s.Store)
	if err != nil {
		return Envelope{}, err
	}
	note, err := node.Note(ctx, s.Store)
	if err != nil {
		return Envelope{}, err
	}
	seq, err := s.nextSeq(ctx, now)
	if err != nil {
		return Envelope{}, err
	}
	p := Payload{
		V: 1, NodeID: m.NodeID, Name: name, Note: note, Seq: seq, Time: now.Unix(), Issued: now.Unix(),
		Expires: now.Add(Lifetime).Unix(), Profiles: profiles,
		SPA:     &SPAHint{Carriers: []string{"udp"}, Versions: s.spaVersions(ctx)},
		DNSName: m.DNSName, Addrs: node.Addrs(m.Host),
	}
	if u.Limited() {
		p.Traffic = &TrafficHint{V: 1, Used: u.Used(now), Limit: *u.TrafficLimit, Since: u.PeriodStart(now).Unix(),
			Reset: unixOrZero(u.NextResetAt(now)), Exhausted: exhausted}
		if exhausted {
			p.Expires = ExhaustedExpiry(now, u.NextResetAt(now), mrand.N(ExhaustedJitter)).Unix() //nolint:gosec // G404: when to ask, no secret
		}
	}
	p.Client = policy.Field(refused, now)
	if refused {
		p.Expires = min(p.Expires, now.Add(RefusedExpiry).Unix())
	} else if cl != nil && policy.From > now.Unix() && policy.Refuses(cl.Client, cl.known, time.Unix(policy.From, 0)) {
		// Refused from a date ahead: the answer lives no longer than to
		// it (and a little, so that such devices do not all ask at once).
		p.Expires = min(p.Expires, policy.From+int64(mrand.N(ExhaustedJitter)/time.Second)) //nolint:gosec // G404: when to ask, no secret
	}
	if s.TCPCarrier {
		// In the order to try: the ClientHello before bare TCP, which a
		// DPI box sees as odd.
		p.SPA.Carriers = append(p.SPA.Carriers, "tls", "tcp")
	}
	if s.Probe != nil {
		p.Probe = &ProbeHint{V: 1, UDP: s.Probe.UDPPort != 0, Tunnel: probe.Name}
		if s.Probe.Report != nil {
			p.Probe.Report = summary.Optional
		}
		for _, pr := range profiles {
			for _, svc := range m.Services {
				if uint16(svc.ID) == pr.Svc && slices.Contains(ProbeTunnels, svc.Kind) && !slices.Contains(p.Probe.TunnelSvc, pr.Svc) {
					p.Probe.TunnelSvc = append(p.Probe.TunnelSvc, pr.Svc)
				}
			}
		}
	}
	// Adapting to the client's channel (spec/speed-v1.md §3.1, §3.4): off,
	// the subscription is as it was. Unreadable: off, rather than no
	// subscription.
	adapt, aerr := node.SpeedAdapt(ctx, s.Store)
	if aerr != nil {
		s.Log.Warn("subscription: speed adapt unreadable, taken as off", "err", aerr)
	}
	if adapt {
		if p.Probe != nil && p.Probe.Report != nil {
			p.Probe.Report = append(slices.Clone(summary.Optional), summary.OptionalMbps1G)
		}
		link := s.HostLink
		if link == nil {
			link = render.HostLink
		}
		mbps, _ := link()
		p.Speed = speedHint(m, profiles, mbps, p.Probe != nil)
	}
	// Before the relays: a rule may keep an entry back (EntryHeld).
	if s.Rules != nil {
		p.Rules = s.Rules.Field(ctx)
	}
	if err := s.addRelays(ctx, &p, m, u); err != nil {
		return Envelope{}, err
	}
	// The links through the relays by their names (relay-names-v1 §8),
	// where a name is ready. Without one a profile goes by via, as before.
	if user != nil && len(p.Profiles) > 0 {
		if err := ViaLinks(m, *user, device, p.Profiles, s.RelayNameReady); err != nil {
			s.Log.Warn("subscription: links through relays left out", "user", u.ID, "err", err)
		}
	}
	if s.App != nil {
		p.App = s.App.Hint(ctx)
	}
	// app-attest-v1 (§3.1): only while its mode is on, this device's
	// registration with it.
	if s.Attest != nil {
		p.Attest = s.Attest.Hint(u.ID, deviceID)
		if err := s.entryNeedsChain(ctx, &p, deviceID); err != nil {
			return Envelope{}, err
		}
	}
	// dnsprobe-v1: for a user with a dnstt or slipstream profile, the zones
	// the front answers probes in (masterdns answers look otherwise). With
	// slipstream alone the client probes its first slipstream zone (Niko
	// 1.68).
	if len(m.DNSProbeKey) == 32 && slices.ContainsFunc(profiles, func(pr Profile) bool {
		return slices.ContainsFunc(m.Services, func(svc render.Service) bool {
			return uint16(svc.ID) == pr.Svc && (svc.Kind == "dnstt" || svc.Kind == "slipstream")
		})
	}) {
		p.DNSProbe = &DNSProbeHint{V: 1, Key: base64.RawURLEncoding.EncodeToString(m.DNSProbeKey)}
	}
	p.DNSAuth = dnsAuthVersions(m, profiles)
	if !refused {
		if p.LAN, err = s.lanHint(ctx, m, u, profiles, deviceID, name); err != nil {
			return Envelope{}, err
		}
	}
	// Through a relay the address is the relay's: its network's hints are
	// not the client's (relay-v1 §9.3).
	if s.Hints != nil && addr.IsValid() && !addr.IsLoopback() && !s.FromRelay(ctx, addr) {
		svcs := make([]uint16, 0, len(profiles))
		for _, pr := range profiles {
			svcs = append(svcs, pr.Svc)
		}
		p.Hints = s.Hints(ctx, addr, svcs)
	}
	return Sign(p, s.Keys)
}

// FromRelay reports whether addr is a relay's (relay-v1 §3): what comes
// from there is a client's behind the relay, whose own address the node
// does not see.
func (s *Server) FromRelay(ctx context.Context, addr netip.Addr) bool {
	relays, err := s.Store.ListRelays(ctx)
	if err != nil {
		return true // unknown: no hints, no report, rather than a wrong AS
	}
	addr = addr.Unmap()
	return slices.ContainsFunc(relays, func(r store.Relay) bool { return r.Address == addr })
}

// addRelays lists the relays in front of the node that are for the user
// (relay-v1 §4.1) and marks the profiles they forward (§4): a relay is
// listed once its bundle is issued (before that its host forwards
// nothing), and only when it forwards one of the user's services. A relay
// the user has no way through is no business of theirs: each address in a
// subscription is one more for a censor with an account. The services the
// user has, not the profiles sent: a user over the traffic limit and a
// client below the node's minimum get no profiles, and keep the relays
// (traffic-limit-v1 §4, client-min-v1 §4), through which a client behind a
// whitelist updates (app-update-v1).
func (s *Server) addRelays(ctx context.Context, p *Payload, m render.Model, u store.User) error {
	user := u.ID
	relays, err := s.Store.ListRelays(ctx)
	if err != nil {
		return err
	}
	var issued []store.Relay
	for _, r := range relays {
		if r.CertPin != "" && r.For(user) {
			issued = append(issued, r)
		}
	}
	if len(issued) == 0 {
		return nil
	}
	services, err := s.Store.ListServices(ctx)
	if err != nil {
		return err
	}
	byID := map[uint16]store.Service{}
	for _, svc := range services {
		byID[uint16(svc.ID)] = svc
	}
	ssh := provision.SSHPorts(services)
	// A relay forwards what its snapshot says (provision.RelayPorts).
	forwards := func(r store.Relay, svc uint16) bool {
		ports, err := provision.RelayPorts(r, byID[svc], ssh)
		return err == nil && len(ports) > 0
	}
	used := map[string]bool{}
	for _, svc := range m.Services {
		if !slices.Contains(u.Services, svc.ID) || !RelayKinds(svc.Kind) || svc.Public() {
			continue
		}
		for _, r := range issued {
			if forwards(r, uint16(svc.ID)) {
				used[r.Name] = true
			}
		}
	}
	for i := range p.Profiles {
		for _, svc := range m.Services {
			if uint16(svc.ID) != p.Profiles[i].Svc || !RelayKinds(svc.Kind) || svc.Public() {
				continue
			}
			var via []string
			for _, r := range issued {
				if forwards(r, p.Profiles[i].Svc) {
					via = append(via, r.Name)
				}
			}
			p.Profiles[i].Via = via
		}
	}
	active := u.Active(s.clock())
	for _, r := range issued {
		params, err := provision.RelayParams(ctx, s.Store, r.Name)
		if err != nil {
			return err
		}
		var local *RelayLocal
		if active {
			var enforce []rules.Rule
			if p.Rules != nil {
				enforce = p.Rules.Enforce
			}
			if local, err = s.relayLocal(ctx, r, enforce, params.NodeID, user); err != nil {
				return err
			}
		}
		// A relay with an entry for the user is a way of its own, whatever
		// of theirs it forwards.
		if !used[r.Name] && local == nil {
			continue
		}
		h := RelayHint{ID: r.Name, Host: r.Address.String(), SPA: node.FromParams(params), Local: local}
		if s.RelaySPA != nil {
			// What the relay's rayspa said it takes (spa-v3 §5): relays
			// update apart from the exit.
			h.SPA.Versions = s.RelaySPA(r.Name)
		}
		if r.ProbePort != 0 && r.ProbePin != "" && s.RelayProbe != nil && s.RelayProbe(r.Name) {
			// The relay passes reports on to this node: it takes them when
			// this node does.
			h.Probe = &RelayProbeHint{V: 1, Port: r.ProbePort, Pin: r.ProbePin, Svc: provision.RelayProbeSvc, UDP: true,
				Report: s.Probe != nil && s.Probe.Report != nil}
		}
		p.Relays = append(p.Relays, h)
	}
	return nil
}

// relayLocalFresh is how recent a relay's report "on" must be for its
// entry to be given (relay-entry-v1 §13).
const relayLocalFresh = 10 * time.Minute

// EntryHeld is why relay r's entry is given to no device now
// (relay-entry-v1 §13), "" when it is: the exit's consent and the port its
// perimeter opens (provision.RelayEntryPort), a report "on" of the last 10
// minutes at that port (rec, ok false: none), its country (the one the exit
// expects, rayctl relay set -country, if any: a relay that does not check
// it would report another; and that of every set the published rules send
// to it), the certificate set the exit took, and, with app-attest on
// (attest), the relay checking the devices' chains itself.
func EntryHeld(r store.Relay, rec store.RelayEntryReport, ok bool, published []rules.Rule, attest bool, now time.Time) string {
	if !r.Entry {
		return "its entry is not let run (rayctl relay set -entry on " + r.Name + ")"
	}
	if !ok {
		return "its entry has reported nothing (rayctl relay entry on, on the relay)"
	}
	port := provision.RelayEntryPort(r)
	elsewhere := rules.RelayElsewhere(published, r.Name, rec.Country)
	switch {
	case now.Sub(time.Unix(rec.ReceivedAt, 0)) > relayLocalFresh:
		return "its entry is silent"
	case rec.State != "on" && rec.Reason != "":
		return "its entry is " + rec.State + " (" + rec.Reason + ")"
	case rec.State != "on":
		return "its entry is " + rec.State
	case port == 0 || rec.Port != uint32(port):
		return "its entry's port is not open (rayctl relay list)"
	case rec.Country == "":
		return "its entry's country is not known"
	case r.EntryCountry != "" && rec.Country != r.EntryCountry:
		return fmt.Sprintf("its entry is in %q, expected in %q (rayctl relay set -country)", rec.Country, r.EntryCountry)
	case elsewhere != "":
		return fmt.Sprintf("its entry is in %q, and a rule sends it %s of another country: remove that rule", rec.Country, elsewhere)
	case len(rec.Sets) == 0 || rec.Sets[0].Until != 0 || len(rec.Sets[0].Certs) == 0:
		return "no certificate of its entry is taken"
	case attest && !rec.VerifiesChains:
		return "its entry does not check the devices' proofs itself"
	}
	return ""
}

// entryNeedsChain takes the device's registration out of p's attest when p
// gives it a relay's entry and the registration has no kept chain: it is
// from before the first entry went on, or since then the last entry went
// off, or app-attest did (SetMode).
// The relay would refuse its proof until its end, days away; with until 0
// the client registers again now, and that one keeps its chain.
func (s *Server) entryNeedsChain(ctx context.Context, p *Payload, device string) error {
	if p.Attest == nil || p.Attest.Until == 0 || !slices.ContainsFunc(p.Relays, func(h RelayHint) bool { return h.Local != nil }) {
		return nil
	}
	kept, err := s.Store.AttestChainKept(ctx, device, s.clock())
	if err == nil && !kept {
		p.Attest.Until, p.Attest.Level, p.Attest.RKP = 0, "", nil
	}
	return err
}

// relayLocal is relay r's entry for user (relay-entry-v1 §13) under the
// rules published, nil while anything is missing (EntryHeld). The caller
// gives it only to an active user. relayNodeID is the relay's node_id,
// which its passwords are derived with.
func (s *Server) relayLocal(ctx context.Context, r store.Relay, published []rules.Rule, relayNodeID [16]byte, user int64) (*RelayLocal, error) {
	if !r.Entry {
		return nil, nil
	}
	rec, ok, err := s.Store.RelayEntryReport(ctx, r.Name)
	if err != nil {
		return nil, err
	}
	mode, attest := (*appattest.Config)(nil), false
	if s.Attest != nil {
		mode = s.Attest.Config()
		attest = mode.Enabled()
	}
	if EntryHeld(r, rec, ok, published, attest, s.clock()) != "" {
		return nil, nil
	}
	l := &RelayLocal{V: 1, Svc: provision.RelayEntrySvc, Port: provision.RelayEntryPort(r), UDP: true, Country: rec.Country, Lists: rec.ListsVersion, User: "niko"}
	if attest {
		l.Unattested = "allow"
		if mode.Mode == appattest.ModeStrict || mode.UnattestedDeny || !rec.Unattested {
			// Or a relay of v0.37.6–v0.37.7, whose entry has class 1 only.
			l.Unattested = "deny"
		}
	}
	for _, der := range rec.Sets[0].Certs {
		l.Certs = append(l.Certs, base64.RawURLEncoding.EncodeToString(der))
	}
	creds, err := s.Store.EntryCredentials(ctx, []int64{user}, store.NewUUID)
	if err != nil {
		return nil, err
	}
	c, ok := creds[user]
	if !ok || c.Current == "" {
		return nil, nil
	}
	l.Password = relayentry.Password(c.Current, relayNodeID, r.Name)
	if c.Next != "" {
		l.Next = &RelayLocalNext{Password: relayentry.Password(c.Next, relayNodeID, r.Name), From: c.NextFrom.Unix()}
	}
	return l, nil
}

// SeqToClock moves the stored seq up to the clock in milliseconds, so that
// the next answer is above every one a client has seen. For a database put
// back by rayctl restore: it holds the count of the day of the backup, and
// rayd keeps to the stored count for its first minutes (ClockSeqAfter),
// where clients would drop its answers (subscription-v1 §3). Not for an
// update's rollback: there the old count is the right one.
func SeqToClock(ctx context.Context, st *store.Store, now time.Time) error {
	var seq uint64
	if b, err := st.GetSetting(ctx, settingSeq); err == nil {
		seq, _ = strconv.ParseUint(string(b), 10, 64)
	} else if !errors.Is(err, store.ErrNotFound) {
		return err
	}
	if clock := uint64(max(now.UnixMilli(), 0)); clock > seq {
		return st.SetSetting(ctx, settingSeq, []byte(strconv.FormatUint(clock, 10)))
	}
	return nil
}

// nextSeq returns a counter that grows with every response, across restarts.
func (s *Server) nextSeq(ctx context.Context, now time.Time) (uint64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var seq uint64
	if b, err := s.Store.GetSetting(ctx, settingSeq); err == nil {
		seq, _ = strconv.ParseUint(string(b), 10, 64)
	} else if !errors.Is(err, store.ErrNotFound) {
		return 0, err
	}
	// Never below the clock in milliseconds: a database put back (update
	// rollback, restore) holds an older count, and clients drop answers
	// with a seq below one they have seen (subscription-v1 §3).
	seq++
	if !now.Before(s.ClockSeqAfter) {
		seq = max(seq, uint64(max(now.UnixMilli(), 0)))
	}
	return seq, s.Store.SetSetting(ctx, settingSeq, []byte(strconv.FormatUint(seq, 10)))
}

// dnsAuthVersions is what the user's dnstt and masterdns tunnels that check
// tags take (spec/dnsauth-v2.md §4): 1 unless one of them takes v2 only
// (auth_hint=required), 2 unless one of them takes no v2 (auth_hint=off).
// The field is one for all of them: when they disagree both ways, 2,
// where the tunnels go.
func dnsAuthVersions(m render.Model, profiles []Profile) *DNSAuthVersions {
	v1, v2, any := true, true, false
	for _, svc := range m.Services {
		// slipstream signs v2 always, whatever this says (Niko 1.37): a [2]
		// for it would turn a dnstt with auth_hint=off to v2 as well.
		if (svc.Kind != "dnstt" && svc.Kind != "masterdns") || render.DNSAuthMode(svc.Service) == "off" ||
			!slices.ContainsFunc(profiles, func(pr Profile) bool { return pr.Svc == uint16(svc.ID) }) {
			continue
		}
		any = true
		switch render.DNSAuthHint(svc.Service) {
		case "required":
			v1 = false
		case "off":
			v2 = false
		}
	}
	if !any {
		return nil
	}
	d := &DNSAuthVersions{}
	if v1 {
		d.V = append(d.V, 1)
	}
	if v2 || !v1 {
		d.V = append(d.V, 2)
	}
	return d
}

// spaVersions are the SPA versions the subscription offers.
func (s *Server) spaVersions(ctx context.Context) []int {
	if s.SPAVersions != nil {
		return s.SPAVersions(ctx)
	}
	return slices.Clone(node.SPAVersions)
}
