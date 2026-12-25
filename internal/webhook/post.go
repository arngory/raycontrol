package webhook

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/arngory/raycontrol/internal/perimeter"
	"github.com/arngory/raycontrol/internal/store"
)

// The time a try has (§4.7).
const (
	dialTimeout = 5 * time.Second
	tlsTimeout  = 10 * time.Second
	tryTimeout  = 15 * time.Second
	maxAfter    = 24 * time.Hour // of a Retry-After
)

// Try is one request to a receiver, as it may be shown: nothing the
// receiver said but its status.
type Try struct {
	At   time.Time
	Seq  int64 // 0: not of the queue
	Type string
	// Result is the status code, or what went wrong before one: timeout,
	// dns, connect, tls, pin, refused (an address the node does not post
	// to), error; for a check of the address also mismatch.
	Result string
	Code   int
	Took   time.Duration
	Group  string // of the TLS key exchange

	after    time.Duration // the receiver's Retry-After
	response string        // webhook-challenge-response
}

// OK: the receiver took it.
func (t Try) OK() bool { return t.Code >= 200 && t.Code <= 299 }

// Class is the result in a metric's label (§11).
func (t Try) Class() string {
	switch {
	case t.Code == 0:
		return t.Result
	case t.OK():
		return "ok"
	case t.Code == http.StatusGone:
		return "gone"
	case t.Code == http.StatusTooManyRequests:
		return "http_429"
	}
	return "http_" + strconv.Itoa(t.Code/100) + "xx"
}

var (
	errRefused = errors.New("an address of the node's own or a local network")
	errPin     = errors.New("the certificate's key is not the pinned one")
	errDNS     = errors.New("the name does not resolve")
)

// notPublic are networks no receiver on the internet is in, beside
// perimeter.LocalNets: documentation, and the IETF's special IPv6 block
// (Teredo in it carries IPv4 addresses).
var notPublic = []netip.Prefix{
	netip.MustParsePrefix("192.0.2.0/24"), netip.MustParsePrefix("198.51.100.0/24"), netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("192.88.99.0/24"), netip.MustParsePrefix("2001::/23"), netip.MustParsePrefix("2001:db8::/32"),
	netip.MustParsePrefix("3fff::/20"), netip.MustParsePrefix("100::/64"),
}

// allowed: a is no address of the node's own or of a local network, or is
// in a network root allowed.
func allowed(a netip.Addr, own []netip.Addr, allow []netip.Prefix) bool {
	if a.Zone() != "" {
		return false
	}
	a = a.Unmap()
	in := func(p netip.Prefix) bool { return p.Contains(a) }
	if slices.ContainsFunc(allow, in) {
		return true
	}
	return a.IsValid() && !perimeter.InLocalNets(a) && !slices.ContainsFunc(notPublic, in) && !slices.Contains(own, a)
}

// dial resolves the host itself, refuses it when any of its addresses is
// not allowed, and connects to one of those it checked: the name is not
// looked up again, so an answer changed meanwhile leads nowhere.
func (s *Sender) dial(ctx context.Context, w store.Webhook, addr string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, dialTimeout)
	defer cancel()
	addrs := []netip.Addr{}
	if a, err := netip.ParseAddr(host); err == nil {
		addrs = append(addrs, a)
	} else if addrs, err = s.lookup(ctx, host); err != nil || len(addrs) == 0 {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, errDNS // not the resolver's error: it names the host
	}
	own, err := s.own(ctx)
	if err != nil {
		return nil, err
	}
	for _, a := range addrs {
		if !allowed(a, own, w.AllowNet) {
			return nil, errRefused
		}
	}
	var d net.Dialer
	for i, a := range addrs {
		// Each its share of the time: a dead IPv6 address first leaves some
		// for the IPv4 one.
		dctx, cancel := context.WithTimeout(ctx, dialTimeout/time.Duration(min(len(addrs)-i, 3)))
		c, derr := d.DialContext(dctx, "tcp", net.JoinHostPort(a.Unmap().String(), port))
		cancel()
		if derr == nil {
			return c, nil
		}
		err = derr
	}
	return nil, err
}

// tlsConfig is the client's side of a connection to w.
func (s *Sender) tlsConfig(w store.Webhook) *tls.Config {
	c := &tls.Config{MinVersion: tls.VersionTLS12}
	if s.Roots != nil {
		c.RootCAs = s.Roots()
	}
	if w.PQOnly {
		c.MinVersion = tls.VersionTLS13
		c.CurvePreferences = []tls.CurveID{tls.X25519MLKEM768}
	}
	if w.Pin != "" {
		// The pinned key stands for the chain and the name (§4.7).
		c.InsecureSkipVerify = true //nolint:gosec // G402: VerifyConnection checks the pin
		c.VerifyConnection = func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) == 0 {
				return errPin
			}
			sum := sha256.Sum256(cs.PeerCertificates[0].RawSubjectPublicKeyInfo)
			if hex.EncodeToString(sum[:]) != w.Pin {
				return errPin
			}
			return nil
		}
	}
	return c
}

// transport is for the requests to w as it is now: no proxy, no HTTP/2, no
// redirect (RoundTrip follows none).
func (s *Sender) transport(w store.Webhook) *http.Transport {
	return &http.Transport{
		DialContext:            func(ctx context.Context, _, addr string) (net.Conn, error) { return s.dial(ctx, w, addr) },
		TLSClientConfig:        s.tlsConfig(w),
		TLSHandshakeTimeout:    tlsTimeout,
		TLSNextProto:           map[string]func(string, *tls.Conn) http.RoundTripper{},
		MaxIdleConnsPerHost:    1,
		MaxConnsPerHost:        1,
		IdleConnTimeout:        30 * time.Second,
		MaxResponseHeaderBytes: 16 << 10,
		DisableCompression:     true,
	}
}

// post sends a body once, signed now.
func (s *Sender) post(ctx context.Context, tr *http.Transport, w store.Webhook, keys []store.WebhookKey, id string, body []byte, challenge string) Try {
	start := time.Now()
	t := Try{At: s.now()}
	ctx, cancel := context.WithTimeout(ctx, tryTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, w.URL, bytes.NewReader(body))
	if err != nil {
		t.Result = "error"
		return t
	}
	req.Header.Set("content-type", "application/json")
	req.Header.Set("user-agent", "raycontrol-webhook")
	sign(req.Header, w.Name(), keys, id, t.At, body)
	if challenge != "" {
		req.Header.Set("webhook-challenge", challenge)
	}
	resp, err := tr.RoundTrip(req)
	t.Took = time.Since(start)
	if err != nil {
		t.Result = failure(err)
		return t
	}
	defer func() { _ = resp.Body.Close() }()
	// Read a little, so that the connection serves the next message.
	_, _ = io.CopyN(io.Discard, resp.Body, 1<<10)
	t.Code, t.Result = resp.StatusCode, strconv.Itoa(resp.StatusCode)
	if resp.TLS != nil {
		t.Group = resp.TLS.CurveID.String()
	}
	t.after = retryAfter(resp.Header.Get("Retry-After"), t.At)
	t.response = resp.Header.Get("webhook-challenge-response")
	return t
}

// failure names what went wrong before an answer: a word, for the error's
// text may name the URL.
func failure(err error) string {
	var ne net.Error
	var ua x509.UnknownAuthorityError
	var hn x509.HostnameError
	var ci x509.CertificateInvalidError
	var cv *tls.CertificateVerificationError
	var rh tls.RecordHeaderError
	var al tls.AlertError
	var op *net.OpError
	switch {
	case errors.Is(err, errRefused):
		return "refused"
	case errors.Is(err, errPin):
		return "pin"
	case errors.Is(err, errDNS):
		return "dns"
	case errors.As(err, &ne) && ne.Timeout(), errors.Is(err, context.DeadlineExceeded):
		return "timeout"
	case errors.As(err, &ua), errors.As(err, &hn), errors.As(err, &ci), errors.As(err, &cv), errors.As(err, &rh), errors.As(err, &al),
		strings.Contains(err.Error(), "tls: "):
		return "tls"
	case errors.As(err, &op):
		return "connect"
	}
	return "error"
}

// retryAfter reads the header, seconds or a date; 0 without one.
func retryAfter(v string, now time.Time) time.Duration {
	if v == "" {
		return 0
	}
	if n, err := strconv.ParseUint(v, 10, 31); err == nil {
		return min(time.Duration(n)*time.Second, maxAfter)
	}
	if at, err := http.ParseTime(v); err == nil {
		return min(max(at.Sub(now), 0), maxAfter)
	}
	return 0
}
