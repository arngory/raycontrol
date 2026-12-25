package cdncheck

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strconv"
	"syscall"
	"time"
)

// client is a client of the CDN's, with connections of its own.
type client struct {
	*check
	http *http.Transport
	base string // https://host[:port]/token
}

func (c *check) client() *client {
	conf := &tls.Config{MinVersion: tls.VersionTLS12}
	if c.o.TLS != nil {
		conf = c.o.TLS.Clone()
	}
	host := c.o.Host
	if c.o.Port != 443 && c.o.Port != 0 {
		host = net.JoinHostPort(host, strconv.Itoa(int(c.o.Port)))
	}
	dial := c.o.Dial
	if dial == nil {
		dial = (&net.Dialer{Timeout: c.o.pace.patience}).DialContext
	}
	return &client{check: c, base: (&url.URL{Scheme: "https", Host: host, Path: "/" + c.o.Token}).String(), http: &http.Transport{
		DialContext: dial, TLSClientConfig: conf, TLSHandshakeTimeout: c.o.pace.patience, ForceAttemptHTTP2: true,
		DisableCompression: true, // as clients: what comes is what was sent
		// To the edge only: they keep the way to it, and no CDN counts them.
		HTTP2: &http.HTTP2Config{SendPingTimeout: 20 * time.Second, PingTimeout: 15 * time.Second},
	}}
}

func (c *client) close() { c.http.CloseIdleConnections() }

// answer is what came back of a request.
type answer struct {
	code   int
	ours   bool   // by its headers the service's own, not the CDN's
	server string // who says it answers
	err    error
}

// do sends a request; the body is the caller's to close when err is nil.
// Straight through the transport: no redirect is followed.
func (c *client) do(ctx context.Context, method, path string, body []byte) (*http.Response, answer) {
	var rd io.Reader
	if body != nil {
		rd = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.base+path, rd)
	if err != nil {
		return nil, answer{err: errName}
	}
	resp, err := c.http.RoundTrip(req)
	if err != nil {
		return nil, answer{err: err}
	}
	a := answer{code: resp.StatusCode, ours: resp.Header.Get("X-Padding") != ""}
	if s := resp.Header.Get("Server"); serverName.MatchString(s) {
		a.server = s
	}
	return resp, a
}

var serverName = regexp.MustCompile(`^[A-Za-z0-9 ._/()-]{1,40}$`)

var errName = errors.New("not a name and port to go to")

// post sends piece seq of a session's upload.
func (c *client) post(ctx context.Context, id string, seq int, body []byte) answer {
	ctx, cancel := context.WithTimeout(ctx, 4*c.o.pace.patience)
	defer cancel()
	resp, a := c.do(ctx, http.MethodPost, fmt.Sprintf("/%s/%d", id, seq), body)
	if a.err == nil {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
		_ = resp.Body.Close()
	}
	return a
}

// why says what an answer that is not the one wanted means.
func (a answer) why() string {
	if a.err != nil {
		return whyErr(a.err)
	}
	if a.ours {
		switch a.code {
		case http.StatusBadRequest:
			return "400 from the node: the request came to it cut short or changed"
		case http.StatusConflict:
			return "409 from the node: the CDN sent one GET twice, and the answer went to the first"
		case http.StatusGone:
			return "410 from the node: the session was over, the CDN had dropped its GET"
		case http.StatusTooManyRequests, http.StatusServiceUnavailable:
			return fmt.Sprintf("%d from the node: it is over its own limits, or the CDN held the request too long; try again", a.code)
		}
		return fmt.Sprintf("%d from the node", a.code)
	}
	by := "the CDN"
	if a.server != "" {
		by += fmt.Sprintf(" (it says %q)", a.server)
	}
	say := ""
	switch a.code {
	case 200:
		say = "not the service's answer: a page or a cached answer of the CDN's own, or the name leads elsewhere"
		by = ""
	case http.StatusNotFound, http.StatusBadRequest:
		by = ""
		say = "the site's answer or the CDN's own: the CDN leads to another server, or changes the path, or the service does not take the check's token"
	case http.StatusUnauthorized, http.StatusForbidden:
		say = "refused: a firewall rule, a bot check or a country's block at the CDN"
	case http.StatusMethodNotAllowed, http.StatusNotImplemented:
		say = "the CDN does not pass this method: allow GET and POST"
	case http.StatusRequestTimeout:
		say = "the request came to the CDN too slowly for it"
	case http.StatusRequestEntityTooLarge:
		say = "the CDN takes no body this large: raise its limit to 1 MiB at least"
	case http.StatusTooManyRequests:
		say = "the CDN limits the requests of one address: raise the limit or turn it off for this name"
	case http.StatusBadGateway, http.StatusServiceUnavailable, 520, 523:
		say = "the CDN does not get an answer of the node's: check the origin's address and port there, and that the node has the CDN's whole list of networks"
	case 521:
		say = "the node refuses the CDN's connections: check the origin's port, and that the service runs"
	case http.StatusGatewayTimeout, 522:
		say = "the CDN waits for the node in vain: check the origin's address and port, and that the node has the CDN's whole list of networks"
	case 524:
		say = "the CDN did not wait for the node's answer to end"
	case 525, 526:
		say = "the CDN does not take the node's TLS or its certificate: check the name (SNI) it asks the origin for"
	default:
		if a.code >= 300 && a.code < 400 {
			say = "a redirect of the CDN's own: turn it off for this name"
		} else {
			say = "not an answer the service gives"
		}
	}
	if by != "" {
		by = ", from " + by
	}
	return fmt.Sprintf("%d%s: %s", a.code, by, say)
}

// whyErr says what a failed request means. The URL, which has the token, is
// not in it: the transport's errors do not carry it.
func whyErr(err error) string {
	var ue *url.Error
	if errors.As(err, &ue) {
		err = ue.Err
	}
	var (
		dns   *net.DNSError
		name  x509.HostnameError
		cert  *tls.CertificateVerificationError
		alert tls.AlertError
		op    *net.OpError
		te    interface{ Timeout() bool }
	)
	switch {
	case errors.As(err, &dns):
		return "the name does not resolve: " + dns.Err
	case errors.As(err, &name):
		return "TLS: the CDN's certificate is not for this name: add the name at the CDN, or wait for its certificate"
	case errors.As(err, &cert):
		return "TLS: the CDN's certificate is not valid: " + cert.Err.Error()
	case errors.As(err, &alert):
		return "TLS: the CDN refuses the connection (" + alert.Error() + "): it does not know the name yet, or has no certificate for it"
	case errors.Is(err, context.DeadlineExceeded), errors.Is(err, os.ErrDeadlineExceeded), errors.As(err, &te) && te.Timeout():
		return "no answer in time"
	case errors.Is(err, errName):
		return err.Error()
	case errors.Is(err, context.Canceled):
		return "interrupted"
	case errors.Is(err, syscall.ECONNREFUSED):
		return "the CDN refuses connections on this port"
	case errors.As(err, &op) && op.Op == "dial":
		return "no connection to the CDN: " + op.Err.Error()
	}
	return "the connection broke: " + err.Error()
}

// reach asks the service how the CDN's key came, once a second until it
// answers: the running service takes a few seconds to learn of the token,
// and a CDN sometimes to learn of a name. What is wrong at the end is said.
func (c *client) reach(ctx context.Context) (r result, key string) {
	end := time.Now().Add(c.o.Ready)
	for {
		begun := time.Now()
		key, proto, why := c.edge(ctx)
		took := time.Since(begun)
		switch {
		case ctx.Err() != nil:
			return failed("interrupted"), ""
		case key != "" && proto != "HTTP/2.0":
			return failed("the CDN speaks only %s to clients: turn HTTP/2 on", proto), key
		case key != "":
			return passed("the CDN passes requests on to the service, over HTTP/2, in %v", took.Round(time.Millisecond)), key
		case time.Now().After(end):
			return failed("%s", why), ""
		}
		select {
		case <-ctx.Done():
		case <-time.After(c.o.pace.second):
		}
	}
}

func (c *client) edge(ctx context.Context) (key, proto, why string) {
	ctx, cancel := context.WithTimeout(ctx, c.o.pace.patience)
	defer cancel()
	// Another query each time: a CDN may have kept the answer of a second
	// ago, when the service did not know the token.
	resp, a := c.do(ctx, http.MethodGet, "/edge?"+newID()[:8], nil)
	if a.err != nil {
		return "", "", a.why()
	}
	defer func() { _ = resp.Body.Close() }()
	var said struct {
		Key string `json:"key"`
	}
	if a.code == http.StatusOK && json.NewDecoder(io.LimitReader(resp.Body, 4<<10)).Decode(&said) == nil &&
		slices.Contains([]string{"none", "missing", "wrong", "old", "ok"}, said.Key) {
		return said.Key, resp.Proto, ""
	}
	return "", "", a.why()
}

func newID() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// stream is a session with its download read as it comes.
type stream struct {
	c      *client
	id     string
	seq    int
	cancel context.CancelFunc
	head   chan answer // the download's, once
	got    chan event
}

// event is something the download brought. With err the last one: how it
// ended.
type event struct {
	at    time.Time
	data  []byte
	empty bool // an empty frame
	err   error
}

// errEnded is a download that ended without an error; errDone, a framed one
// with the frame that says so.
var (
	errEnded = errors.New("ended")
	errDone  = errors.New("done")
)

// open begins a session with its GET, in frames (§4.1) or not.
func (c *client) open(ctx context.Context, framed bool) *stream {
	ctx, cancel := context.WithCancel(ctx)
	s := &stream{c: c, id: newID(), cancel: cancel, head: make(chan answer, 1), got: make(chan event, 64)}
	path := "/" + s.id
	if framed {
		path += "/f1"
	}
	go func() {
		defer close(s.got)
		resp, a := c.do(ctx, http.MethodGet, path, nil)
		s.head <- a
		if a.err != nil || a.code != http.StatusOK {
			if a.err == nil {
				_ = resp.Body.Close()
			}
			return
		}
		defer func() { _ = resp.Body.Close() }()
		send := func(e event) bool {
			e.at = time.Now()
			select {
			case s.got <- e:
				return e.err == nil
			case <-ctx.Done():
				return false
			}
		}
		for framed {
			var h [2]byte
			_, err := io.ReadFull(resp.Body, h[:])
			n := int(binary.BigEndian.Uint16(h[:]))
			var b []byte
			if err == nil && n > 0 && n < 0xffff {
				b = make([]byte, n)
				_, err = io.ReadFull(resp.Body, b)
			}
			switch {
			case errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF):
				err = errEnded // over HTTP/2 a cut is an error of its own
			case err == nil && n == 0xffff:
				err = errDone
			}
			if !send(event{data: b, empty: err == nil && n == 0, err: err}) {
				return
			}
		}
		for {
			b := make([]byte, 32<<10)
			n, err := resp.Body.Read(b)
			if n > 0 && !send(event{data: b[:n]}) {
				return
			}
			if errors.Is(err, io.EOF) {
				err = errEnded
			}
			if err != nil {
				send(event{err: err})
				return
			}
		}
	}()
	return s
}

func (s *stream) close() { s.cancel() }

// opened waits for the download's headers, which the node sends at once:
// ok when they came; held when nothing did.
func (s *stream) opened(ctx context.Context) (ok, held bool, why string) {
	t := time.NewTimer(s.c.o.pace.patience)
	defer t.Stop()
	select {
	case a := <-s.head:
		if a.err == nil && a.code == http.StatusOK {
			return true, false, ""
		}
		return false, false, a.why()
	case <-t.C:
		return false, true, "no answer to the GET, though the node begins it at once: the CDN keeps answers back until they end; turn buffering (and caching) off for this name"
	case <-ctx.Done():
		return false, false, "interrupted"
	}
}

// send posts the next piece.
func (s *stream) send(ctx context.Context, b []byte) answer {
	s.seq++
	return s.c.post(ctx, s.id, s.seq-1, b)
}

// next is the download's next event before end; false when none came.
func (s *stream) next(ctx context.Context, end time.Time) (event, bool) {
	t := time.NewTimer(time.Until(end))
	defer t.Stop()
	select {
	case e, ok := <-s.got:
		if !ok {
			return event{at: time.Now(), err: errEnded}, true
		}
		return e, true
	case <-t.C:
	case <-ctx.Done():
	}
	return event{}, false
}

// take reads n bytes, until end.
func (s *stream) take(ctx context.Context, n int, end time.Time) (b []byte, err error) {
	for len(b) < n {
		e, ok := s.next(ctx, end)
		if !ok {
			return b, os.ErrDeadlineExceeded
		}
		if e.err != nil {
			return b, e.err
		}
		b = append(b, e.data...)
	}
	return b, nil
}

// how says how a download was cut.
func how(err error) string {
	switch {
	case errors.Is(err, errEnded):
		return "cleanly (as if it were whole)"
	case errors.Is(err, errDone):
		return "by the node's own word"
	}
	return "with an error (" + err.Error() + ")"
}
