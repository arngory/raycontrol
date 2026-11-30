package sub

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"time"

	"github.com/arngory/raycontrol/internal/clientver"
	"github.com/arngory/raycontrol/internal/httpx"
	"github.com/arngory/raycontrol/internal/spa"
)

// Client fetches a subscription the way the Niko client does: TLS 1.3 with
// X25519MLKEM768 only, the certificate pinned by SPKI, RC1 auth, both
// signatures checked (spec/subscription-v1.md).
type Client struct {
	Addr      string // host:port; use an IP that already passed SPA; an IPv6 zone is kept for the dial
	Pin       string // base64url SHA-256 of the SubjectPublicKeyInfo
	DeviceID  string
	DeviceKey [spa.KeySize]byte
	NodeKeys  map[string]string
	NodeID    string // hex; the payload must carry it
	// Name is the client the requests name (client-min-v1 §1),
	// "rayctl/0.31.3"; empty: none.
	Name string
	// ServerName is the SNI: the node's name when the client resolved it
	// (spec/names-v1.md §5); empty: none, as to an address.
	ServerName string
}

// ErrRefused is the endpoint's 404: unknown or revoked device, bad auth
// (clock more than two minutes off) or no SPA grant on a shared address.
var ErrRefused = errors.New("subscription refused (404)")

// HTTP is a client for the endpoint: TLS 1.3 with X25519MLKEM768 only and
// the certificate pinned.
func (c Client) HTTP() *http.Client {
	pin := func(cs tls.ConnectionState) error {
		if len(cs.PeerCertificates) == 0 {
			return errors.New("no certificate")
		}
		sum := sha256.Sum256(cs.PeerCertificates[0].RawSubjectPublicKeyInfo)
		got := base64.RawURLEncoding.EncodeToString(sum[:])
		if subtle.ConstantTimeCompare([]byte(got), []byte(c.Pin)) != 1 {
			return fmt.Errorf("certificate pin %s, want %s", got, c.Pin)
		}
		return nil
	}
	return &http.Client{Transport: &http.Transport{
		TLSClientConfig: &tls.Config{
			MinVersion:       tls.VersionTLS13,
			CurvePreferences: []tls.CurveID{tls.X25519MLKEM768},
			// The pin replaces the chain check: the certificate is
			// self-signed. VerifyConnection runs on every handshake, a
			// resumed one too; VerifyPeerCertificate would skip resumed
			// sessions, should a session cache ever be set.
			InsecureSkipVerify: true, //nolint:gosec // G402: pinned in VerifyConnection
			VerifyConnection:   pin,
			ServerName:         c.ServerName,
		},
		ForceAttemptHTTP2: true,
	}}
}

// Authorize names the device and adds its token for the current minute.
func (c Client) Authorize(req *http.Request) {
	req.Header.Set(DeviceHeader, c.DeviceID)
	req.Header.Set("Authorization", AuthToken(c.DeviceKey, time.Now().Unix()/60))
	if c.Name != "" {
		req.Header.Set(clientver.Header, c.Name)
	}
}

// Base is the endpoint's URL, for the probes on it: Addr's zone escaped
// (httpx.HTTPS).
func (c Client) Base() string { return httpx.HTTPS(c.Addr, "") }

// request is the subscription's request at now.
func (c Client) request(ctx context.Context, now time.Time) (*http.Request, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, httpx.HTTPS(c.Addr, Path), nil)
	if err != nil {
		return nil, err
	}
	httpx.StripZone(req)
	req.Header.Set(DeviceHeader, c.DeviceID)
	req.Header.Set("Authorization", AuthToken(c.DeviceKey, now.Unix()/60))
	if c.Name != "" {
		req.Header.Set(clientver.Header, c.Name)
	}
	return req, nil
}

// Fetch returns the verified payload.
func (c Client) Fetch(ctx context.Context, now time.Time) (Payload, error) {
	hc := c.HTTP()
	defer hc.CloseIdleConnections()
	req, err := c.request(ctx, now)
	if err != nil {
		return Payload{}, err
	}
	resp, err := hc.Do(req)
	if err != nil {
		return Payload{}, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode == http.StatusNotFound {
		return Payload{}, ErrRefused
	}
	if resp.StatusCode != http.StatusOK {
		return Payload{}, fmt.Errorf("subscription: HTTP %d", resp.StatusCode)
	}
	var env Envelope
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(&env); err != nil {
		return Payload{}, err
	}
	p, err := Verify(env, c.NodeKeys)
	if err != nil {
		return p, err
	}
	if c.NodeID != "" && p.NodeID != c.NodeID {
		return p, fmt.Errorf("subscription of node %s, want %s", p.NodeID, c.NodeID)
	}
	if p.Expires <= now.Unix() {
		return p, errors.New("subscription already expired")
	}
	return p, nil
}
