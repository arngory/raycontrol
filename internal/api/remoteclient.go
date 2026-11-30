package api

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"time"

	"github.com/arngory/raycontrol/internal/gen/raycontrol/device/v1/devicev1connect"
	"github.com/arngory/raycontrol/internal/gen/raycontrol/node/v1/nodev1connect"
	"github.com/arngory/raycontrol/internal/httpx"
)

// NewClientCertificate makes a device's client key and a self-signed
// certificate for it (ECDSA P-256): the node knows the device by the key.
func NewClientCertificate() (tls.Certificate, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		return tls.Certificate{}, err
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: "raycontrol device"},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.AddDate(10, 0, 0), // the node checks the key, not dates
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return tls.Certificate{}, err
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}, nil
}

// EncodeClientCertificate returns the certificate and its key as PEM.
func EncodeClientCertificate(c tls.Certificate) ([]byte, error) {
	key, err := x509.MarshalPKCS8PrivateKey(c.PrivateKey)
	if err != nil {
		return nil, err
	}
	out := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Certificate[0]})
	return append(out, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key})...), nil
}

func encodePEM(typ string, der []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: der})
}

// DecodeClientCertificate reads what EncodeClientCertificate wrote.
func DecodeClientCertificate(b []byte) (tls.Certificate, error) {
	c, err := tls.X509KeyPair(b, b)
	if err != nil {
		return c, err
	}
	c.Leaf, err = x509.ParseCertificate(c.Certificate[0])
	return c, err
}

// PinnedTLS is the client side of the node's TLS endpoints: TLS 1.3 with
// X25519MLKEM768 only, the node's self-signed certificate checked by its
// pin, the device's certificate if given.
func PinnedTLS(pin string, cert *tls.Certificate) *tls.Config {
	cfg := &tls.Config{
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768},
		NextProtos:       []string{"h2"},
		// The pin replaces the chain check: the certificate is self-signed.
		// VerifyConnection runs on every handshake, a resumed one too;
		// VerifyPeerCertificate would skip resumed sessions, should a
		// session cache ever be set.
		InsecureSkipVerify: true, //nolint:gosec // G402: pinned in VerifyConnection
		VerifyConnection: func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) == 0 {
				return errors.New("no certificate")
			}
			got := CertPin(cs.PeerCertificates[0])
			if subtle.ConstantTimeCompare([]byte(got), []byte(pin)) != 1 {
				return fmt.Errorf("certificate pin %s, want %s", got, pin)
			}
			return nil
		},
	}
	if cert != nil {
		cfg.Certificates = []tls.Certificate{*cert}
	}
	return cfg
}

// Timeouts of a remote API connection (RemoteHTTPClient): variables for
// tests.
var (
	remoteDialTimeout = 30 * time.Second
	// remoteHandshakeTimeout bounds the TLS handshake, which SPA's grant
	// may let through to a peer that never answers it.
	remoteHandshakeTimeout = 30 * time.Second
	// remotePingAfter is how long an HTTP/2 connection may be silent
	// before it is pinged; remotePingTimeout how long the ping may take
	// before the connection is dropped. Streams (a relay's feed) last
	// for hours, and an exit gone without a FIN would otherwise hold
	// them until TCP gives up.
	remotePingAfter   = 30 * time.Second
	remotePingTimeout = 15 * time.Second
)

// RemoteHTTPClient is an HTTP/2 client for the remote API: the node's
// certificate pinned, cert as the client's, and every stage of a
// connection bounded in time.
func RemoteHTTPClient(pin string, cert tls.Certificate) *http.Client {
	return &http.Client{Transport: &http.Transport{
		TLSClientConfig:     PinnedTLS(pin, &cert),
		DialContext:         (&net.Dialer{Timeout: remoteDialTimeout}).DialContext,
		TLSHandshakeTimeout: remoteHandshakeTimeout,
		ForceAttemptHTTP2:   true,
		HTTP2:               &http.HTTP2Config{SendPingTimeout: remotePingAfter, PingTimeout: remotePingTimeout},
	}}
}

func remoteHTTP(pin string, cert tls.Certificate) *http.Client { return RemoteHTTPClient(pin, cert) }

// NewRemoteClients returns the node and device API clients for the remote
// API at addr (host:port; an IPv6 zone is dialled, not sent).
func NewRemoteClients(addr, pin string, cert tls.Certificate) (nodev1connect.NodeServiceClient, devicev1connect.DeviceServiceClient) {
	return NewRemoteClientsNamed(addr, "", pin, cert)
}

// NewRemoteClientsNamed is NewRemoteClients with an SNI: the node's name
// when the client resolved it (spec/names-v1.md §5). The pin is checked
// all the same; the name is not.
func NewRemoteClientsNamed(addr, serverName, pin string, cert tls.Certificate) (nodev1connect.NodeServiceClient, devicev1connect.DeviceServiceClient) {
	hc := remoteHTTP(pin, cert)
	if t, ok := hc.Transport.(*http.Transport); ok && serverName != "" {
		t.TLSClientConfig.ServerName = serverName
	}
	return remoteClients(hc, addr)
}

// remoteClients are the API clients at addr through hc: the zone of an
// IPv6 address escaped in the URL and left out of the Host header.
func remoteClients(hc *http.Client, addr string) (nodev1connect.NodeServiceClient, devicev1connect.DeviceServiceClient) {
	base, doer := httpx.HTTPS(addr, ""), httpx.Zoneless{Doer: hc}
	return nodev1connect.NewNodeServiceClient(doer, base), devicev1connect.NewDeviceServiceClient(doer, base)
}
