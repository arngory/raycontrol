package httpx

import (
	"net/http"
	"net/url"
	"strings"
)

// HTTPS is the https URL of hostport (host:port, as net.JoinHostPort or
// netip.AddrPort give it) and path. The zone of an IPv6 address
// ([fe80::1%eth0]:443, rayctl -addr fe80::1%eth0) is escaped as %25
// (RFC 6874): "https://"+hostport does not parse, url.Parse takes the
// escape back, and the request dials the zoned address. Any other host is
// as "https://"+hostport+path gives it.
func HTTPS(hostport, path string) string {
	return (&url.URL{Scheme: "https", Host: hostport, Path: path}).String()
}

// StripZone drops the zone from the request's Host header: an interface
// name of the client is nothing to the server. HTTP/1.1 drops it itself;
// HTTP/2 would send it in :authority. The dial address keeps the zone: it
// comes from the URL.
func StripZone(req *http.Request) {
	host := req.Host
	if host == "" && req.URL != nil {
		host = req.URL.Host
	}
	if h := withoutZone(host); h != host {
		req.Host = h
	}
}

// withoutZone is host ([addr%zone]:port or [addr%zone]) without the zone.
func withoutZone(host string) string {
	if !strings.HasPrefix(host, "[") {
		return host
	}
	i, j := strings.Index(host, "%"), strings.LastIndex(host, "]")
	if i < 0 || j < i {
		return host
	}
	return host[:i] + host[j:]
}

// Doer is an HTTP client as connect-go takes it.
type Doer interface {
	Do(*http.Request) (*http.Response, error)
}

// Zoneless is a client that sends its requests through StripZone: for
// clients such as connect-go's, which build the requests themselves.
type Zoneless struct{ Doer }

// Do sends req without the zone in its Host header.
func (z Zoneless) Do(req *http.Request) (*http.Response, error) {
	StripZone(req)
	return z.Doer.Do(req)
}
