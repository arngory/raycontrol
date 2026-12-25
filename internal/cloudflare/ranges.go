package cloudflare

import "net/netip"

// Ranges are the addresses Cloudflare's edge reaches an origin from, as
// www.cloudflare.com/ips-v4 and ips-v6 listed them on 2026-12-24. Every
// customer's edge has them: they narrow who may connect, and prove nothing.
var Ranges = prefixes(
	"173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22", "141.101.64.0/18",
	"108.162.192.0/18", "190.93.240.0/20", "188.114.96.0/20", "197.234.240.0/22", "198.41.128.0/17",
	"162.158.0.0/15", "104.16.0.0/13", "104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22",
	"2400:cb00::/32", "2606:4700::/32", "2803:f800::/32", "2405:b500::/32", "2405:8100::/32",
	"2a06:98c0::/29", "2c0f:f248::/32",
)

// OriginPorts are the ports but 443 that Cloudflare takes HTTPS on; it goes
// to the origin on the port the client came to.
var OriginPorts = []uint16{8443, 2053, 2083, 2087, 2096}

func prefixes(list ...string) []netip.Prefix {
	out := make([]netip.Prefix, 0, len(list))
	for _, s := range list {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}
