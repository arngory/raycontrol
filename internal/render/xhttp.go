package render

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"slices"
	"time"

	"github.com/arngory/raycontrol/internal/provision"
)

// XHTTP form A (docs/spec/xhttp-a-v1.md): VLESS with Vision and VLESS
// Encryption, as REALITY's, over XHTTP in stream-one over REALITY, in an
// Xray process of its own behind the front, which passes it TCP 443 under
// its names with PROXY v2 (§2, §3).

// XHTTPMode is form A's only mode (§4): one h2 stream a VLESS connection,
// no session; the fork answers 400 to a request of another mode before it
// makes a session (§16 item 1).
const XHTTPMode = "stream-one"

// XHTTPPadding is the padding of every request and response's headers,
// the fork's default stated on both sides (§7).
const XHTTPPadding = "100-1000"

// XHTTPHandshake is the handshake deadline of form A's process
// (policy.levels.0.handshake, §9 item 1): a stream before its UUID is
// held at most this long, and a source holds at most its bucket's tokens
// of that time. Xray's 60 s would let a source hold some 4,000 streams;
// 10 s is a mobile network's RTT many times over (the VLESS header comes
// in the first flight, 1-RTT one round more). REALITY keeps Xray's.
const XHTTPHandshake = 10 * time.Second

// XHTTPIdle is how long the server keeps an h2 connection without streams
// (serverIdleTimeout, §9): twice Xray's client's 300 s, so that the client
// closes an idle connection first and the server's GOAWAY meets no stream
// the client just opened, which it could not retry.
const XHTTPIdle = 600 * time.Second

// The server's h2 (h2Params, §9's table; Go's http.HTTP2Config as JSON,
// durations in nanoseconds).
const (
	// XHTTPStreams: an explicit 250, Go's default; two connections a
	// device (§8), 500 streams, half a user's TCP limit.
	XHTTPStreams = 250
	// XHTTPConnWindow: a connection's window is given back only as the
	// server reads, so with streams' windows as large as the
	// connection's one stream whose destination does not read stops
	// them all; at 3 MiB and 512 KiB it takes six.
	XHTTPConnWindow = 3 << 20
	// XHTTPStreamWindow: one upload's 512 KiB a round trip.
	XHTTPStreamWindow = 512 << 10
	// XHTTPFrame: the least; a frame's read buffer is the largest frame.
	XHTTPFrame = 16 << 10
	// XHTTPPingAfter: twice the client's 45 s keepalive; a dead client
	// goes after 90 + 15 s.
	XHTTPPingAfter = 90 * time.Second
	XHTTPPingWait  = 15 * time.Second
	// XHTTPWriteStall: a connection nothing can be written to for two
	// minutes is closed, as naive's TCP_USER_TIMEOUT.
	XHTTPWriteStall = 120 * time.Second
)

// XHTTPStreamWorst is what one stream before its UUID can be made to hold
// at most with the h2 above (FORK.md §8, the worst case; §9 item 1): its
// idle cost with VLESS Encryption's 1-RTT done (54 KiB, measured), the
// client's padding (64 KiB), the request's data unread in the stream's
// window (XHTTPStreamWindow) and, with one stream a connection, the
// connection's own (35 KiB, measured over h2c). Some 665 KiB; REALITY's
// state of the connection, not measured, is on top. 128 streams a
// connection hold less each (some 142 KiB): a client that wants the most
// of the server's memory for its streams opens one a connection.
const XHTTPStreamWorst = (54+64+35)<<10 + XHTTPStreamWindow

// XHTTPCeilingShare is the part of the Go limit of form A's unit that its
// streams before their UUID may hold at worst (§9 item 1): a quarter. The
// rest is for the GC's headroom (live bytes against half the limit or so,
// FORK.md §8), the users' connections and their buffers, REALITY's replay
// caches (up to 6.8 MiB, memory-v1 §6) and VLESS Encryption's tickets (up
// to 32 MiB with the previous keys' inbound, §9 item 3).
const XHTTPCeilingShare = 4

// XHTTPCeiling is serverPreAuthCeiling for an Xray unit of unitMemory
// bytes (its MemoryMax, memory-v1 §4): XHTTPCeilingShare of the unit's Go
// limit (7/8 of its MemoryHigh, itself 7/8 of MemoryMax: memory-v1 §3)
// over XHTTPStreamWorst; at least 1, as 0 would turn the ceiling off. 0
// when the unit's memory is not known: the unit then has no limit either,
// and the fork's default (2048) stands.
func XHTTPCeiling(unitMemory int64) int {
	if unitMemory <= 0 {
		return 0
	}
	goLimit := unitMemory / 8 * 7 / 8 * 7
	return int(max(goLimit/XHTTPCeilingShare/XHTTPStreamWorst, 1))
}

// xhttpCeilings splits a process's ceiling between its inbounds: the
// previous keys' inbound, while there is one (R4-19), takes a quarter for
// the clients that have not moved yet, the current one the rest. Both are
// in one process, under one Go limit. Without a ceiling (0), none.
func xhttpCeilings(ceiling int, prev bool) (current, previous int) {
	if ceiling <= 0 || !prev {
		return ceiling, 0
	}
	previous = max(ceiling/4, 1)
	return max(ceiling-previous, 1), previous
}

// XHTTPPath is form A's path, "/" and the service's secret (§11).
func XHTTPPath(s Service) (string, error) {
	p := string(s.Secrets[provision.SecretXHTTPPath])
	if !provision.ValidXHTTPPath(p) {
		return "", fmt.Errorf("%s %s: no path", provision.XHTTPReality, s.Name)
	}
	return "/" + p, nil
}

// xhttpServerSettings are the xhttpSettings of form A's inbound (§4, §7,
// §9, §11): exempt are the relays' addresses, which get the fork's bucket
// for relays (serverPreAuthExempt: a relay masquerades its clients behind
// its own address, relay-v1 §2); ceiling the listener's streams before
// their UUID (0: left out). No host: the check is off, and through a relay
// the client's :authority is the relay's name. The limits of a connection
// and the buckets are the fork's defaults (128; 50/s and 1000; ten times
// that for the relays), which are xhttp-a-v1's numbers.
func xhttpServerSettings(path string, exempt []netip.Prefix, ceiling int) map[string]any {
	h2, _ := json.Marshal(map[string]int64{
		"MaxConcurrentStreams":          XHTTPStreams,
		"MaxReceiveBufferPerConnection": XHTTPConnWindow,
		"MaxReceiveBufferPerStream":     XHTTPStreamWindow,
		"MaxReadFrameSize":              XHTTPFrame,
		"SendPingTimeout":               int64(XHTTPPingAfter),
		"PingTimeout":                   int64(XHTTPPingWait),
		"WriteByteTimeout":              int64(XHTTPWriteStall),
	})
	x := map[string]any{
		"mode":          XHTTPMode,
		"path":          path,
		"xPaddingBytes": XHTTPPadding,
		// The least the fork takes (0 is its default of 30 and 1 MB): not
		// used in stream-one, packet-up's alone.
		"scMaxBufferedPosts": 1,
		"scMaxEachPostBytes": "1",
		"serverIdleTimeout":  int(XHTTPIdle / time.Second),
		"h2Params":           json.RawMessage(h2),
	}
	if len(exempt) > 0 {
		list := make([]string, 0, len(exempt))
		for _, p := range exempt {
			list = append(list, p.String())
		}
		slices.Sort(list)
		x["serverPreAuthExempt"] = list
	}
	if ceiling > 0 {
		x["serverPreAuthCeiling"] = ceiling
	}
	return x
}

// xhttpInbound is realityInbound over XHTTP: REALITY's keys of s under its
// names, what it does not recognise to target, and form A's xhttpSettings
// with s's path.
func xhttpInbound(s Service, tag string, names []string, target string, clients []map[string]string,
	exempt []netip.Prefix, ceiling int) (map[string]any, error) {
	path, err := XHTTPPath(s)
	if err != nil {
		return nil, err
	}
	in, err := realityInbound(s, tag, names, target, clients)
	if err != nil {
		return nil, err
	}
	stream := in["streamSettings"].(map[string]any)
	stream["network"] = "xhttp"
	stream["xhttpSettings"] = xhttpServerSettings(path, exempt, ceiling)
	return in, nil
}

// xhttpConfig is form A's Xray config (§3): REALITY's over XHTTP, on the
// front's socket with PROXY v2, its site as the target, the previous keys
// (and path) on an inbound of their own during the grace (R4-19), as
// realityConfig's.
func xhttpConfig(s Service, m Model, p Paths) (File, error) {
	var rs RealitySettings
	if err := json.Unmarshal([]byte(s.Settings), &rs); err != nil || rs.Site == "" || rs.SNI == "" {
		return File{}, fmt.Errorf("%s %s: settings need a site and sni", provision.XHTTPReality, s.Name)
	}
	clients := xrayClients(m, s, RealityFlow)
	relayNames := m.RelayNamesOf(s.ID)
	prev, hasPrev := PrevReality(s)
	ceiling, prevCeiling := xhttpCeilings(XHTTPCeiling(xrayUnitMemory.Load()), hasPrev)
	target := p.SiteSocket(rs.Site)
	var prevInbound map[string]any
	if hasPrev {
		var ps RealitySettings
		_ = json.Unmarshal([]byte(prev.Settings), &ps)
		// The current inbound's REALITY passes what it does not take to
		// this one with PROXY v2 (handOff): its streams have their
		// client's address, its bucket and its share, as the current
		// inbound's.
		in, err := xhttpInbound(prev, RealityPrevTag, append([]string{ps.SNI}, relayNames...), target, clients, m.RelayExempt, prevCeiling)
		if err != nil {
			return File{}, err
		}
		in["listen"] = p.socket(s.Name, RealityPrevTag) + ",0600"
		limitFallback(in)
		prevInbound, target = in, p.socket(s.Name, RealityPrevTag)
	}
	inbound, err := xhttpInbound(s, RealityTag, append([]string{rs.SNI}, relayNames...), target, clients, m.RelayExempt, ceiling)
	if err != nil {
		return File{}, err
	}
	if prevInbound == nil {
		limitFallback(inbound)
	} else {
		handOff(inbound, prevInbound)
	}
	// The front passes the stream with a PROXY v2 header: the streams'
	// buckets go by the client's address, not the front's.
	inbound["listen"] = p.FrontSocket(s.Name, XHTTPSocket) + ",0660"
	inbound["streamSettings"].(map[string]any)["sockopt"] = map[string]any{"acceptProxyProtocol": true}
	if prevInbound != nil {
		return xrayFile(s, m, p, inbound, prevInbound)
	}
	return xrayFile(s, m, p, inbound)
}

// XHTTPSocket is the kind of form A's FrontSocket.
const XHTTPSocket = "xhttp"
