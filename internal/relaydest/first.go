package relaydest

import (
	"bytes"
	"net"
	"strings"

	"golang.org/x/crypto/cryptobyte"
)

// MaxFirst is how much of a stream's start the entry holds back to look at
// (relay-entry-v1 §7.4, item 2).
const MaxFirst = 16 << 10

// Verdict is what the first bytes of an unattested stream say.
type Verdict int

const (
	// More: not enough yet. The caller refuses the stream when it will
	// hold no more (MaxFirst, or its time): a client that names its
	// destination too late to be checked is not let on unchecked.
	More Verdict = iota
	Pass
	Refuse
)

// First is the check of a stream's first bytes (relay-entry-v1 §7.4): a
// name in the CONNECT alone would let a client name another inside. Only
// the first request of an HTTP/1 connection is looked at: a later one's
// Host is the same limit as an :authority inside TLS that is not its SNI
// (§7.6), which the entry cannot see at all.
type First struct {
	// Name is the CONNECT's name; "" when it was to an address.
	Name string
	// Strict is a destination whose address alone does not let it
	// through: an address of an inside-only set outside the country's, or
	// one the switch of §9.2 opened. Then only TLS or HTTP naming a name
	// under an inside-only suffix passes.
	Strict bool
}

// Look says what b, all the client has sent so far, comes to. eof: it will
// send no more, and the answer is not More.
func (f First) Look(d *Destinations, b []byte, eof bool) Verdict {
	names, v := firstNames(b)
	switch {
	case (v == firstMore || v == firstPart) && !eof:
		return More
	case v == firstBad, v == firstPart:
		// A head cut short is a request to some servers.
		return Refuse
	case v == firstMore, v == firstOther, len(names) == 0:
		// Neither TLS nor HTTP, or no name in it: the address decided.
		if f.Strict {
			return Refuse
		}
		return Pass
	}
	for _, n := range names {
		if !f.named(d, n) {
			return Refuse
		}
	}
	return Pass
}

func (f First) named(d *Destinations, name string) bool {
	if d.Name(name) {
		return true
	}
	if f.Strict || f.Name == "" {
		return false
	}
	a, ok := canonName(f.Name)
	b, okb := canonName(name)
	return ok && okb && a == b
}

type firstKind int

const (
	firstMore  firstKind = iota
	firstPart            // TLS or HTTP/1, and not whole yet
	firstOther           // neither TLS nor HTTP/1
	firstNamed           // TLS or HTTP/1, whole; its names, maybe none
	firstBad             // begins as one of them, and is not
)

// firstNames are the names the start of a stream asks for: the server name
// of a TLS ClientHello (with ECH, the outer one), or an HTTP/1 request's.
func firstNames(b []byte) ([]string, firstKind) {
	switch {
	case len(b) == 0:
		return nil, firstMore
	case b[0] == 0x16:
		if len(b) == 1 {
			return nil, firstMore
		}
		if b[1] != 3 {
			return nil, firstOther
		}
		return helloNames(b)
	}
	return requestNames(b)
}

// helloNames reads a ClientHello, which may come in several records.
func helloNames(b []byte) ([]string, firstKind) {
	var msg []byte
	for {
		if len(b) < 5 {
			return nil, firstPart
		}
		n := int(b[3])<<8 | int(b[4])
		if b[0] != 0x16 || b[1] != 3 || n == 0 || n > 16<<10 {
			return nil, firstBad
		}
		part := b[5:min(len(b), 5+n)]
		msg = append(msg, part...)
		if len(msg) > 0 && msg[0] != 1 {
			return nil, firstBad
		}
		if len(msg) >= 4 {
			if size := 4 + (int(msg[1])<<16 | int(msg[2])<<8 | int(msg[3])); len(msg) >= size {
				return helloName(msg[4:size])
			}
		}
		if len(part) < n {
			return nil, firstPart
		}
		b = b[5+n:]
	}
}

// helloName reads the body of a whole ClientHello. One server name at the
// most: with two, the server might take the one not looked at.
func helloName(body []byte) ([]string, firstKind) {
	s := cryptobyte.String(body)
	var session, suites, methods, exts cryptobyte.String
	if !s.Skip(2+32) || !s.ReadUint8LengthPrefixed(&session) || !s.ReadUint16LengthPrefixed(&suites) ||
		!s.ReadUint8LengthPrefixed(&methods) {
		return nil, firstBad
	}
	if s.Empty() {
		return nil, firstNamed // no extensions, no name
	}
	if !s.ReadUint16LengthPrefixed(&exts) || !s.Empty() {
		return nil, firstBad
	}
	var names []string
	for !exts.Empty() {
		var typ uint16
		var data cryptobyte.String
		if !exts.ReadUint16(&typ) || !exts.ReadUint16LengthPrefixed(&data) {
			return nil, firstBad
		}
		if typ != 0 { // server_name
			continue
		}
		var list, name cryptobyte.String
		var kind uint8
		if len(names) > 0 || !data.ReadUint16LengthPrefixed(&list) || !data.Empty() || !list.ReadUint8(&kind) || kind != 0 ||
			!list.ReadUint16LengthPrefixed(&name) || !list.Empty() || name.Empty() {
			return nil, firstBad
		}
		names = append(names, string(name))
	}
	return names, firstNamed
}

// maxMethod bounds an HTTP method: a word without a space past it is
// another protocol's.
const maxMethod = 20

// requestNames reads the head of an HTTP/1 request: the Host, and the
// target's own host when it has one (http://host/, CONNECT's host:port).
// It takes for a request what servers do, not only what clients send: empty
// lines before it (RFC 9112 §2.2) and any token for a method. HTTP/2 without
// TLS names its hosts where this does not look: refused.
func requestNames(b []byte) ([]string, firstKind) {
	b = bytes.TrimLeft(b, "\r\n")
	i := 0
	for i < len(b) && i <= maxMethod && tokenByte(b[i]) {
		i++
	}
	switch {
	case i > maxMethod:
		return nil, firstOther
	case i == len(b):
		return nil, firstMore
	case i == 0 || b[i] != ' ':
		return nil, firstOther
	}
	line, rest, whole := bytes.Cut(b, []byte("\n"))
	parts := strings.Fields(string(line))
	version := ""
	if len(parts) > 1 {
		version = strings.ToUpper(parts[len(parts)-1])
	}
	switch http := strings.HasPrefix(version, "HTTP/"); {
	case !whole && http:
		return nil, firstPart
	case !whole:
		return nil, firstMore
	case !http:
		return nil, firstOther
	case len(parts) != 3 || !strings.HasPrefix(version, "HTTP/1."):
		return nil, firstBad
	}
	var names []string
	add := func(hostport string) bool {
		if hostport == "" {
			return true
		}
		h, ok := hostOf(hostport)
		names = append(names, h)
		return ok
	}
	// The target, whatever the method: a path or "*" names no host, and
	// anything else does, a URL's or CONNECT's host:port.
	if target := parts[1]; target[0] != '/' && target != "*" {
		if _, after, ok := strings.Cut(target, "://"); ok {
			if target = after; strings.ContainsAny(target, "/?#") {
				target = target[:strings.IndexAny(target, "/?#")]
			}
		}
		if target == "" || strings.Contains(target, "@") || !add(target) {
			return nil, firstBad
		}
	}
	hosts := 0
	for {
		line, more, whole := bytes.Cut(rest, []byte("\n"))
		if !whole {
			return nil, firstPart
		}
		rest = more
		line = bytes.TrimSuffix(line, []byte("\r"))
		if len(line) == 0 {
			return names, firstNamed
		}
		key, value, ok := strings.Cut(string(line), ":")
		// A folded line, a stray CR or a space before the colon: servers
		// read these each in its own way.
		if !ok || strings.ContainsAny(key, " \t") || bytes.ContainsAny(line, "\r\x00") {
			return nil, firstBad
		}
		if !strings.EqualFold(key, "host") {
			continue
		}
		if hosts++; hosts > 1 || !add(strings.Trim(value, " \t")) {
			return nil, firstBad
		}
	}
}

// tokenByte reports whether c may be in a method (RFC 9110 §5.6.2).
func tokenByte(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.IndexByte("!#$%&'*+-.^_`|~", c) >= 0
}

// hostOf takes the port off a Host.
func hostOf(s string) (string, bool) {
	if !strings.Contains(s, ":") {
		return s, true
	}
	if strings.HasPrefix(s, "[") && strings.HasSuffix(s, "]") {
		return s[1 : len(s)-1], true
	}
	h, _, err := net.SplitHostPort(s)
	return h, err == nil && h != ""
}
