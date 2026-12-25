package relaydest

import (
	"crypto/tls"
	"encoding/binary"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

// hello is a real ClientHello, crypto/tls's, naming name ("" none).
func hello(t testing.TB, name string) []byte {
	t.Helper()
	c, s := net.Pipe()
	defer s.Close()
	go func() {
		defer c.Close()
		_ = tls.Client(c, &tls.Config{ServerName: name, InsecureSkipVerify: name == ""}).Handshake()
	}()
	_ = s.SetDeadline(time.Now().Add(10 * time.Second))
	head := make([]byte, 5)
	if _, err := io.ReadFull(s, head); err != nil {
		t.Fatal(err)
	}
	b := make([]byte, binary.BigEndian.Uint16(head[3:]))
	if _, err := io.ReadFull(s, b); err != nil {
		t.Fatal(err)
	}
	return append(head, b...)
}

// split puts a one-record handshake message in records of n bytes.
func split(b []byte, n int) []byte {
	var out []byte
	for msg := b[5:]; len(msg) > 0; {
		k := min(n, len(msg))
		out = append(out, 0x16, 3, 1, byte(k>>8), byte(k))
		out = append(out, msg[:k]...)
		msg = msg[k:]
	}
	return out
}

// withSNI is a ClientHello with the server_name extensions given.
func withSNI(ext ...[]byte) []byte {
	var exts []byte
	for _, e := range ext {
		exts = append(exts, 0, 0, byte(len(e)>>8), byte(len(e)))
		exts = append(exts, e...)
	}
	body := append([]byte{3, 3}, make([]byte, 32)...)
	body = append(body, 0, 0, 2, 0x13, 1, 1, 0, byte(len(exts)>>8), byte(len(exts)))
	body = append(body, exts...)
	msg := append([]byte{1, 0, byte(len(body) >> 8), byte(len(body))}, body...)
	return append([]byte{0x16, 3, 1, byte(len(msg) >> 8), byte(len(msg))}, msg...)
}

func sniOf(names ...string) []byte {
	var list []byte
	for _, n := range names {
		list = append(list, 0, byte(len(n)>>8), byte(len(n)))
		list = append(list, n...)
	}
	return append([]byte{byte(len(list) >> 8), byte(len(list))}, list...)
}

func TestFirst(t *testing.T) {
	d := testDest()
	byName, strict := First{Name: "Shop.Test."}, First{Strict: true}
	get := func(host string) string { return "GET / HTTP/1.1\r\nAccept: */*\r\nHost: " + host + "\r\n\r\n" }
	for _, c := range []struct {
		what         string
		b            string
		name, strict Verdict // First by a CONNECT's name; Strict
	}{
		{"nothing", "", More, More},
		{"TLS, the CONNECT's name", string(hello(t, "shop.test")), Pass, Refuse},
		{"TLS, a listed name", string(hello(t, "online.bank.example")), Pass, Pass},
		{"TLS, another name", string(hello(t, "evil.test")), Refuse, Refuse},
		{"TLS, a name that ends alike", string(hello(t, "evilbank.example")), Refuse, Refuse},
		{"TLS, no name", string(hello(t, "")), Pass, Refuse},
		{"TLS in small records", string(split(hello(t, "online.bank.example"), 7)), Pass, Pass},
		{"TLS in small records, another name", string(split(hello(t, "evil.test"), 7)), Refuse, Refuse},
		{"TLS and early data", string(hello(t, "online.bank.example")) + "\x17\x03\x03\x00\x01x", Pass, Pass},
		{"TLS, two names in one list", string(withSNI(sniOf("bank.example", "evil.test"))), Refuse, Refuse},
		{"TLS, two extensions", string(withSNI(sniOf("bank.example"), sniOf("evil.test"))), Refuse, Refuse},
		{"TLS, an empty name", string(withSNI(sniOf(""))), Refuse, Refuse},
		{"TLS, one name by hand", string(withSNI(sniOf("bank.example"))), Pass, Pass},
		{"TLS, an empty record", "\x16\x03\x01\x00\x00", Refuse, Refuse},
		{"TLS, another record type inside", string(split(hello(t, "bank.example"), 7)[:12]) + "\x15\x03\x01\x00\x02\x01\x00", Refuse, Refuse},
		{"TLS, not a ClientHello", "\x16\x03\x01\x00\x04\x02\x00\x00\x00", Refuse, Refuse},
		{"TLS, half", string(hello(t, "bank.example")[:60]), More, More},
		{"HTTP, the CONNECT's name", get("shop.test"), Pass, Refuse},
		{"HTTP, with a port", get("SHOP.test:8080"), Pass, Refuse},
		{"HTTP, a listed name", get("bank.example"), Pass, Pass},
		{"HTTP, another name", get("evil.test"), Refuse, Refuse},
		{"HTTP, an address", get("[2001:db8::1]:80"), Refuse, Refuse},
		{"HTTP, a Host a server may cut", get("evil.test/.bank.example"), Refuse, Refuse},
		{"HTTP, a Host with a user", get("evil.test:80@.bank.example"), Refuse, Refuse},
		{"TLS, a name a server may cut", string(withSNI(sniOf("evil.test\x00.bank.example"))), Refuse, Refuse},
		{"HTTP, no Host", "GET / HTTP/1.0\r\n\r\n", Pass, Refuse},
		{"HTTP, an empty Host", get(""), Pass, Refuse},
		{"HTTP, two Hosts", "GET / HTTP/1.1\r\nHost: bank.example\r\nhost: evil.test\r\n\r\n", Refuse, Refuse},
		{"HTTP, bare LF", "GET / HTTP/1.1\nHost: evil.test\n\n", Refuse, Refuse},
		{"HTTP, a folded line", "GET / HTTP/1.1\r\nHost:\r\n evil.test\r\n\r\n", Refuse, Refuse},
		{"HTTP, a space before the colon", "GET / HTTP/1.1\r\nHost : evil.test\r\n\r\n", Refuse, Refuse},
		{"HTTP, a stray CR", "GET / HTTP/1.1\r\nA: b\rHost: evil.test\r\n\r\n", Refuse, Refuse},
		{"HTTP, the target's own host", "GET http://evil.test/ HTTP/1.1\r\nHost: bank.example\r\n\r\n", Refuse, Refuse},
		{"HTTP, the target's own host listed", "GET http://bank.example:80/?a HTTP/1.1\r\nHost: bank.example\r\n\r\n", Pass, Pass},
		{"HTTP, a target with a user", "GET http://bank.example@evil.test/ HTTP/1.1\r\n\r\n", Refuse, Refuse},
		{"HTTP, a URL in the query", "GET /?u=http://evil.test/ HTTP/1.1\r\nHost: bank.example\r\n\r\n", Pass, Pass},
		{"HTTP, a CONNECT inside", "CONNECT evil.test:443 HTTP/1.1\r\nHost: bank.example\r\n\r\n", Refuse, Refuse},
		{"HTTP, a CONNECT in small letters", "connect evil.test:443 HTTP/1.1\r\nHost: bank.example\r\n\r\n", Refuse, Refuse},
		{"HTTP, a host for a target", "GET evil.test HTTP/1.1\r\nHost: bank.example\r\n\r\n", Refuse, Refuse},
		{"HTTP, a URL without slashes", "GET http:evil.test/ HTTP/1.1\r\nHost: bank.example\r\n\r\n", Refuse, Refuse},
		{"HTTP, a CONNECT to the listed name", "CONNECT bank.example:443 HTTP/1.1\r\nHost: bank.example\r\n\r\n", Pass, Pass},
		{"HTTP, OPTIONS *", "OPTIONS * HTTP/1.1\r\nHost: bank.example\r\n\r\n", Pass, Pass},
		{"HTTP, half", "GET / HTTP/1.1\r\nHost: evil.test\r\n", More, More},
		{"a method's start", "GE", More, More},
		{"SSH", "SSH-2.0-x\r\n", Pass, Refuse},
		{"SMTP", "EHLO evil.test\r\n", Pass, Refuse},
		{"HTTP/2 without TLS", "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n", Refuse, Refuse},
		{"HTTP, a method with a dash", "M-SEARCH / HTTP/1.1\r\nHost: evil.test\r\n\r\n", Refuse, Refuse},
		{"HTTP, small letters", "get / http/1.1\r\nhost: evil.test\r\n\r\n", Refuse, Refuse},
		{"HTTP, small letters, a listed name", "get / http/1.1\r\nhost: bank.example\r\n\r\n", Pass, Pass},
		{"HTTP after empty lines", "\r\n\n\r\nGET / HTTP/1.1\r\nHost: evil.test\r\n\r\n", Refuse, Refuse},
		{"empty lines", "\r\n\r\n", More, More},
		{"binary", "\x00\x01\x02", Pass, Refuse},
		{"0x16 of something else", "\x16\x09", Pass, Refuse},
	} {
		if got := byName.Look(d, []byte(c.b), false); got != c.name {
			t.Errorf("%s: by name %v, want %v", c.what, got, c.name)
		}
		if got := strict.Look(d, []byte(c.b), false); got != c.strict {
			t.Errorf("%s: strict %v, want %v", c.what, got, c.strict)
		}
	}
	// The client's end: an answer, never More; what began as TLS or HTTP
	// and was cut is refused, as some servers answer it.
	for b, want := range map[string]Verdict{"": Pass, "GE": Pass, "QUIT": Pass, "\r\n": Pass, "say hello": Pass,
		"GET / HTTP/1.1": Refuse, "GET / HTTP/1.1\r\nHost: shop.test\r\n": Refuse, string(hello(t, "shop.test")[:60]): Refuse} {
		if got := byName.Look(d, []byte(b), true); got != want {
			t.Errorf("%q and the end: %v, want %v", b, got, want)
		}
	}
	if got := strict.Look(d, []byte("GE"), true); got != Refuse {
		t.Errorf("strict, a start and the end: %v", got)
	}
}

// Whatever the pieces it comes in, a stream gets the verdict of the whole:
// no part of it is let on, or refused, that the whole would not be.
func TestFirstInPieces(t *testing.T) {
	d := testDest()
	for _, name := range []string{"online.bank.example", "evil.test"} {
		for _, b := range [][]byte{hello(t, name), split(hello(t, name), 100),
			[]byte("POST /a HTTP/1.1\r\nHost: " + name + "\r\nContent-Length: 1\r\n\r\nx")} {
			f := First{Name: "bank.example"}
			want := f.Look(d, b, false)
			if want == More {
				t.Fatalf("%s: the whole is not enough", name)
			}
			for n := range len(b) {
				if got := f.Look(d, b[:n], false); got != More && got != want {
					t.Fatalf("%s, %d of %d bytes: %v, the whole %v", name, n, len(b), got, want)
				}
			}
		}
	}
}

func FuzzFirst(f *testing.F) {
	f.Add([]byte("GET / HTTP/1.1\r\nHost: bank.example\r\n\r\n"), 5)
	f.Add(hello(f, "bank.example"), 40)
	f.Add(withSNI(sniOf("evil.test")), 9)
	d := testDest()
	f.Fuzz(func(t *testing.T, b []byte, n int) {
		s := First{Strict: true}
		v := s.Look(d, b, false)
		if v == Pass && !strings.Contains(strings.ToLower(string(joined(b))), "bank.example") &&
			!strings.Contains(strings.ToLower(string(joined(b))), "xn--80aswg.example") {
			t.Fatalf("strict passed %q, which names nothing listed", b)
		}
		if n >= 0 && n < len(b) {
			if p := s.Look(d, b[:n], false); p != More && p != v {
				t.Fatalf("%q: %v at %d bytes, then %v", b, p, n, v)
			}
		}
		if s.Look(d, b, true) == More {
			t.Fatalf("%q: More at the end", b)
		}
	})
}

// joined is b with the record headers out, when it is TLS.
func joined(b []byte) []byte {
	if len(b) == 0 || b[0] != 0x16 {
		return b
	}
	var out []byte
	for len(b) > 5 {
		k := min(int(b[3])<<8|int(b[4]), len(b)-5)
		out = append(out, b[5:5+k]...)
		b = b[5+k:]
	}
	return out
}
