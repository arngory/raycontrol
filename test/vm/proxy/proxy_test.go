package main

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"
)

func testPolicy(t *testing.T, sources string) *policy {
	t.Helper()
	p, err := newPolicy(sources, "deb.debian.org, Security.Debian.org.")
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestNewPolicyRefuses(t *testing.T) {
	for _, c := range [][2]string{
		{"", "deb.debian.org"},
		{"203.0.113.0/24", ""},
		{"203.0.113.0", "deb.debian.org"},
		{"203.0.113.0/24", "151.101.2.132"},
	} {
		if _, err := newPolicy(c[0], c[1]); err == nil {
			t.Errorf("newPolicy(%q, %q) took it", c[0], c[1])
		}
	}
}

func TestSourceOK(t *testing.T) {
	p := testPolicy(t, "203.0.113.0/24")
	for remote, want := range map[string]bool{
		"203.0.113.10:40000":          true,
		"203.0.113.1:1":               true,
		"[::ffff:203.0.113.20]:40000": true,
		"203.0.114.10:40000":          false,
		"127.0.0.1:40000":             false,
		"57.128.193.47:40000":         false,
		"[2001:db8::1]:40000":         false,
		"203.0.113.10":                false,
		"garbage":                     false,
	} {
		if got := p.sourceOK(remote); got != want {
			t.Errorf("sourceOK(%q) = %v, want %v", remote, got, want)
		}
	}
}

func TestTarget(t *testing.T) {
	p := testPolicy(t, "203.0.113.0/24")
	ok := map[[2]string]string{
		{"deb.debian.org:443", "443"}:      "deb.debian.org:443",
		{"DEB.Debian.org.:443", "443"}:     "deb.debian.org:443",
		{"security.debian.org:443", "443"}: "security.debian.org:443",
		{"deb.debian.org", "80"}:           "deb.debian.org:80",
		{"deb.debian.org:80", "80"}:        "deb.debian.org:80",
	}
	for in, want := range ok {
		got, err := p.target(in[0], in[1])
		if err != nil || got != want {
			t.Errorf("target(%q, %s) = %q, %v; want %q", in[0], in[1], got, err, want)
		}
	}
	for _, in := range [][2]string{
		{"deb.debian.org:22", "443"},
		{"deb.debian.org:80", "443"},
		{"deb.debian.org:443", "80"},
		{"evil.deb.debian.org:443", "443"},
		{"deb.debian.org.evil.example:443", "443"},
		{"debian.org:443", "443"},
		{"151.101.2.132:443", "443"},
		{"[::1]:443", "443"},
		{":443", "443"},
		{"", "80"},
	} {
		if got, err := p.target(in[0], in[1]); err == nil {
			t.Errorf("target(%q, %s) = %q, want a refusal", in[0], in[1], got)
		}
	}
}

func TestPublicAddr(t *testing.T) {
	for a, want := range map[string]bool{
		"151.101.2.132":       true,
		"2a04:4e42::644":      true,
		"127.0.0.1":           false,
		"10.1.2.3":            false,
		"172.17.0.1":          false,
		"192.168.1.1":         false,
		"169.254.169.254":     false,
		"100.64.0.1":          false,
		"0.0.0.0":             false,
		"203.0.113.1":         false,
		"224.0.0.1":           false,
		"255.255.255.255":     false,
		"::1":                 false,
		"fe80::1":             false,
		"fd00:7263::1":        false,
		"::ffff:127.0.0.1":    false,
		"::ffff:151.101.2.13": true,
	} {
		if got := publicAddr(netip.MustParseAddr(a)); got != want {
			t.Errorf("publicAddr(%s) = %v, want %v", a, got, want)
		}
	}
}

func TestSourceListener(t *testing.T) {
	logged := logs(t)
	for _, c := range []struct {
		sources string
		taken   bool
	}{{"203.0.113.0/24", false}, {"127.0.0.0/8", true}} {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		sl := newSourceListener(ln, testPolicy(t, c.sources), 4)
		got := make(chan net.Conn, 1)
		done := make(chan struct{})
		go func() {
			defer close(done)
			conn, err := sl.Accept()
			if err == nil {
				got <- conn
			}
		}()
		cl, err := net.Dial("tcp", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		_ = cl.SetReadDeadline(time.Now().Add(2 * time.Second))
		_, rerr := cl.Read(make([]byte, 1))
		select {
		case conn := <-got:
			if !c.taken {
				t.Errorf("sources %s: a client from 127.0.0.1 was accepted", c.sources)
			}
			conn.Close()
		default:
			if c.taken {
				t.Errorf("sources %s: a client from 127.0.0.1 was refused", c.sources)
			} else if !errors.Is(rerr, io.EOF) && !strings.Contains(rerr.Error(), "reset") {
				t.Errorf("sources %s: the refused client read %v, want EOF", c.sources, rerr)
			}
		}
		cl.Close()
		ln.Close()
		<-done
	}
	if !strings.Contains(logged(), "refused a client from outside the source networks") {
		t.Errorf("no refusal in the log:\n%s", logged())
	}
}

// logs captures the log output of a test; the function it returns reads
// it under the same lock as the writers.
func logs(t *testing.T) func() string {
	t.Helper()
	var buf bytes.Buffer
	var mu sync.Mutex
	log.SetOutput(writerFunc(func(b []byte) (int, error) {
		mu.Lock()
		defer mu.Unlock()
		return buf.Write(b)
	}))
	t.Cleanup(func() { log.SetOutput(io.Discard) })
	return func() string {
		mu.Lock()
		defer mu.Unlock()
		return buf.String()
	}
}

type writerFunc func([]byte) (int, error)

func (f writerFunc) Write(b []byte) (int, error) { return f(b) }

// fakeDial sends every allowed target to addr and records what was asked.
func fakeDial(addr string, asked *[]string) dialFunc {
	var mu sync.Mutex
	return func(ctx context.Context, hostport string) (net.Conn, error) {
		mu.Lock()
		*asked = append(*asked, hostport)
		mu.Unlock()
		var d net.Dialer
		return d.DialContext(ctx, "tcp", addr)
	}
}

func TestPlainHTTP(t *testing.T) {
	logged := logs(t)
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Proxy-Connection") != "" || r.Header.Get("X-Forwarded-For") != "" {
			t.Errorf("proxy headers reached the origin: %v", r.Header)
		}
		io.WriteString(w, "pkg "+r.URL.Path)
	}))
	defer origin.Close()
	var asked []string
	srv := httptest.NewServer(newProxy(testPolicy(t, "127.0.0.0/8"), fakeDial(origin.Listener.Addr().String(), &asked)))
	defer srv.Close()

	do := func(method, raw string) (int, string) {
		t.Helper()
		conn, err := net.Dial("tcp", srv.Listener.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		io.WriteString(conn, method+" "+raw+" HTTP/1.1\r\nHost: x\r\nProxy-Connection: keep-alive\r\nConnection: close\r\n\r\n")
		resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b)
	}
	if code, body := do("GET", "http://deb.debian.org/debian/secret-path"); code != 200 || body != "pkg /debian/secret-path" {
		t.Errorf("allowed GET: %d %q", code, body)
	}
	if len(asked) != 1 || asked[0] != "deb.debian.org:80" {
		t.Errorf("dialed %v, want deb.debian.org:80", asked)
	}
	for _, c := range []struct {
		method, url string
		code        int
	}{
		{"GET", "http://example.com/", http.StatusForbidden},
		{"GET", "http://deb.debian.org:8080/", http.StatusForbidden},
		{"GET", "http://127.0.0.1/", http.StatusForbidden},
		{"GET", "/relative", http.StatusBadRequest},
		{"POST", "http://deb.debian.org/", http.StatusMethodNotAllowed},
		{"PUT", "http://deb.debian.org/", http.StatusMethodNotAllowed},
	} {
		if code, _ := do(c.method, c.url); code != c.code {
			t.Errorf("%s %s: %d, want %d", c.method, c.url, code, c.code)
		}
	}
	if len(asked) != 1 {
		t.Errorf("refused requests were dialed: %v", asked)
	}
	if strings.Contains(logged(), "secret-path") {
		t.Errorf("the log has a path:\n%s", logged())
	}
}

func TestConnect(t *testing.T) {
	logged := logs(t)
	echo, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer echo.Close()
	go func() {
		for {
			c, err := echo.Accept()
			if err != nil {
				return
			}
			go func() { io.Copy(c, c); c.Close() }()
		}
	}()
	var asked []string
	srv := httptest.NewServer(newProxy(testPolicy(t, "127.0.0.0/8"), fakeDial(echo.Addr().String(), &asked)))
	defer srv.Close()

	connect := func(target string) (net.Conn, *bufio.Reader, int) {
		t.Helper()
		conn, err := net.Dial("tcp", srv.Listener.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		// The first bytes of the tunnel right behind the request.
		io.WriteString(conn, "CONNECT "+target+" HTTP/1.1\r\nHost: "+target+"\r\n\r\nhello ")
		br := bufio.NewReader(conn)
		resp, err := http.ReadResponse(br, &http.Request{Method: "CONNECT"})
		if err != nil {
			t.Fatal(err)
		}
		return conn, br, resp.StatusCode
	}
	conn, br, code := connect("security.debian.org:443")
	if code != 200 {
		t.Fatalf("allowed CONNECT: %d", code)
	}
	io.WriteString(conn, "world")
	got := make([]byte, len("hello world"))
	if _, err := io.ReadFull(br, got); err != nil || string(got) != "hello world" {
		t.Errorf("through the tunnel: %q, %v", got, err)
	}
	conn.Close()
	for _, target := range []string{"example.com:443", "deb.debian.org:22", "deb.debian.org:80", "151.101.2.132:443"} {
		c, _, code := connect(target)
		c.Close()
		if code != http.StatusForbidden {
			t.Errorf("CONNECT %s: %d, want 403", target, code)
		}
	}
	if len(asked) != 1 || asked[0] != "security.debian.org:443" {
		t.Errorf("dialed %v, want security.debian.org:443 alone", asked)
	}
	if !strings.Contains(logged(), `deny  "CONNECT" "example.com:443": host not allowed`) {
		t.Errorf("no refusal in the log:\n%s", logged())
	}
}

func TestRunRefusesWildcard(t *testing.T) {
	p := testPolicy(t, "203.0.113.0/24")
	for _, l := range []string{"0.0.0.0:3128", "[::]:3128", ":3128", "203.0.113.1"} {
		if err := run(l, "rcbr0", p, 4); err == nil {
			t.Errorf("run(%q) went on", l)
		}
	}
	if err := run("203.0.113.1:3128", "", p, 4); err == nil {
		t.Error("run without -device went on")
	}
}
