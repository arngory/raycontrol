package xrayapi_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/arngory/raycontrol/internal/render"
	"github.com/arngory/raycontrol/internal/roots"
	"github.com/arngory/raycontrol/internal/roots/rootstest"
)

// TestDoHRootsWithXray: an Xray process verifies its DoH with the roots rayd
// renders for it (render.Paths.TLSRoots; R4-41), through the environment
// its unit and the supervisor give it, not with the image's store. A DoH
// server under a test root that only the extra file of rayctl roots has:
// with the bundle of that pool a name resolves through it and the
// connection goes through; with the bundle of the default pool, or without
// SSL_CERT_FILE (the image's store, as before), the handshake fails and
// the name does not resolve. So it does with the bundle of the default
// pool when a full one lies beside it (a temporary file of an apply cut
// short): the environment, taken from the unit's own
// (render.Paths.TLSRootsEnv), names no directory to read; and with no
// roots file at all, which must not fall back to any other set. Set
// XRAY_BIN.
func TestDoHRootsWithXray(t *testing.T) {
	bin := os.Getenv("XRAY_BIN")
	if bin == "" {
		t.Skip("set XRAY_BIN to an Xray built from arngory/xray-core")
	}
	ca, leaf := dohCA(t)

	// The DoH server on 127.0.0.1: probe.test is 127.0.0.1. It counts the
	// questions that got past the handshake, and the handshakes refused.
	var asked atomic.Int64
	var tlsErrs syncLog
	doh := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var q []byte
		var err error
		if r.Method == http.MethodPost {
			q, err = io.ReadAll(io.LimitReader(r.Body, 4096))
		} else {
			q, err = base64.RawURLEncoding.DecodeString(r.URL.Query().Get("dns"))
		}
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		a := dnsAnswer(q, func(qq dnsmessage.Question, m *dnsmessage.Message) {
			if qq.Type == dnsmessage.TypeA && strings.EqualFold(qq.Name.String(), "probe.test.") {
				asked.Add(1)
				m.Answers = []dnsmessage.Resource{dnsRR("probe.test", &dnsmessage.AResource{A: [4]byte{127, 0, 0, 1}})}
			}
		})
		if a == nil {
			http.Error(w, "bad query", http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(a)
	}))
	doh.TLS = &tls.Config{Certificates: []tls.Certificate{leaf}}
	doh.EnableHTTP2 = true
	doh.Config.ErrorLog = log.New(&tlsErrs, "", 0)
	doh.StartTLS()
	t.Cleanup(doh.Close)
	dohURL := "https+local://" + doh.Listener.Addr().String() + "/dns-query"

	// What the name leads to.
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "reached") }))
	t.Cleanup(target.Close)
	targetPort := target.Listener.Addr().(*net.TCPAddr).Port

	dir := t.TempDir()
	// The bundles as rayd writes them: rayd's pool with the test root in
	// its extra file (rayctl roots file), and the default pool.
	extra := rootstest.File(t, ca)
	withCA := roots.Build(roots.Settings{File: extra}, nil).Bundle()
	plain := roots.Build(roots.Settings{}, nil).Bundle()

	run := func(name string, env []string) (string, error) {
		t.Helper()
		socks := freePort(t)
		cfg := writeJSON(t, map[string]any{
			"log": map[string]string{"loglevel": "warning"},
			// As xrayFile renders it, with this DoH server for 1.1.1.1.
			"dns": map[string]any{"servers": []string{dohURL}, "queryStrategy": "UseIPv4"},
			"inbounds": []map[string]any{{"listen": "127.0.0.1", "port": socks, "protocol": "socks",
				"settings": map[string]any{"udp": false}}},
			"outbounds": []map[string]any{{"tag": "direct", "protocol": "freedom",
				// The fork's freedom refuses private targets but for a final
				// rule (render: the probe outbound).
				"settings": map[string]any{"finalRules": []map[string]any{{"action": "allow", "network": "tcp",
					"ip": []string{"127.0.0.1/32"}, "port": strconv.Itoa(targetPort)}}},
				"streamSettings": map[string]any{"sockopt": map[string]string{"domainStrategy": "UseIPv4"}}}},
		})
		cmd := exec.Command(bin, "run", "-c", cfg)
		// The environment of the unit only: none of the test's own.
		cmd.Env = append([]string{"PATH=" + os.Getenv("PATH"), "HOME=" + dir}, env...)
		var out syncLog
		cmd.Stdout, cmd.Stderr = &out, &out
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		defer func() { _ = cmd.Process.Kill(); _ = cmd.Wait() }()
		for i := 0; ; i++ {
			c, err := net.DialTimeout("tcp", "127.0.0.1:"+strconv.Itoa(socks), time.Second)
			if err == nil {
				c.Close()
				break
			}
			if i == 50 {
				t.Fatalf("%s: Xray does not listen: %v\n%s", name, err, out.String())
			}
			time.Sleep(100 * time.Millisecond)
		}
		proxy, _ := url.Parse("socks5h://127.0.0.1:" + strconv.Itoa(socks))
		hc := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxy)}, Timeout: 10 * time.Second}
		defer hc.CloseIdleConnections()
		resp, err := hc.Get(fmt.Sprintf("http://probe.test:%d/", targetPort))
		if err != nil {
			return out.String(), err
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		if string(b) != "reached" {
			return out.String(), fmt.Errorf("HTTP %d %q", resp.StatusCode, b)
		}
		return out.String(), nil
	}
	// write puts b in the tls-roots directory of the process whose
	// rendered directory is dir/name, as file.
	write := func(name, file string, b []byte) {
		d := filepath.Join(dir, name, render.TLSRootsDir)
		if err := os.MkdirAll(d, 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(d, file), b, 0o640); err != nil {
			t.Fatal(err)
		}
	}
	// The environment the unit and the supervisor give the process whose
	// rendered directory is dir/name (deploy.Build).
	unitEnv := func(name string) []string { return render.Paths{Rendered: dir}.TLSRootsEnv(name) }

	// The node's roots with the test root: resolved through the DoH server.
	write("with-ca", "roots.pem", withCA)
	if out, err := run("node's roots", unitEnv("with-ca")); err != nil || asked.Load() == 0 {
		t.Fatalf("with the roots that hold the DoH server's: %v, %d questions\n%s\nserver: %s", err, asked.Load(), out, tlsErrs.String())
	}
	t.Logf("node's roots: reached, %d questions", asked.Load())
	write("plain", "roots.pem", plain)
	// The default pool, with a full bundle beside it: a temporary file an
	// apply left when rayd stopped between its chmod and its rename
	// (live.stageFile), from before root narrowed the roots.
	write("stale", "roots.pem", plain)
	write("stale", ".tmp-stale", withCA)
	// No roots file yet: its directory alone.
	if err := os.MkdirAll(filepath.Join(dir, "none", render.TLSRootsDir), 0o750); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name string
		env  []string
	}{
		// rayd's default pool: the embedded list has no test root.
		{"embedded list", unitEnv("plain")},
		{"stale temporary file", unitEnv("stale")},
		// Nothing: not the image's store, nor x/crypto's bundle.
		{"no roots file", unitEnv("none")},
		// No SSL_CERT_FILE: the image's store, as before the roots were
		// rendered; it has no test root either.
		{"the image's store", nil},
	} {
		before, refusedBefore := asked.Load(), tlsErrs.count("bad certificate", "unknown certificate authority")
		out, err := run(c.name, c.env)
		if err == nil || asked.Load() != before {
			t.Errorf("%s: resolved through the DoH server (err %v, %d questions)\n%s", c.name, err, asked.Load()-before, out)
		}
		if tlsErrs.count("bad certificate", "unknown certificate authority") == refusedBefore {
			t.Errorf("%s: the DoH server saw no handshake refused\n%s\nserver: %s", c.name, out, tlsErrs.String())
		}
		t.Logf("%s: %v; the DoH server: %s", c.name, err, lastLine(tlsErrs.String()))
	}
}

// dohCA is a test root and a leaf under it for 127.0.0.1.
func dohCA(t *testing.T) (*x509.Certificate, tls.Certificate) {
	t.Helper()
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	caTmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "raycontrol test DoH root"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	ca, _ := x509.ParseCertificate(caDER)
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "127.0.0.1"},
		IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, &key.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	return ca, tls.Certificate{Certificate: [][]byte{der, caDER}, PrivateKey: key}
}

// lastLine is the last line of s.
func lastLine(s string) string {
	s = strings.TrimSpace(s)
	return s[strings.LastIndex(s, "\n")+1:]
}

// syncLog is a log several goroutines write to.
type syncLog struct {
	mu sync.Mutex
	b  strings.Builder
}

func (l *syncLog) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *syncLog) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

// count is the lines with any of subs.
func (l *syncLog) count(subs ...string) int {
	n := 0
	for _, line := range strings.Split(l.String(), "\n") {
		for _, s := range subs {
			if strings.Contains(line, s) {
				n++
				break
			}
		}
	}
	return n
}
