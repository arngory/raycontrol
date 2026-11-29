package xrayapi_test

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"

	"github.com/arngory/raycontrol/internal/doh"
	"github.com/arngory/raycontrol/internal/naive"
	"github.com/arngory/raycontrol/internal/nikoipc"
	"github.com/arngory/raycontrol/internal/probe"
	"github.com/arngory/raycontrol/internal/provision"
	"github.com/arngory/raycontrol/internal/render"
	"github.com/arngory/raycontrol/internal/site"
	"github.com/arngory/raycontrol/internal/store"
	"github.com/arngory/raycontrol/internal/sub"
	"github.com/arngory/raycontrol/internal/traffic"
	"github.com/arngory/raycontrol/internal/xrayapi"
)

// TestInnerWithXray runs the rendered inner config on a real Xray built from
// arngory/xray-core and manages its users through the API. Set XRAY_BIN.
func TestInnerWithXray(t *testing.T) {
	bin := os.Getenv("XRAY_BIN")
	if bin == "" {
		t.Skip("set XRAY_BIN to an Xray built from arngory/xray-core")
	}
	dir := t.TempDir()
	paths := render.Paths{Rendered: filepath.Join(dir, "rendered"), Run: filepath.Join(dir, "run")}
	for _, d := range []string{"inner", "inner-api"} {
		if err := os.MkdirAll(filepath.Join(paths.Run, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	seed := make([]byte, 64)
	rand.Read(seed)
	m := render.Model{
		Services: []render.Service{{
			Service: store.Service{ID: 1, Kind: "inner", Name: "inner", Enabled: true, Settings: "{}"},
			Secrets: map[string][]byte{provision.SecretMLKEMSeed: seed},
		}},
		Inner: map[int64]string{7: "6f1c2a3b-0000-4000-8000-000000000007"},
	}
	files, _, err := render.Render(m, paths)
	if err != nil {
		t.Fatal(err)
	}
	cfg := filepath.Join(dir, "xray.json")
	if err := os.WriteFile(cfg, files[0].Content, 0o600); err != nil {
		t.Fatal(err)
	}

	if out, err := exec.Command(bin, "run", "-test", "-c", cfg).CombinedOutput(); err != nil {
		t.Fatalf("xray -test: %v\n%s", err, out)
	}
	cmd := exec.Command(bin, "run", "-c", cfg)
	cmd.Stdout, cmd.Stderr = os.Stderr, os.Stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { cmd.Process.Kill(); cmd.Wait() }()

	api := paths.APISocket("inner")
	for i := 0; i < 50; i++ {
		if _, err := os.Stat(api); err == nil {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	c := xrayapi.Dial(api)

	users, err := c.VLESSUsers(ctx, render.InnerTag)
	if err != nil {
		t.Fatal(err)
	}
	if len(users) != 1 || users[store.CredentialName(7, m.Inner[7])] != m.Inner[7] {
		t.Fatalf("users from config: %v", users)
	}

	// Each credential under its own name.
	const rotated, fresh = "6f1c2a3b-0000-4000-8000-000000000077", "6f1c2a3b-0000-4000-8000-000000000008"
	want := map[string]string{store.CredentialName(7, rotated): rotated, store.CredentialName(8, fresh): fresh}
	added, removed, err := c.SyncVLESS(ctx, render.InnerTag, "", want)
	if err != nil {
		t.Fatal(err)
	}
	if added != 2 || removed != 1 {
		t.Fatalf("added %d removed %d", added, removed)
	}
	users, err = c.VLESSUsers(ctx, render.InnerTag)
	if err != nil {
		t.Fatal(err)
	}
	got, _ := json.Marshal(users)
	exp, _ := json.Marshal(want)
	if string(got) != string(exp) {
		t.Fatalf("after sync %s, want %s", got, exp)
	}
	if added, removed, err = c.SyncVLESS(ctx, render.InnerTag, "", want); err != nil || added+removed != 0 {
		t.Fatalf("second sync: +%d -%d %v", added, removed, err)
	}

	// A user added through the API gets through VLESS with ML-KEM-768.
	_, encryption, err := render.VLESSEncryption(seed)
	if err != nil {
		t.Fatal(err)
	}
	proxyThroughInner(t, bin, files[0].Content, encryption, fresh)
}

// proxyThroughInner runs a copy of the inner config on TCP (Xray clients
// cannot dial a unix socket) without the private-network block, and an Xray
// client in front of it, then fetches a local page through both.
func proxyThroughInner(t *testing.T, bin string, innerCfg []byte, encryption, id string) {
	var cfg map[string]any
	if err := json.Unmarshal(innerCfg, &cfg); err != nil {
		t.Fatal(err)
	}
	serverPort, socksPort := freePort(t), freePort(t)
	in := cfg["inbounds"].([]any)[0].(map[string]any)
	in["listen"], in["port"] = "127.0.0.1", serverPort
	settings := in["settings"].(map[string]any)
	settings["clients"] = []map[string]string{{"id": id, "email": "u8"}}
	delete(cfg, "api")
	delete(cfg, "dns")
	delete(cfg, "routing")
	// Xray's freedom also refuses private targets by default; allow the
	// loopback page for this test only.
	cfg["outbounds"] = []map[string]any{{"protocol": "freedom", "settings": map[string]any{
		"finalRules": []map[string]any{{"action": "allow", "ip": []string{"127.0.0.0/8"}}}}}}
	server := writeJSON(t, cfg)

	client := writeJSON(t, map[string]any{
		"log":      map[string]string{"loglevel": "warning"},
		"inbounds": []map[string]any{{"listen": "127.0.0.1", "port": socksPort, "protocol": "socks", "settings": map[string]any{"udp": false}}},
		"outbounds": []map[string]any{{"protocol": "vless", "settings": map[string]any{
			"vnext": []map[string]any{{"address": "127.0.0.1", "port": serverPort,
				"users": []map[string]string{{"id": id, "encryption": encryption}}}}}}},
	})
	for _, c := range []string{server, client} {
		cmd := exec.Command(bin, "run", "-c", c)
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { cmd.Process.Kill(); cmd.Wait() })
	}

	page := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, "through inner") }))
	defer page.Close()
	proxy, _ := url.Parse("socks5://127.0.0.1:" + strconv.Itoa(socksPort))
	hc := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxy)}, Timeout: 5 * time.Second}
	var lastErr error
	for i := 0; i < 30; i++ {
		resp, err := hc.Get(page.URL)
		if err == nil {
			body, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			if string(body) != "through inner" {
				t.Fatalf("body %q", body)
			}
			return
		}
		lastErr = err
		time.Sleep(200 * time.Millisecond)
	}
	t.Fatalf("no response through inner: %v", lastErr)
}

func freePort(t *testing.T) int {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port
}

func writeJSON(t *testing.T, v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	f := filepath.Join(t.TempDir(), "cfg.json")
	if err := os.WriteFile(f, b, 0o600); err != nil {
		t.Fatal(err)
	}
	return f
}

// TestRealityWithXray runs a rendered REALITY service on a real Xray: a
// client built from the subscription link gets through VLESS + REALITY +
// Vision with the ML-KEM-768 layer, a user added through the API with the
// Vision flow too, and a TLS client without credentials sees the target's
// certificate. The fallback limits slow a probe's large download from the
// target, not a client's, on the previous keys too. Set XRAY_BIN.
func TestRealityWithXray(t *testing.T) {
	bin := os.Getenv("XRAY_BIN")
	if bin == "" {
		t.Skip("set XRAY_BIN to an Xray built from arngory/xray-core")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	dir := t.TempDir()

	// The target answers everyone who is not a client: a TLS 1.3 site.
	targetCert := selfSignedCert(t, "target.test")
	target, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{targetCert}, NextProtos: []string{"h2", "http/1.1"}})
	if err != nil {
		t.Fatal(err)
	}
	defer target.Close()
	go http.Serve(target, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/big" {
			w.Write(make([]byte, bigBody))
			return
		}
		io.WriteString(w, "decoy")
	}))

	st, err := store.Open(ctx, filepath.Join(dir, "rayd.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if _, err := provision.Init(ctx, st, provision.Options{Host: "127.0.0.1"}); err != nil {
		t.Fatal(err)
	}
	port := freePort(t)
	settings := fmt.Sprintf(`{"target":%q,"sni":"target.test","ports":["tcp/%d"]}`, target.Addr().String(), port)
	svc, err := provision.CreateService(ctx, st, store.Service{Kind: "reality", Name: "reality", Enabled: true, Settings: settings})
	if err != nil {
		t.Fatal(err)
	}
	user, err := st.CreateUser(ctx, store.User{Name: "alice", Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.SetUserServices(ctx, "alice", []int64{svc.ID}); err != nil {
		t.Fatal(err)
	}
	m, err := render.Collect(ctx, st)
	if err != nil {
		t.Fatal(err)
	}
	m.FrontTCP = false // Xray on its own TCP port (R2-7)
	paths := render.Paths{Rendered: filepath.Join(dir, "rendered"), Run: filepath.Join(dir, "run")}
	if err := os.MkdirAll(filepath.Dir(paths.APISocket("reality")), 0o755); err != nil {
		t.Fatal(err)
	}
	files, _, err := render.Render(m, paths)
	if err != nil {
		t.Fatal(err)
	}
	var serverCfg map[string]any
	if err := json.Unmarshal(files[0].Content, &serverCfg); err != nil {
		t.Fatal(err)
	}
	// Loopback page: Xray's freedom refuses private targets by default.
	delete(serverCfg, "dns")
	delete(serverCfg, "routing")
	serverCfg["outbounds"] = []map[string]any{{"protocol": "freedom", "settings": map[string]any{
		"finalRules": []map[string]any{{"action": "allow", "ip": []string{"127.0.0.0/8"}}}}}}
	if os.Getenv("XRAY_DEBUG") != "" {
		serverCfg["log"] = map[string]string{"loglevel": "debug"}
		in := serverCfg["inbounds"].([]any)[0].(map[string]any)
		in["streamSettings"].(map[string]any)["realitySettings"].(map[string]any)["show"] = true
	}
	server := writeJSON(t, serverCfg)
	if out, err := exec.Command(bin, "run", "-test", "-c", server).CombinedOutput(); err != nil {
		t.Fatalf("xray -test: %v\n%s", err, out)
	}
	stopServer := runXray(t, bin, server)

	link, err := sub.RealityLink(m, m.Services[slices.IndexFunc(m.Services, func(s render.Service) bool { return s.Kind == "reality" })], user.ID)
	if err != nil {
		t.Fatal(err)
	}
	page := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/big" {
			w.Write(make([]byte, bigBody))
			return
		}
		io.WriteString(w, "through reality")
	}))
	defer page.Close()
	fetchThroughLink(t, bin, link, "", page.URL)

	// A user added through the API, with the Vision flow.
	api := paths.APISocket("reality")
	waitFile(t, api)
	newID := "6f1c2a3b-0000-4000-8000-000000000009"
	want := map[string]string{store.CredentialName(user.ID, m.Creds[svc.ID][user.ID]): m.Creds[svc.ID][user.ID], "u9": newID}
	if added, removed, err := xrayapi.Dial(api).SyncVLESS(ctx, render.RealityTag, render.RealityFlow, want); err != nil || added != 1 || removed != 0 {
		t.Fatalf("sync: +%d -%d %v", added, removed, err)
	}
	fetchThroughLink(t, bin, link, newID, page.URL)

	// No credentials: the REALITY port shows the target's certificate.
	conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second}, "tcp", "127.0.0.1:"+strconv.Itoa(port),
		&tls.Config{ServerName: "target.test", InsecureSkipVerify: true}) //nolint:gosec // looking at the certificate
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if got := conn.ConnectionState().PeerCertificates[0].Raw; !bytes.Equal(got, targetCert.Certificate[0]) {
		t.Fatal("a probe without credentials does not get the target's certificate")
	}
	// The fallback limits: past 8 MiB and the 1 MiB burst, 512 KiB/s.
	if d := fallbackDownload(t, port); d < 4*time.Second {
		t.Fatalf("a probe's %d MiB from the target in %v: not throttled", bigBody>>20, d)
	}

	// The keys rotate under the same name (a foreign target, R4-7). For the
	// grace period the previous keys get in through the current inbound's
	// target (R4-19), users synced on both inbounds; then only the new ones.
	day := 24 * time.Hour
	e := provision.RealityEpoch{Period: 90 * day, Lead: 3 * day, Prepare: day, Grace: 2 * day}
	restart := func(at time.Time) {
		t.Helper()
		if n, err := provision.RotateReality(ctx, st, at, e, nil, nil); err != nil || n != 1 {
			t.Fatalf("rotate at %v: %d %v", at, n, err)
		}
		if m, err = render.Collect(ctx, st); err != nil {
			t.Fatal(err)
		}
		m.FrontTCP = false
		files, _, err := render.Render(m, paths)
		if err != nil {
			t.Fatal(err)
		}
		serverCfg = nil
		json.Unmarshal(files[0].Content, &serverCfg)
		delete(serverCfg, "dns")
		delete(serverCfg, "routing")
		serverCfg["outbounds"] = []map[string]any{{"protocol": "freedom", "settings": map[string]any{
			"finalRules": []map[string]any{{"action": "allow", "ip": []string{"127.0.0.0/8"}}}}}}
		stopServer()
		os.Remove(api)
		os.Remove(filepath.Join(paths.Run, "reality", render.RealityPrevTag+".sock"))
		os.MkdirAll(filepath.Join(paths.Run, "reality"), 0o755)
		stopServer = runXray(t, bin, writeJSON(t, serverCfg))
		waitFile(t, api)
	}
	restart(svc.CreatedAt.Add(87 * day)) // published, nothing changes for Xray yet
	restart(svc.CreatedAt.Add(90 * day)) // switched
	if tags := render.XrayTags(m.Services[slices.IndexFunc(m.Services, func(s render.Service) bool { return s.Kind == "reality" })]); len(tags) != 2 {
		t.Fatalf("tags during the grace period: %v", tags)
	}
	newLink, err := sub.RealityLink(m, m.Services[slices.IndexFunc(m.Services, func(s render.Service) bool { return s.Kind == "reality" })], user.ID)
	if err != nil || newLink == link {
		t.Fatalf("new link: %v", err)
	}
	fetchThroughLink(t, bin, newLink, "", page.URL)
	fetchThroughLink(t, bin, link, "", page.URL)
	// A client on the previous keys goes through the current inbound's
	// fallback for its whole session: no limits there.
	if d := downloadThroughLink(t, bin, link, page.URL+"/big"); d >= 4*time.Second {
		t.Fatalf("%d MiB on the previous keys in %v: throttled", bigBody>>20, d)
	}
	for _, tag := range []string{render.RealityTag, render.RealityPrevTag} {
		if added, _, err := xrayapi.Dial(api).SyncVLESS(ctx, tag, render.RealityFlow, want); err != nil || added != 1 {
			t.Fatalf("sync %s: +%d %v", tag, added, err)
		}
	}
	fetchThroughLink(t, bin, link, newID, page.URL)
	fetchThroughLink(t, bin, newLink, newID, page.URL)
	probeConn, err := tls.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second}, "tcp", "127.0.0.1:"+strconv.Itoa(port),
		&tls.Config{ServerName: "target.test", InsecureSkipVerify: true}) //nolint:gosec // looking at the certificate
	if err != nil {
		t.Fatal(err)
	}
	if got := probeConn.ConnectionState().PeerCertificates[0].Raw; !bytes.Equal(got, targetCert.Certificate[0]) {
		t.Fatal("through the chain a probe does not get the target's certificate")
	}
	probeConn.Close()
	// The previous keys' inbound, which hands the target, has the limits.
	if d := fallbackDownload(t, port); d < 4*time.Second {
		t.Fatalf("a probe's %d MiB through the chain in %v: not throttled", bigBody>>20, d)
	}

	restart(svc.CreatedAt.Add(92 * day)) // the grace period is over
	fetchThroughLink(t, bin, newLink, "", page.URL)
	if err := tryThroughLink(t, bin, link, "", page.URL, 3); err == nil {
		t.Fatal("the previous keys still work after the grace period")
	}
}

// bigBody is what the large downloads take: past REALITY's fallback
// allowance (8 MiB and a 1 MiB burst), about 6 s more at 512 KiB/s.
const bigBody = 12 << 20

// fallbackDownload fetches bigBody from the target through REALITY's port
// without credentials and returns how long it took.
func fallbackDownload(t *testing.T, port int) time.Duration {
	t.Helper()
	start := time.Now()
	conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second}, "tcp", "127.0.0.1:"+strconv.Itoa(port),
		&tls.Config{ServerName: "target.test", InsecureSkipVerify: true}) //nolint:gosec // a probe, not a client
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(30 * time.Second))
	io.WriteString(conn, "GET /big HTTP/1.1\r\nHost: target.test\r\nConnection: close\r\n\r\n")
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatal(err)
	}
	n, err := io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	if err != nil || n != bigBody {
		t.Fatalf("fallback download: %d bytes, %v", n, err)
	}
	d := time.Since(start)
	t.Logf("a probe's %d MiB from the target: %v", bigBody>>20, d)
	return d
}

// downloadThroughLink fetches bigBody from page through a client of link
// and returns how long it took, once the client gets through.
func downloadThroughLink(t *testing.T, bin, link, page string) time.Duration {
	t.Helper()
	socksPort, stop := realitySocks(t, bin, link, "")
	defer stop()
	proxy, _ := url.Parse("socks5://127.0.0.1:" + strconv.Itoa(socksPort))
	hc := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxy)}, Timeout: 30 * time.Second}
	var lastErr error
	for i := 0; i < 30; i++ {
		start := time.Now()
		resp, err := hc.Get(page)
		if err != nil {
			lastErr = err
			time.Sleep(200 * time.Millisecond)
			continue
		}
		n, err := io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		if err != nil || n != bigBody {
			t.Fatalf("download through REALITY: %d bytes, %v", n, err)
		}
		d := time.Since(start)
		t.Logf("%d MiB through REALITY: %v", bigBody>>20, d)
		return d
	}
	t.Fatalf("no response through REALITY: %v", lastErr)
	return 0
}

// fetchThroughLink runs an Xray client built from a share link (id replaces
// the link's UUID if set) and fetches page through it.
func fetchThroughLink(t *testing.T, bin, link, id, page string) {
	t.Helper()
	if err := tryThroughLink(t, bin, link, id, page, 30); err != nil {
		t.Fatalf("no response through REALITY: %v", err)
	}
}

// tryThroughLink is fetchThroughLink returning the last error after tries.
func tryThroughLink(t *testing.T, bin, link, id, page string, tries int) error {
	t.Helper()
	socksPort, stop := realitySocks(t, bin, link, id)
	defer stop()
	proxy, _ := url.Parse("socks5://127.0.0.1:" + strconv.Itoa(socksPort))
	hc := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxy)}, Timeout: 5 * time.Second}
	var lastErr error
	for i := 0; i < tries; i++ {
		resp, err := hc.Get(page)
		if err == nil {
			body, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			if string(body) != "through reality" {
				return fmt.Errorf("body %q", body)
			}
			return nil
		}
		lastErr = err
		time.Sleep(200 * time.Millisecond)
	}
	return lastErr
}

// realitySocks runs an Xray client of a REALITY link behind a SOCKS port.
func realitySocks(t *testing.T, bin, link, id string) (int, func()) {
	t.Helper()
	u, err := url.Parse(link)
	if err != nil {
		t.Fatal(err)
	}
	q := u.Query()
	port, _ := strconv.Atoi(u.Port())
	if id == "" {
		id = u.User.Username()
	}
	socksPort := freePort(t)
	level := "warning"
	if os.Getenv("XRAY_DEBUG") != "" {
		level = "debug"
	}
	client := writeJSON(t, map[string]any{
		"log":      map[string]string{"loglevel": level},
		"inbounds": []map[string]any{{"listen": "127.0.0.1", "port": socksPort, "protocol": "socks", "settings": map[string]any{"udp": false}}},
		"outbounds": []map[string]any{{
			"protocol": "vless",
			"settings": map[string]any{"vnext": []map[string]any{{"address": u.Hostname(), "port": port,
				"users": []map[string]string{{"id": id, "encryption": q.Get("encryption"), "flow": q.Get("flow")}}}}},
			"streamSettings": map[string]any{
				"network": q.Get("type"), "security": q.Get("security"),
				"realitySettings": map[string]any{"serverName": q.Get("sni"), "fingerprint": q.Get("fp"),
					"publicKey": q.Get("pbk"), "shortId": q.Get("sid"), "mldsa65Verify": q.Get("pqv"),
					"show": os.Getenv("XRAY_DEBUG") != ""},
			},
		}},
	})
	return socksPort, runXray(t, bin, client)
}

func runXray(t *testing.T, bin, cfg string) (stop func()) {
	t.Helper()
	cmd := exec.Command(bin, "run", "-c", cfg)
	cmd.Stdout, cmd.Stderr = os.Stderr, os.Stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	var once sync.Once
	stop = func() { once.Do(func() { cmd.Process.Kill(); cmd.Wait() }) }
	t.Cleanup(stop)
	return stop
}

func waitFile(t *testing.T, path string) {
	t.Helper()
	for i := 0; i < 50; i++ {
		if _, err := os.Stat(path); err == nil {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatalf("%s did not appear", path)
}

func selfSignedCert(t *testing.T, name string) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	// REALITY pads its own certificate (with the ML-DSA-65 signature, about
	// 3.5 KB) to the length of the target's: real sites send chains of a few
	// KB, so the test target gets a padded certificate of that size.
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name}, DNSNames: []string{name},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		ExtraExtensions: []pkix.Extension{{Id: asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 32473, 1}, Value: make([]byte, 4096)}}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

// TestRealitySelfStealWithXray: REALITY with the node's own decoy site as
// target, as rendered for a node with a domain. The site runs on its unix
// socket with a chain long enough for ML-DSA-65; a client from the link gets
// through, a probe without credentials gets the site. DoH and naive share
// the front, h2 and h3; naive under its next name before its switch and
// under the previous one after it (R4-42).
func TestRealitySelfStealWithXray(t *testing.T) {
	bin := os.Getenv("XRAY_BIN")
	if bin == "" {
		t.Skip("set XRAY_BIN to an Xray built from arngory/xray-core")
	}
	// TCP 443 goes through the niko-server front (tcpmux, R2-15).
	niko := os.Getenv("NIKO_SERVER_BIN")
	if niko == "" {
		t.Skip("set NIKO_SERVER_BIN to niko-server v0.2 or later (tcpmux)")
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	dir := t.TempDir()
	st, err := store.Open(ctx, filepath.Join(dir, "rayd.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if _, err := provision.Init(ctx, st, provision.Options{Host: "127.0.0.1", Domain: "example.com"}); err != nil {
		t.Fatal(err)
	}
	port := freePort(t)
	svc, err := provision.CreateService(ctx, st, store.Service{Kind: "reality", Name: "reality", Enabled: true,
		Settings: fmt.Sprintf(`{"ports":["tcp/%d"]}`, port)})
	if err != nil {
		t.Fatal(err)
	}
	// DoH behind REALITY's port, passed on by the site (R3-2).
	dohSvc, err := provision.CreateService(ctx, st, store.Service{Kind: "doh", Name: "doh", Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	var dohName struct{ SNI string }
	json.Unmarshal([]byte(dohSvc.Settings), &dohName)
	// naive the same way (R2-14).
	naiveSvc, err := provision.CreateService(ctx, st, store.Service{Kind: "naive", Name: "naive", Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	var naiveName struct{ SNI string }
	json.Unmarshal([]byte(naiveSvc.Settings), &naiveName)
	siteSvc, err := st.ServiceByName(ctx, "site")
	if err != nil {
		t.Fatal(err)
	}
	name := provision.SiteName(siteSvc)

	// Key rotation (R4-7), prepared before the certificate so that it covers
	// the next name too, as the manager does it: new keys and a new name of
	// the node's own domain.
	day := 24 * time.Hour
	epoch := provision.RealityEpoch{Period: 90 * day, Lead: 3 * day, Prepare: day, Grace: 2 * day}
	resolves := func(context.Context, string) error { return nil }
	// A certificate of listed names: the name moves at a scheduled switch
	// with rotate_sni on only (R4-42).
	if _, err := provision.SetServiceOption(ctx, st, "reality", "rotate_sni", "on"); err != nil {
		t.Fatal(err)
	}
	if n, err := provision.RotateReality(ctx, st, svc.CreatedAt.Add(86*day), epoch, resolves, nil); err != nil || n != 1 {
		t.Fatalf("prepare: %d %v", n, err)
	}
	prepared, _ := st.ServiceByName(ctx, "reality")
	nextName := provision.ParseRealityState(prepared).SNINext

	// The certificate the manager would get: a chain long enough for REALITY.
	rootKey, _ := rsa.GenerateKey(rand.Reader, 4096)
	interKey, _ := rsa.GenerateKey(rand.Reader, 4096)
	leafKey, _ := rsa.GenerateKey(rand.Reader, 4096)
	mk := func(cn string, isCA bool, dns []string, pub any, parent *x509.Certificate, signer any) *x509.Certificate {
		tmpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: cn}, DNSNames: dns,
			NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: isCA, BasicConstraintsValid: true}
		if isCA {
			tmpl.KeyUsage = x509.KeyUsageCertSign
		}
		if parent == nil {
			parent = tmpl
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, pub, signer)
		if err != nil {
			t.Fatal(err)
		}
		c, _ := x509.ParseCertificate(der)
		return c
	}
	root := mk("Test Root", true, nil, &rootKey.PublicKey, nil, rootKey)
	inter := mk("Test Intermediate", true, nil, &interKey.PublicKey, root, rootKey)
	// naive's next name too (R4-42): the front routes it ahead.
	naiveFirst := provision.ParseNaiveState(naiveSvc)
	leaf := mk(name, false, []string{name, nextName, dohName.SNI, naiveName.SNI, naiveFirst.SNINext}, &leafKey.PublicKey, inter, interKey)
	var chainPEM bytes.Buffer
	for _, c := range []*x509.Certificate{leaf, inter, root} {
		pem.Encode(&chainPEM, &pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})
	}
	keyDER, _ := x509.MarshalPKCS8PrivateKey(leafKey)
	st.SetServiceSecret(ctx, siteSvc.ID, provision.SecretTLSKey, keyDER)
	st.SetServiceSecret(ctx, siteSvc.ID, provision.SecretTLSChain, chainPEM.Bytes())
	if n, err := provision.RotateReality(ctx, st, svc.CreatedAt.Add(86*day+time.Minute), epoch, resolves, nil); err != nil || n != 1 {
		t.Fatalf("publish: %d %v", n, err)
	}

	user, _ := st.CreateUser(ctx, store.User{Name: "alice", Enabled: true})
	st.SetUserServices(ctx, "alice", []int64{svc.ID, dohSvc.ID, naiveSvc.ID})
	m, err := render.Collect(ctx, st)
	if err != nil {
		t.Fatal(err)
	}
	paths := render.Paths{Rendered: filepath.Join(dir, "rendered"), Run: filepath.Join(dir, "run")}
	for _, d := range []string{filepath.Dir(paths.APISocket("reality")), filepath.Dir(paths.SiteSocket("site")),
		filepath.Join(paths.Run, "reality"), paths.FrontDir("reality"), filepath.Dir(paths.DoHSocket("doh")), filepath.Dir(paths.NaiveSocket("naive"))} {
		os.MkdirAll(d, 0o755)
	}
	files, skipped, err := render.Render(m, paths)
	if err != nil || len(skipped) != 0 {
		t.Fatalf("render: %v, skipped %v", err, skipped)
	}
	var serverCfg map[string]any
	for _, f := range files {
		os.MkdirAll(filepath.Dir(f.Path), 0o755)
		os.WriteFile(f.Path, f.Content, 0o644)
		if f.Service == "reality" {
			json.Unmarshal(f.Content, &serverCfg)
		}
	}

	// The site, as rayd site runs it.
	siteDir := filepath.Join(paths.Rendered, "site")
	chain, _ := os.ReadFile(filepath.Join(siteDir, render.SiteChain))
	key, _ := os.ReadFile(filepath.Join(siteDir, render.SiteKey))
	roots := x509.NewCertPool()
	roots.AddCert(root)
	cert, err := site.LoadCertificate(chain, key, provision.RealityChainMin(), roots)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("unix", paths.SiteSocket("site"))
	if err != nil {
		t.Fatal(err)
	}
	// As rayd site runs it: the default answer, 404 to everything.
	handler, err := site.Responder(provision.SiteAnswer(siteSvc), filepath.Join(siteDir, render.SiteRoot))
	if err != nil {
		t.Fatal(err)
	}
	go site.Serve(ctx, ln, handler, cert, slog.New(slog.NewTextHandler(io.Discard, nil)))

	// The sockets the front passes DoH and naive connections to, before the
	// front, as on a node (rayd and the naive unit come first).
	quiet := slog.New(slog.DiscardHandler)
	dl, err := nikoipc.ListenFD(paths.DoHSocket("doh"), os.Getuid(), quiet)
	if err != nil {
		t.Fatal(err)
	}
	nl, err := nikoipc.ListenFD(paths.NaiveSocket("naive"), os.Getuid(), quiet)
	if err != nil {
		t.Fatal(err)
	}
	// Their QUIC sides (DoH3, naive-quic, R3-5): datagrams from the front.
	dl3, err := nikoipc.ListenPacket(paths.DoH3Socket("doh"), os.Getuid(), quiet)
	if err != nil {
		t.Fatal(err)
	}
	nl3, err := nikoipc.ListenPacket(paths.NaiveQUICSocket("naive"), os.Getuid(), quiet)
	if err != nil {
		t.Fatal(err)
	}
	// The front as rendered, on the test's port and with the test's UID for
	// every backend.
	stopFront := runFront(t, niko, filepath.Join(paths.Rendered, "front", "front.json"), port)

	delete(serverCfg, "dns")
	delete(serverCfg, "routing")
	serverCfg["outbounds"] = []map[string]any{{"protocol": "freedom", "settings": map[string]any{
		"finalRules": []map[string]any{{"action": "allow", "ip": []string{"127.0.0.0/8"}}}}}}
	server := writeJSON(t, serverCfg)
	if out, err := exec.Command(bin, "run", "-test", "-c", server).CombinedOutput(); err != nil {
		t.Fatalf("xray -test: %v\n%s", err, out)
	}
	stopServer := runXray(t, bin, server)

	link, err := sub.RealityLink(m, m.Services[slices.IndexFunc(m.Services, func(s render.Service) bool { return s.Kind == "reality" })], user.ID)
	if err != nil {
		t.Fatal(err)
	}
	// Links say TCP 443; the test's front is on another port.
	onPort := func(link string) string { return strings.Replace(link, ":443?", ":"+strconv.Itoa(port)+"?", 1) }
	link = onPort(link)
	page := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, "through reality") }))
	defer page.Close()
	fetchThroughLink(t, bin, link, "", page.URL)

	// A probe without credentials: the site's certificate and its pages.
	probe := func(name string) {
		t.Helper()
		hc := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{
			DialTLSContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return tls.Dial("tcp", "127.0.0.1:"+strconv.Itoa(port), &tls.Config{ServerName: name, RootCAs: roots, NextProtos: []string{"h2"}})
			},
			ForceAttemptHTTP2: true,
		}}
		resp, err := hc.Get("https://" + name + "/about.html")
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		// A real certificate for the name, and nothing else: 404, no body.
		if resp.StatusCode != 404 || resp.ProtoMajor != 2 || len(body) != 0 ||
			!bytes.Equal(resp.TLS.PeerCertificates[0].Raw, leaf.Raw) {
			t.Fatalf("probe %s: %s %s\n%s", name, resp.Status, resp.Proto, body)
		}
	}
	probe(name)

	// DoH through REALITY's port: REALITY hands the site what is not its
	// own, the site passes the DoH name on to rayd's endpoint.
	answer := bytes.Repeat([]byte{7}, 40)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.Write(answer) }))
	defer upstream.Close()
	token := m.Creds[dohSvc.ID][user.ID]
	dohSrv := &http.Server{Handler: &doh.Handler{Upstreams: []string{upstream.URL},
		Tokens: func(context.Context) (map[string]bool, error) { return map[string]bool{token: true}, nil }},
		TLSConfig: &tls.Config{MinVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{tls.X25519MLKEM768},
			Certificates: []tls.Certificate{cert}, NextProtos: []string{"h2"}}}
	go dohSrv.ServeTLS(dl, "", "")
	defer dohSrv.Close()
	dc := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{
		DialTLSContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return tls.Dial("tcp", "127.0.0.1:"+strconv.Itoa(port), &tls.Config{ServerName: dohName.SNI, RootCAs: roots, NextProtos: []string{"h2"}})
		},
		ForceAttemptHTTP2: true,
	}}
	dohLink := sub.DoHLink(m, m.Services[slices.IndexFunc(m.Services, func(s render.Service) bool { return s.ID == dohSvc.ID })], token)
	u, _ := url.Parse(dohLink)
	resp, err := dc.Get("https://" + u.Host + u.Path + "?dns=" + base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{1}, 20)))
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || !bytes.Equal(body, answer) || resp.ProtoMajor != 2 {
		t.Fatalf("DoH through REALITY: %s %s %q", resp.Status, resp.Proto, body)
	}

	// naive on the same port: the front passes the name's sockets to the
	// naive process, which takes an authenticated CONNECT with padding.
	var direct net.Dialer // the test's page is on loopback, which the node refuses
	naiveSrv := &http.Server{Handler: &naive.Server{Users: &naive.Users{Path: filepath.Join(paths.Rendered, "naive", render.NaiveUsers)},
		Answer: handler, Dial: direct.DialContext, Log: slog.New(slog.DiscardHandler)},
		TLSConfig: &tls.Config{MinVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{tls.X25519MLKEM768},
			Certificates: []tls.Certificate{cert}, NextProtos: []string{"h2"}}}
	go naiveSrv.ServeTLS(nl, "", "")
	defer naiveSrv.Close()
	naiveLink, _ := url.Parse(sub.NaiveLink(m, m.Services[slices.IndexFunc(m.Services, func(s render.Service) bool { return s.ID == naiveSvc.ID })], m.Creds[naiveSvc.ID][user.ID]))
	password, _ := naiveLink.User.Password()
	if naiveLink.Scheme != "naive+https" || naiveLink.Hostname() != m.Host || naiveLink.Query().Get("sni") != naiveName.SNI || password == "" {
		t.Fatalf("naive link %s", naiveLink.Redacted())
	}
	nt := &http.Transport{ForceAttemptHTTP2: true, DialTLSContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return tls.Dial("tcp", "127.0.0.1:"+strconv.Itoa(port), &tls.Config{ServerName: naiveName.SNI, RootCAs: roots, NextProtos: []string{"h2"},
			CurvePreferences: []tls.CurveID{tls.X25519MLKEM768}})
	}}
	defer nt.CloseIdleConnections()
	pr, pw := io.Pipe()
	req, _ := http.NewRequest(http.MethodConnect, "https://"+naiveName.SNI, pr)
	req.Host = page.Listener.Addr().String()
	req.Header.Set("Padding", naive.PaddingHeader())
	req.Header.Set("Proxy-Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(naiveLink.User.String())))
	resp, err = nt.RoundTrip(req)
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("naive CONNECT through REALITY: %v %v", resp, err)
	}
	tunnel := naive.ClientStream(resp.Body, pw)
	fmt.Fprintf(tunnel, "GET / HTTP/1.1\r\nHost: page\r\nConnection: close\r\n\r\n")
	got, _ := io.ReadAll(io.LimitReader(tunnel, 4096))
	pw.Close()
	resp.Body.Close()
	if !bytes.Contains(got, []byte("through reality")) {
		t.Fatalf("naive through REALITY: %q", got)
	}

	// The same names over QUIC through the front's UDP side: DoH3 and
	// naive-quic, as rayd serves them (serveHTTP3).
	h3 := func(pc net.PacketConn, h http.Handler) {
		ln, err := quic.ListenEarly(pc, http3.ConfigureTLSConfig(&tls.Config{MinVersion: tls.VersionTLS13,
			CurvePreferences: []tls.CurveID{tls.X25519MLKEM768}, Certificates: []tls.Certificate{cert}}), nil)
		if err != nil {
			t.Fatal(err)
		}
		srv := &http3.Server{Handler: h}
		t.Cleanup(func() { srv.Close(); ln.Close() })
		go srv.ServeListener(ln)
	}
	h3(dl3, dohSrv.Handler)
	h3(nl3, naiveSrv.Handler)
	h3client := &http3.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, CurvePreferences: []tls.CurveID{tls.X25519MLKEM768}},
		Dial: func(ctx context.Context, _ string, tlsCfg *tls.Config, cfg *quic.Config) (*quic.Conn, error) {
			return quic.DialAddrEarly(ctx, "127.0.0.1:"+strconv.Itoa(port), tlsCfg, cfg)
		}}
	defer h3client.Close()
	resp, err = (&http.Client{Transport: h3client, Timeout: 5 * time.Second}).Get("https://" + u.Host + u.Path + "?dns=" + base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{1}, 20)))
	if err != nil {
		t.Fatalf("DoH3: %v", err)
	}
	body, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || !bytes.Equal(body, answer) || resp.ProtoMajor != 3 {
		t.Fatalf("DoH3 through the front: %s %s %q", resp.Status, resp.Proto, body)
	}
	pr3, pw3 := io.Pipe()
	req3, _ := http.NewRequest(http.MethodConnect, "https://"+naiveName.SNI, pr3)
	req3.Host = page.Listener.Addr().String()
	req3.Header.Set("Padding", naive.PaddingHeader())
	req3.Header.Set("Proxy-Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(naiveLink.User.String())))
	resp3, err := h3client.RoundTrip(req3)
	if err != nil || resp3.StatusCode != 200 {
		t.Fatalf("naive-quic CONNECT: %v %v", resp3, err)
	}
	tunnel3 := naive.ClientStream(resp3.Body, pw3)
	fmt.Fprintf(tunnel3, "GET / HTTP/1.1\r\nHost: page\r\nConnection: close\r\n\r\n")
	got3, _ := io.ReadAll(io.LimitReader(tunnel3, 4096))
	pw3.Close()
	resp3.Body.Close()
	if !bytes.Contains(got3, []byte("through reality")) {
		t.Fatalf("naive-quic through the front: %q", got3)
	}

	// The switch: the subscription had the next link; the node renders the
	// next keys and name, the site follows the name.
	profiles, err := sub.Profiles(m, m.Users[0])
	if err != nil || profiles[0].Next == nil {
		t.Fatalf("no next in the subscription: %v", err)
	}
	// Re-render after a rotation step and restart REALITY and the front, as
	// rayd and the units do on a node.
	restart := func(at time.Time) {
		t.Helper()
		if n, err := provision.RotateReality(ctx, st, at, epoch, resolves, nil); err != nil || n != 1 {
			t.Fatalf("rotate at %v: %d %v", at, n, err)
		}
		if m, err = render.Collect(ctx, st); err != nil {
			t.Fatal(err)
		}
		if files, skipped, err = render.Render(m, paths); err != nil || len(skipped) != 0 {
			t.Fatalf("render: %v, skipped %v", err, skipped)
		}
		serverCfg = nil
		for _, f := range files {
			os.WriteFile(f.Path, f.Content, 0o644)
			if f.Service == "reality" {
				json.Unmarshal(f.Content, &serverCfg)
			}
		}
		stopServer()
		for _, sock := range []string{paths.APISocket("reality"), paths.FrontSocket("reality", "reality"),
			filepath.Join(paths.Run, "reality", render.RealityPrevTag+".sock")} {
			os.Remove(sock)
		}
		// The front's route follows the new name: it restarts, as on a node.
		stopFront()
		stopFront = runFront(t, niko, filepath.Join(paths.Rendered, "front", "front.json"), port)
		delete(serverCfg, "dns")
		delete(serverCfg, "routing")
		serverCfg["outbounds"] = []map[string]any{{"protocol": "freedom", "settings": map[string]any{
			"finalRules": []map[string]any{{"action": "allow", "ip": []string{"127.0.0.0/8"}}}}}}
		stopServer = runXray(t, bin, writeJSON(t, serverCfg))
	}
	restart(svc.CreatedAt.Add(90 * day))
	if ins, _ := serverCfg["inbounds"].([]any); len(ins) != 2 {
		t.Fatalf("inbounds during the grace period: %d", len(ins))
	}

	newLink, err := sub.RealityLink(m, m.Services[slices.IndexFunc(m.Services, func(s render.Service) bool { return s.Kind == "reality" })], user.ID)
	if err != nil {
		t.Fatal(err)
	}
	if newLink != profiles[0].Next.Link || !strings.Contains(newLink, "sni="+nextName) {
		t.Fatalf("after the switch:\n%s\nnext was\n%s", newLink, profiles[0].Next.Link)
	}
	newLink = onPort(newLink)
	fetchThroughLink(t, bin, newLink, "", page.URL)
	// The previous keys and name still get in for the grace period (R4-19),
	// through the current inbound's target; probes under either name meet
	// the site.
	fetchThroughLink(t, bin, link, "", page.URL)
	probe(nextName)
	probe(name)

	// After the grace period only the current keys work.
	restart(svc.CreatedAt.Add(92 * day))
	if ins, _ := serverCfg["inbounds"].([]any); len(ins) != 1 {
		t.Fatalf("inbounds after the grace period: %d", len(ins))
	}
	fetchThroughLink(t, bin, newLink, "", page.URL)
	if err := tryThroughLink(t, bin, link, "", page.URL, 3); err == nil {
		t.Fatal("the previous keys still work after the grace period")
	}
	probe(nextName)

	// naive's name (R4-42), over h2 and h3 through the front: its next name
	// is routed from the start (a client that takes next early, up to 2
	// minutes before its time, gets through), and after the switch the
	// name before still is, until the switch after.
	naiveVia := func(sni string) {
		t.Helper()
		auth := "Basic " + base64.StdEncoding.EncodeToString([]byte(naiveLink.User.String()))
		h2 := &http.Transport{ForceAttemptHTTP2: true, DialTLSContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return tls.Dial("tcp", "127.0.0.1:"+strconv.Itoa(port), &tls.Config{ServerName: sni, RootCAs: roots, NextProtos: []string{"h2"},
				CurvePreferences: []tls.CurveID{tls.X25519MLKEM768}})
		}}
		defer h2.CloseIdleConnections()
		h3 := &http3.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, CurvePreferences: []tls.CurveID{tls.X25519MLKEM768}},
			Dial: func(ctx context.Context, _ string, tlsCfg *tls.Config, cfg *quic.Config) (*quic.Conn, error) {
				return quic.DialAddrEarly(ctx, "127.0.0.1:"+strconv.Itoa(port), tlsCfg, cfg)
			}}
		defer h3.Close()
		for _, rt := range []http.RoundTripper{h2, h3} {
			pr, pw := io.Pipe()
			req, _ := http.NewRequest(http.MethodConnect, "https://"+sni, pr)
			req.Host = page.Listener.Addr().String()
			req.Header.Set("Padding", naive.PaddingHeader())
			req.Header.Set("Proxy-Authorization", auth)
			resp, err := rt.RoundTrip(req)
			if err != nil || resp.StatusCode != 200 {
				t.Fatalf("naive CONNECT under %s (%T): %v %v", sni, rt, resp, err)
			}
			tunnel := naive.ClientStream(resp.Body, pw)
			fmt.Fprintf(tunnel, "GET / HTTP/1.1\r\nHost: page\r\nConnection: close\r\n\r\n")
			got, _ := io.ReadAll(io.LimitReader(tunnel, 4096))
			pw.Close()
			resp.Body.Close()
			if !bytes.Contains(got, []byte("through reality")) {
				t.Fatalf("naive under %s (%T): %q", sni, rt, got)
			}
		}
	}
	naiveVia(naiveFirst.SNI)
	naiveVia(naiveFirst.SNINext)
	at := svc.CreatedAt.Add(93 * day)
	if err := provision.RequestRotation(ctx, st, "naive", at, epoch.Lead, true); err != nil {
		t.Fatal(err)
	}
	if n, err := provision.RotateReality(ctx, st, at, epoch, resolves, nil); err != nil || n != 1 {
		t.Fatalf("naive's switch: %d %v", n, err)
	}
	if m, err = render.Collect(ctx, st); err != nil {
		t.Fatal(err)
	}
	if files, skipped, err = render.Render(m, paths); err != nil || len(skipped) != 0 {
		t.Fatalf("render: %v, skipped %v", err, skipped)
	}
	for _, f := range files {
		os.WriteFile(f.Path, f.Content, 0o644)
	}
	stopFront()
	stopFront = runFront(t, niko, filepath.Join(paths.Rendered, "front", "front.json"), port)
	switched := provision.ParseNaiveState(m.Services[slices.IndexFunc(m.Services, func(s render.Service) bool { return s.ID == naiveSvc.ID })].Service)
	if switched.SNI != naiveFirst.SNINext || switched.SNIPrev != naiveFirst.SNI {
		t.Fatalf("naive after its switch: %+v", switched)
	}
	naiveVia(switched.SNI)
	naiveVia(switched.SNIPrev)
}

// runFront starts the niko-server front from a rendered config, listening
// on the test's TCP port, every backend expected under the test's UID.
func runFront(t *testing.T, niko, rendered string, port int) (stop func()) {
	t.Helper()
	var cfg map[string]any
	b, err := os.ReadFile(rendered)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, &cfg); err != nil {
		t.Fatal(err)
	}
	tcp, _ := cfg["tcp"].(map[string]any)
	if tcp == nil {
		t.Fatalf("no tcp section in the front config:\n%s", b)
	}
	tcp["listen"] = []string{"127.0.0.1:" + strconv.Itoa(port)}
	if udp, ok := cfg["udp"].(map[string]any); ok {
		udp["listen"] = []string{"127.0.0.1:" + strconv.Itoa(port)}
	}
	for _, ref := range cfg["backends"].(map[string]any) {
		ref.(map[string]any)["uid"] = os.Getuid()
	}
	delete(cfg, "dns")
	path := writeJSON(t, cfg)
	if out, err := exec.Command(niko, "check", "-c", path).CombinedOutput(); err != nil {
		t.Fatalf("niko-server check: %v\n%s", err, out)
	}
	cmd := exec.Command(niko, "front", "-c", path)
	var logs bytes.Buffer
	cmd.Stderr = &logs
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	for i := 0; ; i++ {
		if c, err := net.Dial("tcp", "127.0.0.1:"+strconv.Itoa(port)); err == nil {
			c.Close()
			break
		}
		if i == 100 {
			t.Fatalf("the front does not listen:\n%s", logs.String())
		}
		time.Sleep(20 * time.Millisecond)
	}
	// Let the fd links come up before the first connection.
	time.Sleep(300 * time.Millisecond)
	stopped := false
	stop = func() {
		if !stopped {
			stopped = true
			cmd.Process.Kill()
			cmd.Wait()
		}
	}
	t.Cleanup(stop)
	return stop
}

// TestHysteriaWithXray: both Hysteria2 services as rendered (R3-4), on
// niko-server behind its UDP front: hy2-masq by the name in the QUIC
// Initial, hy2-obfs by salamander, both on one port. An Xray client built
// from a device's subscription links gets through; a wrong password does
// not; a rotated user list is read again without a restart. hy2-obfs's
// salamander password is the device's (spec/salamander-device-v1.md):
// the front takes it off with the list of the devices' passwords, so the
// user's other device gets in with its own, and the service's secret S
// (no shared window on a node made with v0.36.1) or the password of a
// device not enrolled does not. Set XRAY_BIN (the client) and
// NIKO_SERVER_BIN (v0.19.3 or later).
func TestHysteriaWithXray(t *testing.T) {
	bin := os.Getenv("XRAY_BIN")
	if bin == "" {
		t.Skip("set XRAY_BIN to an Xray built from arngory/xray-core")
	}
	niko := os.Getenv("NIKO_SERVER_BIN")
	if niko == "" {
		t.Skip("set NIKO_SERVER_BIN to niko-server v0.3 or later (udpmux)")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	dir := t.TempDir()
	st, err := store.Open(ctx, filepath.Join(dir, "rayd.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if _, err := provision.Init(ctx, st, provision.Options{Host: "127.0.0.1", Domain: "example.com",
		Ports: provision.PortChoice{Sub: subPort(t)}}); err != nil {
		t.Fatal(err)
	}
	masq, err := provision.CreateService(ctx, st, store.Service{Kind: "hy2-masq", Name: "hy2", Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	obfs, err := provision.CreateService(ctx, st, store.Service{Kind: "hy2-obfs", Name: "hy2o", Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	// The site's certificate: a wildcard of the node's domain, as DNS-01 gets.
	rootKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	leafKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	rootTmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Test Root"}, IsCA: true,
		BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	rootDER, _ := x509.CreateCertificate(rand.Reader, rootTmpl, rootTmpl, &rootKey.PublicKey, rootKey)
	root, _ := x509.ParseCertificate(rootDER)
	leafDER, _ := x509.CreateCertificate(rand.Reader, &x509.Certificate{SerialNumber: big.NewInt(2), DNSNames: []string{"*.example.com"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}, root, &leafKey.PublicKey, rootKey)
	keyDER, _ := x509.MarshalPKCS8PrivateKey(leafKey)
	site, _ := st.ServiceByName(ctx, "site")
	st.UpdateService(ctx, site.ID, store.ServiceUpdate{Set: map[string][]byte{
		provision.SecretTLSChain: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER}), provision.SecretTLSKey: keyDER}})
	rootFile := filepath.Join(dir, "root.pem")
	os.WriteFile(rootFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: rootDER}), 0o644)

	st.CreateUser(ctx, store.User{Name: "alice", Enabled: true})
	st.SetUserServices(ctx, "alice", []int64{masq.ID, obfs.ID})
	// Two devices of alice's: a salamander password each.
	_, phoneKey, err := st.CreateDevice(ctx, "alice", "phone", "user")
	if err != nil {
		t.Fatal(err)
	}
	_, laptopKey, err := st.CreateDevice(ctx, "alice", "laptop", "user")
	if err != nil {
		t.Fatal(err)
	}
	m, err := render.CollectForRender(ctx, st)
	if err != nil {
		t.Fatal(err)
	}
	paths := render.Paths{Rendered: filepath.Join(dir, "rendered"), Run: filepath.Join(dir, "run")}
	files, _, err := render.Render(m, paths)
	if err != nil {
		t.Fatal(err)
	}
	secret := string(m.Services[slices.IndexFunc(m.Services, func(s render.Service) bool { return s.ID == obfs.ID })].Secrets[provision.SecretObfsPassword])
	pPhone, pLaptop := store.SalamanderDevicePassword(secret, phoneKey[:]), store.SalamanderDevicePassword(secret, laptopKey[:])
	// The front's list: both devices' passwords, not S; no shared password
	// anywhere, the backend has none.
	for _, f := range files {
		switch f.Path {
		case paths.FrontSalamanderKeys("hy2o"):
			if got := strings.Fields(string(f.Content)); len(got) != 2 || !slices.Contains(got, pPhone) || !slices.Contains(got, pLaptop) {
				t.Fatalf("the front's salamander passwords: %d, want both devices'", len(got))
			}
		case filepath.Join(paths.Rendered, "hy2o", render.HysteriaObfs), filepath.Join(paths.Rendered, "front", "hy2o.salamander"):
			t.Fatalf("a shared salamander password rendered: %s", f.Path)
		}
		if bytes.Contains(f.Content, []byte(secret)) {
			t.Fatalf("S in %s", f.Path)
		}
	}
	// The files as rayd writes them, and the copies the units' ExecStartPre
	// make in the runtime directories: the TLS keys alone.
	copies := map[string]string{
		filepath.Join(paths.Rendered, "hy2", render.HysteriaKey):  paths.Credential("hy2", render.HysteriaKey),
		filepath.Join(paths.Rendered, "hy2o", render.HysteriaKey): paths.Credential("hy2o", render.HysteriaKey),
	}
	for _, name := range []string{"hy2", "hy2o"} {
		os.MkdirAll(paths.FrontDir(name), 0o755) // the sockets for the front (S-1)
	}
	for _, f := range files {
		os.MkdirAll(filepath.Dir(f.Path), 0o755)
		os.WriteFile(f.Path, f.Content, 0o644)
		if to, ok := copies[f.Path]; ok {
			os.MkdirAll(filepath.Dir(to), 0o755)
			os.WriteFile(to, f.Content, 0o600)
		}
	}
	port := freeUDP(t)
	for _, name := range []string{"hy2", "hy2o"} {
		runNiko(t, niko, "backend", filepath.Join(paths.Rendered, name, "backend.json"), func(cfg map[string]any) {
			if options := cfg["options"].(map[string]any); name == "hy2o" && (options["salamander_front"] != true || options["obfs_password_file"] != nil) {
				t.Fatalf("hy2o's backend options: %v", options)
			}
			cfg["front_uid"] = os.Getuid()
		})
	}
	runNiko(t, niko, "front", filepath.Join(paths.Rendered, "front", "front.json"), func(cfg map[string]any) {
		cfg["udp"].(map[string]any)["listen"] = []string{"127.0.0.1:" + strconv.Itoa(port)}
		for _, ref := range cfg["backends"].(map[string]any) {
			ref.(map[string]any)["uid"] = os.Getuid()
		}
		delete(cfg, "tcp")
	})

	page := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, "through reality") }))
	defer page.Close()
	profiles, err := sub.DeviceProfiles(m, m.Users[0], phoneKey[:])
	if err != nil || len(profiles) != 2 {
		t.Fatalf("profiles %v %v", profiles, err)
	}
	for _, svc := range []store.Service{masq, obfs} {
		link := profiles[slices.IndexFunc(profiles, func(p sub.Profile) bool { return p.Name == svc.Name })].Link
		// Both on UDP 443, as the front serves them; here the test's port.
		if !strings.Contains(link, ":443/") {
			t.Fatalf("%s: link not on UDP 443: %s", svc.Name, link)
		}
		link = strings.Replace(link, ":443/", ":"+strconv.Itoa(port)+"/", 1)
		if err := tryHysteria(t, bin, link, "", rootFile, page.URL, 30); err != nil {
			t.Fatalf("%s: no response through Hysteria2: %v", svc.Name, err)
		}
		if err := tryHysteria(t, bin, link, "wrong", rootFile, page.URL, 3); err == nil {
			t.Fatalf("%s: a wrong password got through", svc.Name)
		}
		if svc.ID == obfs.ID {
			// The other device's line: its own password, in the front's
			// list too. S, which was every client's password before, and
			// the password of a device not enrolled open nothing.
			laptops, err := sub.DeviceProfiles(m, m.Users[0], laptopKey[:])
			i := slices.IndexFunc(laptops, func(p sub.Profile) bool { return p.Name == svc.Name })
			if err != nil || i < 0 {
				t.Fatalf("the laptop's profiles %v %v", profileNames(laptops), err)
			}
			other := strings.Replace(laptops[i].Link, ":443/", ":"+strconv.Itoa(port)+"/", 1)
			if obfsOf(t, other) != pLaptop || obfsOf(t, link) != pPhone {
				t.Fatal("the lines' salamander passwords are not the devices'")
			}
			if err := tryHysteria(t, bin, other, "", rootFile, page.URL, 30); err != nil {
				t.Fatalf("%s: the other device's line: %v", svc.Name, err)
			}
			stranger := store.SalamanderDevicePassword(secret, bytes.Repeat([]byte{7}, 32))
			for name, pw := range map[string]string{"S": secret, "a device not enrolled's": stranger} {
				if err := tryHysteria(t, bin, withObfs(t, link, pw), "", rootFile, page.URL, 3); err == nil {
					t.Fatalf("%s: %s salamander password got through", svc.Name, name)
				}
			}
		}
		// The user's bytes on the stats socket (niko-server v0.15.0,
		// traffic-limit-v1 §2.2), as rayd's traffic loop reads them: the
		// request up, the page down, under the users file's name: the
		// credential's own.
		r, err := traffic.ReadLine(ctx, paths.StatsSocket(svc.Name))
		if err != nil {
			t.Fatalf("%s: the traffic line: %v", svc.Name, err)
		}
		c := r.Users[store.CredentialName(m.Users[0].ID, m.Creds[svc.ID][m.Users[0].ID])]
		if len(r.Boot) != 16 || c.Up == 0 || c.Down < int64(len("through reality")) {
			t.Fatalf("%s: the traffic line %+v", svc.Name, r)
		}
	}

	// Channel probes through Hysteria2 (R4-16, niko-server v0.5): the probe
	// name leads to the subscription endpoint on loopback.
	masqLink := profiles[slices.IndexFunc(profiles, func(p sub.Profile) bool { return p.Name == masq.Name })].Link
	probeThroughHysteria(t, ctx, st, m, bin, strings.Replace(masqLink, ":443/", ":"+strconv.Itoa(port)+"/", 1), rootFile,
		paths.StatsSocket(masq.Name))

	// A new user: rayd rewrites users.json; the backend reads it again
	// by itself (no restart: the file is marked Reload).
	bob, _ := st.CreateUser(ctx, store.User{Name: "bob", Enabled: true})
	st.SetUserServices(ctx, "bob", []int64{masq.ID})
	if m, err = render.CollectForRender(ctx, st); err != nil {
		t.Fatal(err)
	}
	if files, _, err = render.Render(m, paths); err != nil {
		t.Fatal(err)
	}
	for _, f := range files {
		if f.Path == filepath.Join(paths.Rendered, "hy2", render.HysteriaUsers) {
			if !f.Reload {
				t.Fatal("the users file restarts the backend")
			}
			os.WriteFile(f.Path, f.Content, 0o644)
		}
	}
	bobs, _ := sub.Profiles(m, m.Users[slices.IndexFunc(m.Users, func(u render.User) bool { return u.ID == bob.ID })])
	link := strings.Replace(bobs[0].Link, ":443/", ":"+strconv.Itoa(port)+"/", 1)
	if err := tryHysteria(t, bin, link, "", rootFile, page.URL, 30); err != nil {
		t.Fatalf("a user added while the backend runs: %v", err)
	}
}

// runNiko runs a niko-server process from a rendered config, adjusted for
// the test; it may reach any address (loopback pages).
func runNiko(t *testing.T, niko, role, rendered string, adjust func(map[string]any)) {
	t.Helper()
	var cfg map[string]any
	b, err := os.ReadFile(rendered)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, &cfg); err != nil {
		t.Fatal(err)
	}
	adjust(cfg)
	path := writeJSON(t, cfg)
	if out, err := exec.Command(niko, "check", "-c", path).CombinedOutput(); err != nil {
		t.Fatalf("niko-server check %s: %v\n%s", rendered, err, out)
	}
	cmd := exec.Command(niko, role, "-c", path)
	cmd.Env = append(os.Environ(), "NIKO_SERVER_UNSAFE_ANY_DESTINATION=1")
	var logs bytes.Buffer
	cmd.Stderr = &logs
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cmd.Process.Kill()
		cmd.Wait()
		if t.Failed() {
			t.Logf("niko-server %s:\n%s", role, logs.String())
		}
	})
	time.Sleep(300 * time.Millisecond)
}

func freeUDP(t *testing.T) int {
	t.Helper()
	c, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	return c.LocalAddr().(*net.UDPAddr).Port
}

// obfsOf is a hysteria2:// link's salamander password.
func obfsOf(t *testing.T, link string) string {
	t.Helper()
	u, err := url.Parse(link)
	if err != nil {
		t.Fatal(err)
	}
	return u.Query().Get("obfs-password")
}

// withObfs is a hysteria2:// link with another salamander password.
func withObfs(t *testing.T, link, password string) string {
	t.Helper()
	u, err := url.Parse(link)
	if err != nil {
		t.Fatal(err)
	}
	q := u.Query()
	q.Set("obfs-password", password)
	u.RawQuery = q.Encode()
	return u.String()
}

// tryHysteria runs an Xray client from a hysteria2:// link (auth replaces
// the link's password if set), trusting root, and fetches page through it
// once the client listens: a client still starting is no refusal.
func tryHysteria(t *testing.T, bin, link, auth, root, page string, tries int) error {
	t.Helper()
	socksPort, stop := hysteriaSocks(t, bin, link, auth, root)
	defer stop()
	for i := 0; ; i++ {
		c, err := net.DialTimeout("tcp", "127.0.0.1:"+strconv.Itoa(socksPort), time.Second)
		if err == nil {
			c.Close()
			break
		}
		if i == 50 {
			t.Fatalf("the client on %d does not listen: %v", socksPort, err)
		}
		time.Sleep(100 * time.Millisecond)
	}
	proxy, _ := url.Parse("socks5://127.0.0.1:" + strconv.Itoa(socksPort))
	hc := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxy)}, Timeout: 5 * time.Second}
	var lastErr error
	for i := 0; i < tries; i++ {
		resp, err := hc.Get(page)
		if err == nil {
			body, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			if string(body) != "through reality" {
				return fmt.Errorf("body %q", body)
			}
			return nil
		}
		lastErr = err
		time.Sleep(200 * time.Millisecond)
	}
	return lastErr
}

// hysteriaSocks runs an Xray client of a Hysteria2 link behind a SOCKS port.
func hysteriaSocks(t *testing.T, bin, link, auth, root string) (int, func()) {
	t.Helper()
	u, err := url.Parse(link)
	if err != nil {
		t.Fatal(err)
	}
	q := u.Query()
	if auth == "" {
		auth = u.User.Username()
	}
	port, _ := strconv.Atoi(u.Port())
	tlsSettings := map[string]any{"serverName": q.Get("sni"), "alpn": []string{"h3"}, "curvePreferences": []string{"X25519MLKEM768"},
		"disableSystemRoot": true, "certificates": []map[string]string{{"certificateFile": root, "usage": "verify"}}}
	if pin := q.Get("pinSHA256"); pin != "" {
		// hy2-obfs: a self-signed certificate, pinned.
		tlsSettings = map[string]any{"serverName": q.Get("sni"), "alpn": []string{"h3"}, "curvePreferences": []string{"X25519MLKEM768"},
			"pinnedPeerCertSha256": pin}
	}
	stream := map[string]any{
		"network":          "hysteria",
		"security":         "tls",
		"tlsSettings":      tlsSettings,
		"hysteriaSettings": map[string]any{"version": 2, "auth": auth},
	}
	if q.Get("obfs") == "salamander" {
		stream["finalmask"] = map[string]any{"udp": []map[string]any{{"type": "salamander", "settings": map[string]string{"password": q.Get("obfs-password")}}}}
	}
	socksPort := freePort(t)
	client := writeJSON(t, map[string]any{
		"log":      map[string]string{"loglevel": "warning"},
		"inbounds": []map[string]any{{"listen": "127.0.0.1", "port": socksPort, "protocol": "socks", "settings": map[string]any{"udp": false}}},
		"outbounds": []map[string]any{{
			"protocol":       "hysteria",
			"settings":       map[string]any{"version": 2, "address": u.Hostname(), "port": port},
			"streamSettings": stream,
		}},
	})
	return socksPort, runXray(t, bin, client)
}

// probeThroughHysteria runs the subscription endpoint with probes where the
// rendered config sends the probe name, then a TCP probe through Hysteria2.
func probeThroughHysteria(t *testing.T, ctx context.Context, st *store.Store, m render.Model, bin, link, root, statsSocket string) {
	t.Helper()
	svc, _ := st.ServiceByName(ctx, provision.SubscriptionService)
	secrets, _ := st.ServiceSecrets(ctx, svc.ID)
	tlsCfg, err := sub.TLSConfig(secrets[provision.SecretTLSCert], secrets[provision.SecretTLSKey])
	if err != nil {
		t.Fatal(err)
	}
	keys, _ := provision.LoadNodeKeys(ctx, st)
	srv := &sub.Server{Store: st, Keys: keys, Log: slog.New(slog.DiscardHandler)}
	srv.Probe = &probe.Server{Auth: srv.Device, Log: srv.Log}
	sctx, stop := context.WithCancel(ctx)
	defer stop()
	// The endpoint listens before the tunnel is asked for it: a port that
	// is taken says so here, not as thirty EOFs through Hysteria2.
	subAddr := "127.0.0.1:" + strconv.Itoa(m.SubscriptionPort())
	served := make(chan error, 1)
	go func() { served <- srv.Serve(sctx, subAddr, tlsCfg) }()
	for i := 0; ; i++ {
		c, err := net.DialTimeout("tcp", subAddr, time.Second)
		if err == nil {
			c.Close()
			break
		}
		select {
		case err := <-served:
			t.Fatalf("the subscription endpoint on %s: %v", subAddr, err)
		default:
		}
		if i == 50 {
			t.Fatalf("the subscription endpoint on %s does not listen: %v", subAddr, err)
		}
		time.Sleep(100 * time.Millisecond)
	}
	dev, key, err := st.CreateDevice(ctx, m.Users[0].Name, "probe", "user")
	if err != nil {
		t.Fatal(err)
	}
	socksPort, stopClient := hysteriaSocks(t, bin, link, "", root)
	defer stopClient()
	sc := sub.Client{Addr: net.JoinHostPort(render.ProbeName, "443"), Pin: mustPin(t, secrets[provision.SecretTLSCert]),
		DeviceID: dev.ID, DeviceKey: key}
	hc := sc.HTTP()
	proxy, _ := url.Parse("socks5h://127.0.0.1:" + strconv.Itoa(socksPort))
	hc.Transport.(*http.Transport).Proxy = http.ProxyURL(proxy)
	c := probe.Client{HTTP: hc, Base: "https://" + sc.Addr, Authorize: sc.Authorize}
	var down probe.Transfer
	for range 30 {
		if down, err = c.Down(ctx, 1<<20); err == nil {
			break
		}
		time.Sleep(200 * time.Millisecond)
	}
	if err != nil || down.Server.Bytes != 1<<20 {
		// Which half failed: the endpoint asked directly, without the tunnel.
		direct := "answers a TCP connection directly"
		if c, derr := net.DialTimeout("tcp", subAddr, time.Second); derr != nil {
			direct = "asked directly: " + derr.Error()
		} else {
			c.Close()
		}
		select {
		case serr := <-served:
			direct += fmt.Sprintf("; its Serve returned %v", serr)
		default:
		}
		t.Fatalf("probe through Hysteria2: %+v %v (the endpoint %s)", down, err, direct)
	}
	// The backend's session stats for this address (niko-server v0.6):
	// the client above is one of its sessions. Asked with the user's name
	// as link asks (niko-server v0.7, R4-20), it is listed on its own too;
	// asked with another user's name, it is not.
	type stats struct {
		Connections int
		Own         []struct {
			RTTus       uint64 `json:"rtt_us"`
			PacketsSent uint64 `json:"packets_sent"`
		}
	}
	ask := func(line string) stats {
		t.Helper()
		c, err := net.Dial("unix", statsSocket)
		if err != nil {
			t.Fatalf("stats socket: %v", err)
		}
		defer c.Close()
		fmt.Fprintln(c, line)
		var st stats
		if err := json.NewDecoder(c).Decode(&st); err != nil {
			t.Fatalf("session stats for %q: %v", line, err)
		}
		return st
	}
	if st := ask("127.0.0.1"); st.Connections < 1 || st.Own != nil {
		t.Fatalf("session stats: %+v", st)
	}
	own := ask("127.0.0.1 " + render.InnerEmail(m.Users[0].ID))
	if own.Connections < 1 || len(own.Own) < 1 || own.Own[0].RTTus == 0 || own.Own[0].PacketsSent == 0 {
		t.Fatalf("own sessions: %+v", own)
	}
	if other := ask("127.0.0.1 " + render.InnerEmail(m.Users[0].ID+1000)); len(other.Own) != 0 {
		t.Fatalf("another user's view: %+v", other)
	}
}
