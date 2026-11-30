package xrayapi_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/arngory/raycontrol/internal/deploy"
	"github.com/arngory/raycontrol/internal/provision"
	"github.com/arngory/raycontrol/internal/render"
	"github.com/arngory/raycontrol/internal/site"
	"github.com/arngory/raycontrol/internal/store"
	"github.com/arngory/raycontrol/internal/sub"
	"github.com/arngory/raycontrol/internal/traffic"
	"github.com/arngory/raycontrol/internal/xrayapi"
)

// TestXHTTPRealityWithXray: XHTTP form A as rendered (spec/xhttp-a-v1.md
// §15), behind the pinned niko-server front beside REALITY, its client an
// Xray of the pinned fork built from the subscription's line: XHTTP in
// stream-one over REALITY, TCP with Vision and UDP as Niko sends it (the
// UDP command with an empty flow, no XUDP); a probe under its name meets
// the site; a wrong path gets nowhere; its users' bytes counted; a user
// removed through the API is cut off; a switch of keys and path with the
// previous ones in their inbound for the grace; the relays' bucket
// (serverPreAuthExempt): a burst of streams past a source's 1000 passes
// from an exempt address, and not from another. Set XRAY_BIN and
// NIKO_SERVER_BIN.
func TestXHTTPRealityWithXray(t *testing.T) {
	bin := os.Getenv("XRAY_BIN")
	if bin == "" {
		t.Skip("set XRAY_BIN to an Xray built from arngory/xray-core")
	}
	niko := os.Getenv("NIKO_SERVER_BIN")
	if niko == "" {
		t.Skip("set NIKO_SERVER_BIN to niko-server v0.2 or later (tcpmux)")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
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
	r, err := provision.CreateService(ctx, st, store.Service{Kind: "reality", Name: "r", Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	x, err := provision.CreateService(ctx, st, store.Service{Kind: provision.XHTTPReality, Name: "x", Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	siteSvc, _ := st.ServiceByName(ctx, "site")
	siteName, xName := provision.SiteName(siteSvc), provision.SiteName(x)

	// A switch prepared before the certificate, as REALITY's test does:
	// form A's next keys, path and name.
	day := 24 * time.Hour
	epoch := provision.RealityEpoch{Period: 90 * day, Lead: 3 * day, Prepare: day, Grace: 2 * day}
	resolves := func(context.Context, string) error { return nil }
	if _, err := provision.SetServiceOption(ctx, st, "x", "rotate_sni", "on"); err != nil {
		t.Fatal(err)
	}
	if _, err := provision.RotateReality(ctx, st, x.CreatedAt.Add(86*day), epoch, resolves, nil); err != nil {
		t.Fatal(err)
	}
	prepared, _ := st.ServiceByName(ctx, "x")
	xNext := provision.ParseRealityState(prepared).SNINext
	if xNext == "" {
		t.Fatal("form A's next name not prepared")
	}
	leaf, roots := longChain(t, ctx, st, siteSvc, siteName, xName, xNext)
	if _, err := provision.RotateReality(ctx, st, x.CreatedAt.Add(86*day+time.Minute), epoch, resolves, nil); err != nil {
		t.Fatal(err)
	}

	user, _ := st.CreateUser(ctx, store.User{Name: "alice", Enabled: true})
	st.SetUserServices(ctx, "alice", []int64{r.ID, x.ID})
	paths := render.Paths{Rendered: filepath.Join(dir, "rendered"), Run: filepath.Join(dir, "run")}
	for _, s := range []string{"r", "x"} {
		for _, d := range []string{filepath.Dir(paths.APISocket(s)), filepath.Join(paths.Run, s), paths.FrontDir(s)} {
			os.MkdirAll(d, 0o755)
		}
	}
	os.MkdirAll(filepath.Dir(paths.SiteSocket("site")), 0o755)

	// The rendered configs, the Xray processes on them (the outbound lets
	// the test's loopback page through), the front.
	var stopR, stopX, stopFront func()
	var m render.Model
	apply := func(adjust func(*render.Model)) {
		t.Helper()
		if m, err = render.Collect(ctx, st); err != nil {
			t.Fatal(err)
		}
		m.Traffic = true
		if adjust != nil {
			adjust(&m)
		}
		files, skipped, err := render.Render(m, paths)
		if err != nil || len(skipped) != 0 {
			t.Fatalf("render: %v, skipped %v", err, skipped)
		}
		cfgs := map[string]map[string]any{}
		for _, f := range files {
			os.MkdirAll(filepath.Dir(f.Path), 0o755)
			os.WriteFile(f.Path, f.Content, 0o644)
			if f.Service == "r" || f.Service == "x" {
				if strings.HasSuffix(f.Path, "xray.json") {
					var c map[string]any
					json.Unmarshal(f.Content, &c)
					cfgs[f.Service] = c
				}
			}
		}
		for _, stop := range []func(){stopR, stopX, stopFront} {
			if stop != nil {
				stop()
			}
		}
		run := func(c map[string]any) func() {
			delete(c, "dns")
			delete(c, "routing")
			c["outbounds"] = []map[string]any{{"protocol": "freedom", "settings": map[string]any{
				"finalRules": []map[string]any{{"action": "allow", "ip": []string{"127.0.0.0/8"}}}}}}
			path := writeJSON(t, c)
			if out, err := exec.Command(bin, "run", "-test", "-c", path).CombinedOutput(); err != nil {
				t.Fatalf("xray -test: %v\n%s", err, out)
			}
			return runXray(t, bin, path)
		}
		stopR, stopX = run(cfgs["r"]), run(cfgs["x"])
		waitFile(t, paths.FrontSocket("x", render.XHTTPSocket))
		stopFront = runFront(t, niko, paths.FrontConfig(), port)
	}
	apply(nil)

	// The site, as rayd site runs it.
	siteDir := filepath.Join(paths.Rendered, "site")
	chain, _ := os.ReadFile(filepath.Join(siteDir, render.SiteChain))
	key, _ := os.ReadFile(filepath.Join(siteDir, render.SiteKey))
	cert, err := site.LoadCertificate(chain, key, provision.RealityChainMin(), roots)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("unix", paths.SiteSocket("site"))
	if err != nil {
		t.Fatal(err)
	}
	handler, err := site.Responder(provision.SiteAnswer(siteSvc), filepath.Join(siteDir, render.SiteRoot))
	if err != nil {
		t.Fatal(err)
	}
	go site.Serve(ctx, ln, handler, cert, slog.New(slog.DiscardHandler))

	page := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, "through reality") }))
	defer page.Close()
	onPort := func(link string) string { return strings.Replace(link, ":443?", ":"+strconv.Itoa(port)+"?", 1) }
	profile := func() sub.Profile {
		t.Helper()
		m.XHTTP = true
		profiles, err := sub.DeviceProfiles(m, m.Users[0], nil)
		if err != nil {
			t.Fatal(err)
		}
		i := slices.IndexFunc(profiles, func(p sub.Profile) bool { return p.Name == "x" })
		if i < 0 {
			t.Fatalf("no line of form A: %+v", profiles)
		}
		return profiles[i]
	}
	first := profile()
	link := onPort(first.Link)
	if u, _ := url.Parse(link); u.Query().Get("type") != "xhttp" || u.Query().Get("sni") != xName {
		t.Fatalf("line %s", link)
	}

	// TCP with Vision, through the front and REALITY to the page.
	if err := xhttpFetch(t, bin, link, page.URL, 30); err != nil {
		t.Fatalf("TCP through form A: %v", err)
	}
	// UDP as Niko sends it: the UDP command with an empty flow.
	echo, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer echo.Close()
	go func() {
		b := make([]byte, 2048)
		for {
			n, from, err := echo.ReadFrom(b)
			if err != nil {
				return
			}
			echo.WriteTo(b[:n], from)
		}
	}()
	if got := xhttpUDP(t, bin, link, echo.LocalAddr().(*net.UDPAddr)); got != 5 {
		t.Fatalf("UDP through form A: %d of 5 echoed", got)
	}

	// Not a client of REALITY under form A's name: the site, its own
	// certificate, its 404.
	probeSite(t, port, xName, roots, leaf)
	// The right keys and the wrong path: nowhere (an empty 404 past
	// REALITY, which only a holder of the keys sees).
	u, _ := url.Parse(link)
	q := u.Query()
	q.Set("path", "/AAAAAAAAAAAAAAAAAAAAAA")
	u.RawQuery = q.Encode()
	if err := xhttpFetch(t, bin, u.String(), page.URL, 3); err == nil {
		t.Fatal("a wrong path got through")
	}

	// The user's bytes on form A's API (traffic-limit-v1 §2.1).
	reading, err := traffic.ReadXray(ctx, paths.APISocket("x"))
	if err != nil {
		t.Fatal(err)
	}
	var down int64
	for name, c := range reading.Users {
		if strings.HasPrefix(name, render.InnerEmail(user.ID)) {
			down += c.Down
		}
	}
	if down == 0 {
		t.Fatalf("no bytes counted for the user: %+v", reading.Users)
	}

	// The user removed through the API: cut off; back, in again.
	api := xrayapi.Dial(paths.APISocket("x"))
	if _, _, err := api.SyncVLESS(ctx, render.RealityTag, render.RealityFlow, map[string]string{}); err != nil {
		t.Fatal(err)
	}
	if err := xhttpFetch(t, bin, link, page.URL, 3); err == nil {
		t.Fatal("a removed user got through")
	}
	_, want := render.XrayUsers(m, m.Services[slices.IndexFunc(m.Services, func(s render.Service) bool { return s.Name == "x" })])
	if _, _, err := api.SyncVLESS(ctx, render.RealityTag, render.RealityFlow, want); err != nil {
		t.Fatal(err)
	}
	if err := xhttpFetch(t, bin, link, page.URL, 30); err != nil {
		t.Fatalf("the user back: %v", err)
	}

	// Re-rendered for the bursts below: the connection limits of the user
	// off (one user here stands for the many behind a relay), and the
	// test's loopback in serverPreAuthExempt, where a relay's address
	// would be, or not.
	exempt := func(on bool) func(*render.Model) {
		return func(m *render.Model) {
			m.ConnLimitOff = true
			m.RelayExempt = nil
			if on {
				m.RelayExempt = []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")}
			}
		}
	}

	// The switch (R4-7, R4-19): the next line works, the previous one too
	// for the grace, through the current inbound's fallback to the
	// previous keys' own; then only the new one.
	if n, err := provision.RotateReality(ctx, st, x.CreatedAt.Add(90*day), epoch, resolves, nil); err != nil || n == 0 {
		t.Fatalf("switch: %d %v", n, err)
	}
	apply(nil)
	if first.Next == nil {
		t.Fatal("no next line before the switch")
	}
	now := profile()
	if now.Link != first.Next.Link {
		t.Fatalf("after the switch:\n%s\nnext was\n%s", now.Link, first.Next.Link)
	}
	nu, _ := url.Parse(now.Link)
	if nu.Query().Get("path") == q.Get("path") || nu.Query().Get("sni") != xNext {
		t.Fatalf("the switch kept the path or the name: %s", now.Link)
	}
	if err := xhttpFetch(t, bin, onPort(now.Link), page.URL, 30); err != nil {
		t.Fatalf("the next line: %v", err)
	}
	if err := xhttpFetch(t, bin, link, page.URL, 30); err != nil {
		t.Fatalf("the previous line in the grace: %v", err)
	}
	probeSite(t, port, xNext, roots, leaf)
	// The previous keys' inbound has its streams' sources too: the
	// current inbound hands it the stream with PROXY v2 (render.handOff),
	// so a burst over the previous line from an exempt address passes,
	// and from another gets 429 (without the PROXY, no source: no bucket,
	// none refused).
	apply(exempt(true))
	if failed, refused := xhttpBurst(t, bin, link, page.URL, 1500); refused != 0 || failed > 20 {
		t.Fatalf("a burst over the previous line from an exempt address: %d of 1500 failed, %d with 429", failed, refused)
	}
	apply(exempt(false))
	if _, refused := xhttpBurst(t, bin, link, page.URL, 1500); refused < 200 {
		t.Fatalf("a burst over the previous line from an address not exempt: %d refused with 429", refused)
	}
	if n, err := provision.RotateReality(ctx, st, x.CreatedAt.Add(92*day), epoch, resolves, nil); err != nil || n == 0 {
		t.Fatalf("grace's end: %d %v", n, err)
	}
	apply(nil)
	if err := xhttpFetch(t, bin, link, page.URL, 3); err == nil {
		t.Fatal("the previous line after the grace")
	}
	link = onPort(now.Link)

	// The relays' bucket: past 1000 streams in a burst from an address in
	// serverPreAuthExempt, all pass; from one not in it, some get 429.
	// Xray's client keeps one ticket of VLESS Encryption for its 0-RTT
	// streams, and the fork takes 1024 of them a ticket (FORK.md §9): the
	// next is answered as an expired ticket, and Xray's client fails that
	// stream before its next 1-RTT (Niko's makes the 1-RTT itself). So a
	// few fail in any burst past 1024, none of them with 429.
	apply(exempt(true))
	if failed, refused := xhttpBurst(t, bin, link, page.URL, 1500); refused != 0 || failed > 20 {
		t.Fatalf("a burst from an exempt address: %d of 1500 failed, %d with 429", failed, refused)
	}
	apply(exempt(false))
	if _, refused := xhttpBurst(t, bin, link, page.URL, 1500); refused < 200 {
		t.Fatalf("a burst of 1500 from an address not exempt: %d refused with 429 (the control)", refused)
	}

	// The ceiling from a unit's memory is a config the pinned Xray takes.
	render.SetXrayBuffer(deploy.MemoryOf(512 << 20).Unit)
	t.Cleanup(func() { render.SetXrayBuffer(0) })
	apply(nil)
	if err := xhttpFetch(t, bin, link, page.URL, 30); err != nil {
		t.Fatalf("with the ceiling of a 512 MiB node: %v", err)
	}
}

// longChain gives the site a certificate for names with a chain long
// enough for REALITY's ML-DSA-65 padding, as the manager's; it returns
// the leaf and the roots that trust it.
func longChain(t *testing.T, ctx context.Context, st *store.Store, siteSvc store.Service, names ...string) (*x509.Certificate, *x509.CertPool) {
	t.Helper()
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
	leaf := mk(names[0], false, names, &leafKey.PublicKey, inter, interKey)
	var chainPEM bytes.Buffer
	for _, c := range []*x509.Certificate{leaf, inter, root} {
		pem.Encode(&chainPEM, &pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})
	}
	keyDER, _ := x509.MarshalPKCS8PrivateKey(leafKey)
	st.SetServiceSecret(ctx, siteSvc.ID, provision.SecretTLSKey, keyDER)
	st.SetServiceSecret(ctx, siteSvc.ID, provision.SecretTLSChain, chainPEM.Bytes())
	roots := x509.NewCertPool()
	roots.AddCert(root)
	return leaf, roots
}

// probeSite checks that a TLS client that is not REALITY's, under name at
// the front, meets the site: its certificate and its 404, no body.
func probeSite(t *testing.T, port int, name string, roots *x509.CertPool, leaf *x509.Certificate) {
	t.Helper()
	hc := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{
		DialTLSContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return tls.Dial("tcp", "127.0.0.1:"+strconv.Itoa(port), &tls.Config{ServerName: name, RootCAs: roots, NextProtos: []string{"h2"}})
		},
		ForceAttemptHTTP2: true,
	}}
	resp, err := hc.Get("https://" + name + "/about.html")
	if err != nil {
		t.Fatalf("probe %s: %v", name, err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 404 || len(body) != 0 || !bytes.Equal(resp.TLS.PeerCertificates[0].Raw, leaf.Raw) {
		t.Fatalf("probe %s: %s %s\n%s", name, resp.Status, resp.Proto, body)
	}
}

// xhttpClient is an Xray client of form A's line behind a SOCKS port: TCP
// with the line's flow (Vision), UDP by a second outbound with an empty
// flow and no XUDP (XRAY_CONE_DISABLED), as Niko sends it
// (spec/xhttp-a-v1.md §6). The line's extra goes in as it is. With logs,
// its log at info goes there (Xray says "unexpected status 429" there).
func xhttpClient(t *testing.T, bin, link string, logs io.Writer) (int, func()) {
	t.Helper()
	u, err := url.Parse(link)
	if err != nil {
		t.Fatal(err)
	}
	q := u.Query()
	port, _ := strconv.Atoi(u.Port())
	var extra map[string]any
	if err := json.Unmarshal([]byte(q.Get("extra")), &extra); err != nil {
		t.Fatalf("extra %q: %v", q.Get("extra"), err)
	}
	level := "warning"
	switch {
	case logs != nil:
		level = "info"
	case os.Getenv("XRAY_DEBUG") != "":
		level = "debug"
	}
	if logs == nil {
		logs = os.Stderr
	}
	outbound := func(tag, flow string) map[string]any {
		return map[string]any{
			"tag": tag, "protocol": "vless",
			"settings": map[string]any{"vnext": []map[string]any{{"address": u.Hostname(), "port": port,
				"users": []map[string]string{{"id": u.User.Username(), "encryption": q.Get("encryption"), "flow": flow}}}}},
			"streamSettings": map[string]any{
				"network": q.Get("type"), "security": q.Get("security"),
				"realitySettings": map[string]any{"serverName": q.Get("sni"), "fingerprint": q.Get("fp"),
					"publicKey": q.Get("pbk"), "shortId": q.Get("sid"), "mldsa65Verify": q.Get("pqv")},
				"xhttpSettings": map[string]any{"path": q.Get("path"), "mode": q.Get("mode"), "extra": extra},
			},
		}
	}
	socksPort := freePort(t)
	cfg := writeJSON(t, map[string]any{
		"log": map[string]string{"loglevel": level, "access": "none"},
		"inbounds": []map[string]any{{"listen": "127.0.0.1", "port": socksPort, "protocol": "socks",
			"settings": map[string]any{"udp": true, "ip": "127.0.0.1"}}},
		"outbounds": []map[string]any{outbound("tcp", q.Get("flow")), outbound("udp", "")},
		"routing":   map[string]any{"rules": []map[string]any{{"network": "udp", "outboundTag": "udp"}}},
	})
	if out, err := exec.Command(bin, "run", "-test", "-c", cfg).CombinedOutput(); err != nil {
		t.Fatalf("client xray -test: %v\n%s", err, out)
	}
	cmd := exec.Command(bin, "run", "-c", cfg)
	cmd.Env = append(os.Environ(), "XRAY_CONE_DISABLED=true")
	cmd.Stdout, cmd.Stderr = logs, logs
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	var once sync.Once
	stop := func() { once.Do(func() { cmd.Process.Kill(); cmd.Wait() }) }
	t.Cleanup(stop)
	return socksPort, stop
}

// xhttpFetch fetches page through a client of link, tries times at most.
func xhttpFetch(t *testing.T, bin, link, page string, tries int) error {
	t.Helper()
	socksPort, stop := xhttpClient(t, bin, link, nil)
	defer stop()
	proxy, _ := url.Parse("socks5://127.0.0.1:" + strconv.Itoa(socksPort))
	hc := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxy)}, Timeout: 5 * time.Second}
	var lastErr error
	for range tries {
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

// xhttpUDP sends 5 datagrams to echo through a client of link and counts
// the answers.
func xhttpUDP(t *testing.T, bin, link string, echo *net.UDPAddr) int {
	t.Helper()
	socksPort, stop := xhttpClient(t, bin, link, nil)
	defer stop()
	waitPort(t, socksPort)
	udp, relay := socksUDP(t, socksPort)
	header := []byte{0, 0, 0, 1}
	header = append(header, echo.IP.To4()...)
	header = append(header, byte(echo.Port>>8), byte(echo.Port))
	got := make([]byte, 2048)
	echoed := 0
	for seq := range 5 {
		d := append(slices.Clone(header), []byte(fmt.Sprintf("datagram %d", seq))...)
		for try := 0; try < 10; try++ {
			udp.WriteTo(d, relay)
			udp.SetReadDeadline(time.Now().Add(time.Second))
			n, _, err := udp.ReadFrom(got)
			if err == nil && bytes.HasSuffix(got[:n], []byte(fmt.Sprintf("datagram %d", seq))) {
				echoed++
				break
			}
		}
	}
	return echoed
}

// xhttpBurst opens n streams through a client of link, 8 at a time, each a
// fetch of page on a connection of its own, and returns how many failed and
// how many of them the server answered 429.
func xhttpBurst(t *testing.T, bin, link, page string, n int) (failed, refused int) {
	t.Helper()
	if err := xhttpFetch(t, bin, link, page, 30); err != nil {
		t.Fatalf("before the burst: %v", err)
	}
	var logs lockedBuffer
	socksPort, stop := xhttpClient(t, bin, link, &logs)
	defer stop()
	waitPort(t, socksPort)
	proxy, _ := url.Parse("socks5://127.0.0.1:" + strconv.Itoa(socksPort))
	hc := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxy), DisableKeepAlives: true}, Timeout: 10 * time.Second}
	var fails atomic.Int32
	var errMu sync.Mutex
	var errs []string
	jobs := make(chan struct{})
	var wg sync.WaitGroup
	start := time.Now()
	for range 8 {
		wg.Go(func() {
			for range jobs {
				resp, err := hc.Get(page)
				if err != nil {
					fails.Add(1)
					errMu.Lock()
					if len(errs) < 5 {
						errs = append(errs, err.Error())
					}
					errMu.Unlock()
					continue
				}
				io.Copy(io.Discard, resp.Body)
				resp.Body.Close()
			}
		})
	}
	for range n {
		jobs <- struct{}{}
	}
	close(jobs)
	wg.Wait()
	stop()
	refused = strings.Count(logs.String(), "unexpected status 429")
	t.Logf("%d streams in %v, %d failed, %d of them refused with 429; the first errors %q", n, time.Since(start), fails.Load(), refused, errs)
	return int(fails.Load()), refused
}

// waitPort waits for a local TCP port to take connections.
func waitPort(t *testing.T, port int) {
	t.Helper()
	for range 100 {
		if c, err := net.Dial("tcp", "127.0.0.1:"+strconv.Itoa(port)); err == nil {
			c.Close()
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("port %d does not listen", port)
}
