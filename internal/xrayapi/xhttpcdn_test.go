package xrayapi_test

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/arngory/raycontrol/internal/deploy"
	"github.com/arngory/raycontrol/internal/provision"
	"github.com/arngory/raycontrol/internal/render"
	"github.com/arngory/raycontrol/internal/store"
	"github.com/arngory/raycontrol/internal/sub"
)

// TestXHTTPCDNWithXray: XHTTP form B (spec/xhttp-b-v1.md) as a node has it:
// the service made in a store, its files rendered, rayd xhttp run by its
// unit's own command line, inner in Xray, and as the client an Xray built
// from the device's line; no CDN between. A device revoked loses its live
// download and gets the site's answer, its user's other device goes on. Set
// XRAY_BIN.
func TestXHTTPCDNWithXray(t *testing.T) {
	bin := os.Getenv("XRAY_BIN")
	if bin == "" {
		t.Skip("set XRAY_BIN to an Xray built from arngory/xray-core")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	dir := t.TempDir()
	rayd := os.Getenv("RAYD_BIN")
	if rayd == "" {
		rayd = filepath.Join(dir, "rayd")
		if out, err := exec.CommandContext(ctx, "go", "build", "-o", rayd, "github.com/arngory/raycontrol/cmd/rayd").CombinedOutput(); err != nil {
			t.Fatalf("go build rayd: %v\n%s", err, out)
		}
	}
	st, err := store.Open(ctx, filepath.Join(dir, "rayd.db"))
	must(err)
	defer st.Close()
	_, err = provision.Init(ctx, st, provision.Options{Host: "127.0.0.1", Domain: "example.com"})
	must(err)
	_, err = provision.CreateService(ctx, st, store.Service{Kind: "reality", Name: "r", Enabled: true})
	must(err)
	// A port free here may be in the node's range of SPA's ports, drawn at
	// random: another one then.
	var port int
	var svc store.Service
	for range 20 {
		port = freePort(t)
		if svc, err = provision.CreateService(ctx, st, store.Service{Kind: provision.XHTTPCDN, Name: "cdn", Enabled: true,
			Settings: fmt.Sprintf(`{"cdn":"custom","host":"cdn1.example.com","port":%d,"ranges":["198.51.100.0/24"]}`, port)}); !errors.Is(err, store.ErrInvalid) {
			break
		}
	}
	must(err)
	siteSvc, err := st.ServiceByName(ctx, "site")
	must(err)
	longChain(t, ctx, st, siteSvc, provision.SiteName(siteSvc), "cdn1.example.com")
	_, err = st.CreateUser(ctx, store.User{Name: "alice", Enabled: true})
	must(err)
	must(st.SetUserServices(ctx, "alice", []int64{svc.ID}))
	lost, lostKey, err := st.CreateDevice(ctx, "alice", "lost", "user")
	must(err)
	_, keptKey, err := st.CreateDevice(ctx, "alice", "kept", "user")
	must(err)

	paths := render.Paths{Rendered: filepath.Join(dir, "rendered"), Run: filepath.Join(dir, "run")}
	var m render.Model
	var files []render.File
	write := func(service string) {
		t.Helper()
		m, err = render.CollectForRender(ctx, st)
		must(err)
		m.XHTTPCDN = true
		files, _, err = render.Render(m, paths)
		must(err)
		for _, f := range files {
			if f.Service != service && service != "" {
				continue
			}
			content := f.Content
			if f.Service == "inner" && strings.HasSuffix(f.Path, "xray.json") {
				// The test's page is on loopback, which a node keeps out.
				var c map[string]any
				must(json.Unmarshal(content, &c))
				c["routing"] = map[string]any{}
				c["outbounds"] = []any{map[string]any{"protocol": "freedom", "settings": map[string]any{"finalRules": []any{map[string]any{"action": "allow"}}}}}
				content, _ = json.Marshal(c)
			}
			must(os.MkdirAll(filepath.Dir(f.Path), 0o755))
			must(os.WriteFile(f.Path, content, 0o600))
		}
	}
	write("")
	for _, d := range []string{filepath.Join(paths.Run, "inner"), filepath.Dir(paths.APISocket("inner"))} {
		must(os.MkdirAll(d, 0o755))
	}
	runXray(t, bin, filepath.Join(paths.Rendered, "inner", "xray.json"))
	waitFile(t, paths.InnerSocket("inner"))

	// The unit's own command line, the credential from where root takes it.
	bins := deploy.DefaultBinaries
	bins.Rayd = rayd
	plan := deploy.Build(deploy.InputsOf(m, files, paths), paths, bins)
	var args []string
	for _, f := range plan.Files {
		if f.Path == deploy.UnitPath(render.UnitName("cdn")) {
			for _, l := range strings.Split(string(f.Content), "\n") {
				if a, ok := strings.CutPrefix(l, "ExecStart="); ok {
					args = strings.Fields(strings.ReplaceAll(a, paths.Credential("cdn", render.CDNKey), filepath.Join(paths.Rendered, "cdn", render.CDNKey)))
				}
			}
		}
	}
	if len(args) == 0 {
		t.Fatalf("no unit: %v", plan.Warnings)
	}
	cmd := exec.CommandContext(ctx, args[0], args[1:]...)
	cmd.Stdout, cmd.Stderr = os.Stderr, os.Stderr
	must(cmd.Start())
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })

	page := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "through reality") // what tryThroughLink's kind expects
		if r.URL.Path == "/long" {
			w.(http.Flusher).Flush()
			<-r.Context().Done()
		}
	}))
	defer page.Close()
	chain := string(func() []byte { s, _ := st.ServiceSecrets(ctx, siteSvc.ID); return s[provision.SecretTLSChain] }())
	root := chain[strings.LastIndex(chain, "-----BEGIN"):]
	client := func(device []byte) *http.Client {
		t.Helper()
		var link string
		for _, u := range m.Users {
			ps, err := sub.DeviceProfiles(m, u, device)
			must(err)
			for _, p := range ps {
				if p.Svc == uint16(svc.ID) {
					link = p.Link
				}
			}
		}
		u, err := url.Parse(link)
		must(err)
		q := u.Query()
		if u.Host != "cdn1.example.com:"+strconv.Itoa(port) || q.Has("niko-pin") || q.Has("niko-ip") || q.Get("niko-cdn") != "1" {
			t.Fatalf("the line goes to %s with %d parameters", u.Host, len(q))
		}
		socks := freePort(t)
		runXray(t, bin, writeJSON(t, map[string]any{
			"log":      map[string]string{"loglevel": "warning"},
			"inbounds": []any{map[string]any{"listen": "127.0.0.1", "port": socks, "protocol": "socks"}},
			"outbounds": []any{map[string]any{"protocol": "vless", "settings": map[string]any{"vnext": []any{map[string]any{
				"address": "127.0.0.1", "port": port, "users": []any{map[string]any{"id": u.User.Username(), "encryption": q.Get("encryption")}}}}},
				"streamSettings": map[string]any{"network": q.Get("type"), "security": q.Get("security"),
					"tlsSettings": map[string]any{"serverName": q.Get("sni"), "fingerprint": q.Get("fp"), "alpn": []string{q.Get("alpn")},
						"certificates": []any{map[string]any{"usage": "verify", "certificate": strings.Split(strings.TrimSpace(root), "\n")}}},
					"xhttpSettings": map[string]any{"path": q.Get("path"), "host": q.Get("host"), "mode": q.Get("mode"), "extra": json.RawMessage(q.Get("extra"))}}}},
		}))
		proxy, _ := url.Parse("socks5://127.0.0.1:" + strconv.Itoa(socks))
		return &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxy), DisableKeepAlives: true}, Timeout: 40 * time.Second}
	}
	get := func(c *http.Client, tries int) error {
		var err error
		for range tries {
			var r *http.Response
			if r, err = c.Get(page.URL); err == nil {
				b, rerr := io.ReadAll(r.Body)
				r.Body.Close()
				if rerr == nil && string(b) == "through reality" {
					return nil
				}
				err = fmt.Errorf("body %q, %w", b, rerr)
			}
			time.Sleep(200 * time.Millisecond)
		}
		return err
	}
	a, b := client(lostKey[:]), client(keptKey[:])
	if err := get(a, 30); err != nil {
		t.Fatalf("the first device: %v", err)
	}
	if err := get(b, 30); err != nil {
		t.Fatalf("the second device: %v", err)
	}
	long, err := a.Get(page.URL + "/long")
	must(err)
	defer long.Body.Close()
	_, err = io.ReadFull(long.Body, make([]byte, len("through reality")))
	must(err)

	// The token of the lost device leaves the file; what its user's other
	// device has rotates at its own time and still holds.
	_, err = st.RevokeDeviceOverlap(ctx, lost.ID)
	must(err)
	write("cdn")
	cut := make(chan error, 1)
	go func() { _, err := io.Copy(io.Discard, long.Body); cut <- err }()
	select {
	case <-cut:
	case <-time.After(10 * time.Second):
		t.Fatal("the revoked device's download goes on")
	}
	a.Timeout = 3 * time.Second
	if err := get(a, 2); err == nil {
		t.Fatal("the revoked device gets through")
	}
	if err := get(b, 5); err != nil {
		t.Fatalf("the other device after it: %v", err)
	}

	// A key required (§14.4): without a CDN that adds it nobody gets
	// through, whatever the token, until it is off. A check's token is let
	// in all the same, and told that the key is missing (§14.5).
	_, err = provision.ChangeCDNKey(ctx, st, "cdn", "new", "")
	must(err)
	_, err = provision.ChangeCDNKey(ctx, st, "cdn", "require", "")
	must(err)
	token, end, err := provision.StartCDNCheck(ctx, st, "cdn", time.Now())
	must(err)
	write("cdn")
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM([]byte(root))
	check := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, ServerName: "cdn1.example.com"}}}
	edge := func() (int, string) {
		r, err := check.Get("https://127.0.0.1:" + strconv.Itoa(port) + "/" + token + "/edge")
		must(err)
		defer r.Body.Close()
		body, _ := io.ReadAll(r.Body)
		return r.StatusCode, string(body)
	}
	for range 50 {
		if code, _ := edge(); code == http.StatusOK {
			break
		}
		time.Sleep(200 * time.Millisecond)
	}
	if code, body := edge(); code != http.StatusOK || !strings.Contains(body, `"missing"`) {
		t.Fatalf("the check: %d %s", code, body)
	}
	b.Timeout = 3 * time.Second
	if err := get(b, 2); err == nil {
		t.Fatal("a device gets through without the CDN's key")
	}
	must(end(ctx))
	_, err = provision.ChangeCDNKey(ctx, st, "cdn", "off", "")
	must(err)
	write("cdn")
	if err := get(b, 30); err != nil {
		t.Fatalf("the key off: %v", err)
	}
	if code, _ := edge(); code == http.StatusOK {
		t.Fatal("the check's token outlives the check")
	}
}
