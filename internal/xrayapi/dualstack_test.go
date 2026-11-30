//go:build linux

package xrayapi_test

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/arngory/raycontrol/internal/provision"
	"github.com/arngory/raycontrol/internal/render"
	"github.com/arngory/raycontrol/internal/store"
	"github.com/arngory/raycontrol/internal/sub"
)

// TestNetnsDualStack: a node with IPv6 on but no IPv6 route (an
// IPv4-only VPS), a name with an A and an AAAA record, and the REALITY
// config as rendered, connection limits on: every connection through
// REALITY reaches the page. The same config with UseIP (the render before
// the route check) loses some: Xray dials the AAAA half the time, gets
// ENETUNREACH, and with the limits does not dial again.
//
// Hermetic: a network namespace with loopback alone, the page on a
// documentation address put on it, the name in Xray's own hosts instead
// of the public DoH. It runs as root under unshare -n, or under
// unshare -rn, with RAYCONTROL_NETNS_TEST=1 and XRAY_BIN (an Xray of the
// pinned fork); not "WithXray", which the unprivileged run would take and
// skip. The CI step comes with arngory/raycontrol#142.
func TestNetnsDualStack(t *testing.T) {
	bin := os.Getenv("XRAY_BIN")
	if bin == "" || os.Getenv("RAYCONTROL_NETNS_TEST") != "1" {
		t.Skip("set XRAY_BIN and RAYCONTROL_NETNS_TEST=1, and run as root under unshare -n or -rn")
	}
	const (
		name = "dual.test"
		a4   = "203.0.113.7"
		a6   = "2001:db8::7"
		n    = 40
	)
	for _, args := range [][]string{{"link", "set", "lo", "up"}, {"addr", "add", a4 + "/32", "dev", "lo"}} {
		if out, err := exec.Command("ip", args...).CombinedOutput(); err != nil {
			t.Fatalf("ip %v: %v\n%s", args, err, out)
		}
	}
	// The failure's condition: IPv6 sockets, no route.
	if _, err := net.DialTimeout("tcp", net.JoinHostPort(a6, "80"), time.Second); !errors.Is(err, syscall.ENETUNREACH) {
		t.Fatalf("dial %s: %v, want ENETUNREACH (not a namespace with loopback alone?)", a6, err)
	}
	if !render.HostIPv6() || render.HostIPv6Egress() {
		t.Fatalf("IPv6 sockets %v, egress %v: want sockets and no egress", render.HostIPv6(), render.HostIPv6Egress())
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	dir := t.TempDir()
	targetCert := selfSignedCert(t, "target.test")
	target, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{targetCert}, NextProtos: []string{"h2", "http/1.1"}})
	if err != nil {
		t.Fatal(err)
	}
	defer target.Close()
	go http.Serve(target, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, "decoy") }))
	page, err := net.Listen("tcp", net.JoinHostPort(a4, "0"))
	if err != nil {
		t.Fatal(err)
	}
	defer page.Close()
	go http.Serve(page, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, "through reality") }))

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
	if m.IPv6Egress || m.ConnLimitOff {
		t.Fatalf("model: IPv6 egress %v, limits off %v", m.IPv6Egress, m.ConnLimitOff)
	}
	m.FrontTCP = false // Xray on its own TCP port (R2-7)
	paths := render.Paths{Rendered: filepath.Join(dir, "rendered"), Run: filepath.Join(dir, "run")}
	if err := os.MkdirAll(filepath.Dir(paths.APISocket("reality")), 0o755); err != nil {
		t.Fatal(err)
	}
	reality := m.Services[slices.IndexFunc(m.Services, func(s render.Service) bool { return s.Kind == "reality" })]
	link, err := sub.RealityLink(m, reality, user.ID)
	if err != nil {
		t.Fatal(err)
	}

	// run starts the rendered REALITY config, as it is but for the name's
	// records and the page's documentation addresses, which freedom
	// refuses by default; and counts the fetches through it that fail.
	run := func(m render.Model, want string) (int, string) {
		t.Helper()
		os.Remove(paths.APISocket("reality")) // the previous run's
		files, _, err := render.Render(m, paths)
		if err != nil {
			t.Fatal(err)
		}
		var cfg map[string]any
		if err := json.Unmarshal(files[slices.IndexFunc(files, func(f render.File) bool { return f.Service == "reality" })].Content, &cfg); err != nil {
			t.Fatal(err)
		}
		// Info: freedom logs each dial's address ("replace destination
		// with tcp:[2001:db8::7]:…"), the evidence that a fetch reached the
		// AAAA.
		cfg["log"] = map[string]any{"loglevel": "info", "access": "none"}
		dns := cfg["dns"].(map[string]any)
		if dns["queryStrategy"] != want {
			t.Fatalf("dns %v, want queryStrategy %s", dns, want)
		}
		delete(dns, "servers")
		dns["hosts"] = map[string]any{name: []string{a4, a6}}
		for _, o := range cfg["outbounds"].([]any) {
			o := o.(map[string]any)
			if o["tag"] != "direct" {
				continue
			}
			if so := o["streamSettings"].(map[string]any)["sockopt"].(map[string]any); so["domainStrategy"] != want {
				t.Fatalf("freedom sockopt %v, want domainStrategy %s", so, want)
			}
			o["settings"] = map[string]any{"finalRules": []map[string]any{{"action": "allow", "ip": []string{a4 + "/32", a6 + "/128"}}}}
		}
		server := writeJSON(t, cfg)
		if out, err := exec.Command(bin, "run", "-test", "-c", server).CombinedOutput(); err != nil {
			t.Fatalf("xray -test: %v\n%s", err, out)
		}
		var logs syncBuffer
		stop := runXrayTo(t, bin, server, &logs)
		defer stop()
		socks, stopClient := realitySocks(t, bin, link, "")
		defer stopClient()
		proxy, _ := url.Parse("socks5://127.0.0.1:" + strconv.Itoa(socks))
		// A connection of its own each time: each is a dial of freedom.
		hc := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxy), DisableKeepAlives: true}, Timeout: 5 * time.Second}
		pageURL := "http://" + net.JoinHostPort(name, strconv.Itoa(page.Addr().(*net.TCPAddr).Port)) + "/"
		get := func() error {
			resp, err := hc.Get(pageURL)
			if err != nil {
				return err
			}
			defer resp.Body.Close()
			if body, _ := io.ReadAll(resp.Body); string(body) != "through reality" {
				return fmt.Errorf("body %q", body)
			}
			return nil
		}
		// The first one once both processes are up.
		for i := 0; ; i++ {
			err := get()
			if err == nil {
				break
			}
			if i == 50 {
				t.Fatalf("no first fetch: %v", err)
			}
			time.Sleep(100 * time.Millisecond)
		}
		failed := 0
		for range n {
			if err := get(); err != nil {
				failed++
			}
		}
		stop()
		return failed, logs.String()
	}

	if failed, _ := run(m, "UseIPv4"); failed != 0 {
		t.Errorf("rendered without an IPv6 route: %d of %d fetches failed", failed, n)
	}
	// The control: with UseIP the fetches do reach the dead family (freedom
	// logs dials to the AAAA), and the fork's dial goes on to the A
	// (arngory/Xray-core#13), so none fails either. Before that fork commit
	// some 20 of 40 failed here.
	m.IPv6Egress = true
	failed, logs := run(m, "UseIP")
	unreachable := strings.Count(logs, "replace destination with tcp:["+a6+"]")
	if unreachable == 0 {
		t.Errorf("UseIP without an IPv6 route: no dial to the AAAA in Xray's log; the test does not reach the dead family")
	}
	if failed != 0 {
		t.Errorf("UseIP without an IPv6 route: %d of %d fetches failed; the fork's dial did not go on to the A", failed, n)
	}
	t.Logf("UseIP without an IPv6 route: %d of %d fetches failed, %d dials to the AAAA", failed, n, unreachable)
}

// syncBuffer is a bytes.Buffer for a process's output, read after it ends.
type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.String()
}

// runXrayTo is runXray with its output copied to w as well as stderr.
func runXrayTo(t *testing.T, bin, cfg string, w io.Writer) (stop func()) {
	t.Helper()
	cmd := exec.Command(bin, "run", "-c", cfg)
	cmd.Stdout, cmd.Stderr = io.MultiWriter(os.Stderr, w), io.MultiWriter(os.Stderr, w)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	var once sync.Once
	stop = func() { once.Do(func() { cmd.Process.Kill(); cmd.Wait() }) }
	t.Cleanup(stop)
	return stop
}
