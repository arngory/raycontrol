package xhttpb

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"
)

// The real Xray at both ends (XRAY_BIN): its client's XHTTP packet-up with
// VLESS Encryption, taken apart here, is a plain VLESS stream to its server.
// Over h2 and over HTTP/1.1, as CDNs come to an origin either way.
func TestXray(t *testing.T) {
	bin := os.Getenv("XRAY_BIN")
	if bin == "" {
		t.Skip("XRAY_BIN is not set")
	}
	out, err := exec.CommandContext(t.Context(), bin, "vlessenc").Output()
	if err != nil {
		t.Fatal(err)
	}
	pick := func(key string) string {
		m := regexp.MustCompile(`"`+key+`": "([^"]+)"`).FindAllSubmatch(out, -1)
		if len(m) == 0 {
			t.Fatalf("vlessenc gives no %s", key)
		}
		return string(m[len(m)-1][1]) // the post-quantum one is last
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { _, _ = io.Copy(c, c); c.Close() }()
		}
	}()
	dir := t.TempDir()
	sock := filepath.Join(dir, "x.sock")
	const id = "5783a3e7-e373-51cd-8642-c83782b807c5"
	start := func(name string, conf map[string]any) {
		b, _ := json.Marshal(conf)
		path := filepath.Join(dir, name+".json")
		if err := os.WriteFile(path, b, 0o600); err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command(bin, "run", "-c", path) //nolint:gosec // G204: the test's own binary
		var log bytes.Buffer
		cmd.Stdout, cmd.Stderr = &log, &log
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
			if t.Failed() {
				t.Logf("%s: %s", name, log.String())
			}
		})
	}
	start("server", map[string]any{
		"log": map[string]any{"loglevel": "info"},
		"inbounds": []any{map[string]any{"listen": sock, "protocol": "vless", "settings": map[string]any{
			"clients": []any{map[string]any{"id": id}}, "decryption": pick("decryption")}}},
		"outbounds": []any{map[string]any{"protocol": "freedom", "settings": map[string]any{"finalRules": []any{map[string]any{"action": "allow"}}}}},
	})
	for _, proto := range []string{"h2", "http/1.1"} {
		s := &Server{Answer: http.NotFoundHandler(), User: func(token string) string {
			if token == "tok" {
				return "u1"
			}
			return ""
		}, Dial: func(ctx context.Context, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", sock)
		}}
		var mu sync.Mutex
		var protos []string
		web := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			protos = append(protos, r.Proto)
			mu.Unlock()
			s.ServeHTTP(w, r)
		}))
		web.EnableHTTP2, web.Config.HTTP2 = proto == "h2", HTTP2()
		web.StartTLS()
		defer web.Close()
		cert := strings.Split(strings.TrimSpace(string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: web.Certificate().Raw}))), "\n")
		free, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		port := free.Addr().(*net.TCPAddr).Port
		free.Close()
		to, at := ln.Addr().(*net.TCPAddr).Port, web.Listener.Addr().(*net.TCPAddr).Port
		start("client-"+strings.ReplaceAll(proto, "/", ""), map[string]any{
			"log": map[string]any{"loglevel": "info"},
			"inbounds": []any{map[string]any{"listen": "127.0.0.1", "port": port, "protocol": "dokodemo-door",
				"settings": map[string]any{"address": "127.0.0.1", "port": to, "network": "tcp"}}},
			"outbounds": []any{map[string]any{"protocol": "vless", "settings": map[string]any{"vnext": []any{map[string]any{
				"address": "127.0.0.1", "port": at, "users": []any{map[string]any{"id": id, "encryption": pick("encryption")}}}}},
				"streamSettings": map[string]any{"network": "xhttp", "security": "tls",
					"tlsSettings":   map[string]any{"serverName": "example.com", "alpn": []string{proto}, "certificates": []any{map[string]any{"usage": "verify", "certificate": cert}}},
					"xhttpSettings": map[string]any{"path": "/tok", "mode": "packet-up"}}}},
		})
		var c net.Conn
		for range 100 {
			if c, err = net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", port)); err == nil {
				break
			}
			time.Sleep(50 * time.Millisecond)
		}
		if err != nil {
			t.Fatal(err)
		}
		_ = c.SetDeadline(time.Now().Add(30 * time.Second))
		small := make([]byte, 5)
		for range 5 {
			begun := time.Now()
			if _, err := c.Write([]byte("hello")); err != nil {
				t.Fatal(err)
			}
			if _, err := io.ReadFull(c, small); err != nil || string(small) != "hello" {
				t.Fatalf("%s: %q %v", proto, small, err)
			}
			t.Logf("%s: a round trip of 5 bytes in %v", proto, time.Since(begun).Round(time.Millisecond))
		}
		want, got := make([]byte, 32<<20), make([]byte, 32<<20)
		_, _ = rand.Read(want)
		begun := time.Now()
		go func() { _, _ = c.Write(want) }()
		if _, err := io.ReadFull(c, got); err != nil || !bytes.Equal(got, want) {
			t.Fatalf("%s: 32 MiB there and back: %v", proto, err)
		}
		t.Logf("%s: 32 MiB there and back in %v", proto, time.Since(begun).Round(time.Millisecond))
		c.Close()
		mu.Lock()
		for _, p := range protos {
			if want := map[string]string{"h2": "HTTP/2.0", "http/1.1": "HTTP/1.1"}[proto]; p != want {
				t.Errorf("a request over %s, not %s", p, want)
			}
		}
		mu.Unlock()
	}
}
