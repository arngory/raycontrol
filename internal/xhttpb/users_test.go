package xhttpb

import (
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// A token that leaves the file ends its live requests and lets in no more;
// the others' go on, and a file that does not read changes nothing.
func TestUsers(t *testing.T) {
	path := filepath.Join(t.TempDir(), "users.json")
	write := func(users map[string]string) {
		t.Helper()
		b, _ := json.Marshal(users)
		if err := os.WriteFile(path, b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(map[string]string{HashToken("one"): "u1", HashToken("two"): "u2"})
	u := &Users{Path: path, Log: slog.New(slog.DiscardHandler)}
	if err := u.Load(); err != nil {
		t.Fatal(err)
	}
	if u.User("one") != "u1" || u.User("three") != "" || u.User("") != "" || u.User(HashToken("one")) != "" {
		t.Fatal("who is let in")
	}
	started, ended := make(chan string, 2), make(chan string, 2)
	h := u.Handler(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		started <- r.URL.Path
		<-r.Context().Done()
		ended <- r.URL.Path
	}))
	for _, p := range []string{"/one/s", "/two/s"} {
		go h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, p, nil))
		<-started
	}
	if err := os.WriteFile(path, []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := u.Load(); err == nil || u.User("one") != "u1" {
		t.Fatalf("a broken file: %v, %q", err, u.User("one"))
	}
	write(map[string]string{HashToken("two"): "u2"})
	if err := u.Load(); err != nil {
		t.Fatal(err)
	}
	select {
	case p := <-ended:
		if p != "/one/s" {
			t.Fatalf("%s ended", p)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the revoked token's download goes on")
	}
	select {
	case p := <-ended:
		t.Fatalf("%s ended too", p)
	case <-time.After(50 * time.Millisecond):
	}
	if u.User("one") != "" || u.User("two") != "u2" {
		t.Fatal("who is let in after")
	}
	write(map[string]string{})
	if err := u.Load(); err != nil {
		t.Fatal(err)
	}
	<-ended
}
