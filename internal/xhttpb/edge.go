package xhttpb

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"syscall"
	"time"
)

// KeyHeader is the header a CDN adds to its requests when the service has a
// key (docs/spec/xhttp-b-v1.md §14.4).
const KeyHeader = "X-Edge-Key"

// CheckUser is whose the sessions of a check's token are (§14.5): no user's
// name (u<id>), so they share no limit of a user's.
const CheckUser = "check"

// edgePath is the path, in a session's place, that tells a check whether
// the key came.
const edgePath = "edge"

// EdgeConfig is what the process knows of its CDN, from a file rayd
// writes: hashes, no key and no token.
type EdgeConfig struct {
	// Timeout is how many seconds the CDN waits for a byte; 0: not told.
	Timeout int `json:"timeout,omitempty"`
	// Keys are the hashes of the keys taken, the newest first, and Required whether a request
	// without one is a stranger's.
	Keys     []string `json:"keys,omitempty"`
	Required bool     `json:"required,omitempty"`
	// Check is the hash of a check's token, let in until CheckUntil (Unix
	// seconds).
	Check      string `json:"check,omitempty"`
	CheckUntil int64  `json:"check_until,omitempty"`
}

// maxEdgeFile bounds the file.
const maxEdgeFile = 64 << 10

// Edge reads the file and applies it. Until it has been read once, everyone
// is a stranger: whether a key is required is not known.
type Edge struct {
	Path string
	Log  *slog.Logger

	mu   sync.Mutex
	last []byte
	cfg  *EdgeConfig
}

// Load reads the file when it has changed; one that does not read leaves
// what was.
func (e *Edge) Load() error {
	f, err := os.Open(e.Path)
	if err != nil {
		return err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxEdgeFile+1))
	if err != nil {
		return err
	}
	if len(b) > maxEdgeFile {
		return os.ErrInvalid
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.cfg != nil && bytes.Equal(b, e.last) {
		return nil
	}
	var c EdgeConfig
	if err := json.Unmarshal(b, &c); err != nil {
		return err
	}
	e.cfg, e.last = &c, b
	return nil
}

// Watch reads the file again every second.
func (e *Edge) Watch(ctx context.Context) {
	t := time.NewTicker(time.Second)
	defer t.Stop()
	said := ""
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		msg := ""
		if err := e.Load(); err != nil {
			msg = err.Error()
		}
		if msg != said && msg != "" {
			e.Log.Warn("xhttp: the CDN's file was not read again; its key and timeout stay as they were", "err", msg)
		}
		said = msg
	}
}

func (e *Edge) config() (EdgeConfig, bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.cfg == nil {
		return EdgeConfig{}, false
	}
	return *e.cfg, true
}

// Waits are how often a silent framed download is looked at and how long a
// piece waits for its turn, for Server.Waits: three fifths of the CDN's
// timeout at most, so that it hears from the node before it gives up
// (§14.3), and never longer than without the setting: a client takes a
// longer silence for a dead stream (§4.1). Zero: the limits' own.
func (e *Edge) Waits() (tick, wait time.Duration) {
	c, _ := e.config()
	if c.Timeout <= 0 {
		return 0, 0
	}
	t := time.Duration(c.Timeout) * time.Second
	return min(t/5, DefaultLimits.Tick), min(t*3/5, DefaultLimits.Wait)
}

// Checks says whether token is the check's.
func (e *Edge) Checks(token string) bool {
	c, _ := e.config()
	return c.Check != "" && token != "" && len(token) <= 64 && time.Now().Unix() < c.CheckUntil &&
		subtle.ConstantTimeCompare([]byte(HashToken(token)), []byte(c.Check)) == 1
}

// key says how a request's key is: none (the service has none), missing,
// wrong, ok (the newest) or old: one still taken, which is not to pass for
// the newest when that is about to be the only one (§14.4).
func (c EdgeConfig) key(r *http.Request) string {
	got := r.Header.Values(KeyHeader)
	switch {
	case len(c.Keys) == 0:
		return "none"
	case len(got) == 0:
		return "missing"
	case len(got) > 1:
		// The client's own beside the CDN's: which is whose is not known.
		return "wrong"
	}
	h := sha256.Sum256([]byte(got[0]))
	mine, is := []byte(hex.EncodeToString(h[:])), "wrong"
	for i, k := range c.Keys {
		if subtle.ConstantTimeCompare(mine, []byte(k)) == 1 {
			if is = "old"; i == 0 {
				return "ok"
			}
		}
	}
	return is
}

// admits says whether a request goes on: with a key taken, when one is
// required.
func (c EdgeConfig) admits(r *http.Request) bool {
	if !c.Required {
		return true
	}
	k := c.key(r)
	return k == "ok" || k == "old"
}

// Handler is next for the requests the CDN's key is on, when one is
// required, and strangers for the others, whatever token they have. A
// check's go on without: it is what finds out about the key.
func (e *Edge) Handler(next, strangers http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, ok := e.config()
		if !ok {
			strangers.ServeHTTP(w, r)
			return
		}
		token, rest, _ := strings.Cut(strings.TrimPrefix(r.URL.Path, "/"), "/")
		if e.Checks(token) {
			if r.Method == http.MethodGet && rest == edgePath {
				h := w.Header()
				h.Set("Cache-Control", "no-store")
				h.Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(map[string]string{"key": c.key(r)})
				return
			}
			next.ServeHTTP(w, r)
			return
		}
		if !c.admits(r) {
			strangers.ServeHTTP(w, r)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// Echo is a stream that gives back what it is sent, in Xray's place for a
// check: a socket pair, which ends one way at a time as Xray's does.
func Echo() (net.Conn, error) {
	// Not SOCK_CLOEXEC: rayctl is built for macOS too, which has none.
	syscall.ForkLock.RLock()
	fds, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_STREAM, 0)
	if err == nil {
		syscall.CloseOnExec(fds[0])
		syscall.CloseOnExec(fds[1])
	}
	syscall.ForkLock.RUnlock()
	if err != nil {
		return nil, err
	}
	var ends [2]net.Conn
	for i, fd := range fds {
		f := os.NewFile(uintptr(fd), "echo")
		c, cerr := net.FileConn(f) // a copy of the descriptor
		_ = f.Close()
		if cerr != nil {
			err = cerr
			continue
		}
		ends[i] = c
	}
	if err != nil {
		for _, c := range ends {
			if c != nil {
				_ = c.Close()
			}
		}
		return nil, err
	}
	go func() {
		defer ends[1].Close()
		_, _ = io.Copy(ends[1], ends[1])
	}()
	return ends[0], nil
}
