package xhttpb

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"log/slog"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"
)

// HashToken is a token as the users file has it: the file's reader learns
// no token.
func HashToken(token string) string {
	h := sha256.Sum256([]byte(token))
	return hex.EncodeToString(h[:])
}

// maxUsersFile bounds the users file.
const maxUsersFile = 64 << 20

// Users are the tokens let in, from a file rayd writes: a JSON object of
// their hashes and the users they are of. A token that leaves the file
// loses its requests at once, its downloads with them.
type Users struct {
	Path string
	Log  *slog.Logger

	mu   sync.Mutex
	last []byte
	in   map[string]admission
}

type admission struct {
	user   string
	ctx    context.Context //nolint:containedctx // ends with the token, not with a call
	cancel context.CancelFunc
}

// Load reads the file when it has changed. One that does not read leaves
// what was: rayd replaces it whole.
func (u *Users) Load() error {
	st, err := os.Stat(u.Path)
	if err != nil {
		return err
	}
	if st.Size() > maxUsersFile {
		return os.ErrInvalid
	}
	b, err := os.ReadFile(u.Path)
	if err != nil {
		return err
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.in != nil && bytes.Equal(b, u.last) {
		return nil
	}
	var users map[string]string
	if err := json.Unmarshal(b, &users); err != nil {
		return err
	}
	next := make(map[string]admission, len(users))
	for h, name := range users {
		if a, ok := u.in[h]; ok && a.user == name {
			next[h] = a
			continue
		}
		ctx, cancel := context.WithCancel(context.Background())
		next[h] = admission{name, ctx, cancel}
	}
	for h, a := range u.in {
		if next[h].ctx != a.ctx {
			a.cancel()
		}
	}
	u.in, u.last = next, b
	return nil
}

// Watch reads the file again every second.
func (u *Users) Watch(ctx context.Context) {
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
		if err := u.Load(); err != nil {
			msg = err.Error()
		}
		if msg != said && msg != "" {
			u.Log.Warn("xhttp: the users file was not read again; the users stay as they were", "err", msg)
		}
		said = msg
	}
}

// User is Server.User.
func (u *Users) User(token string) string { return u.admission(token).user }

func (u *Users) admission(token string) admission {
	if token == "" || len(token) > 64 {
		return admission{}
	}
	h := HashToken(token)
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.in[h]
}

// Handler is next with each admitted request ending when its token leaves.
func (u *Users) Handler(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		token, _, _ := strings.Cut(strings.TrimPrefix(r.URL.Path, "/"), "/")
		if a := u.admission(token); a.ctx != nil {
			ctx, cancel := context.WithCancel(r.Context())
			defer cancel()
			defer context.AfterFunc(a.ctx, cancel)()
			r = r.WithContext(ctx)
		}
		next.ServeHTTP(w, r)
	})
}
