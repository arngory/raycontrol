package provision

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/arngory/raycontrol/internal/store"
	"github.com/arngory/raycontrol/internal/xhttpb"
)

// The secrets of a form B service (docs/spec/xhttp-b-v1.md §14): the keys
// its CDN proves itself with, and the token of a check that runs.
const (
	SecretCDNKeys  = "cdn_keys"
	SecretCDNCheck = "cdn_check"
)

// CDNKeys are the keys a service takes from its CDN, the newest first, and
// whether a request without one is a stranger's.
type CDNKeys struct {
	Keys     []string `json:"keys,omitempty"`
	Required bool     `json:"required,omitempty"`
}

// CDNCheck is a check's token, by its hash, and when it ends, Unix seconds.
type CDNCheck struct {
	Hash  string `json:"hash"`
	Until int64  `json:"until"`
}

// CDNCheckTime is how long a check's token is let in.
const CDNCheckTime = 15 * time.Minute

// ParseCDNKeys reads the secret SecretCDNKeys; none is no keys.
func ParseCDNKeys(b []byte) (CDNKeys, error) {
	var k CDNKeys
	if len(b) == 0 {
		return k, nil
	}
	if err := json.Unmarshal(b, &k); err != nil {
		return k, errors.New("the CDN's keys do not read") // not the text: it holds them
	}
	return k, nil
}

func cdnServiceKeys(ctx context.Context, st *store.Store, name string) (store.Service, CDNKeys, error) {
	svc, err := st.ServiceByName(ctx, name)
	if err != nil {
		return svc, CDNKeys{}, err
	}
	if svc.Kind != XHTTPCDN {
		return svc, CDNKeys{}, fmt.Errorf("%w: %s is %s, a CDN's key is %s's", store.ErrInvalid, name, svc.Kind, XHTTPCDN)
	}
	secrets, err := st.ServiceSecrets(ctx, svc.ID)
	if err != nil {
		return svc, CDNKeys{}, err
	}
	k, err := ParseCDNKeys(secrets[SecretCDNKeys])
	return svc, k, err
}

// CDNKeysOf are the keys of the form B service name.
func CDNKeysOf(ctx context.Context, st *store.Store, name string) (CDNKeys, error) {
	_, k, err := cdnServiceKeys(ctx, st, name)
	return k, err
}

// maxCDNKeys bounds the keys taken at once: new ones that were not required.
const maxCDNKeys = 8

// ChangeCDNKey changes a service's keys (§14.4): "new" adds one, and those
// before it stay taken; "require" makes the newest the only one, and
// without it a request is a stranger's; "off" takes them all away. newest,
// when given to require, is the key the caller checked: another one made
// since is not made the only one unseen.
func ChangeCDNKey(ctx context.Context, st *store.Store, name, action, newest string) (CDNKeys, error) {
	settingsMu.Lock()
	defer settingsMu.Unlock()
	svc, k, err := cdnServiceKeys(ctx, st, name)
	if err != nil {
		return k, err
	}
	switch action {
	case "new":
		b := make([]byte, 32)
		if _, err := rand.Read(b); err != nil {
			return k, err
		}
		// All since the last require stay taken: the CDN may send any of
		// them by now, and one dropped would close the service.
		if len(k.Keys) >= maxCDNKeys {
			return k, fmt.Errorf("%w: %s takes %d keys already: have the CDN send the newest, then rayctl service cdn-key %s require", store.ErrPrecondition, name, len(k.Keys), name)
		}
		k.Keys = append([]string{base64.RawURLEncoding.EncodeToString(b)}, k.Keys...)
	case "require":
		if len(k.Keys) == 0 {
			return k, fmt.Errorf("%w: %s has no key: rayctl service cdn-key %s new", store.ErrPrecondition, name, name)
		}
		if newest != "" && newest != k.Keys[0] {
			return k, fmt.Errorf("%w: %s has a newer key than the one checked", store.ErrPrecondition, name)
		}
		k = CDNKeys{Keys: k.Keys[:1], Required: true}
	case "off":
		return CDNKeys{}, st.UpdateService(ctx, svc.ID, store.ServiceUpdate{Delete: []string{SecretCDNKeys}})
	default:
		return k, fmt.Errorf("%w: a CDN key's action %q: new, require or off", store.ErrInvalid, action)
	}
	b, err := json.Marshal(k)
	if err != nil {
		return k, err
	}
	return k, st.UpdateService(ctx, svc.ID, store.ServiceUpdate{Set: map[string][]byte{SecretCDNKeys: b}})
}

// StartCDNCheck lets a token in for a check of the service's CDN (§14.5),
// one at a time, and returns it and what ends it.
func StartCDNCheck(ctx context.Context, st *store.Store, name string, now time.Time) (token string, end func(context.Context) error, err error) {
	settingsMu.Lock()
	defer settingsMu.Unlock()
	svc, _, err := cdnServiceKeys(ctx, st, name)
	if err != nil {
		return "", nil, err
	}
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", nil, err
	}
	token = base64.RawURLEncoding.EncodeToString(b)
	v, err := json.Marshal(CDNCheck{Hash: xhttpb.HashToken(token), Until: now.Add(CDNCheckTime).Unix()})
	if err != nil {
		return "", nil, err
	}
	if err := st.UpdateService(ctx, svc.ID, store.ServiceUpdate{Set: map[string][]byte{SecretCDNCheck: v}}); err != nil {
		return "", nil, err
	}
	return token, func(ctx context.Context) error {
		return st.UpdateService(ctx, svc.ID, store.ServiceUpdate{Delete: []string{SecretCDNCheck}})
	}, nil
}
