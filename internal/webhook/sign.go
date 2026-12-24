// Package webhook sends the node's events to the addresses an administrator
// gave (docs/spec/integrations-v1.md §4): Standard Webhooks, signed with
// Ed25519 (v2a) or HMAC-SHA256 (v1), over HTTPS, and to no address of the
// node's own or local networks. The events themselves, and their queue, are
// the store's.
package webhook

import (
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/arngory/raycontrol/internal/store"
)

// The signature schemes. v2a signs the hash of what v1 does and before it
// the endpoint's ID, which the receiver has with the key: here the
// webhook's name, wh1. (v1a, without them, the standard has given up.)
const (
	Ed25519 = "v2a"
	HMAC    = "v1"
)

// NewKey is a fresh key of a scheme.
func NewKey(scheme string) (store.WebhookKey, error) {
	if scheme != Ed25519 && scheme != HMAC {
		return store.WebhookKey{}, fmt.Errorf("%w signature %.10q: v2a or v1", store.ErrInvalid, scheme)
	}
	b := make([]byte, 32)
	_, _ = rand.Read(b) // never fails (crypto/rand)
	return store.WebhookKey{Scheme: scheme, Secret: b}, nil
}

// PublicKey is what the receiver of a v2a webhook checks with, whpk_…; ""
// for v1, whose key is a secret.
func PublicKey(k store.WebhookKey) string {
	if k.Scheme != Ed25519 {
		return ""
	}
	return "whpk_" + base64.StdEncoding.EncodeToString(receiverKey(k))
}

// SharedSecret is the secret of a v1 webhook, whsec_…, for its receiver;
// "" for v2a, whose private key nobody is given.
func SharedSecret(k store.WebhookKey) string {
	if k.Scheme != HMAC {
		return ""
	}
	return "whsec_" + base64.StdEncoding.EncodeToString(k.Secret)
}

// receiverKey are the key's bytes the receiver has.
func receiverKey(k store.WebhookKey) []byte {
	if k.Scheme == Ed25519 {
		return ed25519.NewKeyFromSeed(k.Secret).Public().(ed25519.PublicKey)
	}
	return k.Secret
}

// sign sets the three headers of Standard Webhooks, a signature for each
// key, the newest first.
func sign(h http.Header, endpoint string, keys []store.WebhookKey, id string, at time.Time, body []byte) {
	ts := strconv.FormatInt(at.Unix(), 10)
	msg := append([]byte(id+"."+ts+"."), body...)
	sigs := make([]string, 0, len(keys))
	for _, k := range keys {
		var sig []byte
		if k.Scheme == Ed25519 {
			sum := sha256.Sum256(append([]byte(endpoint+"."), msg...))
			sig = ed25519.Sign(ed25519.NewKeyFromSeed(k.Secret), sum[:])
		} else {
			m := hmac.New(sha256.New, k.Secret)
			m.Write(msg)
			sig = m.Sum(nil)
		}
		sigs = append(sigs, k.Scheme+","+base64.StdEncoding.EncodeToString(sig))
	}
	h.Set("webhook-id", id)
	h.Set("webhook-timestamp", ts)
	h.Set("webhook-signature", strings.Join(sigs, " "))
}

// ChallengeResponse is the header a receiver answers a check of its address
// with (wev-v1, §4.6): key is what it was given, without its prefix, and
// for v2a the endpoint's ID with it.
func ChallengeResponse(scheme, endpoint string, key []byte, challenge string) string {
	if scheme == Ed25519 {
		key = slices.Concat(key, []byte("."+endpoint))
	}
	m := hmac.New(sha256.New, key)
	m.Write([]byte("wev-v1"))
	m = hmac.New(sha256.New, m.Sum(nil))
	m.Write([]byte(challenge))
	return scheme + "," + base64.StdEncoding.EncodeToString(m.Sum(nil))
}

// answered reports whether got is the answer by one of the keys.
func answered(endpoint string, keys []store.WebhookKey, challenge, got string) bool {
	ok := false
	for _, k := range keys {
		if hmac.Equal([]byte(got), []byte(ChallengeResponse(k.Scheme, endpoint, receiverKey(k), challenge))) {
			ok = true
		}
	}
	return ok
}
