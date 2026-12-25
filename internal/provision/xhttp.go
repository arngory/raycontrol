package provision

import (
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"regexp"
	"slices"

	"github.com/arngory/raycontrol/internal/store"
)

// XHTTPReality is XHTTP form A (docs/spec/xhttp-a-v1.md): VLESS with
// Vision and VLESS Encryption over XHTTP in stream-one over REALITY, its own
// Xray process, keys, path and name, behind the front on TCP 443 as
// REALITY is. Only beside an enabled REALITY of the same site (§3, §18
// item 6): it has no answer of its own to names the front does not know.
const XHTTPReality = "xhttp-reality"

// SecretXHTTPPath is form A's path without its leading slash (§11): 22
// base64url characters of 16 random bytes, made with the service and
// changed with its keys (§13). Not a secret from its users; never seen by
// one who did not get past REALITY.
const SecretXHTTPPath = "xhttp_path"

// xhttpPathRE is a path as §12.2 promises it, without the leading slash.
var xhttpPathRE = regexp.MustCompile(`^[A-Za-z0-9_-]{22}$`)

// ValidXHTTPPath reports whether p (no leading slash) is a path of form A.
func ValidXHTTPPath(p string) bool { return xhttpPathRE.MatchString(p) }

// newXHTTPPath makes a path of form A (§11).
func newXHTTPPath() ([]byte, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return nil, err
	}
	return []byte(base64.RawURLEncoding.EncodeToString(b)), nil
}

// HasRealityKeys reports whether services of a kind have REALITY's keys:
// their epochs (R4-7), their server name's moves (R4-42) and the previous
// set's inbound (R4-19). REALITY and XHTTP form A (§13).
func HasRealityKeys(kind string) bool { return kind == "reality" || kind == XHTTPReality }

// KeySecrets are the secrets of one key set of a kind with REALITY's keys:
// form A's path goes with its keys (§13).
func KeySecrets(kind string) []string {
	if kind == XHTTPReality {
		return append(slices.Clone(RealitySecrets), SecretXHTTPPath)
	}
	return RealitySecrets
}

// keySecrets makes a key set of a kind with REALITY's keys.
func keySecrets(kind string, secrets map[string][]byte) error {
	if err := realitySecrets(secrets); err != nil {
		return err
	}
	if kind == XHTTPReality {
		p, err := newXHTTPPath()
		if err != nil {
			return err
		}
		secrets[SecretXHTTPPath] = p
	}
	return nil
}

// xhttpService fills in a new form A (§3): its site is that of an enabled
// REALITY of the node's own site, its name a new label under the node's
// domain whatever the site's (newZone, R4-42 moves it as REALITY's), its
// keys and path its own. What it does not take: a target of its own (its
// non-clients meet its site), a name, ports or open (TCP 443 behind the
// front, opened by REALITY's open, §3, §18 item 2).
func xhttpService(settings map[string]any, all []store.Service, newName func() (string, error), secrets map[string][]byte) error {
	for _, key := range []string{"target", "sni", "ports", "open"} {
		if _, ok := settings[key]; ok {
			return fmt.Errorf("%w %s: no %s of its own (docs/spec/xhttp-a-v1.md §3): its site, a name of the node's domain, TCP 443 behind the front",
				store.ErrInvalid, XHTTPReality, key)
		}
	}
	site, ok := realitySite(settings, all)
	if !ok {
		return fmt.Errorf("%w %s works beside an enabled REALITY of the node's own site, which answers the names the front does not know: "+
			"add reality first (rayctl service add reality reality)", store.ErrInvalid, XHTTPReality)
	}
	settings["site"] = site
	name, err := newName()
	if err != nil {
		return err
	}
	settings["sni"] = name
	if err := realitySettings(settings); err != nil {
		return err
	}
	return keySecrets(XHTTPReality, secrets)
}

// realitySite is the site of a service that shares TCP 443 with REALITY:
// the one its settings name, or else that of the first enabled REALITY
// with one, which the front sends unknown names to; false without an
// enabled REALITY on it.
func realitySite(settings map[string]any, all []store.Service) (string, bool) {
	if v := settings["site"]; v != nil && v != "" {
		site, _ := v.(string)
		return site, realityOnSite(all, site, 0)
	}
	for _, s := range all {
		if s.Kind == "reality" && s.Enabled && siteOf(s) != "" {
			return siteOf(s), true
		}
	}
	return "", false
}

// realityOnSite reports whether an enabled REALITY other than the one of
// ID except steals from site.
func realityOnSite(all []store.Service, site string, except int64) bool {
	return site != "" && slices.ContainsFunc(all, func(s store.Service) bool {
		return s.Kind == "reality" && s.Enabled && s.ID != except && siteOf(s) == site
	})
}
