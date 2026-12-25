package render

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/pem"
	"path"
	"slices"
	"time"

	"github.com/arngory/raycontrol/internal/provision"
	"github.com/arngory/raycontrol/internal/xhttpb"
)

// The files of XHTTP form B (docs/spec/xhttp-b-v1.md), which rayd xhttp
// reads: the tokens' hashes, its site's certificate and key.
const (
	CDNUsers = "users.json"
	CDNChain = "chain.pem"
	CDNKey   = "key.pem"
)

// CDNToken is a device's token of form B (§5), the first segment of its
// requests' path: from its SPA key, which only it and the node hold, and
// the user's inner UUID, with which it rotates. The CDN sees it, and learns
// neither from it. Without a device there is none.
func CDNToken(uuid string, device []byte) string {
	if uuid == "" || len(device) == 0 {
		return ""
	}
	m := hmac.New(sha256.New, device)
	m.Write([]byte("raycontrol-xhttp-cdn-device-v1\x00" + uuid))
	return base64.RawURLEncoding.EncodeToString(m.Sum(nil)[:16])
}

// cdnUsers are the tokens a form B service takes, hashed, and whose each
// is (u<id>): of every device not revoked of its active users, for the
// inner UUIDs the rotation accepts.
func cdnUsers(m Model, s, inner Service) ([]byte, error) {
	now := m.Now
	if now.IsZero() {
		now = time.Now()
	}
	users := map[string]string{}
	for _, u := range m.Users {
		if !slices.Contains(u.Services, s.ID) || m.Inner[u.ID] == "" {
			continue
		}
		set := m.Sets[inner.ID][u.ID]
		uuids := []string{m.Inner[u.ID], set.Next}
		if now.Before(set.PrevUntil) {
			uuids = append(uuids, set.Prev)
		}
		for _, d := range m.Devices[u.ID] {
			for _, uuid := range uuids {
				if t := CDNToken(uuid, d.Key[:]); t != "" {
					users[xhttpb.HashToken(t)] = InnerEmail(u.ID)
				}
			}
		}
	}
	return jsonFile(users)
}

func cdnFiles(s Service, m Model, inner Service, p Paths) ([]File, error) {
	if _, err := provision.ParseCDN(s.Service); err != nil {
		return nil, err
	}
	var chain, keyDER []byte
	for _, x := range m.Services {
		if x.Kind == "site" && x.Name == provision.SiteOf(s.Service) {
			chain, keyDER = x.Secrets[provision.SecretTLSChain], x.Secrets[provision.SecretTLSKey]
		}
	}
	u, err := cdnUsers(m, s, inner)
	if err != nil {
		return nil, err
	}
	dir, g := path.Join(p.Rendered, s.Name), GroupName(s.Name)
	// The key and its chain go as naive's (naiveFiles).
	return []File{
		{Path: path.Join(dir, CDNUsers), Mode: 0o640, Group: g, Content: u, Service: s.Name, Reload: true},
		{Path: path.Join(dir, CDNKey), Mode: 0o600, Content: pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), Service: s.Name, Pair: path.Join(dir, CDNChain)},
		{Path: path.Join(dir, CDNChain), Mode: 0o640, Group: g, Content: chain, Service: s.Name, Reload: true, Needed: true},
	}, nil
}
