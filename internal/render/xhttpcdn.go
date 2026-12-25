package render

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"path"
	"slices"
	"strconv"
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
	CDNEdge  = "edge.json" // the CDN's timeout and key (§14.3, §14.4)
)

// CDNToken is a device's token of a form B service (§5), the first segment
// of its requests' path: from its SPA key, which only it and the node hold,
// the user's inner UUID, with which it rotates, and the service, so that two
// CDNs do not know the device for the same. The CDN sees it, and learns
// none of them from it. Without a device there is none.
func CDNToken(uuid string, device []byte, service int64) string {
	return cdnToken("raycontrol-xhttp-cdn-device-v2\x00"+strconv.FormatInt(service, 10)+"\x00", uuid, device)
}

// cdnTokenV1 is what a subscription of v0.38.0 has in its line, the same for
// every service. It is taken still, and given to nobody.
func cdnTokenV1(uuid string, device []byte) string {
	return cdnToken("raycontrol-xhttp-cdn-device-v1\x00", uuid, device)
}

func cdnToken(label, uuid string, device []byte) string {
	if uuid == "" || len(device) == 0 {
		return ""
	}
	m := hmac.New(sha256.New, device)
	m.Write([]byte(label + uuid))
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
				for _, t := range []string{CDNToken(uuid, d.Key[:], s.ID), cdnTokenV1(uuid, d.Key[:])} {
					if t != "" {
						users[xhttpb.HashToken(t)] = InnerEmail(u.ID)
					}
				}
			}
		}
	}
	return jsonFile(users)
}

// cdnEdge is what the process knows of its CDN: its timeout, the hashes of
// its keys, and a check's token while one runs (§14.3-§14.5).
func cdnEdge(s Service) ([]byte, error) {
	c, err := provision.ParseCDN(s.Service)
	if err != nil {
		return nil, err
	}
	keys, err := provision.ParseCDNKeys(s.Secrets[provision.SecretCDNKeys])
	if err != nil {
		return nil, err
	}
	e := xhttpb.EdgeConfig{Timeout: c.Timeout, Required: keys.Required}
	for _, k := range keys.Keys {
		e.Keys = append(e.Keys, xhttpb.HashToken(k))
	}
	if b := s.Secrets[provision.SecretCDNCheck]; b != nil {
		var ck provision.CDNCheck
		if err := json.Unmarshal(b, &ck); err != nil {
			return nil, err
		}
		e.Check, e.CheckUntil = ck.Hash, ck.Until
	}
	return jsonFile(e)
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
	edge, err := cdnEdge(s)
	if err != nil {
		return nil, err
	}
	dir, g := path.Join(p.Rendered, s.Name), GroupName(s.Name)
	// The key and its chain go as naive's (naiveFiles).
	return []File{
		{Path: path.Join(dir, CDNUsers), Mode: 0o640, Group: g, Content: u, Service: s.Name, Reload: true},
		// It comes to a running process with the update to v0.39.0.
		{Path: path.Join(dir, CDNEdge), Mode: 0o640, Group: g, Content: edge, Service: s.Name, Reload: true, Appears: true},
		{Path: path.Join(dir, CDNKey), Mode: 0o600, Content: pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), Service: s.Name, Pair: path.Join(dir, CDNChain)},
		{Path: path.Join(dir, CDNChain), Mode: 0o640, Group: g, Content: chain, Service: s.Name, Reload: true, Needed: true},
	}, nil
}
