package sub_test

import (
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/arngory/raycontrol/internal/sub"
)

// A request that cannot be any device's gets the usual 404 without a look
// into the store, whose one connection everything in rayd shares (review
// 2026-12, finding 1): an ID that is not 16 hex digits, an Authorization
// that does not parse or is not of these minutes. The store's clock tells
// whether it was asked: ActiveDevice reads it.
func TestMalformedRequestNoStore(t *testing.T) {
	f := setup(t)
	var asked atomic.Int64
	f.st.SetClock(func() time.Time { asked.Add(1); return time.Now() })
	srv := &sub.Server{Store: f.st, Keys: f.keys, Log: quiet()}
	now := time.Now().Unix() / 60
	good := sub.AuthToken(f.key, now)
	mac := good[len(sub.AuthScheme)+1+len(strconv.FormatInt(now, 10))+1:]
	for name, c := range map[string]struct{ id, auth string }{
		"no ID":              {"", good},
		"short ID":           {f.device.ID[:15], good},
		"long ID":            {f.device.ID + "0", good},
		"upper-case ID":      {"0123456789ABCDEF", good},
		"not hex":            {"0123456789abcdeg", good},
		"no Authorization":   {f.device.ID, ""},
		"other scheme":       {f.device.ID, "Bearer " + mac},
		"no MAC":             {f.device.ID, sub.AuthScheme + " " + strconv.FormatInt(now, 10)},
		"minute not a count": {f.device.ID, sub.AuthScheme + " x." + mac},
		"stale minute":       {f.device.ID, sub.AuthToken(f.key, now-sub.MaxClockSkew-1)},
		"MAC not base64url":  {f.device.ID, sub.AuthScheme + " " + strconv.FormatInt(now, 10) + ".+/="},
		"short MAC":          {f.device.ID, sub.AuthScheme + " " + strconv.FormatInt(now, 10) + "." + mac[:20]},
	} {
		asked.Store(0)
		req := httptest.NewRequest(http.MethodGet, sub.Path, nil)
		req.Header.Set(sub.DeviceHeader, c.id)
		if c.auth != "" {
			req.Header.Set("Authorization", c.auth)
		}
		w := httptest.NewRecorder()
		srv.ServeHTTP(w, req)
		if w.Code != http.StatusNotFound || w.Body.String() != "404 page not found\n" {
			t.Errorf("%s: %d %q", name, w.Code, w.Body.String())
		}
		if _, err := srv.Device(req); err == nil {
			t.Errorf("%s: a device", name)
		}
		if n := asked.Load(); n != 0 {
			t.Errorf("%s: the store asked %d times", name, n)
		}
	}
	// A well-formed one is the store's to answer, as before; the device's
	// own goes through.
	for name, c := range map[string]struct {
		id, auth string
		code     int
	}{
		"unknown device": {"0123456789abcdef", good, http.StatusNotFound},
		"wrong MAC":      {f.device.ID, sub.AuthToken([32]byte{1}, now), http.StatusNotFound},
		"the device":     {f.device.ID, good, http.StatusOK},
	} {
		asked.Store(0)
		req := httptest.NewRequest(http.MethodGet, sub.Path, nil)
		req.Header.Set(sub.DeviceHeader, c.id)
		req.Header.Set("Authorization", c.auth)
		w := httptest.NewRecorder()
		srv.ServeHTTP(w, req)
		if w.Code != c.code || asked.Load() == 0 {
			t.Errorf("%s: %d, the store asked %d times", name, w.Code, asked.Load())
		}
	}
}
