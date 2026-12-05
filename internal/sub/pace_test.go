package sub_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/arngory/raycontrol/internal/sub"
)

// One device's subscriptions keep to a pace (review 2026-12, finding 2):
// each is built and signed afresh, on the store's one connection, and the
// device's MAC is good for minutes. A few at once go out at once; more
// wait their turn and are as fresh as any (seq grows); past the wait the
// answer is 429 with Retry-After: never the 404 that tells a client its
// device is revoked, and never a dropped stream, which the Niko of
// v0.37.2's time takes for a closed port and answers with a dozen requests
// more (every carrier, address and relay). Other devices keep their pace.
func TestSubscriptionPace(t *testing.T) {
	const burst, every, wait = 3, 200 * time.Millisecond, 500 * time.Millisecond
	f := setup(t)
	other, otherKey, err := f.st.CreateDevice(context.Background(), "alice", "laptop", "user")
	if err != nil {
		t.Fatal(err)
	}
	srv := &sub.Server{Store: f.st, Keys: f.keys, Log: quiet(), Requests: &sub.Requests{}}
	sub.SetPace(srv, burst, every, wait)
	ts := httptest.NewServer(srv)
	defer ts.Close()
	var retry sync.Map // Retry-After values seen with a 429
	get := func(id string, key [32]byte) (int, uint64, error) {
		req, _ := http.NewRequest(http.MethodGet, ts.URL+sub.Path, nil)
		req.Header.Set(sub.DeviceHeader, id)
		req.Header.Set("Authorization", sub.AuthToken(key, time.Now().Unix()/60))
		resp, err := ts.Client().Do(req)
		if err != nil {
			return 0, 0, err
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			retry.Store(resp.Header.Get("Retry-After"), true)
			return resp.StatusCode, 0, nil
		}
		var env sub.Envelope
		if err := json.NewDecoder(resp.Body).Decode(&env); err != nil {
			return 0, 0, err
		}
		p, err := sub.Verify(env, f.keys.PublicJSON())
		return resp.StatusCode, p.Seq, err
	}

	// One after another: the burst at once, then one every interval.
	var last uint64
	start := time.Now()
	for i := range burst + 2 {
		code, seq, err := get(f.device.ID, f.key)
		if err != nil || code != http.StatusOK || seq <= last {
			t.Fatalf("request %d: %d seq %d (last %d) %v", i, code, seq, last, err)
		}
		last = seq
	}
	if took := time.Since(start); took < 2*every-50*time.Millisecond {
		t.Fatalf("%d requests in %v: no pace", burst+2, took)
	}
	// The other device at once.
	start = time.Now()
	if code, _, err := get(other.ID, otherKey); err != nil || code != http.StatusOK || time.Since(start) > every/2 {
		t.Fatalf("the other device: %d %v after %v", code, err, time.Since(start))
	}

	// Many at once: as many as the wait holds go out, the others get 429
	// and a whole number of seconds to wait; none is a 404, none is left
	// without an answer.
	time.Sleep(burst * every)
	const n = 30
	var mu sync.Mutex
	codes := map[int]int{}
	var wg sync.WaitGroup
	for range n {
		wg.Go(func() {
			code, _, err := get(f.device.ID, f.key)
			if err != nil {
				code = -1
			}
			mu.Lock()
			codes[code]++
			mu.Unlock()
		})
	}
	wg.Wait()
	t.Logf("%d at once: %v", n, codes)
	if most := burst + int(wait/every) + 1; codes[http.StatusOK] > most || codes[http.StatusOK] < burst ||
		codes[http.StatusOK]+codes[http.StatusTooManyRequests] != n {
		t.Fatalf("%d at once: %v (at most %d answers, the rest 429)", n, codes, most)
	}
	seen := 0
	retry.Range(func(k, _ any) bool {
		seen++
		if s, _ := k.(string); s != "1" && s != "2" && s != "3" && s != "4" && s != "5" && s != "6" {
			t.Errorf("Retry-After %q: want whole seconds until the turn", k)
		}
		return true
	})
	if seen == 0 {
		t.Error("no 429 carried Retry-After")
	}
	if got := srv.Requests.Paced.Load(); got != uint64(codes[http.StatusTooManyRequests]) { //nolint:gosec // G115: a count
		t.Errorf("paced counted %d, answered %d", got, codes[http.StatusTooManyRequests])
	}
}
