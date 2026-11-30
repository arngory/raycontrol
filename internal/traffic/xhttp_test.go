package traffic

import (
	"slices"
	"testing"

	"github.com/arngory/raycontrol/internal/provision"
	"github.com/arngory/raycontrol/internal/store"
)

// XHTTP form A's own Xray counts its users' bytes as REALITY's does
// (spec/xhttp-a-v1.md §3.1): a source of its own, for its users; the
// traffic limit holds there too.
func TestProcessesXHTTP(t *testing.T) {
	services := []store.Service{{ID: 1, Kind: "reality", Name: "r", Enabled: true}, {ID: 2, Kind: provision.XHTTPReality, Name: "x", Enabled: true},
		{ID: 3, Kind: provision.XHTTPReality, Name: "off"}}
	var keys []string
	for _, s := range Processes(testPaths)(services) {
		keys = append(keys, s.Key)
		if s.Key == "xray:x" && (!s.Counts(store.User{Services: []int64{2}}) || s.Counts(store.User{Services: []int64{1}})) {
			t.Error("form A's source counts the wrong users")
		}
	}
	if !slices.Equal(keys, []string{"xray:r", "xray:x"}) {
		t.Fatalf("sources %v", keys)
	}
}
