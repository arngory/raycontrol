package relayprobe

import (
	"context"
	"net/http/httptest"
	"testing"
	"time"

	"connectrpc.com/connect"

	perimeterv1 "github.com/arngory/raycontrol/internal/gen/raycontrol/perimeter/v1"
	"github.com/arngory/raycontrol/internal/gen/raycontrol/perimeter/v1/perimeterv1connect"
)

type bigExit struct {
	perimeterv1connect.UnimplementedRelayServiceHandler
	part int
}

func (e bigExit) FetchRules(_ context.Context, _ *connect.Request[perimeterv1.FetchRulesRequest], out *connect.ServerStream[perimeterv1.FetchRulesResponse]) error {
	return out.Send(&perimeterv1.FetchRulesResponse{Data: make([]byte, e.part)})
}

// most is the largest write it got.
type most int

func (m *most) Write(p []byte) (int, error) {
	*m = max(*m, most(len(p)))
	return len(p), nil
}

// A part of the exit's answer is bounded before it is in memory, however
// small it was on the wire; one of the exit's size passes.
func TestFetchRulesPartBound(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	for part, ok := range map[int]bool{32 << 10: true, 8 << 20: false} {
		_, h := perimeterv1connect.NewRelayServiceHandler(bigExit{part: part})
		hs := httptest.NewUnstartedServer(h)
		hs.EnableHTTP2 = true
		hs.StartTLS()
		s := &Server{Rules: rulesClient(hs.Client(), hs.URL)}
		var w most
		err := s.FetchRules(ctx, "manifest.json", 0, &w)
		hs.Close()
		if ok && (err != nil || int(w) != part) || !ok && (connect.CodeOf(err) != connect.CodeResourceExhausted || w != 0) {
			t.Fatalf("a part of %d bytes: wrote %d, %v", part, w, err)
		}
	}
}
