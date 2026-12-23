package relayprobe

import (
	"context"
	"io"
	"time"

	"connectrpc.com/connect"

	perimeterv1 "github.com/arngory/raycontrol/internal/gen/raycontrol/perimeter/v1"
	"github.com/arngory/raycontrol/internal/gen/raycontrol/perimeter/v1/perimeterv1connect"
	"github.com/arngory/raycontrol/internal/rules"
)

// fetchRulesTimeout bounds a file of the lists from the exit, as the
// mirror's own client bounds one from GitHub.
const fetchRulesTimeout = 10 * time.Minute

// maxRulesPart bounds a part of the exit's answer, unpacked (the exit sends
// 32 KiB): what the mirror refuses as too long must not fill the memory
// first.
const maxRulesPart = 128 << 10

// rulesClient is the exit's client for FetchRules.
func rulesClient(hc connect.HTTPClient, url string) perimeterv1connect.RelayServiceClient {
	return perimeterv1connect.NewRelayServiceClient(hc, url, connect.WithReadMaxBytes(maxRulesPart), connect.WithAcceptCompression("gzip", nil, nil))
}

// FetchRules writes a file of the lists the exit accepted to w
// (rules.ExitFetch, relay-entry-v1 §8). Nothing of it is checked here: the
// mirror checks the signatures, the sizes and the hashes.
func (s *Server) FetchRules(ctx context.Context, name string, version uint64, w io.Writer) error {
	ctx, cancel := context.WithTimeout(ctx, fetchRulesTimeout)
	defer cancel()
	st, err := s.Rules.FetchRules(ctx, connect.NewRequest(&perimeterv1.FetchRulesRequest{Name: name, Version: version}))
	if err != nil {
		return fetchRulesErr(err)
	}
	defer func() { _ = st.Close() }()
	for st.Receive() {
		if _, err := w.Write(st.Msg().Data); err != nil {
			cancel() // Close would read the rest
			return err
		}
	}
	return fetchRulesErr(st.Err())
}

func fetchRulesErr(err error) error {
	if connect.CodeOf(err) == connect.CodeNotFound {
		return rules.ErrNoFile
	}
	return err
}
