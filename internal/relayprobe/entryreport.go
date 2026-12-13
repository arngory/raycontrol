package relayprobe

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/proto"

	perimeterv1 "github.com/arngory/raycontrol/internal/gen/raycontrol/perimeter/v1"
	"github.com/arngory/raycontrol/internal/gen/raycontrol/perimeter/v1/perimeterv1connect"
	"github.com/arngory/raycontrol/internal/relayentry"
)

const (
	// entryLook is how often the relay takes its entry's state; a change
	// is reported at once, the same state again every entryResend.
	entryLook   = 30 * time.Second
	entryResend = 5 * time.Minute
	// entryOldExit is how long an exit that does not know ReportEntry is
	// left before the next try: it may be updated meanwhile.
	entryOldExit = time.Hour
	// maxEntryCertFile bounds a certificate file read: a PEM certificate
	// of the entry is under 1 KiB.
	maxEntryCertFile = 64 << 10
	// maxEntryCerts and maxEntryCertDER bound a certificate set of the
	// entry, as the exit does (relay-entry-v1 §11.3).
	maxEntryCerts   = 3
	maxEntryCertDER = 4 << 10
)

// EntryLists is what the relay's lists say for its entry (relay-entry-v1
// §7.3, §8).
type EntryLists struct {
	Version          uint64 // the manifest accepted; 0 none
	Country          string // the relay's country in it; "" none
	TimestampSigned  int64  // unix seconds; 0 none
	TimestampExpires int64
	Fetched          int64 // when the relay last reached the lists' source
}

// EntryReport tells the exit where the relay's entry stands
// (relay-entry-v1 §11.3, ReportEntry): taken every 30 seconds, reported at
// a change and again every 5 minutes. Watch runs it.
type EntryReport struct {
	Exit perimeterv1connect.RelayServiceClient // Watch sets the feed's when nil
	Log  *slog.Logger
	Now  func() time.Time // time.Now when nil
	// Every is how often the state is taken; 0: every 30 seconds.
	Every time.Duration
	// Port is the entry's port, TCP and UDP (§4.1); 0: root has not turned
	// the entry on here, and the report says off.
	Port int
	// Cert and Spare are the PEM files of the entry's certificates as it
	// publishes them (§4.2): the current one (the entry's -chain, its
	// first certificate taken), the spare ("" none). Read at each look.
	Cert, Spare string
	// Lists gives the relay's lists (rules.RelayLists); nil: none.
	Lists func(context.Context) EntryLists
	// Attest is the helper's input (EntryAttest); nil: no helper here,
	// verifies_chains false.
	Attest *EntryAttest

	mu      sync.Mutex
	heard   bool     // the feed said something since the start
	allowed bool     // its last part let the entry run
	modeOn  bool     // and had the attest mode on
	taken   [][]byte // the certificate set the exit took last, its current
	expect  string   // the country the exit expects of the entry; "" none
	kick    chan struct{}
	said    string // the last country mismatch said, said once

	sent     *perimeterv1.RelayEntryReport // the last report the exit took, at aside
	sentAt   time.Time
	oldExit  time.Time // when the exit last answered Unimplemented
	lastFail string    // the last failure said, said once
}

func (r *EntryReport) now() time.Time {
	if r.Now != nil {
		return r.Now()
	}
	return time.Now()
}

func (r *EntryReport) log() *slog.Logger {
	if r.Log != nil {
		return r.Log
	}
	return slog.New(slog.DiscardHandler)
}

// take is the feed's word: whether the exit lets the entry run (its part
// of the feed there, e), and with the attest mode on.
func (r *EntryReport) take(e *perimeterv1.RelayEntry) {
	allowed, modeOn, expect := e != nil, e.GetAttest() != nil, e.GetCountry()
	var taken [][]byte
	if sets := e.GetCertSets(); len(sets) > 0 && sets[0].GetUntil() == 0 {
		taken = sets[0].GetCerts()
	}
	r.mu.Lock()
	changed := !r.heard || r.allowed != allowed || r.modeOn != modeOn || r.expect != expect || !slices.EqualFunc(r.taken, taken, bytes.Equal)
	r.heard, r.allowed, r.modeOn, r.taken, r.expect = true, allowed, modeOn, taken, expect
	if r.kick == nil {
		r.kick = make(chan struct{}, 1)
	}
	kick := r.kick
	r.mu.Unlock()
	if changed {
		select {
		case kick <- struct{}{}:
		default:
		}
	}
}

// Run reports until ctx ends.
func (r *EntryReport) Run(ctx context.Context) {
	r.mu.Lock()
	if r.kick == nil {
		r.kick = make(chan struct{}, 1)
	}
	kick := r.kick
	r.mu.Unlock()
	every := r.Every
	if every <= 0 {
		every = entryLook
	}
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		r.look(ctx)
		select {
		case <-ctx.Done():
			return
		case <-kick:
		case <-t.C:
		}
	}
}

// look takes the state and reports it when it changed, when the last
// report is entryResend old, or when none went yet.
func (r *EntryReport) look(ctx context.Context) {
	r.mu.Lock()
	heard, allowed, modeOn, taken, expect := r.heard, r.allowed, r.modeOn, r.taken, r.expect
	r.mu.Unlock()
	if !heard {
		return // nothing to say before the exit has said anything
	}
	now := r.now()
	if !r.oldExit.IsZero() && now.Sub(r.oldExit) < entryOldExit {
		return
	}
	e := r.state(ctx, allowed, modeOn, taken, expect)
	if mismatch := strings.HasPrefix(e.Reason, "the exit says "); mismatch && e.Reason != r.said {
		r.log().Warn("relay entry: shut: " + e.Reason)
		r.said = e.Reason
	} else if !mismatch {
		r.said = ""
	}
	if r.sent != nil && proto.Equal(e, r.sent) && now.Sub(r.sentAt) < entryResend {
		return
	}
	at := proto.Clone(e).(*perimeterv1.RelayEntryReport) //nolint:forcetypeassert // Clone keeps the type
	at.At = now.Unix()
	_, err := r.Exit.ReportEntry(ctx, connect.NewRequest(&perimeterv1.ReportEntryRequest{Entry: at}))
	switch {
	case err == nil:
		if r.lastFail != "" {
			r.log().Info("relay entry: the exit takes its reports again")
		}
		r.sent, r.sentAt, r.oldExit, r.lastFail = e, now, time.Time{}, ""
	case connect.CodeOf(err) == connect.CodeUnimplemented:
		r.oldExit = now
		r.fail("relay entry: the exit does not know the entry's reports (an exit before v0.37.6); it publishes no entry", nil)
	case ctx.Err() == nil:
		r.fail("relay entry: the report was not taken", err)
	}
}

// fail says a failure once until a report goes through.
func (r *EntryReport) fail(msg string, err error) {
	key := msg
	if err != nil {
		key += ": " + connect.CodeOf(err).String()
	}
	if key == r.lastFail {
		return
	}
	r.lastFail = key
	if err != nil {
		r.log().Warn(msg, "err", err)
	} else {
		r.log().Warn(msg)
	}
}

// state is the entry as the relay sees it (§17.1): off without a port;
// waiting, with the first reason that holds, while it lets nobody out;
// on otherwise. The reasons are fixed texts: no address, no key.
func (r *EntryReport) state(ctx context.Context, allowed, modeOn bool, taken [][]byte, expect string) *perimeterv1.RelayEntryReport {
	e := &perimeterv1.RelayEntryReport{State: "off"}
	if r.Port <= 0 || r.Port > 65535 {
		return e
	}
	e.Port = uint32(r.Port)
	certs, certErr := r.certs()
	e.Certs = certs
	var lists EntryLists
	if r.Lists != nil {
		lists = r.Lists(ctx)
	}
	e.Country, e.ListsVersion = lists.Country, lists.Version
	e.TimestampSigned, e.TimestampExpires, e.ListsFetched = lists.TimestampSigned, lists.TimestampExpires, lists.Fetched
	// The helper checks the phones' chains for the entry when the entry
	// carries class 1 through it: rayd relay writes the entry's policy.
	policy := r.Attest != nil && r.Attest.Policy != ""
	if a := r.Attest; policy {
		e.VerifiesChains = true
		if l, fetched := a.List.List(); l != nil && !fetched.IsZero() {
			e.RevocationFetched = fetched.Unix()
		}
	}
	why := ""
	switch {
	case !allowed:
		why = "the exit does not let the entry run (rayctl relay set -entry on, on the exit)"
	case certErr != nil:
		why = certErr.Error()
	case r.Lists == nil:
		why = "no lists on the relay (rayd relay -lists)"
	case lists.Version == 0:
		why = "no lists accepted yet"
	case lists.Country == "":
		why = "the relay's country is not in the lists"
	case expect != "" && lists.Country != expect:
		// The relay's own finding stands (§7.3): the exit's word is a
		// check, and a mismatch keeps the entry shut.
		why = "the exit says " + expect + ", the relay's address is in " + lists.Country
	case !modeOn:
		// v0.37.6 carries class 1 only (§7.1, item 1): without the mode
		// every stream is refused by policy.
		why = "app attestation is off at the exit: the entry carries attested apps only"
	case !policy:
		why = "no policy for the entry (rayd relay -entry-policy)"
	case e.RevocationFetched == 0:
		why = "no revocation list of Google's yet"
	case !slices.ContainsFunc(taken, func(d []byte) bool { return bytes.Equal(d, certs[0]) }):
		// A proof binds to the set the client has (app-attest-v1 §4.2):
		// before the exit takes the one with the certificate the entry
		// serves, no proof would pass at the helper.
		why = "the exit has not taken the entry's certificate yet"
	}
	if why != "" {
		e.State, e.Reason = "waiting", why
		return e
	}
	e.State = "on"
	return e
}

// certs reads the entry's certificates: the current one first, then the
// spare; an error, with a fixed text, when the current one does not read.
// A spare that does not read is left out.
func (r *EntryReport) certs() ([][]byte, error) {
	cur, err := readEntryCert(r.Cert)
	if err != nil {
		return nil, errors.New("the entry's certificate does not read")
	}
	out := [][]byte{cur}
	if r.Spare != "" {
		if spare, err := readEntryCert(r.Spare); err == nil && string(spare) != string(cur) {
			out = append(out, spare)
		}
	}
	return out, nil
}

// readEntryCert is the first certificate of a PEM file, if it is an
// ECDSA P-256 one, as the exit takes it.
func readEntryCert(path string) ([]byte, error) {
	if path == "" {
		return nil, errors.New("no file")
	}
	f, err := os.Open(path) //nolint:gosec // G304: root's path, a flag
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxEntryCertFile+1))
	if err != nil {
		return nil, err
	}
	if len(b) > maxEntryCertFile {
		return nil, fmt.Errorf("over %d bytes", maxEntryCertFile)
	}
	for rest := b; ; {
		var blk *pem.Block
		blk, rest = pem.Decode(rest)
		if blk == nil {
			return nil, errors.New("no certificate")
		}
		if blk.Type != "CERTIFICATE" {
			continue
		}
		c, err := x509.ParseCertificate(blk.Bytes)
		if err != nil {
			return nil, err
		}
		if err := relayentry.CheckCertificate(c); err != nil {
			return nil, err
		}
		return blk.Bytes, nil
	}
}
