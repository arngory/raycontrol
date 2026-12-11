package rules

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/arngory/raycontrol/internal/rules/strictjson"
)

// RelayLists are the lists on a relay host (relay-entry-v1 §8): the same
// mirror as a node's, fetched by the relay itself and checked under the
// keys built in, its state in a directory of files (no store). It keeps
// the texts of the countries until it finds its own (§7.3), then that
// country's text and the records of its inside-only sets: the tags of the
// entry's attested class (app-attest-v1 §7.2) and what they name.
type RelayLists struct {
	Mirror *Mirror
	// Addr is the relay's public address (§7.3): one on its own
	// interface, or the one root named behind a NAT; never the exit's
	// word.
	Addr netip.Addr

	mu    sync.Mutex
	found map[uint64]string // a manifest's version → the country of Addr in it ("" none)
}

// NewRelayLists makes the lists of a relay host under dir: the files in
// dir/mirror, which the mirror drops whole when they do not check; the
// settings, the accepted version among them (rules-v1 §3.4: no going
// back), in dir/state, which it never drops.
func NewRelayLists(dir string, addr netip.Addr, log *slog.Logger) *RelayLists {
	r := &RelayLists{Addr: addr}
	r.Mirror = &Mirror{Store: FileSettings{Dir: filepath.Join(dir, "state")}, Dir: filepath.Join(dir, "mirror"), Log: log, Want: r.want}
	return r
}

// Run fetches the lists until ctx ends, on the node's schedule.
func (r *RelayLists) Run(ctx context.Context, jitter func() time.Duration) error {
	// The relay keeps lists whenever its entry may run: on, in its own
	// settings, whatever was there.
	if err := r.Mirror.Store.SetSetting(ctx, settingMirror, []byte("on")); err != nil {
		return err
	}
	r.Mirror.Run(ctx, jitter)
	return nil
}

// Country is the relay's country by the current version of the lists
// (§7.3): the country whose signed set holds Addr; "" with the reason when
// there is none, or no lists yet.
func (r *RelayLists) Country() (cc, why string) {
	m := r.Mirror
	m.mu.Lock()
	v := m.cur()
	m.mu.Unlock()
	if v == nil {
		return "", "no lists accepted yet"
	}
	cc, err := r.countryIn(v.manifest)
	switch {
	case err != nil:
		return "", err.Error()
	case cc == "":
		return "", fmt.Sprintf("the relay's address %s is in no country's set of lists version %d", r.Addr, v.Version)
	}
	return cc, ""
}

// want are the files of man the relay keeps (Mirror.Want, §8): every
// country's text until Addr is found in one; then that one, the texts and
// records of the country's inside-only sets, and the cdn texts those
// records name, as each comes to the disk.
func (r *RelayLists) want(man *Manifest) []File {
	cc, _ := r.countryIn(man)
	var out []File
	cdn := map[string]bool{}
	for _, f := range man.Files {
		switch {
		case f.Kind == KindCountry && f.Form == FormText && (cc == "" || f.Country == cc):
			out = append(out, f)
		case cc != "" && f.Kind == KindInsideOnly && f.Country == cc && (f.Form == FormText || f.Form == FormEntries):
			out = append(out, f)
			if f.Form == FormEntries && r.Mirror.haveFile(f) {
				// A file that does not read names nothing: its version's
				// texts and records stay, the check of §9.2 refuses it.
				names, _ := r.cdnNames(f)
				for _, n := range names {
					cdn[n] = true
				}
			}
		}
	}
	for _, f := range man.Files {
		if f.Kind == KindCDN && cdn[strings.TrimPrefix(f.Tag(), "cdn-")] {
			out = append(out, f)
		}
	}
	return out
}

// cdnNames are the providers the records of an entries file name in their
// cdn fields (rules-v1 §2.3), read strictly; the file is checked against
// its SHA-256 first.
func (r *RelayLists) cdnNames(f File) ([]string, error) {
	b, err := os.ReadFile(r.Mirror.filePath(f.SHA256))
	if err != nil {
		return nil, err
	}
	if SHA256(b) != f.SHA256 {
		return nil, fmt.Errorf("%s: not the file of the manifest", f.Name)
	}
	v, err := strictjson.Parse(b)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", f.Name, err)
	}
	recs, ok := v.([]any)
	if !ok {
		return nil, fmt.Errorf("%s: not an array", f.Name)
	}
	var out []string
	for i, x := range recs {
		rec, ok := x.(strictjson.Object)
		if !ok {
			return nil, fmt.Errorf("%s: record %d is not an object", f.Name, i)
		}
		list, ok := rec["cdn"].([]any)
		if !ok {
			return nil, fmt.Errorf("%s: record %d has no cdn array", f.Name, i)
		}
		for _, n := range list {
			s, ok := n.(string)
			if !ok || !reTag.MatchString(s) {
				return nil, fmt.Errorf("%s: record %d: a cdn name that is not a provider's", f.Name, i)
			}
			out = append(out, s)
		}
	}
	return out, nil
}

// countryIn is the country of Addr in man, from the country texts of man
// on the disk, each checked by its SHA-256: "" when none holds it,
// errNotYet when not all are there yet. Kept by man's version: a version's
// files do not change.
func (r *RelayLists) countryIn(man *Manifest) (string, error) {
	r.mu.Lock()
	cc, ok := r.found[man.Version]
	r.mu.Unlock()
	if ok {
		return cc, nil
	}
	var texts []File
	for _, f := range man.Files {
		if f.Kind == KindCountry && f.Form == FormText {
			if !r.Mirror.haveFile(f) {
				return "", errNotYet
			}
			texts = append(texts, f)
		}
	}
	if len(texts) == 0 {
		return "", fmt.Errorf("lists version %d has no country sets", man.Version)
	}
	sort.Slice(texts, func(i, j int) bool { return texts[i].Name < texts[j].Name })
	var in []string
	for _, f := range texts {
		b, err := os.ReadFile(r.Mirror.filePath(f.SHA256))
		if err != nil {
			return "", err
		}
		if SHA256(b) != f.SHA256 {
			return "", fmt.Errorf("%s: not the file of lists version %d", f.Name, man.Version)
		}
		has, err := textHolds(b, r.Addr)
		if err != nil {
			return "", fmt.Errorf("%s: %w", f.Name, err)
		}
		if has {
			in = append(in, f.Country)
		}
	}
	switch len(in) {
	case 0:
		cc = ""
	case 1:
		cc = in[0]
	default:
		// The sets do not overlap (rules-v1 §2.4); lists where they do name
		// no country for the relay.
		return "", fmt.Errorf("the relay's address is in the sets of %s at once", strings.Join(in, ", "))
	}
	r.mu.Lock()
	if r.found == nil || len(r.found) >= 8 {
		// Versions only go up: the old ones are not asked about again.
		r.found = map[uint64]string{}
	}
	r.found[man.Version] = cc
	r.mu.Unlock()
	return cc, nil
}

// errNotYet: the country texts of a version are not all on the disk yet.
var errNotYet = errors.New("the country sets of the lists are not all here yet")

// textHolds reports whether a set's text form (§2.3: suffix:<domain> and
// cidr:<prefix> lines) has a prefix that holds addr. A line of neither kind,
// or a prefix that does not parse, is an error: the text was signed as it
// is, and a relay does not guess.
func textHolds(b []byte, addr netip.Addr) (bool, error) {
	sc := bufio.NewScanner(bytes.NewReader(b))
	sc.Buffer(make([]byte, 0, 4096), 4096)
	held := false
	for n := 1; sc.Scan(); n++ {
		line := sc.Text()
		switch {
		case strings.HasPrefix(line, "cidr:"):
			p, err := netip.ParsePrefix(line[len("cidr:"):])
			if err != nil {
				return false, fmt.Errorf("line %d: not a prefix", n)
			}
			if p.Contains(addr) {
				held = true
			}
		case strings.HasPrefix(line, "suffix:"):
		default:
			return false, fmt.Errorf("line %d: not suffix:<domain> or cidr:<prefix>", n)
		}
	}
	return held, sc.Err()
}
