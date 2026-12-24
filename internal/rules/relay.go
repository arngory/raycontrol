package rules

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/arngory/raycontrol/internal/relaydest"
	"github.com/arngory/raycontrol/internal/rules/strictjson"
)

// RelayLists are the lists on a relay host (relay-entry-v1 §8): the same
// mirror as a node's, fetched by the relay itself, from the exit when
// GitHub does not answer (Mirror.Exit), and checked under the keys built in, its state in a directory of files (no store). It keeps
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

// Prepare turns the mirror on in the relay's own settings: the relay keeps
// lists whenever its entry may run. An error (a directory it cannot write)
// is the relay's start failing, not a mirror that never looks.
func (r *RelayLists) Prepare(ctx context.Context) error {
	return r.Mirror.Store.SetSetting(ctx, settingMirror, []byte("on"))
}

// Run fetches the lists until ctx ends, on the node's schedule; Prepare
// first.
func (r *RelayLists) Run(ctx context.Context, jitter func() time.Duration) {
	r.Mirror.Run(ctx, jitter)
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
	cc, sure, err := r.countryIn(v.manifest)
	switch {
	case err != nil:
		return "", err.Error()
	case !sure:
		return "", errNotYet.Error()
	case cc == "":
		return "", fmt.Sprintf("the relay's address %s is in no country's set of lists version %d", r.Addr, v.Version)
	}
	return cc, ""
}

// InsideOnly are the tags of the inside-only sets of the relay's country
// by the current version of the lists (relay-entry-v1 §7.1 item 1: the
// entry's attested class), sorted, with that version and the country.
// None while the country is not known for sure (no lists yet, its text
// not on the disk, no country holding Addr): the entry lets nothing out.
func (r *RelayLists) InsideOnly() (version uint64, cc string, tags []string) {
	m := r.Mirror
	m.mu.Lock()
	v := m.cur()
	m.mu.Unlock()
	if v == nil {
		return 0, "", nil
	}
	cc, sure, err := r.countryIn(v.manifest)
	if err != nil || !sure || cc == "" {
		return 0, "", nil
	}
	for _, f := range v.manifest.Files {
		if f.Kind == KindInsideOnly && f.Country == cc && !slices.Contains(tags, f.Tag()) {
			tags = append(tags, f.Tag())
		}
	}
	slices.Sort(tags)
	return v.Version, cc, tags
}

// want are the files of man the relay keeps (Mirror.Want, §8): every
// country's text until Addr is found in one; then that one, the texts and
// records of the country's inside-only sets, and the cdn texts those
// records name, as each comes to the disk.
func (r *RelayLists) want(man *Manifest) []File {
	cc, _, _ := r.countryIn(man)
	if cc != "" {
		return r.Mirror.countryFiles(man, cc)
	}
	var out []File
	for _, f := range man.Files {
		if f.Kind == KindCountry && f.Form == FormText {
			out = append(out, f)
		}
	}
	return out
}

// countryFiles are the files of man for a relay in cc (§8): the country's
// text, the texts and records of its inside-only sets, and the cdn texts
// those records name, once the records are on the disk.
func (m *Mirror) countryFiles(man *Manifest, cc string) []File {
	var out []File
	cdn := map[string]bool{}
	for _, f := range man.Files {
		if f.Country != cc || !relayForm(f) {
			continue
		}
		switch f.Kind {
		case KindCountry:
			out = append(out, f)
		case KindInsideOnly:
			out = append(out, f)
			if f.Form == FormEntries && m.haveFile(f) {
				// A file that does not read names nothing: its version's
				// texts and records stay, the check of §9.2 refuses it.
				names, _ := m.cdnNames(f)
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
// cdn fields (rules-v1 §2.3).
func (m *Mirror) cdnNames(f File) ([]string, error) {
	recs, err := m.records(f)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, r := range recs {
		out = append(out, r.CDN...)
	}
	return out, nil
}

// records reads the records of an entries file (rules-v1 §2.3), strictly:
// what a relay goes by, each in its form; the file is checked against its
// SHA-256 first.
func (m *Mirror) records(f File) ([]relaydest.Record, error) {
	b, err := os.ReadFile(m.filePath(f.SHA256))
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
	out := make([]relaydest.Record, 0, len(recs))
	for i, x := range recs {
		rec, ok := x.(strictjson.Object)
		if !ok {
			return nil, fmt.Errorf("%s: record %d is not an object", f.Name, i)
		}
		var r relaydest.Record
		var cidr []string
		for _, l := range []struct {
			key   string
			to    *[]string
			check func(string) error
		}{{"suffixes", &r.Suffixes, canonDomain}, {"cname", &r.CNAMEs, canonDomain}, {"cidr", &cidr, canonPrefix}, {"cdn", &r.CDN, canonProvider}} {
			list, ok := rec[l.key].([]any)
			if !ok {
				return nil, fmt.Errorf("%s: record %d has no %s array", f.Name, i, l.key)
			}
			for _, e := range list {
				s, ok := e.(string)
				if !ok {
					return nil, fmt.Errorf("%s: record %d: %s holds what is not a string", f.Name, i, l.key)
				}
				if err := l.check(s); err != nil {
					return nil, fmt.Errorf("%s: record %d: %s: %w", f.Name, i, l.key, err)
				}
				*l.to = append(*l.to, s)
			}
		}
		for _, c := range cidr {
			r.CIDR = append(r.CIDR, netip.MustParsePrefix(c))
		}
		out = append(out, r)
	}
	return out, nil
}

func canonProvider(s string) error {
	if !reTag.MatchString(s) {
		return errors.New("a name that is not a provider's")
	}
	return nil
}

// countryIn is the country of Addr in man (§7.3) and whether it is
// sure. The country found last, for the same address, is kept in the
// settings: a new version, or a restart, checks that country's text alone
// ("then only its own", §8), and until that text is on the disk the
// country is that one, not sure, so that its files are kept and fetched.
// When it no longer holds Addr, or none was found, every country's text is
// read, each checked by its SHA-256: "" when none holds it, errNotYet when
// not all are there yet. Kept by man's version: a version's files do not
// change.
func (r *RelayLists) countryIn(man *Manifest) (string, bool, error) {
	r.mu.Lock()
	cc, ok := r.found[man.Version]
	r.mu.Unlock()
	if ok {
		return cc, true, nil
	}
	if last := r.lastCountry(); last != "" {
		if f, ok := man.Set("country-"+last, FormText); ok && f.Kind == KindCountry && f.Country == last {
			if !r.Mirror.haveFile(f) {
				return last, false, nil
			}
			has, err := r.holds(f)
			if err != nil {
				return "", false, err
			}
			if has {
				r.keep(man.Version, last)
				return last, true, nil
			}
		}
	}
	var texts []File
	for _, f := range man.Files {
		if f.Kind == KindCountry && f.Form == FormText {
			if !r.Mirror.haveFile(f) {
				return "", false, errNotYet
			}
			texts = append(texts, f)
		}
	}
	if len(texts) == 0 {
		return "", false, fmt.Errorf("lists version %d has no country sets", man.Version)
	}
	sort.Slice(texts, func(i, j int) bool { return texts[i].Name < texts[j].Name })
	var in []string
	for _, f := range texts {
		has, err := r.holds(f)
		if err != nil {
			return "", false, err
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
		return "", false, fmt.Errorf("the relay's address is in the sets of %s at once", strings.Join(in, ", "))
	}
	r.keep(man.Version, cc)
	return cc, true, nil
}

// holds reads a country's text from the disk, checks it by its SHA-256 and
// says whether it holds Addr.
func (r *RelayLists) holds(f File) (bool, error) {
	b, err := os.ReadFile(r.Mirror.filePath(f.SHA256))
	if err != nil {
		return false, err
	}
	if SHA256(b) != f.SHA256 {
		return false, fmt.Errorf("%s: not the file of the manifest", f.Name)
	}
	has, err := textHolds(b, r.Addr)
	if err != nil {
		return false, fmt.Errorf("%s: %w", f.Name, err)
	}
	return has, nil
}

// settingCountry keeps the country found last and the address it was
// found for: {"addr": ..., "country": ...}.
const settingCountry = "relay_country"

type lastCountry struct {
	Addr    string `json:"addr"`
	Country string `json:"country"`
}

// lastCountry is the country found last for Addr; "" when none, or for
// another address.
func (r *RelayLists) lastCountry() string {
	b, err := r.Mirror.Store.GetSetting(context.Background(), settingCountry)
	if err != nil {
		return ""
	}
	var l lastCountry
	if json.Unmarshal(b, &l) != nil || l.Addr != r.Addr.String() || !reCountry.MatchString(l.Country) {
		return ""
	}
	return l.Country
}

// keep notes the country of a version, and keeps it in the settings when
// one is found and it is new. A failure to keep it costs only the next
// start a look at every country's text.
func (r *RelayLists) keep(version uint64, cc string) {
	r.mu.Lock()
	if r.found == nil || len(r.found) >= 8 {
		// Versions only go up: the old ones are not asked about again.
		r.found = map[uint64]string{}
	}
	r.found[version] = cc
	r.mu.Unlock()
	if cc == "" || r.lastCountry() == cc {
		return
	}
	b, _ := json.Marshal(lastCountry{Addr: r.Addr.String(), Country: cc})
	if err := r.Mirror.Store.SetSetting(context.Background(), settingCountry, b); err != nil {
		r.Mirror.event("country", "rules: the relay's country was not kept", "err", err)
	}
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
