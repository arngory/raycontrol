package rules

import (
	"bufio"
	"bytes"
	"fmt"
	"net/netip"
	"os"
	"strings"
)

// RelayDest is what the relay's entry lets its unattested class out to
// (relay-entry-v1 §7.1, item 2), by one version of the lists: the names
// and subnets of the inside-only sets of the relay's country, and the
// country's subnets. No provider's subnets are in it (kind cdn, rules-v1
// §2.3): those are only for a name's own addresses (§9.2).
type RelayDest struct {
	Version  uint64
	Country  string
	Suffixes []string
	Inside   []netip.Prefix
	Nation   []netip.Prefix
}

// Destinations are the relay's by the current version of the lists; nil
// while the country is not known for sure, as InsideOnly's. A set's text
// not on the disk yet, or not the manifest's, is an error: the class gets
// the whole of a version or none of it.
func (r *RelayLists) Destinations() (*RelayDest, error) {
	m := r.Mirror
	m.mu.Lock()
	v := m.cur()
	m.mu.Unlock()
	if v == nil {
		return nil, nil
	}
	cc, sure, err := r.countryIn(v.manifest)
	if err != nil {
		return nil, err
	}
	if !sure || cc == "" {
		return nil, nil
	}
	d := &RelayDest{Version: v.Version, Country: cc}
	names, nets := map[string]bool{}, map[netip.Prefix]bool{}
	for _, f := range v.manifest.Files {
		if f.Country != cc || f.Form != FormText || f.Kind != KindCountry && f.Kind != KindInsideOnly {
			continue
		}
		suffixes, prefixes, err := r.text(f)
		if err != nil {
			return nil, err
		}
		if f.Kind == KindCountry {
			if len(suffixes) > 0 {
				return nil, fmt.Errorf("%s: a country's set with a name", f.Name)
			}
			d.Nation = append(d.Nation, prefixes...)
			continue
		}
		// A country's sets repeat each other: one for each app, one for
		// all of the kind.
		for _, s := range suffixes {
			if !names[s] {
				names[s] = true
				d.Suffixes = append(d.Suffixes, s)
			}
		}
		for _, p := range prefixes {
			if !nets[p] {
				nets[p] = true
				d.Inside = append(d.Inside, p)
			}
		}
	}
	return d, nil
}

// text reads a set's text from the disk, checked by its SHA-256, as
// strictly as a node reads one of its own (ParseText).
func (r *RelayLists) text(f File) (suffixes []string, prefixes []netip.Prefix, err error) {
	b, err := os.ReadFile(r.Mirror.filePath(f.SHA256))
	if err != nil {
		return nil, nil, fmt.Errorf("%s: %w", f.Name, err)
	}
	if SHA256(b) != f.SHA256 {
		return nil, nil, fmt.Errorf("%s: not the file of the manifest", f.Name)
	}
	sc := bufio.NewScanner(bytes.NewReader(b))
	for n := 1; sc.Scan(); n++ {
		line := sc.Text()
		if s, ok := strings.CutPrefix(line, "suffix:"); ok {
			if err := canonDomain(s); err != nil {
				return nil, nil, fmt.Errorf("%s: line %d: %w", f.Name, n, err)
			}
			suffixes = append(suffixes, s)
			continue
		}
		s, ok := strings.CutPrefix(line, "cidr:")
		if !ok {
			return nil, nil, fmt.Errorf("%s: line %d: not suffix:<domain> or cidr:<prefix>", f.Name, n)
		}
		if err := canonPrefix(s); err != nil {
			return nil, nil, fmt.Errorf("%s: line %d: %w", f.Name, n, err)
		}
		prefixes = append(prefixes, netip.MustParsePrefix(s))
	}
	if err := sc.Err(); err != nil {
		return nil, nil, fmt.Errorf("%s: %w", f.Name, err)
	}
	return suffixes, prefixes, nil
}
