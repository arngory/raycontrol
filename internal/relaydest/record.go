package relaydest

import (
	"net/netip"
	"slices"
	"strings"
)

// Record is one service of an inside-only set (rules-v1 §2.3,
// <tag>.entries.json) as the administrator's switch "listed names at any
// address" needs it (relay-entry-v1 §9.2): its names, where their CNAMEs
// may lead, and where their addresses may be.
type Record struct {
	Suffixes []string
	CNAMEs   []string // exact targets outside Suffixes
	CIDR     []netip.Prefix
	CDN      []string // providers, keys of File.CDN
}

// Listed is a record in Destinations.
type Listed struct {
	suffixes map[string]bool
	cnames   map[string]bool
	nets     []spans // its own, then its providers', which records share
}

// listed indexes records by their suffixes, one record a suffix (the lists
// have no name in two).
func listed(records []Record, cdn map[string][]netip.Prefix) map[string]*Listed {
	if len(records) == 0 {
		return nil
	}
	providers := make(map[string]spans, len(cdn))
	for name, ps := range cdn {
		providers[name] = spansOf(ps)
	}
	out := map[string]*Listed{}
	for _, r := range records {
		l := &Listed{suffixes: map[string]bool{}, cnames: map[string]bool{}, nets: []spans{spansOf(r.CIDR)}}
		for _, c := range r.CNAMEs {
			l.cnames[c] = true
		}
		for _, p := range r.CDN {
			l.nets = append(l.nets, providers[p])
		}
		for _, s := range r.Suffixes {
			l.suffixes[s] = true
			out[s] = l
		}
	}
	return out
}

// Listed is the record a name is under; nil with none, and while the
// switch is off.
func (d *Destinations) Listed(name string) *Listed {
	if len(d.listed) == 0 {
		return nil
	}
	n, ok := canonName(name)
	if !ok {
		return nil
	}
	s, ok := suffixOf(n, func(s string) bool { return d.listed[s] != nil })
	if !ok {
		return nil
	}
	return d.listed[s]
}

// Follows reports whether each target of a name's CNAME chain is the
// record's: under one of its suffixes, or one of its cname, exactly. A
// chain that leaves it may end at a resource somebody else took.
func (l *Listed) Follows(targets []string) bool {
	for _, t := range targets {
		n, ok := canonName(t)
		if !ok {
			return false
		}
		if l.cnames[n] {
			continue
		}
		if _, ok := suffixOf(n, func(s string) bool { return l.suffixes[s] }); !ok {
			return false
		}
	}
	return true
}

// Addr reports whether an address is the record's: in its own subnets or
// its providers'.
func (l *Listed) Addr(a netip.Addr) bool {
	return slices.ContainsFunc(l.nets, func(s spans) bool { return s.has(a) })
}

// suffixOf is the longest suffix of n, by whole labels, that has takes.
func suffixOf(n string, has func(string) bool) (string, bool) {
	for {
		if has(n) {
			return n, true
		}
		_, rest, more := strings.Cut(n, ".")
		if !more {
			return "", false
		}
		n = rest
	}
}

// Reach are the subnets the entry's own sockets may reach by the file: the
// class's, and with the switch on its records' and their providers'. The
// kernel holds the process to them (§9.1), and the process each name to
// its own record's.
func (f *File) Reach() []Range {
	all := slices.Concat(f.Nation, f.Inside)
	for _, r := range f.Records {
		all = append(all, r.CIDR...)
	}
	for _, ps := range f.CDN {
		all = append(all, ps...)
	}
	return Ranges(all)
}
