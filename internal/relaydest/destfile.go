package relaydest

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
)

// maxDest bounds the destinations file: a country's prefixes are some
// hundreds of KiB (Russia's 20,000 are 500). rayspa reads it within its
// own small memory limit.
const maxDest = 2 << 20

// MaxRanges is the most runs of addresses rayspa gives the kernel: nft
// takes about 1 MiB of rayspa's limit for each thousand (deploy's
// relayRayspaMemory has room for them).
const MaxRanges = 32 << 10

// maxRecords and maxProviders bound what the file's lines grow to in its
// readers' memory; the lists have some dozens of each.
const (
	maxRecords   = 4096
	maxProviders = 256
)

// destHead begins the file: the format, the lists' version, the country.
const destHead = "relay-entry-destinations 1 "

// File is the file rayd relay writes for the unattested class
// (relay-entry-v1 §7.1, item 2), apart from the policy: it is large and
// changes with the lists only. The entry goes by it, and rayspa puts its
// subnets in the kernel's sets (§9.1).
type File struct {
	Version  uint64
	Country  string
	Suffixes []string
	Inside   []netip.Prefix // the inside-only sets'
	Nation   []netip.Prefix // the country's
	// Records are the inside-only sets' services and CDN the subnets of
	// the providers they name, with the administrator's switch "listed
	// names at any address" on (§9.2); none with it off.
	Records []Record
	CDN     map[string][]netip.Prefix
}

// Destinations are the file's, to look in.
func (f *File) Destinations() *Destinations {
	d := NewDestinations(f.Suffixes, f.Inside, f.Nation)
	d.listed = listed(f.Records, f.CDN)
	return d
}

// Write writes f at path, aside and then renamed, for anyone to read: the
// lists are public, and rayspa and the entry are two users. No country: a
// file that lets nothing out. One its readers would not take (Fits) is not
// written: the file before stays.
func Write(path string, f *File) error {
	b := f.encode()
	if err := f.fits(len(b)); err != nil {
		return err
	}
	return writeAside(path, b)
}

// Fits says why the file's readers would not take it whole: the parser's
// bounds, and rayspa's on the kernel's sets. An entry that let on what the
// kernel does not have would fail each dial.
func (f *File) Fits() error { return f.fits(len(f.encode())) }

func (f *File) fits(size int) error {
	if size > maxDest {
		return fmt.Errorf("destinations of %d bytes, over the %d their readers take", size, maxDest)
	}
	if len(f.Records) > maxRecords || len(f.CDN) > maxProviders {
		return fmt.Errorf("%d records and %d providers, over %d and %d", len(f.Records), len(f.CDN), maxRecords, maxProviders)
	}
	if n := len(f.Reach()); n > MaxRanges {
		return fmt.Errorf("%d runs of addresses, over the %d the kernel is given", n, MaxRanges)
	}
	return nil
}

func (f *File) encode() []byte {
	var b bytes.Buffer
	cc := f.Country
	if cc == "" {
		cc = "-"
	}
	fmt.Fprintf(&b, "%s%d %s\n", destHead, f.Version, cc)
	for _, s := range f.Suffixes {
		b.WriteString("suffix:" + s + "\n")
	}
	for _, p := range f.Inside {
		b.WriteString("inside:" + p.String() + "\n")
	}
	for _, p := range f.Nation {
		b.WriteString("country:" + p.String() + "\n")
	}
	for _, name := range slices.Sorted(maps.Keys(f.CDN)) {
		b.WriteString("cdn:" + name + "\n")
		for _, p := range f.CDN[name] {
			b.WriteString("net:" + p.String() + "\n")
		}
	}
	for _, r := range f.Records {
		b.WriteString("record:\n")
		for _, s := range r.Suffixes {
			b.WriteString("name:" + s + "\n")
		}
		for _, s := range r.CNAMEs {
			b.WriteString("cname:" + s + "\n")
		}
		for _, p := range r.CIDR {
			b.WriteString("cidr:" + p.String() + "\n")
		}
		for _, s := range r.CDN {
			b.WriteString("via:" + s + "\n")
		}
	}
	b.WriteString("end\n")
	return b.Bytes()
}

// writeAside writes b aside and renames it to path.
func writeAside(path string, b []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+"-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	_, err = tmp.Write(b)
	if err == nil {
		err = tmp.Chmod(0o644)
	}
	if err = errors.Join(err, tmp.Close()); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

// Read reads the file whole or not at all. The one who writes it is another
// user, and one of its readers is privileged: a link, a pipe or a device in
// its place is refused, and no more than maxDest is read, whatever the file
// grows to meanwhile.
func Read(path string) (*File, error) {
	f, _, err := ReadChanged(path, nil)
	return f, err
}

// ReadChanged is Read for a file looked at again and again: seen is what it
// gave with the file read last, and an unchanged one is no file and no
// error.
func ReadChanged(path string, seen os.FileInfo) (*File, os.FileInfo, error) {
	r, err := os.OpenFile(path, os.O_RDONLY|openFlags, 0) //nolint:gosec // G304: the unit's own file
	if err != nil {
		return nil, nil, err
	}
	defer r.Close()
	st, err := r.Stat()
	if err != nil {
		return nil, nil, err
	}
	if !st.Mode().IsRegular() {
		return nil, nil, errors.New("not a regular file")
	}
	if seen != nil && os.SameFile(st, seen) && st.ModTime().Equal(seen.ModTime()) && st.Size() == seen.Size() {
		return nil, seen, nil
	}
	b, err := io.ReadAll(io.LimitReader(r, maxDest+1))
	if err != nil {
		return nil, nil, err
	}
	if len(b) > maxDest {
		return nil, nil, fmt.Errorf("more than the %d bytes of a destinations file", maxDest)
	}
	f, err := parseDest(string(b))
	if err != nil {
		return nil, nil, err
	}
	return f, st, nil
}

func parseDest(s string) (*File, error) {
	s, ok := strings.CutSuffix(s, "\nend\n")
	head, rest, _ := strings.Cut(s, "\n")
	head, isHead := strings.CutPrefix(head, destHead)
	version, cc, two := strings.Cut(head, " ")
	if !ok || !isHead || !two {
		return nil, errors.New("not a destinations file, or cut short")
	}
	f := &File{}
	var err error
	if f.Version, err = strconv.ParseUint(version, 10, 64); err != nil {
		return nil, errors.New("line 1: not a version of the lists")
	}
	if cc != "-" {
		if len(cc) != 2 || cc[0] < 'a' || cc[0] > 'z' || cc[1] < 'a' || cc[1] > 'z' {
			return nil, errors.New("line 1: not a country")
		}
		f.Country = cc
	}
	if rest == "" {
		return f, nil
	}
	if f.Country == "" {
		return nil, errors.New("destinations of no country")
	}
	n, provider := 1, ""
	var rec *Record
	for line := range strings.SplitSeq(rest, "\n") {
		n++
		kind, what, _ := strings.Cut(line, ":")
		switch kind {
		case "suffix", "name", "cname":
			if c, ok := canonName(what); !ok || c != what {
				return nil, fmt.Errorf("line %d: not a name", n)
			}
			switch {
			case kind == "suffix":
				f.Suffixes = append(f.Suffixes, what)
			case rec == nil:
				return nil, fmt.Errorf("line %d: %s outside a record", n, kind)
			case kind == "name":
				rec.Suffixes = append(rec.Suffixes, what)
			default:
				rec.CNAMEs = append(rec.CNAMEs, what)
			}
		case "cdn":
			if c, ok := canonName(what); !ok || c != what || hasKey(f.CDN, what) {
				return nil, fmt.Errorf("line %d: not a new provider", n)
			}
			if len(f.CDN) == maxProviders {
				return nil, fmt.Errorf("line %d: over %d providers", n, maxProviders)
			}
			if f.CDN == nil {
				f.CDN = map[string][]netip.Prefix{}
			}
			f.CDN[what], provider = nil, what
		case "record":
			if len(f.Records) == maxRecords {
				return nil, fmt.Errorf("line %d: over %d records", n, maxRecords)
			}
			f.Records = append(f.Records, Record{})
			rec = &f.Records[len(f.Records)-1]
		case "via":
			if _, known := f.CDN[what]; !known || rec == nil {
				return nil, fmt.Errorf("line %d: not a record's provider", n)
			}
			rec.CDN = append(rec.CDN, what)
		case "inside", "country", "net", "cidr":
			p, err := netip.ParsePrefix(what)
			if err != nil || p.Addr().Is4In6() || p != p.Masked() {
				return nil, fmt.Errorf("line %d: not a prefix", n)
			}
			switch {
			case kind == "inside":
				f.Inside = append(f.Inside, p)
			case kind == "country":
				f.Nation = append(f.Nation, p)
			case kind == "net" && provider != "":
				f.CDN[provider] = append(f.CDN[provider], p)
			case kind == "cidr" && rec != nil:
				rec.CIDR = append(rec.CIDR, p)
			default:
				return nil, fmt.Errorf("line %d: %s of nothing", n, kind)
			}
		default:
			return nil, fmt.Errorf("line %d: not a line of the file", n)
		}
	}
	if slices.ContainsFunc(f.Records, func(r Record) bool { return len(r.Suffixes) == 0 }) {
		return nil, errors.New("a record without a name")
	}
	return f, nil
}

func hasKey(m map[string][]netip.Prefix, k string) bool {
	_, ok := m[k]
	return ok
}
