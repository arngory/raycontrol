package relaydest

import (
	"bytes"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// maxDest bounds the destinations file: a country's prefixes are some
// hundreds of KiB.
const maxDest = 32 << 20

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
}

// Destinations are the file's, to look in.
func (f *File) Destinations() *Destinations {
	return NewDestinations(f.Suffixes, f.Inside, f.Nation)
}

// Write writes f at path, aside and then renamed, for anyone to read: the
// lists are public, and rayspa and the entry are two users. No country: a file that lets nothing out.
func Write(path string, f *File) error {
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
	b.WriteString("end\n")
	return writeAside(path, b.Bytes())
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

// Read reads the file whole or not at all.
func Read(path string) (*File, error) {
	st, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if st.Size() > maxDest {
		return nil, fmt.Errorf("%d bytes, more than the %d of a destinations file", st.Size(), maxDest)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return parseDest(string(b))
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
	n := 1
	for line := range strings.SplitSeq(rest, "\n") {
		n++
		kind, what, _ := strings.Cut(line, ":")
		switch kind {
		case "suffix":
			if c, ok := canonName(what); !ok || c != what {
				return nil, fmt.Errorf("line %d: not a name", n)
			}
			f.Suffixes = append(f.Suffixes, what)
		case "inside", "country":
			p, err := netip.ParsePrefix(what)
			if err != nil || p.Addr().Is4In6() || p != p.Masked() {
				return nil, fmt.Errorf("line %d: not a prefix", n)
			}
			if kind == "inside" {
				f.Inside = append(f.Inside, p)
			} else {
				f.Nation = append(f.Nation, p)
			}
		default:
			return nil, fmt.Errorf("line %d: not suffix, inside or country", n)
		}
	}
	return f, nil
}
