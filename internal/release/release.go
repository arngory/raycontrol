// Package release fetches and verifies raycontrol releases for rayctl
// update (docs/decisions.md, R4-12): the archive of an architecture,
// SHA256SUMS and its minisign signature, checked with the same key as
// install/bootstrap.sh. The version comes from the signed trusted comment,
// so a mirror cannot pass an older release off as the latest one.
package release

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/blake2b"

	"github.com/arngory/raycontrol/internal/roots"
)

// Repo is where releases are published.
const Repo = "arngory/raycontrol"

// PubKey is the minisign public key of releases, key ID A9C7802E23B87A01
// (docs/RELEASE.md); install/bootstrap.sh carries the same line.
const PubKey = "RWQBergjLoDHqeme5vyIuIRXJLjTj1EF3jR1nlWBVJO3rWxgy9SZj4bD"

// DefaultMirrors are URL prefixes tried when github.com does not answer,
// as in bootstrap.sh; the signature makes any mirror safe to use.
var DefaultMirrors = []string{"https://ghfast.top/", "https://gh-proxy.com/"}

// Files are the files of an archive, as the release workflow packs them.
// Releases before v0.15.0 refuse any other name (Extract): a file added
// to the archive means those update through v0.15.0 or later first, and the
// release notes say so (FilesSince, TestArchiveFiles).
var Files = []string{"rayd", "rayspa", "rayctl", "xray", "niko-server", "slipstream-server", "VERSIONS", "ipinfo_lite.mmdb", "NOTICE"}

// FilesSince are the files added to the archive after v0.15.0, by the
// release that added them.
var FilesSince = map[string]string{"slipstream-server": "v0.16.0"}

// FilesBeforeV015 are the names releases v0.5.0 to v0.14 take in an archive.
var FilesBeforeV015 = []string{"rayd", "rayspa", "rayctl", "xray", "niko-server", "VERSIONS", "ipinfo_lite.mmdb", "NOTICE"}

// Verify checks a minisign signature of msg with a public key (the base64
// line of a .pub file) and returns the trusted comment. Both the
// signature of the file (Ed25519 over its BLAKE2b-512, minisign's "ED")
// and the global signature over the trusted comment must hold. The legacy
// form ("Ed", Ed25519 over the file itself, minisign -l) is refused:
// hybrid-sig-v1 §3 signs and checks only the prehashed one, so there is
// one way to make a signature pass. Every raycontrol release and every
// client release the app mirror takes is signed "ED".
func Verify(msg, sigFile []byte, pubKey string) (trusted string, err error) {
	pk, err := base64.StdEncoding.DecodeString(strings.TrimSpace(pubKey))
	if err != nil || len(pk) != 42 || string(pk[:2]) != "Ed" {
		return "", errors.New("minisign: bad public key")
	}
	lines := strings.Split(strings.ReplaceAll(string(sigFile), "\r\n", "\n"), "\n")
	if len(lines) < 4 {
		return "", errors.New("minisign: short signature file")
	}
	sig, err := base64.StdEncoding.DecodeString(strings.TrimSpace(lines[1]))
	if err != nil || len(sig) != 74 {
		return "", errors.New("minisign: bad signature")
	}
	if !bytes.Equal(sig[2:10], pk[2:10]) {
		return "", errors.New("minisign: signed with another key")
	}
	key := ed25519.PublicKey(pk[10:])
	switch string(sig[:2]) {
	case "ED":
	case "Ed":
		return "", errors.New("minisign: not a prehashed (ED) signature")
	default:
		return "", errors.New("minisign: unknown signature algorithm")
	}
	signed := blake2b.Sum512(msg)
	if !ed25519.Verify(key, signed[:], sig[10:]) {
		return "", errors.New("minisign: signature does not verify")
	}
	trusted, ok := strings.CutPrefix(lines[2], "trusted comment: ")
	if !ok {
		return "", errors.New("minisign: no trusted comment")
	}
	global, err := base64.StdEncoding.DecodeString(strings.TrimSpace(lines[3]))
	if err != nil || len(global) != 64 || !ed25519.Verify(key, append(slices.Clone(sig[10:]), trusted...), global) {
		return "", errors.New("minisign: trusted comment does not verify")
	}
	return trusted, nil
}

// VersionOf reads the version from a release's trusted comment
// ("raycontrol v0.2.0").
func VersionOf(trusted string) (string, error) {
	v, ok := strings.CutPrefix(trusted, "raycontrol ")
	if !ok || !semver.MatchString(v) {
		return "", fmt.Errorf("not a raycontrol release: %q", trusted)
	}
	return v, nil
}

var semver = regexp.MustCompile(`^v\d+\.\d+\.\d+$`)

// IsRelease reports whether v names a release (vX.Y.Z), not a dev build or
// a CI build's commit.
func IsRelease(v string) bool { return semver.MatchString(v) }

// Newer reports whether release version a is newer than b. Anything that is
// not vX.Y.Z (a "dev" build) is older than every release.
func Newer(a, b string) bool {
	pa, pb := parts(a), parts(b)
	if pa == nil {
		return false
	}
	if pb == nil {
		return true
	}
	for i := range 3 {
		if pa[i] != pb[i] {
			return pa[i] > pb[i]
		}
	}
	return false
}

func parts(v string) []int {
	if !semver.MatchString(v) {
		return nil
	}
	var out []int
	for _, s := range strings.Split(v[1:], ".") {
		n, _ := strconv.Atoi(s)
		out = append(out, n)
	}
	return out
}

// Fetcher downloads release files from GitHub, then from mirrors.
type Fetcher struct {
	Repo    string       // Repo when empty
	Base    string       // https://github.com when empty (a test seam)
	Mirrors []string     // URL prefixes
	HTTP    *http.Client // with timeouts when nil
	Log     func(format string, args ...any)
}

// URL is where a file of a version ("latest" or vX.Y.Z) is.
func (f *Fetcher) URL(version, file string) string {
	base, repo := f.Base, f.Repo
	if base == "" {
		base = "https://github.com"
	}
	if repo == "" {
		repo = Repo
	}
	if version == "latest" {
		return fmt.Sprintf("%s/%s/releases/latest/download/%s", base, repo, file)
	}
	return fmt.Sprintf("%s/%s/releases/download/%s/%s", base, repo, version, file)
}

// Get downloads a file of a version into memory (at most limit bytes).
func (f *Fetcher) Get(ctx context.Context, version, file string, limit int64) ([]byte, error) {
	hc := f.HTTP
	if hc == nil {
		// The node's roots; a host they refuse is tried again with the
		// system store, said so: the signature protects the files, and a
		// stale embedded list must never stop the update that renews it.
		hc = roots.Node.Client(10*time.Minute, roots.SystemFallback(func(host string, err error) {
			if f.Log != nil {
				f.Log("warning: %s: %v; trying again with the system's certificate store (the signature still protects the files)", host, err)
			}
		}))
		defer hc.CloseIdleConnections()
	}
	url := f.URL(version, file)
	var errs []error
	why := ""
	for _, prefix := range append([]string{""}, f.Mirrors...) {
		if prefix != "" && f.Log != nil {
			f.Log("%s, trying %s (the signature still protects the files)", why, prefix)
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, prefix+url, nil)
		if err != nil {
			return nil, err
		}
		from := req.URL.Host
		resp, err := hc.Do(req)
		if err != nil {
			errs = append(errs, err)
			why = from + " did not answer"
			if ctx.Err() != nil {
				break
			}
			continue
		}
		b, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
		_ = resp.Body.Close()
		switch {
		case err != nil:
			errs = append(errs, err)
			why = from + " broke off"
		case resp.StatusCode == http.StatusNotFound && prefix == "":
			// GitHub answered: there is no such file (a patch number
			// not released, a release whose assets were deleted). The
			// mirrors would only say the same, and learn the node's
			// address and version for it. Mirrors are for a GitHub that
			// does not answer: a transport error or timeout (blocked by
			// DNS, a reset, an interceptor the roots refuse), a 5xx, a
			// 429, or any other status, such as a block page's 403 or
			// 451. A block page that answers 404 over a certificate the
			// node accepts (through the system store only, an
			// interceptor's root there) reads as "no such release": the
			// check finds nothing that round, with the system store's
			// warning in the log.
			return nil, fmt.Errorf("downloading %s: %s: %s: %w", file, prefix+url, resp.Status, ErrNotFound)
		case resp.StatusCode == http.StatusNotFound:
			errs = append(errs, fmt.Errorf("%s: %s: %w", prefix+url, resp.Status, ErrNotFound))
			why = from + " has no " + file
		case resp.StatusCode != http.StatusOK:
			errs = append(errs, fmt.Errorf("%s: %s", prefix+url, resp.Status))
			why = from + " answered " + resp.Status
		case int64(len(b)) > limit:
			return nil, fmt.Errorf("%s: larger than %d bytes", file, limit)
		default:
			return b, nil
		}
	}
	return nil, fmt.Errorf("downloading %s: %w", file, errors.Join(errs...))
}

// ErrUnverified is in the chain of the error of a release that does not
// verify: its signature, the version it signs, the archive's checksum. A
// release that could not be had (GitHub and the mirrors did not answer, or
// have no such file) is not: rayctl tells the two apart for a relay's exit
// (spec/relay-update-remote-v1.md §3.6, signature and download).
var ErrUnverified = errors.New("the release does not verify")

// unverified is an error that ErrUnverified matches; its text is its own.
type unverified struct{ error }

func (e unverified) Unwrap() error        { return e.error }
func (e unverified) Is(target error) bool { return target == ErrUnverified }

// Release is a verified release.
type Release struct {
	Version string
	Archive []byte // raycontrol-linux-<arch>.tar.gz
	// Sums and Sig are SHA256SUMS and its signature as verified: with the
	// archive, a directory the release's own rayctl verifies again
	// (rayctl update -from: the update handed to it).
	Sums, Sig []byte
}

// Archive is the archive name of an architecture.
func Archive(arch string) string { return "raycontrol-linux-" + arch + ".tar.gz" }

// Fetch downloads and verifies a release ("latest" or vX.Y.Z) for an
// architecture: the signature of SHA256SUMS with pubKey, the version in
// it, then the archive's checksum.
func (f *Fetcher) Fetch(ctx context.Context, version, arch, pubKey string) (Release, error) {
	sums, err := f.Get(ctx, version, "SHA256SUMS", 1<<16)
	if err != nil {
		return Release{}, err
	}
	sig, err := f.Get(ctx, version, "SHA256SUMS.minisig", 1<<12)
	if err != nil {
		return Release{}, err
	}
	return f.verified(ctx, version, arch, pubKey, sums, sig)
}

// Latest is the version of the latest release, from its signed SHA256SUMS
// (the trusted comment, as Fetch reads it): what rayctl update would
// install, with no archive downloaded.
func (f *Fetcher) Latest(ctx context.Context, pubKey string) (string, error) {
	sums, err := f.Get(ctx, "latest", "SHA256SUMS", 1<<16)
	if err != nil {
		return "", err
	}
	sig, err := f.Get(ctx, "latest", "SHA256SUMS.minisig", 1<<12)
	if err != nil {
		return "", err
	}
	trusted, err := Verify(sums, sig, pubKey)
	if err != nil {
		return "", unverified{fmt.Errorf("SHA256SUMS: %w", err)}
	}
	v, err := VersionOf(trusted)
	if err != nil {
		return "", unverified{err}
	}
	return v, nil
}

// Local verifies a release from a directory holding SHA256SUMS, its
// signature and the archive, as downloaded from the release page: for
// nodes that cannot reach GitHub or a mirror.
func Local(dir, arch, pubKey string) (Release, error) {
	read := func(name string) ([]byte, error) { return os.ReadFile(filepath.Join(dir, name)) } //nolint:gosec // G304: the operator's directory
	sums, err := read("SHA256SUMS")
	if err != nil {
		return Release{}, err
	}
	sig, err := read("SHA256SUMS.minisig")
	if err != nil {
		return Release{}, err
	}
	return check("latest", arch, pubKey, sums, sig, func(string) ([]byte, error) { return read(Archive(arch)) })
}

func (f *Fetcher) verified(ctx context.Context, version, arch, pubKey string, sums, sig []byte) (Release, error) {
	return check(version, arch, pubKey, sums, sig, func(signed string) ([]byte, error) {
		return f.Get(ctx, signed, Archive(arch), 512<<20)
	})
}

func check(version, arch, pubKey string, sums, sig []byte, archiveOf func(signed string) ([]byte, error)) (Release, error) {
	trusted, err := Verify(sums, sig, pubKey)
	if err != nil {
		return Release{}, unverified{fmt.Errorf("SHA256SUMS: %w", err)}
	}
	signed, err := VersionOf(trusted)
	if err != nil {
		return Release{}, unverified{err}
	}
	if version != "latest" && signed != version {
		return Release{}, unverified{fmt.Errorf("asked for %s, the signature says %s", version, signed)}
	}
	want, err := sumOf(sums, Archive(arch))
	if err != nil {
		return Release{}, err
	}
	archive, err := archiveOf(signed)
	if err != nil {
		return Release{}, err
	}
	if got := sha256.Sum256(archive); !strings.EqualFold(hex.EncodeToString(got[:]), want) {
		return Release{}, unverified{fmt.Errorf("%s: checksum mismatch", Archive(arch))}
	}
	return Release{Version: signed, Archive: archive, Sums: sums, Sig: sig}, nil
}

func sumOf(sums []byte, name string) (string, error) {
	for _, line := range strings.Split(string(sums), "\n") {
		f := strings.Fields(line)
		if len(f) == 2 && strings.TrimPrefix(f[1], "*") == name {
			return f[0], nil
		}
	}
	return "", fmt.Errorf("SHA256SUMS has no %s", name)
}

// maxArchiveFiles bounds the files of an archive.
const maxArchiveFiles = 64

// archiveName is a plain name in dir: letters, digits, '.', '_' and '-',
// not starting with a dot.
func archiveName(name string) bool {
	if name == "" || len(name) > 64 || name[0] == '.' {
		return false
	}
	for _, c := range name {
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9', c == '.', c == '_', c == '-':
		default:
			return false
		}
	}
	return true
}

// Extract writes the archive's files to dir and returns the names written:
// plain files with plain names, each once, nothing outside dir. Names this
// version does not know (Files) are written too: a later release may bring
// a file only its own rayctl knows how to install, and that rayctl does,
// from dir (rayctl apply during an update). Before v0.15.0 such a name
// failed the update.
func Extract(archive []byte, dir string) ([]string, error) {
	zr, err := gzip.NewReader(bytes.NewReader(archive))
	if err != nil {
		return nil, err
	}
	tr := tar.NewReader(zr)
	var names []string
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return names, nil
		}
		if err != nil {
			return names, err
		}
		name := filepath.Clean(h.Name)
		if h.Typeflag != tar.TypeReg || !archiveName(name) || slices.Contains(names, name) || len(names) == maxArchiveFiles {
			return names, fmt.Errorf("unexpected %q in the archive", h.Name)
		}
		out, err := os.OpenFile(filepath.Join(dir, name), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o755) //nolint:gosec // G302,G304: a plain name in our temp dir
		if err != nil {
			return names, err
		}
		_, err = io.Copy(out, io.LimitReader(tr, 256<<20))
		if cerr := out.Close(); err == nil {
			err = cerr
		}
		if err != nil {
			return names, err
		}
		names = append(names, name)
	}
}

// ExtractFile writes the one regular file name of the archive's top level
// to dst and skips everything else, whatever it is: directories, names
// this version does not know, any number of files. An update reads the
// release's own rayctl so (rayctl update hands the update to it), and
// that rayctl reads the rest: the archive may take another layout from one
// release to the next. Only the archive's name, its gzip and tar, rayctl
// at its top level and the signature of SHA256SUMS stay as they are
// (docs/RELEASE.md).
func ExtractFile(archive []byte, name, dst string) error {
	zr, err := gzip.NewReader(bytes.NewReader(archive))
	if err != nil {
		return err
	}
	tr := tar.NewReader(zr)
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return fmt.Errorf("no %s in the archive", name)
		}
		if err != nil {
			return err
		}
		if h.Typeflag != tar.TypeReg || filepath.Clean(h.Name) != name {
			continue
		}
		out, err := os.OpenFile(dst, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o755) //nolint:gosec // G302,G304: the caller's temp dir
		if err != nil {
			return err
		}
		n, err := io.Copy(out, io.LimitReader(tr, 256<<20+1))
		if cerr := out.Close(); err == nil {
			err = cerr
		}
		if err == nil && n > 256<<20 {
			err = fmt.Errorf("%s: larger than 256 MiB", name)
		}
		if err != nil {
			_ = os.Remove(dst)
		}
		return err
	}
}
