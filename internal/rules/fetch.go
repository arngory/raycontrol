package rules

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/arngory/raycontrol/internal/roots"
)

// Source is where the lists are fetched (§2.6, FORMAT §1): Raw serves
// <Raw>/<commit>/<name> and <Raw>/timestamp-e<E>/timestamp.json, Git serves
// <Git>/info/refs?service=git-upload-pack.
type Source struct {
	Raw string
	Git string
	// AllowHTTP takes plain HTTP and any host: a test's source or a
	// rulesvector build's, never GitHub.
	AllowHTTP bool
}

// GitHub is the lists' repository.
func GitHub() Source {
	return Source{Raw: "https://raw.githubusercontent.com/arngory/niko-routes", Git: "https://github.com/arngory/niko-routes"}
}

// errLimited marks GitHub's 403 and 429: try the next day, not a failure of
// the node (§2.6), until three days in a row.
var errLimited = errors.New("GitHub limits this address (403/429)")

// errUnverified marks what does not verify (signature, size, hash), as
// against what the network failed to bring.
var errUnverified = errors.New("does not verify")

// errNotFound is a 404: a file a version does not have.
var errNotFound = errors.New("not found")

func (m *Mirror) httpClient() *http.Client {
	if m.HTTP != nil {
		return m.HTTP
	}
	m.clientMu.Do(func() {
		// The node's roots, as the app mirror's (R4-41): the files are
		// signed, a stale list is fixed by the node's next update.
		m.client = &http.Client{
			Timeout: 10 * time.Minute,
			Transport: roots.Node.Transport(&http.Transport{
				Proxy:                 http.ProxyFromEnvironment,
				DialContext:           (&net.Dialer{Timeout: 30 * time.Second}).DialContext,
				TLSHandshakeTimeout:   30 * time.Second,
				ResponseHeaderTimeout: 60 * time.Second,
				IdleConnTimeout:       90 * time.Second,
				ForceAttemptHTTP2:     true,
			}),
			CheckRedirect: m.redirect,
		}
	})
	return m.client
}

// redirect: GitHub's hosts over HTTPS only (a test source: its own).
func (m *Mirror) redirect(req *http.Request, via []*http.Request) error {
	if len(via) >= 5 {
		return errors.New("too many redirects")
	}
	if !m.urlOK(req.URL) {
		return fmt.Errorf("redirect to %s://%s", req.URL.Scheme, req.URL.Host)
	}
	return nil
}

func (m *Mirror) urlOK(u *url.URL) bool {
	src := m.source()
	if src.AllowHTTP {
		return u.Scheme == "https" || u.Scheme == "http"
	}
	if u.Scheme != "https" {
		return false
	}
	h := u.Hostname()
	return h == "github.com" || h == "raw.githubusercontent.com" || strings.HasSuffix(h, ".githubusercontent.com")
}

// get copies at most limit bytes of a URL to w; more is errUnverified.
func (m *Mirror) get(ctx context.Context, raw string, limit int64, w io.Writer) error {
	body, err := m.open(ctx, http.MethodGet, raw, nil, nil)
	if err != nil {
		return err
	}
	defer func() { _ = body.Close() }()
	n, err := io.Copy(w, io.LimitReader(body, limit+1))
	if err != nil {
		return err
	}
	if n > limit {
		return fmt.Errorf("%w: more than %d bytes", errUnverified, limit)
	}
	return nil
}

// open asks for a URL and gives the body of a 200; the caller closes it.
// With an Accept header the answer must be of that type.
func (m *Mirror) open(ctx context.Context, method, raw string, body io.Reader, header map[string]string) (io.ReadCloser, error) {
	u, err := url.Parse(raw)
	if err != nil || !m.urlOK(u) {
		return nil, fmt.Errorf("URL %q", raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, raw, body)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "raycontrol")
	for k, v := range header {
		req.Header.Set(k, v)
	}
	resp, err := m.httpClient().Do(req)
	if err != nil {
		return nil, err
	}
	want := header["Accept"]
	ct, _, _ := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	if resp.StatusCode == http.StatusOK && (want == "" || ct == want) {
		return resp.Body, nil
	}
	_ = resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusOK:
		return nil, fmt.Errorf("an answer of type %.80q", resp.Header.Get("Content-Type"))
	case http.StatusForbidden, http.StatusTooManyRequests:
		return nil, errLimited
	case http.StatusNotFound:
		return nil, errNotFound
	default:
		return nil, errors.New(resp.Status)
	}
}

func (m *Mirror) small(ctx context.Context, raw string, limit int64) ([]byte, error) {
	var b bytes.Buffer
	if err := m.get(ctx, raw, limit, &b); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}

// timestampURL and fileURL are the raw paths (FORMAT §1): a version's files
// by the commit's SHA, never by the tag's name.
func (m *Mirror) timestampURL(name string) string {
	return m.source().Raw + "/" + TimestampBranch(m.keys().Epoch()) + "/" + name
}

func (m *Mirror) fileURL(commit, name string) string {
	return m.source().Raw + "/" + commit + "/" + name
}

// refs reads the epoch's version tags at or above min, keep's whatever its
// rank (VersionTags bounds them and the bytes; §2.6): by protocol v2's
// ls-refs, which lists only them, and when that fails by protocol v0's whole
// advertisement, read as a stream. GitHub's 403/429 is not tried again by
// v0 the same look.
func (m *Mirror) refs(ctx context.Context, min, keep uint64) (TagList, error) {
	epoch := m.keys().Epoch()
	l, err := m.lsRefs(ctx, epoch, min, keep)
	if err == nil {
		return l, nil
	}
	if errors.Is(err, errLimited) || ctx.Err() != nil {
		return TagList{}, fmt.Errorf("the tag list: %w", err)
	}
	m.event("ls-refs", "rules: the tag list by git protocol v2 failed; v0 instead", "err", err)
	body, v0err := m.open(ctx, http.MethodGet, m.source().Git+"/info/refs?service=git-upload-pack", nil, nil)
	if v0err == nil {
		defer func() { _ = body.Close() }()
		l, v0err = VersionTags(body, ParseInfoRefs, epoch, min, keep)
	}
	if v0err != nil {
		return TagList{}, fmt.Errorf("the tag list: %w (by protocol v2: %w)", v0err, err)
	}
	return l, nil
}

// lsRefs asks for the tags by protocol v2 (gitprotocol-v2, gitprotocol-http):
// POST git-upload-pack, ls-refs with peel and ref-prefix. github.com answers
// it (2026-12-05).
func (m *Mirror) lsRefs(ctx context.Context, epoch, min, keep uint64) (TagList, error) {
	req := pktLine("command=ls-refs\n") + "0001" + pktLine("peel\n") + pktLine("ref-prefix "+TagPrefix(epoch)+"\n") + "0000"
	body, err := m.open(ctx, http.MethodPost, m.source().Git+"/git-upload-pack", strings.NewReader(req), map[string]string{
		"Git-Protocol": "version=2",
		"Content-Type": "application/x-git-upload-pack-request",
		"Accept":       "application/x-git-upload-pack-result",
	})
	if err != nil {
		return TagList{}, err
	}
	defer func() { _ = body.Close() }()
	return VersionTags(body, ParseLsRefs, epoch, min, keep)
}

// pktLine is s as one pkt-line.
func pktLine(s string) string { return fmt.Sprintf("%04x%s", len(s)+4, s) }

// download writes a file of a version to the content-addressed store,
// exactly its size and SHA-256, through a temporary file: a file is there
// whole or not at all.
func (m *Mirror) download(ctx context.Context, commit string, f File) error {
	if m.haveFile(f) {
		return nil
	}
	dir := filepath.Join(m.dir(), "f")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".fetch-")
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(tmp.Name()) }()
	h := sha256.New()
	cw := &countWriter{w: io.MultiWriter(tmp, h)}
	err = m.get(ctx, m.fileURL(commit, f.Name), f.Size, cw)
	if err == nil {
		err = tmp.Sync()
	}
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	switch {
	case errors.Is(err, errNotFound):
		return fmt.Errorf("%w: %s is in the manifest but not in its commit", errUnverified, f.Name)
	case err != nil:
		return fmt.Errorf("%s: %w", f.Name, err)
	case cw.n != f.Size || hex.EncodeToString(h.Sum(nil)) != f.SHA256:
		return fmt.Errorf("%w: %s: size or SHA-256 differs from the manifest", errUnverified, f.Name)
	}
	if err := os.Rename(tmp.Name(), m.filePath(f.SHA256)); err != nil {
		return err
	}
	return syncDir(dir)
}

type countWriter struct {
	w io.Writer
	n int64
}

func (c *countWriter) Write(p []byte) (int, error) {
	n, err := c.w.Write(p)
	c.n += int64(n)
	return n, err
}

func syncDir(dir string) error {
	d, err := os.Open(dir) //nolint:gosec // G304: rayd's own directory
	if err != nil {
		return err
	}
	err = d.Sync()
	if cerr := d.Close(); err == nil {
		err = cerr
	}
	return err
}

// writeSynced writes a new file and flushes it.
func writeSynced(path string, b []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) //nolint:gosec // G304: rayd's own directory
	if err != nil {
		return err
	}
	_, err = f.Write(b)
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	return err
}
