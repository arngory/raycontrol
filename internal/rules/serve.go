package rules

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

// Path is where the lists are served, on the subscription's port (§4.3).
const Path = "/rules/v1/"

// Downloads serves a file to a device with the places, Range, ETag, 429
// and the cut of a slow download that /app/v1 has, in one count with it
// (§4.3; appmirror.Mirror.ServeFile). family is the device's place: a
// lists' download takes over only the device's earlier lists' download,
// never its /app/v1 one.
type Downloads interface {
	ServeFile(w http.ResponseWriter, r *http.Request, family, dev, path string, size int64, sha256, contentType string)
	// ServeBytes is the same for a body held in memory: the node's own
	// sets (§5), under the same places.
	ServeBytes(w http.ResponseWriter, r *http.Request, family, dev string, body []byte, sha256, contentType string)
}

// Family is the lists' download family (appmirror.FamilyRules).
const Family = "rules/v1"

// served is a file of the index: where it is, as verified.
type served struct {
	path  string
	size  int64
	sha   string
	ctype string
	until time.Time // zero: while it is current
}

// reindex builds what Handler serves from the state and the enabled tags:
// the current version and timestamp, and the replaced ones for Keep.
func (m *Mirror) reindex(ctx context.Context) {
	tags, _ := EnabledSets(ctx, m.Store)
	m.mu.Lock()
	defer m.mu.Unlock()
	idx := map[string]served{}
	for i, v := range m.st.Versions {
		if v.manifest == nil {
			continue
		}
		u := until(v.Replaced)
		vs := strconv.FormatUint(v.Version, 10)
		dir := m.versionDir(v.Version)
		idx["m/"+vs+".json"] = served{filepath.Join(dir, ManifestName), v.Size, v.SHA256, "application/json", u}
		for _, s := range v.Sigs {
			// manifest.json.<ID>.minisig is served as
			// <version>.json.<ID>.minisig, .mldsa65 so too.
			idx["m/"+vs+strings.TrimPrefix(s.Name, "manifest")] = served{filepath.Join(dir, s.Name), s.Size, s.SHA256, "text/plain; charset=utf-8", u}
		}
		// The enabled sets only: what is kept for the relays (RelayNeed)
		// goes to them alone (OpenRelayFile).
		files := nodeFiles(v.manifest, tags)
		if i < len(m.st.Versions)-1 {
			files = servedOf(v, files)
		}
		for _, f := range files {
			if !m.haveFile(f) {
				continue
			}
			ext, ctype := ".srs", "application/octet-stream"
			if f.Form == FormEntries {
				ext, ctype = ".json", "application/json"
			}
			key := f.SHA256 + ext
			if old, ok := idx[key]; ok && old.until.IsZero() {
				continue // the current version's holds
			}
			idx[key] = served{m.filePath(f.SHA256), f.Size, f.SHA256, ctype, u}
		}
	}
	for _, s := range m.st.Stamps {
		u := until(s.Replaced)
		ss := strconv.FormatInt(s.Signed, 10)
		dir := m.stampDir(s.Signed)
		idx["t/"+ss+".json"] = served{filepath.Join(dir, TimestampName), s.Size, s.SHA256, "application/json", u}
		idx["t/"+ss+".json.minisig"] = served{filepath.Join(dir, TimestampSig), s.SigSize, s.SigSHA, "text/plain; charset=utf-8", u}
	}
	m.index = idx
}

func (m *Mirror) lookup(p string) (served, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	e, ok := m.index[p]
	if !ok || !e.until.IsZero() && m.now().After(e.until) {
		return served{}, false
	}
	return e, true
}

// Handler serves GET and HEAD of Path to the devices auth takes (§4.3):
// anything else, a path the index does not hold, and everything while the
// mirror is off, get the subscription's plain 404. No path reaches the
// file system but through the index.
func (m *Mirror) Handler(auth func(*http.Request) (string, error)) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			http.NotFound(w, r)
			return
		}
		dev, err := auth(r)
		if err != nil {
			http.NotFound(w, r)
			return
		}
		if !Enabled(r.Context(), m.Store) {
			http.NotFound(w, r)
			return
		}
		name := strings.TrimPrefix(r.URL.Path, Path)
		if o, ok := m.ownByPath(r.Context(), name); ok {
			m.serveOwn(w, r, dev, o)
			return
		}
		e, ok := m.lookup(name)
		if !ok {
			http.NotFound(w, r)
			return
		}
		if m.Downloads != nil {
			m.Downloads.ServeFile(w, r, Family, dev, e.path, e.size, e.sha, e.ctype)
			return
		}
		f, err := os.Open(e.path)
		if err != nil {
			http.NotFound(w, r)
			return
		}
		defer f.Close()
		w.Header().Set("ETag", `"`+e.sha+`"`)
		w.Header().Set("Content-Type", e.ctype)
		w.Header().Set("Cache-Control", "no-store")
		http.ServeContent(w, r, "", time.Time{}, io.NewSectionReader(f, 0, e.size))
	})
}

// ownByPath is the own set that <sha256>.txt names, when the subscription
// carries it now: none without an accepted manifest, none whose name the
// manifest took (§5).
func (m *Mirror) ownByPath(ctx context.Context, name string) (OwnSet, bool) {
	sha, ok := strings.CutSuffix(name, ".txt")
	if !ok || !reSHA256.MatchString(sha) {
		return OwnSet{}, false
	}
	// The index, not the store: a hash this node does not hold costs a map
	// lookup, however many a device asks (§5).
	x := m.own(ctx)
	if x.err != nil {
		return OwnSet{}, false
	}
	if p := publishedOwn(x.bySHA[sha], m.Current()); len(p) > 0 {
		return p[0], true
	}
	return OwnSet{}, false
}

// serveOwn sends an own set (at most MaxOwnSize bytes) through the same
// download place as a list's file (§4.3): the device's one place of the
// family, 429 when busy, the cut of a stalled download, Range and the
// sha256 as ETag, no 304. Without Downloads (a test) it is served plainly.
func (m *Mirror) serveOwn(w http.ResponseWriter, r *http.Request, dev string, o OwnSet) {
	const ctype = "text/plain; charset=utf-8"
	if m.Downloads != nil {
		m.Downloads.ServeBytes(w, r, Family, dev, o.Text, o.SHA256, ctype)
		return
	}
	r.Header.Del("If-None-Match")
	h := w.Header()
	h.Set("ETag", `"`+o.SHA256+`"`)
	h.Set("Content-Type", ctype)
	h.Set("Cache-Control", "no-store")
	h.Set("X-Content-Type-Options", "nosniff")
	http.ServeContent(w, r, "", time.Time{}, bytes.NewReader(o.Text))
}

// freeBytes is the room for rayd under dir (or its nearest existing
// parent).
func freeBytes(dir string) (uint64, error) {
	for {
		free, err := statfsFree(dir)
		if err == nil {
			return free, nil
		}
		parent := filepath.Dir(dir)
		if !errors.Is(err, unix.ENOENT) || parent == dir {
			return 0, fmt.Errorf("free space in %s: %w", dir, err)
		}
		dir = parent
	}
}

func hashFile(path string) (string, error) {
	f, err := os.Open(path) //nolint:gosec // G304: rayd's own directory
	if err != nil {
		return "", err
	}
	defer func() { _ = f.Close() }()
	h := sha256.New()
	if _, err := io.Copy(h, io.LimitReader(f, MaxFile+1)); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// Field is the subscription's rules field (§5).
type Field struct {
	V         int             `json:"v"`
	Preset    string          `json:"preset,omitempty"`
	Timestamp *FieldTimestamp `json:"timestamp,omitempty"`
	Manifest  *FieldManifest  `json:"manifest,omitempty"`
	Sets      []FieldSet      `json:"sets,omitempty"`
	Enforce   []Rule          `json:"enforce,omitempty"`
}

// FieldTimestamp names the current timestamp.json and its signature.
type FieldTimestamp struct {
	Signed int64  `json:"signed"`
	Path   string `json:"path"`
	Sig    string `json:"sig"`
}

// FieldManifest names the accepted manifest and the signature the node
// verified, in its per-key form.
type FieldManifest struct {
	Version uint64 `json:"version"`
	SHA256  string `json:"sha256"`
	Path    string `json:"path"`
	Sig     string `json:"sig"`
}

// FieldSet is a set the node serves.
type FieldSet struct {
	Tag    string `json:"tag"`
	Own    bool   `json:"own,omitempty"`
	SHA256 string `json:"sha256"`
	Size   int64  `json:"size"`
	Path   string `json:"path"`
}

// Field is the subscription's field: built only from what the mirror
// accepted and the administrator enabled. Off, or nothing accepted yet:
// the bare {"v":1,"preset":…} with a preset, nil without one (§5).
func (m *Mirror) Field(ctx context.Context) *Field {
	if m == nil {
		return nil
	}
	f := &Field{V: 1, Preset: Preset(ctx, m.Store)}
	if !Enabled(ctx, m.Store) {
		return bare(f)
	}
	tags, err := EnabledSets(ctx, m.Store)
	if err != nil {
		return bare(f)
	}
	m.mu.Lock()
	v, s := m.cur(), m.curStamp()
	m.mu.Unlock()
	if v == nil || v.manifest == nil {
		return bare(f)
	}
	vs := strconv.FormatUint(v.Version, 10)
	f.Manifest = &FieldManifest{Version: v.Version, SHA256: v.SHA256, Path: Path + "m/" + vs + ".json",
		Sig: Path + "m/" + vs + strings.TrimPrefix(v.Sigs[0].Name, "manifest")}
	if s != nil {
		ss := strconv.FormatInt(s.Signed, 10)
		f.Timestamp = &FieldTimestamp{Signed: s.Signed, Path: Path + "t/" + ss + ".json", Sig: Path + "t/" + ss + ".json.minisig"}
	}
	for _, file := range nodeFiles(v.manifest, tags) {
		if file.Form != FormSRS || !m.haveFile(file) {
			continue
		}
		// The client takes the records beside it; a set whose records are
		// not on the disk yet waits for them.
		if e, ok := v.manifest.Set(file.Tag(), FormEntries); ok && !m.haveFile(e) {
			continue
		}
		f.Sets = append(f.Sets, FieldSet{Tag: file.Tag(), SHA256: file.SHA256, Size: file.Size, Path: Path + file.SHA256 + ".srs"})
	}
	// The node's own sets, text it holds itself (§5): under a manifest only,
	// as the rest of the field.
	own, err := m.OwnSets(ctx)
	if err != nil {
		own = nil // not read: not published, and rayctl status says so
	}
	for _, o := range publishedOwn(own, v.manifest) {
		f.Sets = append(f.Sets, FieldSet{Tag: o.Tag, Own: true, SHA256: o.SHA256, Size: o.Size(), Path: Path + o.SHA256 + ".txt"})
	}
	slices.SortFunc(f.Sets, func(a, b FieldSet) int { return strings.Compare(a.Tag, b.Tag) })
	f.Enforce = m.published(ctx, v.manifest, tags, OwnTags(own))
	return f
}

func bare(f *Field) *Field {
	if f.Preset == "" {
		return nil
	}
	return &Field{V: 1, Preset: f.Preset}
}
