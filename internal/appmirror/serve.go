package appmirror

import (
	"bytes"
	"cmp"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// Handler serves GET and HEAD /app/v1/<app>/<tag>/<name> to the devices
// auth takes (app-update-v1 §2): what else, and anything while the mirror
// is off, gets the subscription's plain 404.
func (m *Mirror) Handler(auth func(*http.Request) (string, error)) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			http.NotFound(w, r)
			return
		}
		dev, err := auth(r)
		if err != nil {
			m.log().Debug("app file refused", "remote", r.RemoteAddr, "err", err)
			http.NotFound(w, r)
			return
		}
		if !Enabled(r.Context(), m.Store) {
			http.NotFound(w, r)
			return
		}
		parts := strings.Split(strings.TrimPrefix(r.URL.Path, Path), "/")
		if len(parts) != 3 || parts[0] != App {
			http.NotFound(w, r)
			return
		}
		rel, ok := m.heldRelease(parts[1])
		if !ok {
			http.NotFound(w, r)
			return
		}
		file, ok := rel.file(parts[2])
		if !ok {
			http.NotFound(w, r)
			return
		}
		m.ServeFile(w, r, FamilyApp, dev, filepath.Join(m.appDir(), rel.Tag, file.Name), file.Size, file.SHA256, contentType(file.Name))
	})
}

// Families of the files the subscription's port serves. A device has one
// download place in each, and its new download takes over (cuts) only its
// download of the same family: a lists' sync during an APK download, or
// the APK's resume during a sync, cuts neither (app-update-v1 §2,
// rules-v1 §4.3).
const (
	FamilyApp   = "app/v1"
	FamilyRules = "rules/v1"
)

// place is a device's download place in a family.
func place(family, dev string) string { return family + " " + dev }

// ServeFile serves a mirrored file to a device: a download place (one a
// device in each family, PerNode in all families together), one range or
// the whole file, ETag the SHA-256, no 304, and the cut of a download that
// stalls or lasts past MaxDownload. size is the file's as verified:
// another on the disk is a 404.
func (m *Mirror) ServeFile(w http.ResponseWriter, r *http.Request, family, dev, path string, size int64, sha256, ctype string) {
	m.serve(w, r, family, dev, sha256, ctype, func() (io.ReadSeeker, func(), bool) {
		f, err := os.Open(path) //nolint:gosec // G304: a path of the mirror's own index
		if err != nil {
			// The release went (turned off, or a newer one in its place)
			// between the lookup and the open.
			return nil, nil, false
		}
		if st, err := f.Stat(); err != nil || st.Size() != size {
			m.log().Warn("a mirrored file is not as verified", "file", filepath.Base(path))
			_ = f.Close()
			return nil, nil, false
		}
		return f, func() { _ = f.Close() }, true
	})
}

// ServeBytes is ServeFile for a body the node holds in memory (the node's
// own rule sets, rules-v1 §5): the same place, 429, Range, ETag and cut.
func (m *Mirror) ServeBytes(w http.ResponseWriter, r *http.Request, family, dev string, body []byte, sha256, ctype string) {
	m.serve(w, r, family, dev, sha256, ctype, func() (io.ReadSeeker, func(), bool) {
		return bytes.NewReader(body), func() {}, true
	})
}

func (m *Mirror) serve(w http.ResponseWriter, r *http.Request, family, dev, sha256, ctype string, open func() (io.ReadSeeker, func(), bool)) {
	// A body takes a place: HEAD does not (nor does it wait for one).
	if r.Method == http.MethodGet {
		conn := m.tcpConn(r.Context())
		key := place(family, dev)
		d, ok := m.begin(r.Context(), key, conn)
		if !ok {
			w.Header().Set("Retry-After", strconv.Itoa(RetryAfter))
			http.Error(w, "busy", http.StatusTooManyRequests)
			return
		}
		defer m.end(key, d)
	}
	// One range (app-update-v1 §2): several get the whole file.
	if strings.Contains(r.Header.Get("Range"), ",") {
		r.Header.Del("Range")
	}
	// No 304: the subscription's port answers no 3xx (a 404 in its
	// place would read as "not on the node").
	r.Header.Del("If-None-Match")
	f, closeF, ok := open()
	if !ok {
		http.NotFound(w, r)
		return
	}
	defer closeF()
	h := w.Header()
	h.Set("ETag", `"`+sha256+`"`)
	h.Set("Content-Type", ctype)
	h.Set("Cache-Control", "no-store")
	h.Set("X-Content-Type-Options", "nosniff")
	// ServeContent: one range or the whole file, If-Range by the ETag,
	// 416 with the size, Content-Length always.
	sw := &stallWriter{ResponseWriter: w, rc: http.NewResponseController(w), stall: cmp.Or(m.Stall, Stall), until: time.Now().Add(MaxDownload)}
	http.ServeContent(sw, r, "", time.Time{}, f)
	if sw.err != nil {
		// Cut, not ended: HTTP/1.1 closes the connection, HTTP/2
		// resets the stream. A clean end short of Content-Length
		// would leave a client that does not count with a torn file.
		panic(http.ErrAbortHandler)
	}
}

func contentType(name string) string {
	switch {
	case strings.HasSuffix(name, ".apk"):
		return "application/vnd.android.package-archive"
	case name == sumsName || name == sigName || isMLDSA(name):
		return "text/plain; charset=utf-8"
	}
	return "application/octet-stream"
}

// download is a device's download under way.
type download struct {
	conn net.Conn      // its TCP connection; nil when not known
	done chan struct{} // closed when it ends
}

// takeover is how long a device's new download waits for the one it
// cuts to end.
const takeover = 5 * time.Second

// begin takes a download place (key: place(family, device)): one a
// device in a family, PerNode in all. The device's download of that family
// still under way on another connection is dead or left (a phone changed networks and resumes at once; the old
// connection would hold the place until Stall): its connection is closed
// and the place passes on. On the same connection it is a second
// download at once: 429.
func (m *Mirror) begin(ctx context.Context, key string, conn net.Conn) (*download, bool) {
	for try := 0; ; try++ {
		d, cut := m.take(key, conn, try == 0)
		if d != nil {
			return d, true
		}
		if cut == nil {
			return nil, false
		}
		m.log().Debug("a device's download cut by its next", "place", key)
		select {
		case <-cut.done:
		case <-time.After(takeover):
			return nil, false
		case <-ctx.Done():
			return nil, false
		}
	}
}

// take takes the place key if it is free and the node has one, and
// paces the connection. Else, with cut, the download under way in it
// on another connection has its connection closed (here, while it is
// still under way: never a connection gone back to other requests), and
// is returned to wait for.
func (m *Mirror) take(key string, conn net.Conn, cut bool) (d, old *download) {
	m.dl.Lock()
	defer m.dl.Unlock()
	if a := m.active[key]; a != nil {
		if !cut || conn == nil || a.conn == nil || a.conn == conn {
			return nil, nil
		}
		_ = a.conn.Close() // a TCP close does not block
		return nil, a
	}
	if m.total >= PerNode {
		return nil, nil
	}
	if m.active == nil {
		m.active = map[string]*download{}
		m.pacing = map[net.Conn]int{}
	}
	d = &download{conn: conn, done: make(chan struct{})}
	m.active[key] = d
	m.total++
	if conn != nil {
		if m.pacing[conn]++; m.pacing[conn] == 1 {
			pace(conn, notSentLowat)
		}
	}
	return d, nil
}

func (m *Mirror) end(key string, d *download) {
	m.dl.Lock()
	if m.active[key] == d {
		delete(m.active, key)
	}
	m.total--
	// A connection two downloads share (HTTP/2) is paced till both end.
	if d.conn != nil {
		if m.pacing[d.conn]--; m.pacing[d.conn] == 0 {
			delete(m.pacing, d.conn)
			pace(d.conn, 0)
		}
	}
	m.dl.Unlock()
	close(d.done)
}

// stallWriter moves the write deadline on with every write: a download
// that goes on is not cut by the server's WriteTimeout, one whose next
// piece does not leave within stall ends, and none lasts past until (the
// client resumes it with a range: a place does not stay with one device).
type stallWriter struct {
	http.ResponseWriter
	rc    *http.ResponseController
	stall time.Duration
	until time.Time
	err   error // the first write that failed
}

var errTooLong = errors.New("download longer than MaxDownload")

func (s *stallWriter) Write(p []byte) (int, error) {
	if s.err != nil {
		return 0, s.err
	}
	if time.Now().After(s.until) {
		s.err = errTooLong
		return 0, s.err
	}
	if err := s.rc.SetWriteDeadline(time.Now().Add(s.stall)); err != nil && !errors.Is(err, http.ErrNotSupported) {
		s.err = err
		return 0, err
	}
	n, err := s.ResponseWriter.Write(p)
	if err != nil {
		s.err = err
	}
	return n, err
}

// tcpConn is a request's TCP connection, under its TLS.
func (m *Mirror) tcpConn(ctx context.Context) net.Conn {
	if m.Conn == nil {
		return nil
	}
	c := m.Conn(ctx)
	if tc, ok := c.(*tls.Conn); ok {
		c = tc.NetConn()
	}
	return c
}

// pace makes a download's writes wait on its client: with
// TCP_NOTSENT_LOWAT a write waits until most of what was not yet sent has
// gone, so a client that takes nothing misses Stall while a slow live one
// (from ~2 KB/s) keeps up. The kernel's buffer stays autotuned (the probes
// measure over the same connections); 0 puts the system's back.
func pace(conn net.Conn, lowat int) {
	tcp, ok := conn.(*net.TCPConn)
	if !ok {
		return
	}
	if rc, err := tcp.SyscallConn(); err == nil {
		_ = rc.Control(func(fd uintptr) {
			_ = setLowat(fd, lowat)
		})
	}
}
