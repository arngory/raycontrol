package deploy_test

import (
	"bufio"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// placeholderPin is the token of a pin prepared before its release was
// tagged (PLACEHOLDER_SLIPSTREAM_TAG and the like), to be filled in by
// hand; a single git grep finds every spot.
var placeholderPin = regexp.MustCompile(`PLACEHOLDER_[A-Z0-9_]+[A-Z0-9]`)

// deploy/versions.env holds only filled pins: no placeholder left from a
// bump prepared before its release was tagged, a full commit hash for each
// *_COMMIT and a SHA-256 for each *_SHA256_*. A pin left unfilled fails
// here in seconds, before CI's downloads retry it for minutes
// (scripts/slipstream-server.sh, scripts/niko-server.sh).
func TestVersionsEnvPinsFilled(t *testing.T) {
	f, err := os.Open("../../deploy/versions.env")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	assign := regexp.MustCompile(`^([A-Z0-9_]+)="([^"]*)"$`)
	commit := regexp.MustCompile(`^[0-9a-f]{40}$`)
	sha256 := regexp.MustCompile(`^[0-9a-f]{64}$`)
	sc := bufio.NewScanner(f)
	commits, sums := 0, 0
	for n := 1; sc.Scan(); n++ {
		line := sc.Text()
		// Here the word in any form, a bare one too (a tag has no shape
		// to check it by); the docs may name it in prose, so they are
		// held to the token alone (TestDocsPinsFilled).
		if strings.Contains(line, "PLACEHOLDER") {
			t.Errorf("versions.env:%d: a pin not filled in: %s", n, line)
		}
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		m := assign.FindStringSubmatch(line)
		if m == nil {
			t.Errorf("versions.env:%d: not NAME=\"value\": %s", n, line)
			continue
		}
		switch name, v := m[1], m[2]; {
		case strings.HasSuffix(name, "_COMMIT"):
			commits++
			if !commit.MatchString(v) {
				t.Errorf("versions.env:%d: %s is not a full commit hash: %q", n, name, v)
			}
		case strings.Contains(name, "_SHA256_"):
			sums++
			if !sha256.MatchString(v) {
				t.Errorf("versions.env:%d: %s is not a SHA-256: %q", n, name, v)
			}
		}
	}
	if err := sc.Err(); err != nil {
		t.Fatal(err)
	}
	if commits == 0 || sums == 0 {
		t.Errorf("versions.env: %d commits and %d hashes read", commits, sums)
	}
}

// The docs and the release notes name the pins too: a placeholder left in
// them is one more spot not filled in.
func TestDocsPinsFilled(t *testing.T) {
	files := 0
	for _, dir := range []string{"../../docs", "../../.github/release-notes"} {
		err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				return err
			}
			b, err := os.ReadFile(path) //nolint:gosec // G304: files of this repository
			if err != nil {
				return err
			}
			files++
			for n, line := range strings.Split(string(b), "\n") {
				if p := placeholderPin.FindString(line); p != "" {
					t.Errorf("%s:%d: %s not filled in", strings.TrimPrefix(path, "../../"), n+1, p)
				}
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	if files == 0 {
		t.Error("no files read")
	}
}
