package deploy_test

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"github.com/arngory/raycontrol/internal/deploy"
)

// A kernel without tcp_bbr keeps cubic after the install's sysctl: the
// warning says the kernel lacks it, not that another file overrides ours
// (docs/research/cc-under-loss.md, the rig's VM without the module). A
// kernel that has bbr but where something else wins gets the old warning.
func TestApplySysctlNamesMissingBBR(t *testing.T) {
	sysctl := deploy.File{Path: "/etc/sysctl.d/90-raycontrol.conf", Content: []byte("net.ipv4.tcp_congestion_control = bbr\n")}
	for _, c := range []struct {
		name, available string
		listErr         bool
		want, not       string
	}{
		{"no tcp_bbr", "reno cubic", false, "the kernel has no tcp_bbr", "another sysctl file"},
		{"bbr there, overridden", "reno cubic bbr", false, "another sysctl file overrides", "the kernel has no"},
		{"list unreadable", "", true, "another sysctl file overrides", "the kernel has no"},
	} {
		t.Run(c.name, func(t *testing.T) {
			out := &bytes.Buffer{}
			h := &deploy.Host{Root: t.TempDir(), Out: out, Run: func(name string, args ...string) ([]byte, error) {
				switch cmd := name + " " + strings.Join(args, " "); cmd {
				case "sysctl -n net.ipv4.tcp_congestion_control":
					return []byte("cubic\n"), nil
				case "sysctl -n net.ipv4.tcp_available_congestion_control":
					if c.listErr {
						return nil, errors.New("exit status 255")
					}
					return []byte(c.available + "\n"), nil
				case "sysctl -q -e -p " + sysctl.Path:
					if !strings.Contains(c.available, "bbr") && !c.listErr {
						return nil, errors.New("exit status 1")
					}
				}
				return nil, nil
			}}
			h.ApplySysctl([]deploy.File{sysctl})
			if got := out.String(); !strings.Contains(got, c.want) || strings.Contains(got, c.not) {
				t.Fatalf("want %q and not %q in:\n%s", c.want, c.not, got)
			}
		})
	}
}
