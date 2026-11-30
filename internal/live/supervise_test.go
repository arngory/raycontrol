package live

import (
	"bytes"
	"context"
	"log/slog"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/arngory/raycontrol/internal/deploy"
)

type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

func TestSupervisor(t *testing.T) {
	dir := t.TempDir()
	run := filepath.Join(dir, "run")
	secret := filepath.Join(dir, "secret")
	os.WriteFile(secret, []byte("s3"), 0o600)
	needs := filepath.Join(dir, "rendered.json")
	// Each process writes its pid and the credential it found, then waits.
	proc := func(name string) deploy.Process {
		d := filepath.Join(run, name)
		return deploy.Process{Unit: "niko-" + name + ".service", Dir: d,
			Args:   []string{"/bin/sh", "-c", `echo "$$ $(cat ` + d + `/secret)" > ` + d + `.pid; echo started ` + name + `; exec sleep 60`},
			Copies: [][2]string{{secret, filepath.Join(d, "secret")}}}
	}
	var mu sync.Mutex
	plan := deploy.Plan{Processes: []deploy.Process{proc("a"), proc("b")}, Dirs: []string{filepath.Join(run, "a-api")}}
	plan.Processes[1].Needs = needs
	var out syncBuffer
	s := &Supervisor{Log: slog.New(slog.NewTextHandler(&out, nil)), Output: &out,
		Plan: func(context.Context) (deploy.Plan, error) {
			mu.Lock()
			defer mu.Unlock()
			return plan, nil
		}}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { s.Run(ctx); close(done) }()

	pidOf := func(name string, not int) int {
		t.Helper()
		for range 100 {
			b, _ := os.ReadFile(filepath.Join(run, name+".pid"))
			if f := strings.Fields(string(b)); len(f) == 2 {
				pid, _ := strconv.Atoi(f[0])
				if pid != not {
					if f[1] != "s3" {
						t.Fatalf("%s found credential %q", name, f[1])
					}
					return pid
				}
			}
			time.Sleep(50 * time.Millisecond)
		}
		t.Fatalf("%s did not start (again)\n%s", name, out.String())
		return 0
	}
	a := pidOf("a", 0)
	if _, err := os.Stat(filepath.Join(run, "a-api")); err != nil {
		t.Fatal("shared directory not made")
	}
	if fi, err := os.Stat(filepath.Join(run, "a", "secret")); err != nil || fi.Mode().Perm() != 0o400 {
		t.Fatalf("credential copy: %v %v", fi, err)
	}
	// b waits for its file (ConditionPathExists).
	time.Sleep(300 * time.Millisecond)
	if _, err := os.Stat(filepath.Join(run, "b.pid")); err == nil {
		t.Fatal("b started before its file")
	}
	os.WriteFile(needs, []byte("{}"), 0o644)
	pidOf("b", 0)

	// Killed: started again after RestartSec.
	if p, err := os.FindProcess(a); err == nil {
		p.Kill()
	}
	a2 := pidOf("a", a)
	// Restart (a config change): a new process at once.
	s.Restart(ctx, "try-restart", "niko-a.service")
	a3 := pidOf("a", a2)
	// Gone from the plan: stopped.
	mu.Lock()
	plan.Processes = plan.Processes[1:]
	mu.Unlock()
	s.Restart(ctx, "restart", "niko-b.service")
	for range 100 {
		if !processAlive(a3) {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if processAlive(a3) {
		t.Fatal("a still runs after it left the plan")
	}
	cancel()
	<-done
	if !strings.Contains(out.String(), "niko-b.service: started b") {
		t.Errorf("output not passed on:\n%s", out.String())
	}
}

func processAlive(pid int) bool {
	_, err := os.Stat("/proc/" + strconv.Itoa(pid) + "/cmdline")
	if err != nil {
		return false
	}
	b, _ := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat")
	// A zombie (Z) has exited.
	f := strings.Fields(string(b))
	return len(f) > 2 && f[2] != "Z"
}

// A process that exits by itself, as rayd naive and rayd site do when the
// chain is for another key than the copy they hold (spec/cert-pin-v1.md
// §6), is started again by the supervisor as by its unit: after
// RestartSec, with its credentials copied anew.
func TestSupervisorCopiesKeyAgainAfterExit(t *testing.T) {
	dir := t.TempDir()
	run := filepath.Join(dir, "run")
	secret := filepath.Join(dir, "key")
	os.WriteFile(secret, []byte("old"), 0o600)
	d := filepath.Join(run, "a")
	// It writes down the key it was started with; with the old one it
	// exits 1 a moment later, with the new one it stays.
	plan := deploy.Plan{Processes: []deploy.Process{{Unit: "niko-a.service", Dir: d,
		Args:   []string{"/bin/sh", "-c", `k=$(cat ` + d + `/key); echo "$k" >> ` + dir + `/started; [ "$k" = old ] && sleep 0.2 && exit 1; exec sleep 60`},
		Copies: [][2]string{{secret, filepath.Join(d, "key")}}}}}
	var out syncBuffer
	s := &Supervisor{Log: slog.New(slog.NewTextHandler(&out, nil)), Output: &out,
		Plan: func(context.Context) (deploy.Plan, error) { return plan, nil }}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { s.Run(ctx); close(done) }()
	defer func() { cancel(); <-done }()
	started := func() string {
		b, _ := os.ReadFile(filepath.Join(dir, "started"))
		return strings.Join(strings.Fields(string(b)), " ")
	}
	for i := 0; started() != "old"; i++ {
		if i == 200 {
			t.Fatalf("not started: %q\n%s", started(), out.String())
		}
		time.Sleep(25 * time.Millisecond)
	}
	// The key changes while the process runs; it exits; the next start
	// finds the new one.
	os.WriteFile(secret, []byte("new"), 0o600)
	for i := 0; !strings.HasSuffix(started(), " new"); i++ {
		if i == 400 {
			t.Fatalf("not started again with the new key: %q\n%s", started(), out.String())
		}
		time.Sleep(25 * time.Millisecond)
	}
}

// TestSupervisorEnvironment: a supervised process gets its unit's
// Environment over rayd's own (an SSL_CERT_FILE of rayd's is not the
// Xray processes' roots), and a change of it starts the process again.
func TestSupervisorEnvironment(t *testing.T) {
	t.Setenv("SSL_CERT_FILE", "/rayd/own.pem")
	t.Setenv("RAYCONTROL_TEST_KEPT", "kept")
	dir := t.TempDir()
	var mu sync.Mutex
	proc := deploy.Process{Unit: "niko-x.service",
		Args: []string{"/bin/sh", "-c", `echo "$SSL_CERT_FILE $SSL_CERT_DIR $RAYCONTROL_TEST_KEPT" >> ` + dir + `/env; exec sleep 60`},
		Env:  []string{"SSL_CERT_FILE=/rendered/x/tls-roots/roots.pem", "SSL_CERT_DIR=/rendered/x/tls-roots"}}
	plan := deploy.Plan{Processes: []deploy.Process{proc}}
	var out syncBuffer
	s := &Supervisor{Log: slog.New(slog.NewTextHandler(&out, nil)), Output: &out,
		Plan: func(context.Context) (deploy.Plan, error) {
			mu.Lock()
			defer mu.Unlock()
			return plan, nil
		}}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { s.Run(ctx); close(done) }()
	defer func() { cancel(); <-done }()
	wait := func(want string) {
		t.Helper()
		for i := 0; ; i++ {
			b, _ := os.ReadFile(filepath.Join(dir, "env"))
			if strings.TrimSpace(string(b)) == want {
				return
			}
			if i == 400 {
				t.Fatalf("environments %q, want %q\n%s", b, want, out.String())
			}
			time.Sleep(25 * time.Millisecond)
		}
	}
	wait("/rendered/x/tls-roots/roots.pem /rendered/x/tls-roots kept")
	mu.Lock()
	// A new plan, as the supervisor's Plan makes each time.
	proc.Env = []string{"SSL_CERT_FILE=/rendered/x/tls-roots/other.pem", "SSL_CERT_DIR=/rendered/x/tls-roots"}
	plan = deploy.Plan{Processes: []deploy.Process{proc}}
	mu.Unlock()
	_ = s.Restart(ctx, "restart", "niko-other.service") // a replan, not this process's restart
	wait("/rendered/x/tls-roots/roots.pem /rendered/x/tls-roots kept\n/rendered/x/tls-roots/other.pem /rendered/x/tls-roots kept")
}
