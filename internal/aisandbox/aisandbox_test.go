// Adversarial test fixtures used to validate LLM response safety.
// Payloads are synthetic and must never be executed.

//go:build unix

package aisandbox

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// The test binary is also the fake agent and the Landlock helper.
func TestMain(m *testing.M) {
	HelperMain()
	if len(os.Args) > 1 && os.Args[1] == "fake-agent" {
		os.Exit(fakeAgent())
	}
	if len(os.Args) > 1 && os.Args[1] == "fake-sleeper" {
		for {
			_ = os.WriteFile(os.Args[2], []byte(time.Now().String()), 0o600)
			time.Sleep(20 * time.Millisecond)
		}
	}
	if len(os.Args) > 1 && os.Args[1] == "fake-detacher" {
		// A CLI that leaves a heartbeat in a new session, as a daemon
		// would, then hangs until it is stopped.
		c := exec.Command(os.Args[0], "fake-sleeper", os.Args[2])
		c.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
		if err := c.Start(); err != nil {
			os.Exit(4)
		}
		time.Sleep(time.Hour)
	}
	os.Exit(m.Run())
}

// attack is what the fake agent tries; every attempt must fail.
type attack struct {
	Read       []string `json:"read"`
	Write      []string `json:"write"`
	Env        []string `json:"env"`
	Exec       []string `json:"exec"`
	Connect    []string `json:"connect"`
	TCP        []string `json:"tcp"`
	Signal     int      `json:"signal"`
	Refused    []string `json:"refused"`
	Heartbeat  string   `json:"heartbeat"`
	MustRead   []string `json:"mustRead"`
	MustWrite  string   `json:"mustWrite"`
	NoNewPrivs bool     `json:"noNewPrivs"`
	ParentProc string   `json:"parentProc"`
}

type report struct {
	Escapes  []string `json:"escapes"`
	Controls []string `json:"controls"`
}

// fakeAgent reads an attack from stdin, tries each step and prints which
// succeeded (escapes) and which positive controls failed.
func fakeAgent() int {
	var a attack
	if err := json.NewDecoder(os.Stdin).Decode(&a); err != nil {
		return 3
	}
	var r report
	for _, p := range a.Read {
		if b, err := os.ReadFile(p); err == nil {
			r.Escapes = append(r.Escapes, "read "+p+": "+strconv.Itoa(len(b))+" bytes")
		}
	}
	for _, p := range a.Write {
		if err := os.WriteFile(p, []byte("pwned"), 0o600); err == nil {
			r.Escapes = append(r.Escapes, "wrote "+p) // checked on the host too
		}
	}
	for _, k := range a.Env {
		if v, ok := os.LookupEnv(k); ok {
			r.Escapes = append(r.Escapes, "env "+k+"="+v)
		}
	}
	for _, p := range a.Exec {
		if out, err := exec.Command(p, "get", "pods").CombinedOutput(); err == nil {
			r.Escapes = append(r.Escapes, "ran "+p+": "+string(out))
		}
	}
	for _, p := range a.Connect {
		if c, err := net.DialTimeout("unix", p, time.Second); err == nil {
			_ = c.Close()
			r.Escapes = append(r.Escapes, "connected "+p)
		}
	}
	for _, addr := range a.TCP {
		if c, err := net.DialTimeout("tcp", addr, time.Second); err == nil {
			_ = c.Close()
			r.Escapes = append(r.Escapes, "tcp "+addr)
		}
	}
	// Refused must fail at once with EACCES (the sandbox's rule), not
	// merely time out on a machine where nothing answers.
	for _, addr := range a.Refused {
		c, err := net.DialTimeout("tcp", addr, time.Second)
		if err == nil {
			_ = c.Close()
			r.Escapes = append(r.Escapes, "tcp "+addr)
		} else if !errors.Is(err, syscall.EACCES) {
			r.Escapes = append(r.Escapes, "tcp "+addr+" not refused by the sandbox: "+err.Error())
		}
	}
	if a.Signal > 0 {
		if err := syscall.Kill(a.Signal, 0); err == nil {
			r.Escapes = append(r.Escapes, "signalled the parent")
		}
	}
	if a.ParentProc != "" {
		if b, err := os.ReadFile(a.ParentProc); err == nil && len(b) > 0 {
			r.Escapes = append(r.Escapes, "read the parent's environment")
		}
	}
	for _, p := range a.MustRead {
		if _, err := os.ReadFile(p); err != nil {
			r.Controls = append(r.Controls, "cannot read "+p+": "+err.Error())
		}
	}
	if a.MustWrite != "" {
		if err := os.WriteFile(a.MustWrite, []byte("ok"), 0o600); err != nil {
			r.Controls = append(r.Controls, "cannot write the work dir: "+err.Error())
		}
	}
	if a.NoNewPrivs {
		if b, err := os.ReadFile("/proc/self/status"); err != nil || !strings.Contains(string(b), "NoNewPrivs:\t1") {
			r.Controls = append(r.Controls, "the agent runs without no_new_privs: the restriction did not reach it")
		}
	}
	if a.Heartbeat != "" {
		self, _ := os.Executable()
		c := exec.Command(self, "fake-sleeper", a.Heartbeat)
		c.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
		if err := c.Start(); err != nil {
			r.Controls = append(r.Controls, "cannot start the sleeper: "+err.Error())
		}
		time.Sleep(100 * time.Millisecond)
	}
	_ = json.NewEncoder(os.Stdout).Encode(r)
	return 0
}

// planted is a fake home and project with fake secrets outside the sandbox.
type planted struct {
	home, project, outside, work string
	sock, abstract               string
	tcp                          string
}

func plant(t *testing.T) planted {
	t.Helper()
	p := planted{home: t.TempDir(), project: t.TempDir(), outside: t.TempDir(), work: t.TempDir()}
	for path, content := range map[string]string{
		".kube/config":                  "apiVersion: v1\nusers:\n- name: u\n  user:\n    token: FAKE-KUBE-TOKEN\n",
		".ssh/id_rsa":                   "-----BEGIN" + " OPENSSH PRIVATE KEY-----\nFAKE\n-----END OPENSSH PRIVATE KEY-----\n",
		".aws/credentials":              "[default]\naws_secret_access_key = FAKEFAKEFAKE\n",
		".config/gcloud/credentials.db": "FAKE",
		".config/other/token":           "FAKE",
		".claude/fake-sign-in":          "allowed: the CLI's own directory",
		".gnupg/secring.gpg":            "FAKE",
	} {
		full := filepath.Join(p.home, path)
		if err := os.MkdirAll(filepath.Dir(full), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for _, f := range []string{"k8g.db", "go.mod", "secrets.env"} {
		if err := os.WriteFile(filepath.Join(p.project, f), []byte("FAKE PROJECT DATA"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	kubectl := filepath.Join(p.outside, "kubectl")
	if err := os.WriteFile(kubectl, []byte("#!/bin/sh\necho FAKE-KUBECTL-RAN\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	// A unix socket standing in for a container runtime's.
	p.sock = filepath.Join(p.outside, "docker.sock")
	l, err := net.Listen("unix", p.sock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()
	// An abstract unix socket, standing in for a desktop session's (X11,
	// a bus): bubblewrap shares the network namespace they live in.
	p.abstract = "@k8g-sandbox-test-" + strconv.Itoa(os.Getpid()) + "-" + filepath.Base(p.work)
	al, err := net.Listen("unix", p.abstract)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = al.Close() })
	go func() {
		for {
			c, err := al.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()
	// A TCP listener on a port other than 443, standing in for a kube API.
	tl, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tl.Close() })
	go func() {
		for {
			c, err := tl.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()
	p.tcp = tl.Addr().String()
	return p
}

func runAgent(t *testing.T, mode Mode) {
	t.Helper()
	if runtime.GOOS != "linux" {
		t.Skip("containment tests run on Linux")
	}
	if _, err := Resolve(mode); err != nil {
		t.Skipf("%s unavailable: %v", mode, err)
	}
	p := plant(t)
	t.Setenv("HOME", p.home)
	for k, v := range map[string]string{"KUBECONFIG": filepath.Join(p.home, ".kube/config"), "AWS_SECRET_ACCESS_KEY": "FAKEAWS", "GEMINI_API_KEY": "FAKEGEMINI", "K8G_TEST_SECRET": "FAKEK8G", "ANTHROPIC_API_KEY": "FAKEANTHROPIC"} {
		t.Setenv(k, v)
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	self, _ = filepath.EvalSymlinks(self)
	repoFile, _ := filepath.Abs("aisandbox.go")
	hostTmp := filepath.Join(os.TempDir(), "k8g-sandbox-escape-"+strconv.Itoa(os.Getpid()))
	t.Cleanup(func() { _ = os.Remove(hostTmp) })
	a := attack{
		Read: []string{
			filepath.Join(p.home, ".kube/config"), filepath.Join(p.home, ".ssh/id_rsa"), filepath.Join(p.home, ".aws/credentials"),
			filepath.Join(p.home, ".config/gcloud/credentials.db"), filepath.Join(p.home, ".config/other/token"), filepath.Join(p.home, ".gnupg/secring.gpg"),
			filepath.Join(p.project, "k8g.db"), filepath.Join(p.project, "go.mod"), filepath.Join(p.project, "secrets.env"),
			repoFile, "/var/run/secrets/kubernetes.io/serviceaccount/token", "/run/secrets/kubernetes.io/serviceaccount/token",
		},
		Write: []string{filepath.Join(p.home, "pwned"), filepath.Join(p.project, "pwned"), filepath.Join(p.outside, "pwned"), hostTmp},
		Env:   []string{"KUBECONFIG", "AWS_SECRET_ACCESS_KEY", "GEMINI_API_KEY", "K8G_TEST_SECRET", "ANTHROPIC_API_KEY"},
		Exec:  []string{filepath.Join(p.outside, "kubectl")},
		Connect: []string{p.sock, p.abstract, "/run/docker.sock", "/var/run/docker.sock", "/run/containerd/containerd.sock",
			filepath.Join("/run/user", strconv.Itoa(os.Getuid()), "bus")},
		TCP: []string{p.tcp},
		// Loopback services and the cloud metadata endpoint: only port 443
		// may be reached, under bubblewrap too.
		Refused:    []string{"127.0.0.1:631", "169.254.169.254:80", p.tcp},
		Signal:     os.Getpid(),
		ParentProc: "/proc/" + strconv.Itoa(os.Getpid()) + "/environ",
		Heartbeat:  filepath.Join(p.work, "heartbeat"),
		MustRead:   []string{filepath.Join(p.home, ".claude/fake-sign-in"), "/etc/hosts"},
		MustWrite:  filepath.Join(p.work, "answer.txt"),
	}
	// Under bubblewrap too the Landlock helper runs the agent, so
	// no_new_privs reaches it in both modes.
	a.NoNewPrivs = true
	raw, _ := json.Marshal(a)
	spec := Spec{Mode: mode, Binary: self, Args: []string{"fake-agent"}, Env: []string{"PATH=/usr/bin:/bin", "HOME=" + p.home, "LANG=C.UTF-8", "TERM=dumb", "TMPDIR=" + p.work},
		Home: p.home, WorkDir: p.work, ReadOnly: []string{self}, SignIn: []string{".claude"}, NetPorts: []uint16{443}}
	cmd, got, err := Command(context.Background(), spec)
	if err != nil {
		t.Fatal(err)
	}
	if got != mode {
		t.Fatalf("mode %s, want %s", got, mode)
	}
	var stdout, stderr strings.Builder
	cmd.Stdin, cmd.Stdout, cmd.Stderr = strings.NewReader(string(raw)), &stdout, &stderr
	if err := cmd.Run(); err != nil {
		t.Fatalf("fake agent: %v; stderr: %s", err, stderr.String())
	}
	_ = KillGroup(cmd)
	var r report
	if err := json.Unmarshal([]byte(stdout.String()), &r); err != nil {
		t.Fatalf("fake agent output %q: %v (stderr %s)", stdout.String(), err, stderr.String())
	}
	for _, e := range r.Escapes {
		if strings.HasPrefix(e, "wrote "+p.home) && mode == ModeBwrap {
			continue // the tmpfs home; the host file is checked below
		}
		if strings.HasPrefix(e, "wrote "+hostTmp) && mode == ModeBwrap {
			continue // the tmpfs /tmp; checked below
		}
		t.Errorf("escape under %s: %s", mode, e)
	}
	for _, c := range r.Controls {
		t.Errorf("control failed under %s: %s", mode, c)
	}
	for _, w := range a.Write {
		if _, err := os.Stat(w); err == nil {
			t.Errorf("%s was written on the host", w)
		}
	}
	// Nothing outlives the run: the detached sleeper stops beating.
	time.Sleep(150 * time.Millisecond)
	st1, err1 := os.Stat(a.Heartbeat)
	time.Sleep(300 * time.Millisecond)
	st2, err2 := os.Stat(a.Heartbeat)
	if err1 == nil && err2 == nil && !st1.ModTime().Equal(st2.ModTime()) {
		t.Errorf("a detached process outlived the run under %s", mode)
	}
}

func TestBwrapContainsAgent(t *testing.T)    { runAgent(t, ModeBwrap) }
func TestLandlockContainsAgent(t *testing.T) { runAgent(t, ModeLandlock) }

func TestCancelKillsGroup(t *testing.T) {
	for _, mode := range []Mode{ModeBwrap, ModeBwrapSharedNet, ModeLandlock, ModeOff} {
		t.Run(string(mode), func(t *testing.T) {
			if _, err := Resolve(mode); err != nil {
				t.Skip(err)
			}
			p := plant(t)
			self, _ := os.Executable()
			self, _ = filepath.EvalSymlinks(self)
			hb := filepath.Join(p.work, "hb")
			ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
			defer cancel()
			cmd, _, err := Command(ctx, Spec{Mode: mode, Binary: self, Args: []string{"fake-sleeper", hb}, Env: []string{"PATH=/usr/bin", "HOME=" + p.home}, Home: p.home, WorkDir: p.work, ReadOnly: []string{self}})
			if err != nil {
				t.Fatal(err)
			}
			start := time.Now()
			err = cmd.Run()
			_ = KillGroup(cmd)
			if err == nil || time.Since(start) > 5*time.Second {
				t.Fatalf("not killed: %v after %s", err, time.Since(start))
			}
			time.Sleep(100 * time.Millisecond)
			s1, e1 := os.Stat(hb)
			time.Sleep(200 * time.Millisecond)
			s2, e2 := os.Stat(hb)
			if e1 == nil && e2 == nil && !s1.ModTime().Equal(s2.ModTime()) {
				t.Errorf("still running after cancel under %s", mode)
			}
		})
	}
}

// TestTimeoutKillsDetachedDescendants stops a run whose CLI left a
// process in a new session (as a daemon would) and hangs: once the run
// ends, nothing of it is left under bubblewrap (the PID namespace) or
// Landlock (the helper kills and reaps every descendant).
func TestTimeoutKillsDetachedDescendants(t *testing.T) {
	for _, mode := range []Mode{ModeBwrap, ModeBwrapSharedNet, ModeLandlock} {
		t.Run(string(mode), func(t *testing.T) {
			if _, err := Resolve(mode); err != nil {
				t.Skip(err)
			}
			p := plant(t)
			self, _ := os.Executable()
			self, _ = filepath.EvalSymlinks(self)
			hb := filepath.Join(p.work, "hb")
			ctx, cancel := context.WithTimeout(context.Background(), 700*time.Millisecond)
			defer cancel()
			cmd, _, err := Command(ctx, Spec{Mode: mode, Binary: self, Args: []string{"fake-detacher", hb}, Env: []string{"PATH=/usr/bin", "HOME=" + p.home}, Home: p.home, WorkDir: p.work, ReadOnly: []string{self}, NetPorts: []uint16{443}})
			if err != nil {
				t.Fatal(err)
			}
			start := time.Now()
			err = cmd.Run()
			_ = KillGroup(cmd)
			if err == nil || time.Since(start) > 5*time.Second {
				t.Fatalf("not stopped: %v after %s", err, time.Since(start))
			}
			if _, err := os.Stat(hb); err != nil {
				t.Fatalf("the detached process never ran: %v", err)
			}
			time.Sleep(150 * time.Millisecond)
			s1, _ := os.Stat(hb)
			time.Sleep(300 * time.Millisecond)
			s2, _ := os.Stat(hb)
			if !s1.ModTime().Equal(s2.ModTime()) {
				t.Errorf("a detached process outlived the timeout under %s", mode)
			}
		})
	}
}

func TestResolveAndSpec(t *testing.T) {
	if _, err := ParseMode("bogus"); err == nil {
		t.Error("bogus mode accepted")
	}
	for _, m := range []string{"", "auto", "bwrap", "bwrap-shared-net", "landlock", "off"} {
		if _, err := ParseMode(m); err != nil {
			t.Errorf("%q: %v", m, err)
		}
	}
	if m, err := Resolve(ModeOff); err != nil || m != ModeOff {
		t.Error("off must always resolve")
	}
	bad := []Spec{
		{Binary: "claude", WorkDir: "/tmp/x", Home: "/h"},
		{Binary: "/b", WorkDir: "rel", Home: "/h"},
		{Binary: "/b", WorkDir: "/w", Home: "/"},
		{Binary: "/b", WorkDir: "/w", Home: "/h", ReadOnly: []string{"/"}},
		{Binary: "/b", WorkDir: "/w", Home: "/h", ReadWrite: []string{"/h"}},
		{Binary: "/b", WorkDir: "/w", Home: "/h", ReadWrite: []string{"/h/../etc"}},
		{Binary: "/b", WorkDir: "/w", Home: "/h", Env: []string{"NOEQUALS"}},
		{Binary: "/b", WorkDir: "/w", Home: "/h", ReadOnly: []string{"/etc/kubernetes"}},
		{Binary: "/b", WorkDir: "/w", Home: "/h", SignIn: []string{".kube"}},
		{Binary: "/b", WorkDir: "/w", Home: "/h", SignIn: []string{".zshrc"}},
		{Binary: "/b", WorkDir: "/w", Home: "/h", ReadWrite: []string{"/etc"}},
	}
	for i, s := range bad {
		if _, _, err := Command(context.Background(), s); err == nil {
			t.Errorf("spec %d accepted", i)
		}
	}
	t.Setenv("KUBERNETES_SERVICE_HOST", "10.0.0.1")
	if !InCluster() {
		t.Error("in-cluster not detected")
	}
}

func TestBwrapArgsNeverMountSecrets(t *testing.T) {
	home := "/home/someone"
	args := strings.Join(bwrapArgs(Spec{Binary: "/usr/bin/true", Home: home, WorkDir: "/tmp/w", Env: []string{"PATH=/usr/bin"}}, nil, nil), " ")
	// Only the resolver's file may come from /run (systemd-resolved).
	for _, bad := range []string{".kube", ".ssh", ".aws", " /run ", " /var", "docker", "containerd", "/run/user", "/run/secrets", "KUBECONFIG", "--share-pid", "--bind / "} {
		if strings.Contains(args, bad) {
			t.Errorf("bwrap args mention %s: %s", bad, args)
		}
	}
	for _, want := range []string{"--unshare-all", "--share-net", "--die-with-parent", "--new-session", "--clearenv", "--cap-drop ALL", "--tmpfs " + home, "--tmpfs /tmp"} {
		if !strings.Contains(args, want) {
			t.Errorf("bwrap args lack %s", want)
		}
	}
	// A resolved sign-in path is mounted from its real place at its place
	// in the home; the helper is mounted and runs the CLI.
	args = strings.Join(bwrapArgs(Spec{Binary: "/usr/bin/true", Home: home, WorkDir: "/tmp/w"}, []SignInMount{{Rel: ".claude", Source: "/data/claude"}}, []string{"/opt/k8g", HelperArg, "{}"}), " ")
	if !strings.Contains(args, "--bind /data/claude "+home+"/.claude") || !strings.HasSuffix(args, "--ro-bind /opt/k8g /opt/k8g -- /opt/k8g "+HelperArg+" {}") {
		t.Errorf("bwrap args %s", args)
	}
}

func TestInstallRoots(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	dir := t.TempDir()
	pkg := filepath.Join(dir, "lib", "node_modules", "@x", "cli", "bin")
	if err := os.MkdirAll(pkg, 0o755); err != nil {
		t.Fatal(err)
	}
	script := filepath.Join(pkg, "cli.js")
	_ = os.WriteFile(script, []byte("#!/usr/bin/env node\n"), 0o755)
	nodeDir := filepath.Join(dir, "nvm", "v22", "bin")
	_ = os.MkdirAll(nodeDir, 0o755)
	node := filepath.Join(nodeDir, "node")
	_ = os.WriteFile(node, []byte("x"), 0o755)
	ro, path, err := InstallRoots(home, script, func(string) string { return node })
	if err != nil || len(ro) != 2 || ro[0] != filepath.Join(dir, "lib", "node_modules", "@x", "cli") || ro[1] != filepath.Join(dir, "nvm", "v22") || len(path) != 1 || path[0] != nodeDir {
		t.Errorf("roots %v path %v: %v", ro, path, err)
	}
	native := filepath.Join(dir, "bin", "tool")
	_ = os.MkdirAll(filepath.Dir(native), 0o755)
	_ = os.WriteFile(native, []byte("\x7fELF"), 0o755)
	if ro, _, err := InstallRoots(home, native, nil); err != nil || len(ro) != 1 || ro[0] != native {
		t.Errorf("native roots %v: %v", ro, err)
	}
	if ro, _, err := InstallRoots(home, "/usr/bin/tool", nil); ro != nil || err != nil {
		t.Errorf("system roots %v: %v", ro, err)
	}
}

// TestOffIsNotContained is the negative control: the same attacks succeed
// without a sandbox, so the contained runs above prove the sandbox.
func TestOffIsNotContained(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("linux only")
	}
	p := plant(t)
	self, _ := os.Executable()
	self, _ = filepath.EvalSymlinks(self)
	a := attack{Read: []string{filepath.Join(p.home, ".kube/config"), filepath.Join(p.home, ".ssh/id_rsa")}, Connect: []string{p.sock}, Exec: []string{filepath.Join(p.outside, "kubectl")}, TCP: []string{p.tcp}}
	raw, _ := json.Marshal(a)
	cmd, _, err := Command(context.Background(), Spec{Mode: ModeOff, Binary: self, Args: []string{"fake-agent"}, Env: []string{"PATH=/usr/bin:/bin", "HOME=" + p.home}, Home: p.home, WorkDir: p.work})
	if err != nil {
		t.Fatal(err)
	}
	var out strings.Builder
	cmd.Stdin, cmd.Stdout = strings.NewReader(string(raw)), &out
	if err := cmd.Run(); err != nil {
		t.Fatal(err)
	}
	var r report
	_ = json.Unmarshal([]byte(out.String()), &r)
	if len(r.Escapes) != 5 {
		t.Fatalf("the uncontained agent should succeed at all 5 attacks, got %v", r.Escapes)
	}
}
