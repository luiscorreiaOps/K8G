// Package aisandbox runs a terminal AI command-line tool (a CLI the person
// installed and signed in to) contained by the operating system, whatever
// the CLI's own flags promise. The CLI sees a fresh empty working
// directory, its own install tree and sign-in directory, the system
// libraries and the few /etc files DNS and TLS need: never the kubeconfig,
// SSH or cloud credentials, other configuration, project directories, the
// K8G store, service account tokens or runtime sockets, and never K8G's
// environment.
//
// Linux uses bubblewrap when it is installed (a fresh mount, PID, IPC and
// UTS namespace with a tmpfs home) and otherwise Landlock (K8G re-executes
// itself as a small helper that restricts itself and then executes the
// CLI). Without either, or on another system, a CLI runs only when the
// operator declares the sandbox off, and only a CLI with no tools at all
// may run that way (the caller enforces that rule).
package aisandbox

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// Mode is how a CLI is contained.
type Mode string

// Modes. Auto picks bubblewrap, then Landlock, and refuses when neither is
// available.
const (
	ModeAuto     Mode = "auto"
	ModeBwrap    Mode = "bwrap"
	ModeLandlock Mode = "landlock"
	ModeOff      Mode = "off"
)

// Modes lists the accepted values, for flags and validation.
var Modes = []Mode{ModeAuto, ModeBwrap, ModeLandlock, ModeOff}

// ParseMode accepts a mode name; "" is auto.
func ParseMode(s string) (Mode, error) {
	if s == "" {
		return ModeAuto, nil
	}
	for _, m := range Modes {
		if string(m) == s {
			return m, nil
		}
	}
	return "", fmt.Errorf("sandbox must be one of auto, bwrap, landlock or off, not %q", s)
}

// ErrUnavailable is wrapped by the error of a mode this machine cannot
// provide.
var ErrUnavailable = errors.New("no operating system sandbox is available for the terminal AI CLI")

// ErrInCluster refuses to run a terminal AI CLI inside a cluster.
var ErrInCluster = errors.New("a terminal AI CLI runs only on a workstation, never inside a cluster (KUBERNETES_SERVICE_HOST or a service account token is present): use a model provider there")

// InCluster reports whether this process runs in a Kubernetes pod.
func InCluster() bool {
	if os.Getenv("KUBERNETES_SERVICE_HOST") != "" {
		return true
	}
	_, err := os.Stat("/var/run/secrets/kubernetes.io/serviceaccount/token")
	return err == nil
}

// Spec is one CLI run.
type Spec struct {
	Mode Mode
	// Binary is the CLI's absolute path, symlinks resolved.
	Binary string
	Args   []string
	// Env is the CLI's complete environment (KEY=VALUE); nothing of the
	// calling process is inherited.
	Env []string
	// Home is the home directory the CLI is given. Under bubblewrap it is
	// an empty tmpfs with only ReadWrite entries below it mounted.
	Home string
	// WorkDir is a fresh, empty directory the caller created and removes;
	// the CLI's only other writable place.
	WorkDir string
	// ReadOnly are install trees (absolute, symlinks resolved).
	ReadOnly []string
	// ReadWrite are the CLI's own sign-in and configuration paths
	// (absolute); entries that do not exist are skipped.
	ReadWrite []string
	// NetPorts, under Landlock ABI 4 or later, are the only TCP ports the
	// CLI may connect to; it may bind none.
	NetPorts []uint16
}

func (s Spec) validate() error {
	if !filepath.IsAbs(s.Binary) || !filepath.IsAbs(s.WorkDir) || !filepath.IsAbs(s.Home) || s.Home == "/" {
		return errors.New("sandbox spec needs absolute binary, work and home paths")
	}
	for _, p := range append(append([]string(nil), s.ReadOnly...), s.ReadWrite...) {
		if !filepath.IsAbs(p) || filepath.Clean(p) != p || p == "/" || p == s.Home {
			return fmt.Errorf("sandbox path %q must be absolute, clean and not / or the home directory", p)
		}
	}
	for _, kv := range s.Env {
		if !strings.Contains(kv, "=") || strings.ContainsRune(kv, 0) {
			return errors.New("sandbox environment entries must be KEY=VALUE")
		}
	}
	return nil
}

// Resolve turns auto into the mode this machine provides and checks an
// explicit one is available.
func Resolve(m Mode) (Mode, error) {
	switch m {
	case ModeOff:
		return ModeOff, nil
	case ModeBwrap:
		if bwrapPath() == "" {
			return "", fmt.Errorf("%w: bubblewrap (bwrap) is not installed in /usr/bin or /bin", ErrUnavailable)
		}
		return ModeBwrap, nil
	case ModeLandlock:
		if !LandlockUsable() {
			return "", fmt.Errorf("%w: the kernel's Landlock (ABI %d) cannot restrict unix sockets, ports and signals", ErrUnavailable, LandlockABI())
		}
		return ModeLandlock, nil
	case ModeAuto, "":
		if bwrapPath() != "" {
			return ModeBwrap, nil
		}
		if LandlockUsable() {
			return ModeLandlock, nil
		}
		return "", fmt.Errorf("%w: install bubblewrap (bwrap), use a Linux kernel with Landlock, or declare the sandbox off explicitly (only a CLI with no tools may then run)", ErrUnavailable)
	}
	return "", fmt.Errorf("unknown sandbox mode %q", m)
}

// bwrapCandidates are the only places bubblewrap is looked for: never
// PATH, which a user-writable directory could shadow.
var bwrapCandidates = []string{"/usr/bin/bwrap", "/bin/bwrap"}

func bwrapPath() string {
	for _, p := range bwrapCandidates {
		if st, err := os.Stat(p); err == nil && st.Mode().IsRegular() && st.Mode().Perm()&0o022 == 0 && st.Mode().Perm()&0o111 != 0 {
			return p
		}
	}
	return ""
}

// Command builds the command that runs s, and the mode used. It is started
// in a new session (its own process group): cancelling ctx kills the whole
// group, and the caller kills what is left of it after Wait (KillGroup).
func Command(ctx context.Context, s Spec) (*exec.Cmd, Mode, error) {
	if err := s.validate(); err != nil {
		return nil, "", err
	}
	mode, err := Resolve(s.Mode)
	if err != nil {
		return nil, "", err
	}
	var cmd *exec.Cmd
	switch mode {
	case ModeOff:
		cmd = exec.CommandContext(ctx, s.Binary, s.Args...) // #nosec G204 -- a fixed preset or a validated --config argv, never model output
	case ModeBwrap:
		cmd = exec.CommandContext(ctx, bwrapPath(), bwrapArgs(s)...) // #nosec G204 -- fixed launcher and validated spec
	case ModeLandlock:
		cmd, err = landlockCommand(ctx, s)
		if err != nil {
			return nil, "", err
		}
	}
	cmd.Env = append([]string(nil), s.Env...)
	cmd.Dir = s.WorkDir
	cmd.SysProcAttr = sysProcAttr()
	cmd.Cancel = func() error { return KillGroup(cmd) }
	cmd.WaitDelay = 2 * time.Second
	return cmd, mode, nil
}

// KillGroup kills the process group cmd leads (every process the CLI
// started that kept it). It is safe to call more than once.
func KillGroup(cmd *exec.Cmd) error {
	if cmd == nil || cmd.Process == nil {
		return nil
	}
	return killGroup(cmd.Process.Pid)
}

// etcFiles are the /etc entries a CLI needs for name resolution, TLS,
// the user database and the dynamic linker; each is bound read-only at
// its own path, symlinks resolved.
var etcFiles = []string{
	"/etc/resolv.conf", "/etc/hosts", "/etc/nsswitch.conf", "/etc/host.conf", "/etc/gai.conf",
	"/etc/passwd", "/etc/group", "/etc/localtime",
	"/etc/ssl", "/etc/pki", "/etc/ca-certificates", "/etc/crypto-policies",
	"/etc/ld.so.cache", "/etc/ld.so.conf", "/etc/ld.so.conf.d", "/etc/alternatives",
}

// systemDirs are bound read-only (or recreated as the same symlink).
var systemDirs = []string{"/usr", "/bin", "/sbin", "/lib", "/lib32", "/lib64", "/libx32"}

// bwrapArgs is the bubblewrap command line for s: every namespace
// unshared but the network, a fresh root with only the listed paths,
// a tmpfs /tmp and home, no capabilities, a new session and death with
// the parent.
func bwrapArgs(s Spec) []string {
	a := []string{"--unshare-all", "--share-net", "--die-with-parent", "--new-session", "--clearenv", "--cap-drop", "ALL"}
	for _, d := range systemDirs {
		if target, err := os.Readlink(d); err == nil {
			a = append(a, "--symlink", target, d)
			continue
		}
		a = append(a, "--ro-bind-try", d, d)
	}
	for _, f := range etcFiles {
		if real, err := filepath.EvalSymlinks(f); err == nil {
			a = append(a, "--ro-bind-try", real, f)
		}
	}
	a = append(a, "--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp", "--tmpfs", s.Home)
	for _, p := range s.ReadOnly {
		a = append(a, "--ro-bind-try", p, p)
	}
	for _, p := range s.ReadWrite {
		if _, err := os.Lstat(p); err == nil {
			a = append(a, "--bind", p, p)
		}
	}
	a = append(a, "--bind", s.WorkDir, s.WorkDir, "--chdir", s.WorkDir)
	for _, kv := range s.Env {
		k, v, _ := strings.Cut(kv, "=")
		a = append(a, "--setenv", k, v)
	}
	return append(append(a, "--", s.Binary), s.Args...)
}
