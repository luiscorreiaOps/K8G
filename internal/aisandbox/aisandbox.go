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
// CLI). Under bubblewrap the same helper runs inside the sandbox and
// applies Landlock's network and scope rules, since the network namespace
// is shared: bubblewrap without them runs only when the operator declares
// that weaker mode (bwrap-shared-net). Without either, or on another
// system, a CLI runs only when the operator declares the sandbox off, and
// only a CLI with no tools at all may run that way (the caller enforces
// that rule).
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

// Modes. Auto picks bubblewrap with Landlock's network and scope rules,
// then Landlock alone, and refuses when neither is available. Bwrap needs
// both; BwrapSharedNet is bubblewrap alone, sharing the host network and
// its abstract unix sockets, only when declared.
const (
	ModeAuto           Mode = "auto"
	ModeBwrap          Mode = "bwrap"
	ModeBwrapSharedNet Mode = "bwrap-shared-net"
	ModeLandlock       Mode = "landlock"
	ModeOff            Mode = "off"
)

// Modes lists the accepted values, for flags and validation.
var Modes = []Mode{ModeAuto, ModeBwrap, ModeBwrapSharedNet, ModeLandlock, ModeOff}

// ModeNames is Modes as a sentence, for flag help and errors.
const ModeNames = "auto, bwrap, bwrap-shared-net, landlock or off"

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
	return "", fmt.Errorf("sandbox must be one of %s, not %q", ModeNames, s)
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
	// ReadOnly are install trees (absolute, symlinks resolved), each
	// checked by CheckReadOnlyPath.
	ReadOnly []string
	// SignIn are the CLI's own sign-in and configuration paths, relative
	// to Home: each is checked and resolved by SignInPath when the command
	// is built, and the resolved path is what is mounted (read-write) or
	// allowed; entries that do not exist are skipped.
	SignIn []string
	// ReadWrite are other writable directories: only a private directory
	// in the temporary directory (the CLI's home under Landlock).
	ReadWrite []string
	// NetPorts, under Landlock ABI 4 or later, are the only TCP ports the
	// CLI may connect to; it may bind none.
	NetPorts []uint16
}

// validate checks the spec; its sign-in paths are checked and resolved
// by the caller, right before the command is built, so what is mounted is
// what was checked.
func (s Spec) validate() error {
	if !filepath.IsAbs(s.Binary) || !filepath.IsAbs(s.WorkDir) || !filepath.IsAbs(s.Home) || s.Home == "/" {
		return errors.New("sandbox spec needs absolute binary, work and home paths")
	}
	for _, p := range s.ReadOnly {
		if err := CheckReadOnlyPath(s.Home, p); err != nil {
			return err
		}
	}
	tmp, err := filepath.EvalSymlinks(os.TempDir())
	if err != nil {
		return fmt.Errorf("the temporary directory cannot be resolved: %w", err)
	}
	for _, p := range s.ReadWrite {
		if !filepath.IsAbs(p) || filepath.Clean(p) != p || p == tmp || !within(p, tmp) {
			return fmt.Errorf("sandbox writable path %q must be a clean directory inside %s", p, tmp)
		}
		if r, err := filepath.EvalSymlinks(p); err != nil || r != p {
			return fmt.Errorf("sandbox writable path %q must exist and have no symbolic link", p)
		}
	}
	for _, kv := range s.Env {
		if !strings.Contains(kv, "=") || strings.ContainsRune(kv, 0) {
			return errors.New("sandbox environment entries must be KEY=VALUE")
		}
	}
	for _, rel := range s.SignIn {
		if err := CheckSignInPath(rel); err != nil {
			return err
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
		if !LandlockNetUsable() {
			return "", fmt.Errorf("%w: bubblewrap shares the host network, and the kernel's Landlock (ABI %d) cannot limit it to port 443 and refuse abstract unix sockets (ABI 6); declare bwrap-shared-net to accept that weaker sandbox", ErrUnavailable, LandlockABI())
		}
		return ModeBwrap, nil
	case ModeBwrapSharedNet:
		if bwrapPath() == "" {
			return "", fmt.Errorf("%w: bubblewrap (bwrap) is not installed in /usr/bin or /bin", ErrUnavailable)
		}
		return ModeBwrapSharedNet, nil
	case ModeLandlock:
		if !LandlockUsable() {
			return "", fmt.Errorf("%w: the kernel's Landlock (ABI %d) cannot restrict unix sockets, ports and signals", ErrUnavailable, LandlockABI())
		}
		return ModeLandlock, nil
	case ModeAuto, "":
		if bwrapPath() != "" && LandlockNetUsable() {
			return ModeBwrap, nil
		}
		if LandlockUsable() {
			return ModeLandlock, nil
		}
		if bwrapPath() != "" {
			return "", fmt.Errorf("%w: bubblewrap is installed, but the kernel's Landlock (ABI %d) cannot limit its shared network (ABI 6 is needed); declare bwrap-shared-net to accept that weaker sandbox, or the sandbox off (only a CLI with no tools may then run)", ErrUnavailable, LandlockABI())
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
// in a new session (its own process group). Cancelling ctx ends every
// process the CLI started: under bubblewrap by killing the group (the PID
// namespace dies with it); under Landlock by asking the helper, which
// kills and reaps every descendant, even detached ones, and is killed
// itself after WaitDelay if it has not finished. The caller kills what is
// left of the group after Wait (KillGroup).
func Command(ctx context.Context, s Spec) (*exec.Cmd, Mode, error) {
	if err := s.validate(); err != nil {
		return nil, "", err
	}
	mode, err := Resolve(s.Mode)
	if err != nil {
		return nil, "", err
	}
	// Unsandboxed, nothing is mounted: the CLI sees the real home.
	var signIn []SignInMount
	if mode != ModeOff {
		if signIn, err = ResolveSignIn(s.Home, s.SignIn); err != nil {
			return nil, "", err
		}
	}
	var cmd *exec.Cmd
	switch mode {
	case ModeOff:
		cmd = exec.CommandContext(ctx, s.Binary, s.Args...) // #nosec G204 -- a fixed preset or a validated --config argv, never model output
	case ModeBwrap, ModeBwrapSharedNet:
		var helper []string
		if mode == ModeBwrap {
			if helper, err = helperArgv(s, signIn, true); err != nil {
				return nil, "", err
			}
		}
		cmd = exec.CommandContext(ctx, bwrapPath(), bwrapArgs(s, signIn, helper)...) // #nosec G204 -- fixed launcher and validated spec
	case ModeLandlock:
		argv, err := helperArgv(s, signIn, false)
		if err != nil {
			return nil, "", err
		}
		cmd = exec.CommandContext(ctx, argv[0], argv[1:]...) // #nosec G204 -- k8g itself, with a spec it built
	}
	cmd.Env = append([]string(nil), s.Env...)
	cmd.Dir = s.WorkDir
	cmd.SysProcAttr = sysProcAttr()
	cmd.Cancel = func() error { return KillGroup(cmd) }
	if mode == ModeLandlock {
		cmd.Cancel = func() error { return stopHelper(cmd) }
	}
	cmd.WaitDelay = helperGrace + time.Second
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
// the parent. With helper (the Landlock helper's argv), the helper is
// mounted read-only and runs the CLI under Landlock's network and scope
// rules.
func bwrapArgs(s Spec, signIn []SignInMount, helper []string) []string {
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
	for _, m := range signIn {
		a = append(a, "--bind", m.Source, filepath.Join(s.Home, m.Rel))
	}
	for _, p := range s.ReadWrite {
		a = append(a, "--bind", p, p)
	}
	a = append(a, "--bind", s.WorkDir, s.WorkDir, "--chdir", s.WorkDir)
	for _, kv := range s.Env {
		k, v, _ := strings.Cut(kv, "=")
		a = append(a, "--setenv", k, v)
	}
	if len(helper) > 0 {
		a = append(a, "--ro-bind", helper[0], helper[0], "--")
		return append(a, helper...)
	}
	return append(append(a, "--", s.Binary), s.Args...)
}
