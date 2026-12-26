//go:build linux

package aisandbox

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

// HelperArg is the hidden first argument with which K8G re-executes itself
// as the Landlock helper. It is not a command: HelperMain handles it
// before anything else runs.
const HelperArg = "__k8g-ai-cli-sandbox"

func sysProcAttr() *syscall.SysProcAttr {
	// Pdeathsig kills the CLI (or the launcher) if k8g dies first.
	return &syscall.SysProcAttr{Setsid: true, Pdeathsig: syscall.SIGKILL}
}

// LandlockABI is the kernel's Landlock ABI version, 0 without Landlock.
func LandlockABI() int {
	v, _, errno := unix.Syscall(unix.SYS_LANDLOCK_CREATE_RULESET, 0, 0, unix.LANDLOCK_CREATE_RULESET_VERSION)
	if errno != 0 {
		return 0
	}
	return int(v)
}

// LandlockUsable reports whether the kernel's Landlock can contain a CLI
// fully: file access including named unix sockets (a container runtime's
// socket), TCP ports (ABI 4) and signals and abstract sockets of processes
// outside the sandbox (ABI 6). An older Landlock is not used.
func LandlockUsable() bool {
	abi := LandlockABI()
	if abi < 6 {
		return false
	}
	fd, err := createRuleset(rulesetAttr{handledFS: unix.LANDLOCK_ACCESS_FS_READ_FILE | unix.LANDLOCK_ACCESS_FS_RESOLVE_UNIX, handledNet: unix.LANDLOCK_ACCESS_NET_CONNECT_TCP, scoped: unix.LANDLOCK_SCOPE_SIGNAL})
	if err != nil {
		return false
	}
	_ = unix.Close(fd)
	return true
}

// LandlockNetUsable reports whether the kernel's Landlock can limit TCP
// connections to given ports (ABI 4) and refuse abstract unix sockets of
// and signals to processes outside the sandbox (ABI 6): what bubblewrap,
// which shares the host network, needs on top.
func LandlockNetUsable() bool {
	if LandlockABI() < 6 {
		return false
	}
	fd, err := createRuleset(rulesetAttr{handledNet: unix.LANDLOCK_ACCESS_NET_CONNECT_TCP | unix.LANDLOCK_ACCESS_NET_BIND_TCP, scoped: unix.LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET | unix.LANDLOCK_SCOPE_SIGNAL})
	if err != nil {
		return false
	}
	_ = unix.Close(fd)
	return true
}

// helperSpec is what the helper receives: the run's spec, with the mode
// already resolved and the sign-in paths resolved. NetOnly (inside
// bubblewrap, which isolates the file system) applies only the network
// and scope rules.
type helperSpec struct {
	Binary    string   `json:"binary"`
	Args      []string `json:"args"`
	WorkDir   string   `json:"workDir"`
	ReadOnly  []string `json:"readOnly,omitempty"`
	ReadWrite []string `json:"readWrite,omitempty"`
	NetPorts  []uint16 `json:"netPorts"`
	NetOnly   bool     `json:"netOnly,omitempty"`
}

// helperArgv is the command line that runs the Landlock helper for s:
// k8g itself (symlinks resolved), the hidden argument and the spec.
func helperArgv(s Spec, signIn []SignInMount, netOnly bool) ([]string, error) {
	self, err := os.Executable()
	if err == nil {
		self, err = filepath.EvalSymlinks(self)
	}
	if err != nil {
		return nil, fmt.Errorf("cannot find the k8g executable for the Landlock helper: %w", err)
	}
	h := helperSpec{Binary: s.Binary, Args: s.Args, WorkDir: s.WorkDir, NetPorts: s.NetPorts, NetOnly: netOnly}
	if !netOnly {
		h.ReadOnly = s.ReadOnly
		h.ReadWrite = append([]string(nil), s.ReadWrite...)
		for _, m := range signIn {
			h.ReadWrite = append(h.ReadWrite, m.Source)
		}
	}
	raw, err := json.Marshal(h)
	if err != nil {
		return nil, err
	}
	return []string{self, HelperArg, string(raw)}, nil
}

// helperGrace is how long the helper takes at most to kill and reap what
// the CLI left; k8g kills the helper after it (WaitDelay).
const helperGrace = 2 * time.Second

// stopHelper asks the Landlock helper to end the run: it kills and reaps
// every descendant of the CLI, then exits.
func stopHelper(cmd *exec.Cmd) error {
	if cmd == nil || cmd.Process == nil {
		return nil
	}
	err := cmd.Process.Signal(syscall.SIGTERM)
	if errors.Is(err, os.ErrProcessDone) {
		return nil
	}
	return err
}

// HelperMain runs the Landlock helper when K8G was re-executed as one and
// never returns then; otherwise it returns at once. main calls it first,
// before any other initialization.
func HelperMain() {
	if len(os.Args) < 2 || os.Args[1] != HelperArg {
		return
	}
	// Landlock and no_new_privs apply to the calling thread: the helper
	// stays on that one thread, so the CLI is forked from it and inherits
	// the restriction (another thread of the Go runtime would not).
	runtime.LockOSThread()
	if len(os.Args) != 3 {
		helperFail("bad helper arguments")
	}
	var s helperSpec
	if err := json.Unmarshal([]byte(os.Args[2]), &s); err != nil || !filepath.IsAbs(s.Binary) || !filepath.IsAbs(s.WorkDir) {
		helperFail("bad helper spec")
	}
	// The helper is a subreaper: a process the CLI starts and detaches (a
	// new session, a double fork) is reparented to it, so every process
	// of the run stays its descendant until the helper ends it.
	if err := unix.Prctl(unix.PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0); err != nil {
		helperFail("cannot become a subreaper")
	}
	if err := restrictSelf(s); err != nil {
		helperFail("cannot apply the Landlock sandbox: " + err.Error())
	}
	if err := os.Chdir(s.WorkDir); err != nil {
		helperFail("cannot enter the work directory")
	}
	// k8g stops a run (a timeout, a cancelled question) with SIGTERM to
	// the helper alone: every descendant is killed at once, and reaped
	// below when the CLI is gone.
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGTERM, syscall.SIGINT, syscall.SIGHUP)
	go func() {
		<-stop
		killDescendants()
	}()
	// The environment is the one the caller set for the CLI.
	cmd := exec.Command(s.Binary, s.Args...) // #nosec G204 -- the spec's binary
	cmd.Env, cmd.Dir = os.Environ(), s.WorkDir
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	cmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL}
	err := cmd.Run()
	reapAll()
	if cmd.ProcessState != nil {
		os.Exit(cmd.ProcessState.ExitCode() & 0xff)
	}
	helperFail("cannot start the CLI: " + err.Error())
}

// reapAll kills and reaps every remaining descendant, including those
// reparented to this subreaper, until none is left (for at most
// helperGrace minus a margin; k8g then kills the helper and its group).
func reapAll() {
	deadline := time.Now().Add(helperGrace - 300*time.Millisecond)
	for time.Now().Before(deadline) {
		killDescendants()
		var ws syscall.WaitStatus
		pid, err := syscall.Wait4(-1, &ws, syscall.WNOHANG, nil)
		switch {
		case err != nil:
			return
		case pid == 0:
			time.Sleep(5 * time.Millisecond)
		}
	}
}

// killDescendants sends SIGKILL to every descendant of this process,
// walking /proc from its children down, so a process that forks while
// its parent dies is found under the subreaper on the next pass.
func killDescendants() {
	seen := map[int]bool{}
	queue := childPIDs(os.Getpid())
	for len(queue) > 0 && len(seen) < 1<<16 {
		pid := queue[0]
		queue = queue[1:]
		if seen[pid] {
			continue
		}
		seen[pid] = true
		_ = syscall.Kill(pid, syscall.SIGKILL)
		queue = append(queue, childPIDs(pid)...)
	}
}

// childPIDs lists the children of pid from /proc.
func childPIDs(pid int) []int {
	var out []int
	dir := "/proc/" + strconv.Itoa(pid) + "/task"
	tasks, _ := os.ReadDir(dir)
	for _, t := range tasks {
		raw, err := os.ReadFile(dir + "/" + t.Name() + "/children") // #nosec G304 -- a /proc path built from a pid
		if err != nil {
			continue
		}
		for _, f := range strings.Fields(string(raw)) {
			if pid, err := strconv.Atoi(f); err == nil && pid > 0 {
				out = append(out, pid)
			}
		}
	}
	return out
}

func helperFail(msg string) {
	_, _ = os.Stderr.WriteString("k8g sandbox: " + msg + "\n")
	os.Exit(126)
}

// Landlock access rights by ABI.
const (
	fsV1 = unix.LANDLOCK_ACCESS_FS_EXECUTE | unix.LANDLOCK_ACCESS_FS_WRITE_FILE | unix.LANDLOCK_ACCESS_FS_READ_FILE |
		unix.LANDLOCK_ACCESS_FS_READ_DIR | unix.LANDLOCK_ACCESS_FS_REMOVE_DIR | unix.LANDLOCK_ACCESS_FS_REMOVE_FILE |
		unix.LANDLOCK_ACCESS_FS_MAKE_CHAR | unix.LANDLOCK_ACCESS_FS_MAKE_DIR | unix.LANDLOCK_ACCESS_FS_MAKE_REG |
		unix.LANDLOCK_ACCESS_FS_MAKE_SOCK | unix.LANDLOCK_ACCESS_FS_MAKE_FIFO | unix.LANDLOCK_ACCESS_FS_MAKE_BLOCK |
		unix.LANDLOCK_ACCESS_FS_MAKE_SYM
	fileRights = unix.LANDLOCK_ACCESS_FS_EXECUTE | unix.LANDLOCK_ACCESS_FS_WRITE_FILE | unix.LANDLOCK_ACCESS_FS_READ_FILE |
		unix.LANDLOCK_ACCESS_FS_TRUNCATE | unix.LANDLOCK_ACCESS_FS_IOCTL_DEV
	readRights  = unix.LANDLOCK_ACCESS_FS_EXECUTE | unix.LANDLOCK_ACCESS_FS_READ_FILE | unix.LANDLOCK_ACCESS_FS_READ_DIR
	ruleNetPort = 2
)

// rulesetAttr is struct landlock_ruleset_attr up to the scoped field;
// the kernel accepts a shorter struct than its own.
type rulesetAttr struct {
	handledFS, handledNet, scoped uint64
}

type netPortAttr struct {
	allowed, port uint64
}

// restrictSelf applies the ruleset: read and execute on the system
// directories, the /etc files, /proc and the install trees; full access to
// the work directory and the CLI's own paths; read and write on a few
// devices; TCP connect only to NetPorts and no bind (ABI 4); no signals to
// and no abstract sockets of processes outside the sandbox (ABI 6). With
// NetOnly (inside bubblewrap) only the network and scope rules apply.
// The spec's paths are already resolved: one that now holds a symbolic
// link was swapped since k8g checked it, and the run is refused.
func restrictSelf(s helperSpec) error {
	abi := LandlockABI()
	if s.NetOnly {
		if !LandlockNetUsable() {
			return errors.New("this kernel's Landlock cannot restrict ports, abstract unix sockets and signals")
		}
		attr := rulesetAttr{handledNet: unix.LANDLOCK_ACCESS_NET_BIND_TCP | unix.LANDLOCK_ACCESS_NET_CONNECT_TCP, scoped: unix.LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET | unix.LANDLOCK_SCOPE_SIGNAL}
		fd, err := createRuleset(attr)
		if err != nil {
			return err
		}
		defer unix.Close(fd)
		return enforce(fd, attr, s.NetPorts)
	}
	if !LandlockUsable() {
		return errors.New("this kernel's Landlock cannot restrict unix sockets, ports and signals")
	}
	handled := uint64(fsV1)
	if abi >= 2 {
		handled |= unix.LANDLOCK_ACCESS_FS_REFER
	}
	if abi >= 3 {
		handled |= unix.LANDLOCK_ACCESS_FS_TRUNCATE
	}
	if abi >= 5 {
		handled |= unix.LANDLOCK_ACCESS_FS_IOCTL_DEV
	}
	attr := rulesetAttr{handledFS: handled}
	if abi >= 4 {
		attr.handledNet = unix.LANDLOCK_ACCESS_NET_BIND_TCP | unix.LANDLOCK_ACCESS_NET_CONNECT_TCP
	}
	if abi >= 6 {
		attr.scoped = unix.LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET | unix.LANDLOCK_SCOPE_SIGNAL
	}
	// Named unix sockets (a container runtime's, a desktop bus) must be
	// refused too: a kernel that cannot is not used (LandlockUsable).
	attr.handledFS |= unix.LANDLOCK_ACCESS_FS_RESOLVE_UNIX
	fd, err := createRuleset(attr)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	read := readRights & attr.handledFS
	rw := attr.handledFS
	add := func(path string, rights uint64, exact bool) error {
		var f int
		var err error
		if exact {
			f, err = unix.Openat2(unix.AT_FDCWD, path, &unix.OpenHow{Flags: unix.O_PATH | unix.O_CLOEXEC, Resolve: unix.RESOLVE_NO_SYMLINKS})
		} else {
			f, err = unix.Open(path, unix.O_PATH|unix.O_CLOEXEC, 0)
		}
		if err != nil {
			if errors.Is(err, unix.ENOENT) {
				return nil
			}
			return fmt.Errorf("%s: %w", path, err)
		}
		defer unix.Close(f)
		var st unix.Stat_t
		if err := unix.Fstat(f, &st); err != nil {
			return err
		}
		if st.Mode&unix.S_IFMT != unix.S_IFDIR {
			rights &= fileRights
		}
		rights &= attr.handledFS
		if rights == 0 {
			return nil
		}
		if f < 0 || f > math.MaxInt32 {
			return fmt.Errorf("%s: descriptor %d out of range", path, f)
		}
		pb := unix.LandlockPathBeneathAttr{Allowed_access: rights, Parent_fd: int32(f)}
		_, _, errno := unix.Syscall6(unix.SYS_LANDLOCK_ADD_RULE, uintptr(fd), unix.LANDLOCK_RULE_PATH_BENEATH, uintptr(unsafe.Pointer(&pb)), 0, 0, 0) // #nosec G103 -- the syscall takes a pointer to its attribute struct
		if errno != 0 {
			return fmt.Errorf("%s: %w", path, errno)
		}
		return nil
	}
	for _, d := range systemDirs {
		if err := add(d, read, false); err != nil {
			return err
		}
	}
	for _, f := range etcFiles {
		if real, err := filepath.EvalSymlinks(f); err == nil {
			if err := add(real, read, false); err != nil {
				return err
			}
		}
	}
	if err := add("/proc", read, false); err != nil {
		return err
	}
	for _, p := range s.ReadOnly {
		if err := add(p, read, true); err != nil {
			return err
		}
	}
	for _, p := range append([]string{s.WorkDir}, s.ReadWrite...) {
		if err := add(p, rw, true); err != nil {
			return err
		}
	}
	for _, d := range []string{"/dev/null", "/dev/zero", "/dev/random", "/dev/urandom", "/dev/full"} {
		if err := add(d, unix.LANDLOCK_ACCESS_FS_READ_FILE|unix.LANDLOCK_ACCESS_FS_WRITE_FILE, false); err != nil {
			return err
		}
	}
	return enforce(fd, attr, s.NetPorts)
}

// enforce adds the port rules and restricts this thread (no_new_privs
// first, as Landlock requires).
func enforce(fd int, attr rulesetAttr, ports []uint16) error {
	if attr.handledNet != 0 {
		for _, p := range ports {
			np := netPortAttr{allowed: unix.LANDLOCK_ACCESS_NET_CONNECT_TCP, port: uint64(p)}
			_, _, errno := unix.Syscall6(unix.SYS_LANDLOCK_ADD_RULE, uintptr(fd), ruleNetPort, uintptr(unsafe.Pointer(&np)), 0, 0, 0) // #nosec G103 -- the syscall takes a pointer to its attribute struct
			if errno != 0 {
				return fmt.Errorf("port %d: %w", p, errno)
			}
		}
	}
	if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
		return err
	}
	if _, _, errno := unix.Syscall(unix.SYS_LANDLOCK_RESTRICT_SELF, uintptr(fd), 0, 0); errno != 0 {
		return errno
	}
	return nil
}

func createRuleset(attr rulesetAttr) (int, error) {
	fd, _, errno := unix.Syscall(unix.SYS_LANDLOCK_CREATE_RULESET, uintptr(unsafe.Pointer(&attr)), unsafe.Sizeof(attr), 0) // #nosec G103 -- the syscall takes a pointer to its attribute struct
	if errno != 0 {
		return -1, errno
	}
	return int(fd), nil
}
