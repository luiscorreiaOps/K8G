//go:build unix

package learnedplugin

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const socketHelperEnv = "K8G_LEARNEDPLUGIN_SOCKET_HELPER"

// TestLearnedPluginSocketHelperProcess is not a test: it is the body of a
// helper process that listens on the unix socket in its environment,
// prints "listening", accepts connections and holds the socket until its
// stdin closes.
func TestLearnedPluginSocketHelperProcess(t *testing.T) {
	path := os.Getenv(socketHelperEnv)
	if path == "" {
		t.Skip("helper process only")
	}
	ln, err := Listen("unix://" + path)
	if err != nil {
		fmt.Println("error:", err)
		os.Exit(3)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_, _ = c.Write([]byte("ok\n"))
			_ = c.Close()
		}
	}()
	fmt.Println("listening")
	_, _ = bufio.NewReader(os.Stdin).ReadString('\n')
	_ = ln.Close()
	os.Exit(0)
}

type socketHelper struct {
	cmd   *exec.Cmd
	stdin io.WriteCloser
}

// startSocketHelper starts a helper on path and returns once it reported
// its result: listening (ok true) or the error it printed.
func startSocketHelper(t *testing.T, path string) (h *socketHelper, ok bool, out string) {
	t.Helper()
	cmd := exec.Command(os.Args[0], "-test.run=^TestLearnedPluginSocketHelperProcess$", "-test.count=1")
	cmd.Env = append(os.Environ(), socketHelperEnv+"="+path, "K8G_NO_WELCOME=1")
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	h = &socketHelper{cmd: cmd, stdin: stdin}
	t.Cleanup(func() { h.stop() })
	line, _ := bufio.NewReader(stdout).ReadString('\n')
	line = strings.TrimSpace(line)
	return h, line == "listening", line
}

// stop closes the helper's stdin and waits for it to exit.
func (h *socketHelper) stop() {
	if h.cmd.ProcessState != nil {
		return
	}
	_ = h.stdin.Close()
	done := make(chan struct{})
	go func() { _ = h.cmd.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		_ = h.cmd.Process.Kill()
		<-done
	}
}

func dialSocket(t *testing.T, path string) string {
	t.Helper()
	c, err := net.DialTimeout("unix", path, 2*time.Second)
	if err != nil {
		return "dial: " + err.Error()
	}
	defer c.Close()
	_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
	line, _ := bufio.NewReader(c).ReadString('\n')
	return strings.TrimSpace(line)
}

// A second 'k8g learn serve' on the socket path a running one listens on
// must fail and leave the first reachable, not replace its socket. Once the
// first is gone, even killed with its socket file left behind, the path is
// taken over.
func TestASecondProcessCannotTakeOverALiveSocket(t *testing.T) {
	if testing.Short() {
		t.Skip("starts helper processes")
	}
	dir, err := os.MkdirTemp("", "lp")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	path := filepath.Join(dir, "learned", "s.sock")

	first, ok, out := startSocketHelper(t, path)
	if !ok {
		t.Fatalf("the first process must listen, got %q", out)
	}
	_, ok, out = startSocketHelper(t, path)
	if ok || !strings.Contains(out, "another process is serving on "+path) {
		t.Fatalf("the second process must refuse a live socket, got %q", out)
	}
	if got := dialSocket(t, path); got != "ok" {
		t.Fatalf("the first process must stay reachable, got %q", got)
	}

	// A process killed outright leaves its socket file; the next one
	// replaces it.
	if err := first.cmd.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	_ = first.cmd.Wait()
	if _, err := os.Lstat(path); err != nil {
		t.Fatalf("expected the killed process to leave its socket file: %v", err)
	}
	third, ok, out := startSocketHelper(t, path)
	if !ok {
		t.Fatalf("a socket left by a process that ended must be replaced, got %q", out)
	}
	if got := dialSocket(t, path); got != "ok" {
		t.Fatalf("the new process must be reachable, got %q", got)
	}
	third.stop()
}
