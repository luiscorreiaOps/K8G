package httpserve

import (
	"bufio"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

const listenHelperEnv = "K8G_HTTPSERVE_LISTEN_HELPER"

// TestHTTPServeListenHelperProcess is not a test: it is the body of a
// helper process that listens on the address in its environment, prints
// "listening" and holds the port until its stdin closes.
func TestHTTPServeListenHelperProcess(t *testing.T) {
	address := os.Getenv(listenHelperEnv)
	if address == "" {
		t.Skip("helper process only")
	}
	ln, err := Listen(address)
	if err != nil {
		fmt.Println("error:", err)
		if errors.Is(err, ErrAddressInUse) {
			os.Exit(3)
		}
		os.Exit(1)
	}
	fmt.Println("listening")
	_, _ = bufio.NewReader(os.Stdin).ReadString('\n')
	_ = ln.Close()
	os.Exit(0)
}

// Two server processes (two terminals running the same 'k8g serve', or two
// commands with the same default port) ask for one address: the second
// must fail with a message naming --listen, never share the port.
func TestASecondProcessOnTheSameAddressFailsClearly(t *testing.T) {
	if testing.Short() {
		t.Skip("starts helper processes")
	}
	probe, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := probe.Addr().String()
	_ = probe.Close()

	first := exec.Command(os.Args[0], "-test.run=^TestHTTPServeListenHelperProcess$", "-test.count=1")
	first.Env = append(os.Environ(), listenHelperEnv+"="+address, "K8G_NO_WELCOME=1")
	stdin, err := first.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout, err := first.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := first.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = stdin.Close()
		done := make(chan error, 1)
		go func() { done <- first.Wait() }()
		select {
		case <-done:
		case <-time.After(10 * time.Second):
			_ = first.Process.Kill()
			<-done
		}
	}()
	line, err := bufio.NewReader(stdout).ReadString('\n')
	if err != nil || strings.TrimSpace(line) != "listening" {
		t.Skipf("the first process could not listen on %s (port taken meanwhile?): %q %v", address, line, err)
	}

	second := exec.Command(os.Args[0], "-test.run=^TestHTTPServeListenHelperProcess$", "-test.count=1")
	second.Env = append(os.Environ(), listenHelperEnv+"="+address, "K8G_NO_WELCOME=1")
	out, err := second.CombinedOutput()
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() != 3 {
		t.Fatalf("expected the second process to fail with ErrAddressInUse (exit 3), got %v\n%s", err, out)
	}
	if !strings.Contains(string(out), "--listen") || !strings.Contains(string(out), address) {
		t.Fatalf("expected the error to name the address and --listen, got %s", out)
	}
}
