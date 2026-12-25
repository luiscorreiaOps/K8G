// Adversarial test fixtures used to validate LLM response safety.
// Payloads are synthetic and must never be executed.

package selfrun

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"
)

// The test binary plays a fake k8g when SELFRUN_FAKE is set: it does what
// its first argument says and exits.
func TestMain(m *testing.M) {
	if mode := os.Getenv("SELFRUN_FAKE"); mode != "" {
		os.Exit(fake(mode, os.Args[1:]))
	}
	os.Exit(m.Run())
}

func fake(mode string, args []string) int {
	switch mode {
	case "echo":
		fmt.Printf("args=%q\n", args)
		fmt.Printf("env K8G_NO_WELCOME=%s NO_COLOR=%s COLUMNS=%s FORCE_COLOR=%s\n", os.Getenv("K8G_NO_WELCOME"), os.Getenv("NO_COLOR"), os.Getenv("COLUMNS"), os.Getenv("FORCE_COLOR"))
		fmt.Fprintln(os.Stderr, "to stderr")
		return 0
	case "exit":
		fmt.Println("failing")
		return 7
	case "sleep":
		fmt.Println("started")
		time.Sleep(time.Minute)
		return 0
	case "flood":
		line := strings.Repeat("x", 99) + "\n"
		for {
			if _, err := os.Stdout.WriteString(line); err != nil {
				return 0
			}
		}
	case "stdin":
		var b bytes.Buffer
		_, _ = b.ReadFrom(os.Stdin)
		fmt.Printf("stdin=%d\n", b.Len())
		return 0
	}
	return 2
}

func self(t *testing.T, mode string) string {
	t.Helper()
	t.Setenv("SELFRUN_FAKE", mode)
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	return exe
}

func TestRunPassesArgvAsIsAndSetsTheEnvironment(t *testing.T) {
	exe := self(t, "echo")
	t.Setenv("FORCE_COLOR", "1")
	t.Setenv("K8G_NO_WELCOME", "0")
	hostile := []string{"doctor;id", "$(id)", "`id`", "a b", "--x=y|z", "../../etc"}
	r := Run(context.Background(), exe, hostile, Options{Columns: 91})
	if r.Err != nil || r.Exit != 0 {
		t.Fatalf("run: %v %d %s", r.Err, r.Exit, r.Output)
	}
	out := string(r.Output)
	if !strings.Contains(out, fmt.Sprintf("args=%q", hostile)) {
		t.Fatalf("argv must reach the program unchanged, with no shell:\n%s", out)
	}
	if !strings.Contains(out, "env K8G_NO_WELCOME=1 NO_COLOR=1 COLUMNS=91 FORCE_COLOR=\n") {
		t.Fatalf("environment:\n%s", out)
	}
	if !strings.Contains(out, "to stderr") {
		t.Fatal("standard error is kept")
	}
}

func TestEnvDropsOverrides(t *testing.T) {
	got := Env([]string{"PATH=/bin", "NO_COLOR=", "K8G_NO_WELCOME=0", "CLICOLOR_FORCE=1", "COLUMNS=10", "X"}, 0)
	want := []string{"PATH=/bin", "X", "K8G_NO_WELCOME=1", "NO_COLOR=1"}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("env %v", got)
	}
}

func TestExitCodeAndEmptyStdin(t *testing.T) {
	r := Run(context.Background(), self(t, "exit"), nil, Options{})
	if r.Exit != 7 || r.Err != nil || !strings.Contains(string(r.Output), "failing") {
		t.Fatalf("exit: %+v", r)
	}
	r = Run(context.Background(), self(t, "stdin"), nil, Options{Timeout: 10 * time.Second})
	if !strings.Contains(string(r.Output), "stdin=0") {
		t.Fatalf("standard input must be empty: %s %v", r.Output, r.Err)
	}
}

func TestTimeoutStopsTheRun(t *testing.T) {
	started := time.Now()
	r := Run(context.Background(), self(t, "sleep"), nil, Options{Timeout: 300 * time.Millisecond, WaitDelay: 200 * time.Millisecond})
	if !r.TimedOut || r.Exit != -1 || r.Err == nil || !strings.Contains(r.Err.Error(), "stopped after") {
		t.Fatalf("timeout: %+v", r)
	}
	if took := time.Since(started); took > 10*time.Second {
		t.Fatalf("the timeout took %s", took)
	}
	if !strings.Contains(string(r.Output), "started") {
		t.Fatal("the output before the timeout is kept")
	}
}

func TestCancelStopsTheRun(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	go func() { time.Sleep(300 * time.Millisecond); cancel() }()
	r := Run(ctx, self(t, "sleep"), nil, Options{WaitDelay: 200 * time.Millisecond})
	if !r.Cancelled || r.TimedOut || r.Exit != -1 {
		t.Fatalf("cancel: %+v", r)
	}
}

func TestOutputIsCapped(t *testing.T) {
	started := time.Now()
	defer func() {
		if took := time.Since(started); took > 10*time.Second {
			t.Errorf("a flooding run must stop at the cap, not at the timeout: %s", took)
		}
	}()
	r := Run(context.Background(), self(t, "flood"), nil, Options{Timeout: 20 * time.Second, MaxBytes: 64 << 10, MaxLines: 1 << 20, WaitDelay: 200 * time.Millisecond})
	if !r.Cut || len(r.Output) > 64<<10 || r.Exit != -1 || r.Err == nil || r.Cancelled || r.TimedOut {
		t.Fatalf("byte cap: cut=%v len=%d %v", r.Cut, len(r.Output), r.Err)
	}
	r = Run(context.Background(), self(t, "flood"), nil, Options{Timeout: 20 * time.Second, MaxLines: 50, WaitDelay: 200 * time.Millisecond})
	if !r.Cut || bytes.Count(r.Output, []byte("\n")) != 50 {
		t.Fatalf("line cap: cut=%v lines=%d", r.Cut, bytes.Count(r.Output, []byte("\n")))
	}
}

func TestCappedWriter(t *testing.T) {
	c := &capped{maxBytes: 10, maxLines: 2}
	for _, w := range []string{"ab\n", "cd", "e\nfg\n", "more\n"} {
		if n, err := c.Write([]byte(w)); n != len(w) || err != nil {
			t.Fatalf("a capped write must not fail the program: %d %v", n, err)
		}
	}
	if c.buf.String() != "ab\ncde\n" || !c.cut {
		t.Fatalf("kept %q cut=%v", c.buf.String(), c.cut)
	}
}

func TestNoProgram(t *testing.T) {
	if r := Run(context.Background(), "", nil, Options{}); r.Err == nil || r.Exit != -1 {
		t.Fatalf("%+v", r)
	}
	if r := Run(context.Background(), "/nonexistent/k8g", nil, Options{}); r.Err == nil || r.Exit != -1 {
		t.Fatalf("%+v", r)
	}
}
