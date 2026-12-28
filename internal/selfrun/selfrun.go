// Package selfrun runs this k8g binary as a subprocess, for the console's
// k8g commands. It runs one program, given as an argument array: never a
// shell, never a command line to parse. The run has a timeout, its output
// is capped in bytes and lines, and the environment turns the welcome and
// colors off. What may run is decided by the caller's allowlist
// (internal/console); this package only bounds the run.
package selfrun

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"sync"
	"time"
)

// Options bound one run.
type Options struct {
	// Timeout ends the run; 0 means DefaultTimeout.
	Timeout time.Duration
	// MaxBytes and MaxLines cap the output kept; 0 means the defaults.
	MaxBytes, MaxLines int
	// Columns, when above 0, is passed as COLUMNS so reports fit it.
	Columns int
	// WaitDelay is how long a stopped run's pipes stay open; 0 means
	// DefaultWaitDelay.
	WaitDelay time.Duration
}

// Defaults.
const (
	DefaultTimeout   = 2 * time.Minute
	DefaultMaxBytes  = 2 << 20
	DefaultMaxLines  = 20000
	DefaultWaitDelay = 2 * time.Second
)

// Result is a finished run: its output (standard output and error
// together, as printed, capped) and how it ended.
type Result struct {
	Output []byte
	// Exit is the exit code, -1 when the program did not exit by itself.
	Exit int
	// Cut is set when the output passed a cap; the rest was dropped.
	Cut bool
	// TimedOut and Cancelled say why a run ended early.
	TimedOut, Cancelled bool
	// Err is set when the program could not run or did not exit by
	// itself.
	Err  error
	Took time.Duration
}

// Run runs exe with args and waits for it, within opt's bounds. The
// program reads nothing (standard input is empty).
func Run(ctx context.Context, exe string, args []string, opt Options) Result {
	if opt.Timeout <= 0 {
		opt.Timeout = DefaultTimeout
	}
	if opt.MaxBytes <= 0 {
		opt.MaxBytes = DefaultMaxBytes
	}
	if opt.MaxLines <= 0 {
		opt.MaxLines = DefaultMaxLines
	}
	if opt.WaitDelay <= 0 {
		opt.WaitDelay = DefaultWaitDelay
	}
	started := time.Now()
	if exe == "" {
		return Result{Exit: -1, Err: errors.New("no program to run")}
	}
	ctx, cancel := context.WithTimeout(ctx, opt.Timeout)
	defer cancel()
	// A run whose output passed the cap is stopped: what it prints next
	// would be dropped anyway.
	runCtx, stop := context.WithCancel(ctx)
	defer stop()
	// #nosec G204 -- exe is this binary and args an allowlisted command,
	// validated argument by argument by the caller; no shell is involved.
	cmd := exec.CommandContext(runCtx, exe, args...)
	cmd.Env = Env(os.Environ(), opt.Columns)
	out := &capped{maxBytes: opt.MaxBytes, maxLines: opt.MaxLines, onCut: stop}
	cmd.Stdout, cmd.Stderr = out, out
	cmd.WaitDelay = opt.WaitDelay
	release := tieToParent(cmd)
	err := cmd.Run()
	release()
	res := Result{Took: time.Since(started)}
	out.mu.Lock()
	res.Output, res.Cut = append([]byte(nil), out.buf.Bytes()...), out.cut
	out.mu.Unlock()
	var exitErr *exec.ExitError
	switch {
	case err == nil:
	case errors.Is(ctx.Err(), context.DeadlineExceeded):
		res.TimedOut, res.Exit, res.Err = true, -1, fmt.Errorf("stopped after %s", opt.Timeout)
	case ctx.Err() != nil:
		res.Cancelled, res.Exit, res.Err = true, -1, context.Canceled
	case res.Cut && runCtx.Err() != nil:
		res.Exit, res.Err = -1, errors.New("stopped: the output passed the cap")
	case errors.As(err, &exitErr):
		res.Exit = exitErr.ExitCode()
	default:
		res.Exit, res.Err = -1, err
	}
	return res
}

// Env is the run's environment: env with the welcome off, no color and,
// when columns is above 0, that width.
func Env(env []string, columns int) []string {
	out := make([]string, 0, len(env)+3)
	for _, e := range env {
		k, _, _ := cut(e)
		switch k {
		case "K8G_NO_WELCOME", "NO_COLOR", "COLUMNS", "CLICOLOR_FORCE", "FORCE_COLOR":
			continue
		}
		out = append(out, e)
	}
	out = append(out, "K8G_NO_WELCOME=1", "NO_COLOR=1")
	if columns > 0 {
		out = append(out, fmt.Sprintf("COLUMNS=%d", columns))
	}
	return out
}

func cut(e string) (string, string, bool) {
	if i := bytes.IndexByte([]byte(e), '='); i >= 0 {
		return e[:i], e[i+1:], true
	}
	return e, "", false
}

// capped keeps at most maxBytes and maxLines of output and drops the
// rest, so a program printing forever cannot grow memory.
type capped struct {
	mu                 sync.Mutex
	buf                bytes.Buffer
	lines              int
	maxBytes, maxLines int
	cut                bool
	onCut              func()
}

func (c *capped) Write(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	n := len(p)
	for len(p) > 0 && !c.cut {
		if c.buf.Len() >= c.maxBytes || c.lines >= c.maxLines {
			c.cut = true
			if c.onCut != nil {
				c.onCut()
			}
			break
		}
		chunk := p[:min(len(p), c.maxBytes-c.buf.Len())]
		if i := bytes.IndexByte(chunk, '\n'); i >= 0 {
			chunk = chunk[:i+1]
			c.lines++
		}
		c.buf.Write(chunk)
		p = p[len(chunk):]
	}
	return n, nil
}
